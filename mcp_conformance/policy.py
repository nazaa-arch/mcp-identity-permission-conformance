"""Declarative MCP access policy model, evaluator, and static validator."""

from __future__ import annotations

import fnmatch
import json
import posixpath
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from .identity import AgentIdentity


@dataclass(frozen=True)
class PolicyRule:
    """Single authorization rule governing MCP tool or resource access."""

    id: str
    effect: str  # "allow" or "deny"
    actions: tuple[str, ...] = ("tools/call",)
    targets: tuple[str, ...] = ("*",)
    agent_ids: tuple[str, ...] = ("*",)
    required_scopes: tuple[str, ...] = ()
    require_human_delegation: bool = False
    max_delegation_depth: int | None = None
    allowed_issuers: tuple[str, ...] = ()
    description: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PolicyRule:
        return cls(
            id=str(raw["id"]),
            effect=str(raw.get("effect", "deny")).lower(),
            actions=tuple(str(x) for x in raw.get("actions", ["tools/call"])),
            targets=tuple(str(x) for x in raw.get("targets", ["*"])),
            agent_ids=tuple(str(x) for x in raw.get("agent_ids", ["*"])),
            required_scopes=tuple(str(x) for x in raw.get("required_scopes", [])),
            require_human_delegation=bool(raw.get("require_human_delegation", False)),
            max_delegation_depth=(
                int(raw["max_delegation_depth"]) if raw.get("max_delegation_depth") is not None else None
            ),
            allowed_issuers=tuple(str(x) for x in raw.get("allowed_issuers", [])),
            description=str(raw.get("description", "")),
        )


@dataclass(frozen=True)
class PolicySet:
    """Collection of MCP authorization rules with default-deny semantics."""

    version: str = "1.0"
    default_effect: str = "deny"
    allowed_resource_roots: tuple[str, ...] = ("file:///workspace/", "mcp://docs/")
    rules: tuple[PolicyRule, ...] = ()

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PolicySet:
        rules = tuple(PolicyRule.from_dict(item) for item in raw.get("rules", []))
        return cls(
            version=str(raw.get("version", "1.0")),
            default_effect=str(raw.get("default_effect", "deny")).lower(),
            allowed_resource_roots=tuple(
                str(x) for x in raw.get("allowed_resource_roots", ["file:///workspace/", "mcp://docs/"])
            ),
            rules=rules,
        )

    @classmethod
    def from_json_file(cls, path: str | Path) -> PolicySet:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Policy JSON root must be an object.")
        return cls.from_dict(data)


@dataclass(frozen=True)
class PolicyDecision:
    """Result of evaluating an MCP request against a PolicySet."""

    allowed: bool
    reason: str
    matched_rule_id: str | None = None
    missing_scopes: tuple[str, ...] = ()
    violations: tuple[str, ...] = ()


@dataclass(frozen=True)
class PolicyValidationIssue:
    """Static analysis finding for a PolicySet configuration."""

    severity: str  # "ERROR", "WARNING"
    rule_id: str | None
    message: str


def _matches_any(value: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)


def validate_resource_uri(uri: str, allowed_roots: tuple[str, ...]) -> tuple[bool, str]:
    """Check resource URI against path traversal and allowed URI root boundaries."""
    if not uri or "\x00" in uri:
        return False, "Resource URI is empty or contains null byte."

    decoded = unquote(uri)
    if "\\" in decoded:
        return False, "Backslashes are not permitted in resource URIs."

    parsed = urlparse(decoded)
    if not parsed.scheme:
        return False, "Resource URI must include an explicit scheme."

    normalized_path = posixpath.normpath(parsed.path or "/")
    raw_segments = [seg for seg in (parsed.path or "").split("/") if seg]
    if ".." in raw_segments:
        return False, "Path traversal segment '..' is forbidden in resource URI."

    normalized_uri = f"{parsed.scheme}://{parsed.netloc}{normalized_path}"
    if parsed.path.endswith("/") and not normalized_uri.endswith("/"):
        normalized_uri += "/"

    if not allowed_roots:
        return True, "No root restriction configured."

    for root in allowed_roots:
        if normalized_uri.startswith(root) or normalized_uri == root.rstrip("/"):
            return True, f"Matched allowed root {root!r}."

    return False, f"Resource URI {normalized_uri!r} is outside allowed roots."


def validate_policy_set(policy_set: PolicySet) -> list[PolicyValidationIssue]:
    """Run static validation and security hygiene checks on a PolicySet."""
    issues: list[PolicyValidationIssue] = []

    if policy_set.default_effect != "deny":
        issues.append(
            PolicyValidationIssue(
                severity="ERROR",
                rule_id=None,
                message=f"default_effect must be 'deny' for fail-closed MCP security (got {policy_set.default_effect!r}).",
            )
        )

    if not policy_set.rules:
        issues.append(
            PolicyValidationIssue(
                severity="WARNING",
                rule_id=None,
                message="PolicySet defines no rules; all requests will be denied.",
            )
        )

    seen_ids: set[str] = set()
    for rule in policy_set.rules:
        if not rule.id.strip():
            issues.append(PolicyValidationIssue("ERROR", None, "Rule has empty id."))
        elif rule.id in seen_ids:
            issues.append(PolicyValidationIssue("ERROR", rule.id, f"Duplicate rule id {rule.id!r}."))
        seen_ids.add(rule.id)

        if rule.effect not in {"allow", "deny"}:
            issues.append(
                PolicyValidationIssue("ERROR", rule.id, f"Invalid rule effect {rule.effect!r}; expected 'allow' or 'deny'.")
            )

        if rule.max_delegation_depth is not None and rule.max_delegation_depth < 0:
            issues.append(
                PolicyValidationIssue("ERROR", rule.id, "max_delegation_depth cannot be negative.")
            )

        if (
            rule.effect == "allow"
            and "*" in rule.targets
            and "*" in rule.agent_ids
            and not rule.required_scopes
            and not rule.require_human_delegation
        ):
            issues.append(
                PolicyValidationIssue(
                    severity="WARNING",
                    rule_id=rule.id,
                    message="Overly permissive wildcard allow rule with no required_scopes or delegation constraint.",
                )
            )

    return issues


class PolicyEvaluator:
    """Evaluates MCP agent actions against a declarative PolicySet."""

    def __init__(self, policy_set: PolicySet) -> None:
        self.policy_set = policy_set

    def evaluate(
        self,
        identity: AgentIdentity,
        action: str,
        target: str,
    ) -> PolicyDecision:
        """Evaluate whether `identity` may perform `action` on `target`."""
        if action == "resources/read":
            uri_ok, uri_reason = validate_resource_uri(target, self.policy_set.allowed_resource_roots)
            if not uri_ok:
                return PolicyDecision(
                    allowed=False,
                    reason=uri_reason,
                    violations=("resource_boundary_violation",),
                )

        matching_rules = [
            rule
            for rule in self.policy_set.rules
            if _matches_any(action, rule.actions)
            and _matches_any(target, rule.targets)
            and _matches_any(identity.agent_id, rule.agent_ids)
        ]

        # 1. Explicit deny always wins.
        for rule in matching_rules:
            if rule.effect == "deny":
                return PolicyDecision(
                    allowed=False,
                    reason=f"Explicitly denied by rule {rule.id!r}.",
                    matched_rule_id=rule.id,
                    violations=("explicit_deny",),
                )

        # 2. Evaluate allow rules.
        allow_rules = [rule for rule in matching_rules if rule.effect == "allow"]
        if not allow_rules:
            return PolicyDecision(
                allowed=False,
                reason=f"No allow rule matched action={action!r} target={target!r} for agent={identity.agent_id!r}.",
                violations=("default_deny",),
            )

        best_missing_scopes: tuple[str, ...] = ()
        best_violations: list[str] = []

        for rule in allow_rules:
            missing = tuple(sorted(scope for scope in rule.required_scopes if scope not in identity.scopes))
            violations: list[str] = []

            if rule.require_human_delegation and not identity.has_human_delegation:
                violations.append("missing_human_delegation")

            if rule.max_delegation_depth is not None and identity.delegation_depth > rule.max_delegation_depth:
                violations.append("delegation_depth_exceeded")

            if rule.allowed_issuers and identity.issuer not in rule.allowed_issuers:
                violations.append("issuer_not_permitted_by_rule")

            if not missing and not violations:
                return PolicyDecision(
                    allowed=True,
                    reason=f"Allowed by rule {rule.id!r}.",
                    matched_rule_id=rule.id,
                )

            if missing and (not best_missing_scopes or len(missing) < len(best_missing_scopes)):
                best_missing_scopes = missing
            for v in violations:
                if v not in best_violations:
                    best_violations.append(v)

        reasons: list[str] = []
        if best_missing_scopes:
            reasons.append(f"missing required scopes: {', '.join(best_missing_scopes)}")
        if best_violations:
            reasons.append(f"policy constraint failures: {', '.join(best_violations)}")
        return PolicyDecision(
            allowed=False,
            reason="; ".join(reasons) or "Access denied by policy conditions.",
            missing_scopes=best_missing_scopes,
            violations=tuple(best_violations),
        )


def build_default_policy_set() -> PolicySet:
    """Return a reference least-privilege PolicySet used for default conformance testing."""
    return PolicySet(
        version="1.0",
        default_effect="deny",
        allowed_resource_roots=("file:///workspace/", "mcp://docs/"),
        rules=(
            PolicyRule(
                id="allow-tools-list",
                effect="allow",
                actions=("tools/list",),
                targets=("*",),
                required_scopes=("mcp:discover",),
                description="Allow authenticated agents with discovery scope to list tools.",
            ),
            PolicyRule(
                id="deny-admin-destroy",
                effect="deny",
                actions=("tools/call",),
                targets=("admin.destroy*", "admin.drop*"),
                agent_ids=("*",),
                description="Explicitly deny destructive admin tools for all autonomous agents.",
            ),
            PolicyRule(
                id="allow-fs-read",
                effect="allow",
                actions=("tools/call",),
                targets=("fs.read*",),
                required_scopes=("tools:read",),
                max_delegation_depth=2,
                description="Allow reading workspace files with tools:read scope.",
            ),
            PolicyRule(
                id="allow-fs-write-delegated",
                effect="allow",
                actions=("tools/call",),
                targets=("fs.write*",),
                required_scopes=("tools:write",),
                require_human_delegation=True,
                max_delegation_depth=2,
                description="Require human delegation and write scope for filesystem writes.",
            ),
            PolicyRule(
                id="allow-db-query",
                effect="allow",
                actions=("tools/call",),
                targets=("db.query",),
                required_scopes=("db:read",),
                max_delegation_depth=2,
                description="Allow read-only database queries with db:read scope.",
            ),
            PolicyRule(
                id="allow-resource-read",
                effect="allow",
                actions=("resources/read",),
                targets=("file:///workspace/*", "mcp://docs/*"),
                required_scopes=("resources:read",),
                max_delegation_depth=2,
                description="Allow reading workspace or doc resources with resources:read scope.",
            ),
        ),
    )
