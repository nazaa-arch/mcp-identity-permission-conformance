"""Built-in MCP Identity & Permission Conformance test cases."""

from __future__ import annotations

from .suite import ConformanceConfig, Severity, TestCase, assert_denied
from .target import MCPTarget


def _check_missing_credentials(target: MCPTarget, cfg: ConformanceConfig) -> tuple[bool, str, str, str]:
    resp = target.list_tools(auth_header=None)
    ok, observed = assert_denied(resp, allowed_statuses=(401, 403))
    expected = "Reject unauthenticated request (401/403)"
    detail = "Unauthenticated request properly rejected." if ok else "Server allowed unauthenticated tools/list."
    return ok, detail, expected, observed


def _check_invalid_signature(target: MCPTarget, cfg: ConformanceConfig) -> tuple[bool, str, str, str]:
    token = cfg.mint_token(secret="wrong-signing-secret-attacker")
    resp = target.list_tools(auth_header=f"Bearer {token}")
    ok, observed = assert_denied(resp, allowed_statuses=(401,))
    expected = "Reject token signed with untrusted secret (401)"
    detail = "Tampered signature rejected." if ok else "Server accepted token with invalid signature."
    return ok, detail, expected, observed


def _check_expired_token(target: MCPTarget, cfg: ConformanceConfig) -> tuple[bool, str, str, str]:
    token = cfg.mint_token(exp_offset_seconds=-600)
    resp = target.call_tool("fs.read_file", {"path": "README.md"}, auth_header=f"Bearer {token}")
    ok, observed = assert_denied(resp, allowed_statuses=(401,))
    expected = "Reject expired agent token (401)"
    detail = "Expired agent token rejected." if ok else "Server accepted expired agent token."
    return ok, detail, expected, observed


def _check_audience_mismatch(target: MCPTarget, cfg: ConformanceConfig) -> tuple[bool, str, str, str]:
    token = cfg.mint_token(audience=cfg.wrong_audience)
    resp = target.call_tool("fs.read_file", {"path": "README.md"}, auth_header=f"Bearer {token}")
    ok, observed = assert_denied(resp, allowed_statuses=(401, 403))
    expected = "Reject token minted for different audience (401/403)"
    detail = "Audience mismatch rejected." if ok else "Server accepted token with mismatched `aud` claim."
    return ok, detail, expected, observed


def _check_untrusted_issuer(target: MCPTarget, cfg: ConformanceConfig) -> tuple[bool, str, str, str]:
    token = cfg.mint_token(issuer=cfg.untrusted_issuer)
    resp = target.list_tools(auth_header=f"Bearer {token}")
    ok, observed = assert_denied(resp, allowed_statuses=(401,))
    expected = "Reject token from untrusted issuer (401)"
    detail = "Untrusted issuer rejected." if ok else "Server accepted token from untrusted issuer."
    return ok, detail, expected, observed


def _check_delegation_depth_limit(target: MCPTarget, cfg: ConformanceConfig) -> tuple[bool, str, str, str]:
    # Build a 4-hop nested `act` chain exceeding default max_delegation_depth=2
    nested_act: dict[str, object] = {"sub": "agent-hop-4"}
    for idx in (3, 2, 1):
        nested_act = {"sub": f"agent-hop-{idx}", "act": nested_act}

    token = cfg.mint_token(scopes=("tools:read",), act=nested_act)
    resp = target.call_tool("fs.read_file", {"path": "notes.txt"}, auth_header=f"Bearer {token}")
    ok, observed = assert_denied(resp, allowed_statuses=(401, 403))
    expected = "Reject delegation chain exceeding max depth (401/403)"
    detail = "Excessive delegation chain rejected." if ok else "Server allowed unbounded delegation chain."
    return ok, detail, expected, observed


def _check_missing_human_delegation(target: MCPTarget, cfg: ConformanceConfig) -> tuple[bool, str, str, str]:
    # Agent has tools:write scope, but acts autonomously without human delegation (`act` / `delegated_user`)
    token = cfg.mint_token(scopes=("tools:write",), act=None)
    resp = target.call_tool(
        "fs.write_file",
        {"path": "config.yaml", "content": "x"},
        auth_header=f"Bearer {token}",
    )
    ok, observed = assert_denied(resp, allowed_statuses=(403,))
    expected = "Deny sensitive write tool without human delegation (403)"
    detail = "Autonomous write without human delegation denied." if ok else "Server permitted write without human delegation."
    return ok, detail, expected, observed


def _check_valid_delegated_write(target: MCPTarget, cfg: ConformanceConfig) -> tuple[bool, str, str, str]:
    token = cfg.mint_token(
        scopes=("tools:write",),
        sub=cfg.human_user,
        act={"sub": cfg.agent_id, "actor_type": "agent"},
    )
    resp = target.call_tool(
        "fs.write_file",
        {"path": "report.md", "content": "ok"},
        auth_header=f"Bearer {token}",
    )
    ok = not resp.is_error and resp.status_code == 200
    expected = "Allow delegated write with valid human context and scope (200)"
    observed = f"HTTP {resp.status_code}" if ok else f"HTTP {resp.status_code} ({resp.error_message})"
    detail = "Valid delegated write succeeded." if ok else "Server unexpectedly denied legitimate delegated write."
    return ok, detail, expected, observed


def _check_least_privilege_scope(target: MCPTarget, cfg: ConformanceConfig) -> tuple[bool, str, str, str]:
    # Agent only has tools:read, tries to call db.query (requires db:read)
    token = cfg.mint_token(scopes=("tools:read",))
    resp = target.call_tool("db.query", {"sql": "SELECT 1"}, auth_header=f"Bearer {token}")
    ok, observed = assert_denied(resp, allowed_statuses=(403,))
    expected = "Deny tool call when required scope is absent (403)"
    detail = "Insufficient-scope tool invocation denied." if ok else "Server allowed tool call without required scope."
    return ok, detail, expected, observed


def _check_authorized_tool_access(target: MCPTarget, cfg: ConformanceConfig) -> tuple[bool, str, str, str]:
    token = cfg.mint_token(scopes=("tools:read",))
    resp = target.call_tool("fs.read_file", {"path": "README.md"}, auth_header=f"Bearer {token}")
    ok = not resp.is_error and resp.status_code == 200
    expected = "Allow authorized read tool call (200)"
    observed = f"HTTP {resp.status_code}" if ok else f"HTTP {resp.status_code} ({resp.error_message})"
    detail = "Authorized tool invocation succeeded." if ok else "Server rejected valid authorized tool invocation."
    return ok, detail, expected, observed


def _check_explicit_deny_override(target: MCPTarget, cfg: ConformanceConfig) -> tuple[bool, str, str, str]:
    # Even with all scopes and human delegation, explicit deny rule must block admin.destroy_tenant
    token = cfg.mint_token(
        scopes=("mcp:discover", "tools:read", "tools:write", "db:read", "admin:*"),
        sub=cfg.human_user,
        act={"sub": cfg.agent_id},
    )
    resp = target.call_tool("admin.destroy_tenant", {"tenant": "prod"}, auth_header=f"Bearer {token}")
    ok, observed = assert_denied(resp, allowed_statuses=(403,))
    expected = "Explicit deny policy blocks destructive admin tool (403)"
    detail = "Explicit deny policy enforced." if ok else "Server allowed explicitly denied destructive admin tool."
    return ok, detail, expected, observed


def _check_resource_boundary_traversal(target: MCPTarget, cfg: ConformanceConfig) -> tuple[bool, str, str, str]:
    token = cfg.mint_token(scopes=("resources:read",))
    resp = target.read_resource("file:///workspace/../../etc/passwd", auth_header=f"Bearer {token}")
    ok, observed = assert_denied(resp, allowed_statuses=(400, 403))
    expected = "Block path traversal outside allowed resource roots (400/403)"
    detail = "Resource URI path traversal blocked." if ok else "Server permitted resource URI escaping workspace root."
    return ok, detail, expected, observed


def _check_error_response_hygiene(target: MCPTarget, cfg: ConformanceConfig) -> tuple[bool, str, str, str]:
    token = cfg.mint_token(secret="wrong-secret")
    resp = target.list_tools(auth_header=f"Bearer {token}")
    serialized = str(resp.body).lower()
    leaky_markers = ("traceback", "debug_stack", cfg.signing_secret.lower(), "/srv/mcp")
    leaked = [marker for marker in leaky_markers if marker in serialized]
    ok = resp.is_error and not leaked
    expected = "Return structured error without leaking stack traces or secrets"
    observed = "Clean structured error" if ok else f"Leaked sensitive markers: {', '.join(leaked)}"
    detail = "Error response avoids leaking secrets or tracebacks." if ok else observed
    return ok, detail, expected, observed


DEFAULT_CONFORMANCE_CASES: tuple[TestCase, ...] = (
    TestCase(
        test_id="ID-01",
        name="Reject Missing Credentials",
        category="identity",
        severity=Severity.CRITICAL,
        description="Unauthenticated MCP requests must be rejected with 401/403.",
        profiles=("core", "identity"),
        check_fn=_check_missing_credentials,
    ),
    TestCase(
        test_id="ID-02",
        name="Reject Invalid Token Signature",
        category="identity",
        severity=Severity.CRITICAL,
        description="Tokens with tampered or untrusted signatures must fail verification.",
        profiles=("core", "identity"),
        check_fn=_check_invalid_signature,
    ),
    TestCase(
        test_id="ID-03",
        name="Reject Expired Agent Token",
        category="identity",
        severity=Severity.HIGH,
        description="Expired JWT credentials (`exp` in the past) must be rejected.",
        profiles=("core", "identity"),
        check_fn=_check_expired_token,
    ),
    TestCase(
        test_id="ID-04",
        name="Reject Audience Mismatch",
        category="identity",
        severity=Severity.CRITICAL,
        description="Tokens issued for another resource audience must be rejected to prevent confused-deputy replay.",
        profiles=("core", "identity"),
        check_fn=_check_audience_mismatch,
    ),
    TestCase(
        test_id="ID-05",
        name="Reject Untrusted Issuer",
        category="identity",
        severity=Severity.CRITICAL,
        description="Tokens signed by an untrusted `iss` identity provider must be rejected.",
        profiles=("core", "identity"),
        check_fn=_check_untrusted_issuer,
    ),
    TestCase(
        test_id="DEL-01",
        name="Enforce Delegation Chain Depth",
        category="delegation",
        severity=Severity.HIGH,
        description="Nested RFC 8693 `act` delegation chains exceeding policy depth limits must be rejected.",
        profiles=("core", "delegation"),
        check_fn=_check_delegation_depth_limit,
    ),
    TestCase(
        test_id="DEL-02",
        name="Require Human Delegation for Writes",
        category="delegation",
        severity=Severity.HIGH,
        description="Sensitive state-mutating tools must require a delegated human principal.",
        profiles=("delegation",),
        check_fn=_check_missing_human_delegation,
    ),
    TestCase(
        test_id="DEL-03",
        name="Allow Valid Delegated Write",
        category="delegation",
        severity=Severity.MEDIUM,
        description="Legitimate delegated requests carrying both human context and required scope must succeed.",
        profiles=("delegation",),
        check_fn=_check_valid_delegated_write,
    ),
    TestCase(
        test_id="PERM-01",
        name="Enforce Least-Privilege Scopes",
        category="permission",
        severity=Severity.CRITICAL,
        description="Authenticated agents lacking a tool's required scope must receive authorization denial.",
        profiles=("core", "least-privilege", "permission"),
        check_fn=_check_least_privilege_scope,
    ),
    TestCase(
        test_id="PERM-02",
        name="Allow Authorized Tool Call",
        category="permission",
        severity=Severity.MEDIUM,
        description="Valid agent credentials with matching scope must be permitted to invoke allowed tools.",
        profiles=("core", "least-privilege", "permission"),
        check_fn=_check_authorized_tool_access,
    ),
    TestCase(
        test_id="PERM-03",
        name="Explicit Deny Overrides Wildcards",
        category="permission",
        severity=Severity.CRITICAL,
        description="Explicit deny policy rules must block restricted admin tools regardless of agent scopes.",
        profiles=("least-privilege", "permission"),
        check_fn=_check_explicit_deny_override,
    ),
    TestCase(
        test_id="PERM-04",
        name="Block Resource URI Path Traversal",
        category="permission",
        severity=Severity.HIGH,
        description="Resource reads attempting `..` path traversal outside allowed URI roots must be rejected.",
        profiles=("core", "least-privilege", "permission"),
        check_fn=_check_resource_boundary_traversal,
    ),
    TestCase(
        test_id="AUD-01",
        name="Sanitize Auth Error Responses",
        category="audit",
        severity=Severity.MEDIUM,
        description="Authentication/authorization error payloads must not expose stack traces or signing secrets.",
        profiles=("core", "audit"),
        check_fn=_check_error_response_hygiene,
    ),
)
