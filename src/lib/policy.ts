import type { AgentIdentity, PolicyDecision, PolicyRule, PolicySet } from "./types.js";

function matchesGlob(value: string, pattern: string): boolean {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`).test(value);
}

function matchesAny(value: string, patterns: string[] | undefined): boolean {
  if (!patterns || patterns.length === 0) return true;
  return patterns.some((pattern) => matchesGlob(value, pattern));
}

export function validateResourceUri(
  uri: string,
  allowedRoots: string[]
): { ok: boolean; reason: string } {
  if (!uri || uri.includes("\0")) {
    return { ok: false, reason: "Resource URI is empty or contains null byte." };
  }
  const decoded = decodeURIComponent(uri);
  if (decoded.includes("\\")) {
    return { ok: false, reason: "Backslashes are not permitted in resource URIs." };
  }
  let parsed: URL;
  try {
    parsed = new URL(decoded);
  } catch {
    return { ok: false, reason: "Invalid resource URI syntax." };
  }
  if (parsed.pathname.split("/").includes("..")) {
    return { ok: false, reason: "Path traversal segment '..' is forbidden in resource URI." };
  }
  if (allowedRoots.length === 0) {
    return { ok: true, reason: "No root restriction configured." };
  }
  const normalized = `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
  const allowed = allowedRoots.some(
    (root) => normalized.startsWith(root) || normalized === root.replace(/\/$/, "")
  );
  return allowed
    ? { ok: true, reason: "Matched allowed resource root." }
    : { ok: false, reason: `Resource URI ${normalized} is outside allowed roots.` };
}

export class PolicyEvaluator {
  constructor(private readonly policySet: PolicySet) {}

  evaluate(identity: AgentIdentity, action: string, target: string): PolicyDecision {
    if (action === "resources/read") {
      const uriCheck = validateResourceUri(target, this.policySet.allowedResourceRoots);
      if (!uriCheck.ok) {
        return {
          allowed: false,
          reason: uriCheck.reason,
          missingScopes: [],
          violations: ["resource_boundary_violation"],
        };
      }
    }

    const matching: PolicyRule[] = this.policySet.rules.filter(
      (rule) =>
        matchesAny(action, rule.actions) &&
        matchesAny(target, rule.targets) &&
        matchesAny(identity.agentId, rule.agentIds)
    );

    const explicitDeny = matching.find((rule) => rule.effect === "deny");
    if (explicitDeny) {
      return {
        allowed: false,
        reason: `Explicitly denied by rule '${explicitDeny.id}'.`,
        matchedRuleId: explicitDeny.id,
        missingScopes: [],
        violations: ["explicit_deny"],
      };
    }

    const allowRules = matching.filter((rule) => rule.effect === "allow");
    if (allowRules.length === 0) {
      return {
        allowed: false,
        reason: `No allow rule matched action='${action}' target='${target}'.`,
        missingScopes: [],
        violations: ["default_deny"],
      };
    }

    const scopeSet = new Set(identity.scopes);
    const depth = identity.delegationChain.length;

    for (const rule of allowRules) {
      const missingScopes = (rule.requiredScopes ?? []).filter((s) => !scopeSet.has(s));
      const violations: string[] = [];
      if (rule.requireHumanDelegation && !identity.delegatedUser) {
        violations.push("missing_human_delegation");
      }
      if (rule.maxDelegationDepth !== undefined && depth > rule.maxDelegationDepth) {
        violations.push("delegation_depth_exceeded");
      }
      if (rule.allowedIssuers && rule.allowedIssuers.length > 0 && !rule.allowedIssuers.includes(identity.issuer)) {
        violations.push("issuer_not_permitted_by_rule");
      }

      if (missingScopes.length === 0 && violations.length === 0) {
        return {
          allowed: true,
          reason: `Allowed by rule '${rule.id}'.`,
          matchedRuleId: rule.id,
          missingScopes: [],
          violations: [],
        };
      }
    }

    return {
      allowed: false,
      reason: "Access denied: required scopes or delegation constraints not satisfied.",
      missingScopes: [],
      violations: ["policy_constraints_failed"],
    };
  }
}
