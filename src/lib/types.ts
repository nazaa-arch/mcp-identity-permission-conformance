export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export type TestOutcome = "PASS" | "FAIL" | "SKIP";
export type PolicyEffect = "allow" | "deny";

export interface DelegationActor {
  subject: string;
  issuer?: string;
  actorType?: string;
}

export interface AgentIdentity {
  agentId: string;
  subject: string;
  issuer: string;
  audience: string;
  scopes: string[];
  delegatedUser?: string;
  delegationChain: DelegationActor[];
  expiresAt?: number;
}

export interface PolicyRule {
  id: string;
  effect: PolicyEffect;
  actions: string[];
  targets: string[];
  agentIds?: string[];
  requiredScopes?: string[];
  requireHumanDelegation?: boolean;
  maxDelegationDepth?: number;
  allowedIssuers?: string[];
  description?: string;
}

export interface PolicySet {
  version: string;
  defaultEffect: PolicyEffect;
  allowedResourceRoots: string[];
  rules: PolicyRule[];
}

export interface PolicyDecision {
  allowed: boolean;
  reason: string;
  matchedRuleId?: string;
  missingScopes: string[];
  violations: string[];
}

export interface MCPResponse {
  statusCode: number;
  body: Record<string, unknown>;
}

export interface MCPTarget {
  sendRpc(
    method: string,
    params?: Record<string, unknown>,
    authHeader?: string
  ): Promise<MCPResponse>;
}

export interface ConformanceTestResult {
  testId: string;
  name: string;
  category: "identity" | "delegation" | "permission" | "audit";
  severity: Severity;
  outcome: TestOutcome;
  detail: string;
  durationMs: number;
}

export interface ConformanceReport {
  targetName: string;
  profile: string;
  passed: number;
  failed: number;
  scorePercent: number;
  compliant: boolean;
  results: ConformanceTestResult[];
}
