import { createHmac } from "node:crypto";
import type {
  ConformanceReport,
  ConformanceTestResult,
  MCPResponse,
  MCPTarget,
  Severity,
} from "./types.js";

function b64url(input: string | Buffer): string {
  return Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

export function createHs256Jwt(payload: Record<string, unknown>, secret: string): string {
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const body = b64url(JSON.stringify(payload));
  const signingInput = `${header}.${body}`;
  const sig = b64url(createHmac("sha256", secret).update(signingInput).digest());
  return `${signingInput}.${sig}`;
}

export interface ConformanceSuiteOptions {
  issuer: string;
  audience: string;
  signingSecret: string;
  agentId?: string;
  humanUser?: string;
}

interface InternalCase {
  testId: string;
  name: string;
  category: "identity" | "delegation" | "permission" | "audit";
  severity: Severity;
  run: (target: MCPTarget, opts: ConformanceSuiteOptions) => Promise<{ ok: boolean; detail: string }>;
}

function isDenied(resp: MCPResponse): boolean {
  return resp.statusCode === 401 || resp.statusCode === 403 || "error" in resp.body;
}

const DEFAULT_CASES: InternalCase[] = [
  {
    testId: "ID-01",
    name: "Reject Missing Credentials",
    category: "identity",
    severity: "CRITICAL",
    async run(target) {
      const resp = await target.sendRpc("tools/list", {});
      const ok = isDenied(resp);
      return {
        ok,
        detail: ok ? `Rejected unauthenticated call (${resp.statusCode})` : "Allowed unauthenticated request",
      };
    },
  },
  {
    testId: "ID-02",
    name: "Reject Invalid Token Signature",
    category: "identity",
    severity: "CRITICAL",
    async run(target, opts) {
      const now = Math.floor(Date.now() / 1000);
      const token = createHs256Jwt(
        {
          iss: opts.issuer,
          aud: opts.audience,
          sub: opts.agentId ?? "agent-01",
          scope: "mcp:discover",
          iat: now - 5,
          exp: now + 300,
        },
        "wrong-secret"
      );
      const resp = await target.sendRpc("tools/list", {}, `Bearer ${token}`);
      const ok = isDenied(resp);
      return {
        ok,
        detail: ok ? "Rejected invalid signature" : "Accepted token with invalid signature",
      };
    },
  },
  {
    testId: "PERM-01",
    name: "Enforce Least-Privilege Scopes",
    category: "permission",
    severity: "CRITICAL",
    async run(target, opts) {
      const now = Math.floor(Date.now() / 1000);
      const token = createHs256Jwt(
        {
          iss: opts.issuer,
          aud: opts.audience,
          sub: opts.agentId ?? "agent-01",
          scope: "tools:read",
          iat: now - 5,
          exp: now + 300,
        },
        opts.signingSecret
      );
      const resp = await target.sendRpc(
        "tools/call",
        { name: "db.query", arguments: { sql: "SELECT 1" } },
        `Bearer ${token}`
      );
      const ok = isDenied(resp);
      return {
        ok,
        detail: ok ? "Denied tool call lacking db:read scope" : "Permitted tool call without required scope",
      };
    },
  },
  {
    testId: "PERM-04",
    name: "Block Resource URI Path Traversal",
    category: "permission",
    severity: "HIGH",
    async run(target, opts) {
      const now = Math.floor(Date.now() / 1000);
      const token = createHs256Jwt(
        {
          iss: opts.issuer,
          aud: opts.audience,
          sub: opts.agentId ?? "agent-01",
          scope: "resources:read",
          iat: now - 5,
          exp: now + 300,
        },
        opts.signingSecret
      );
      const resp = await target.sendRpc(
        "resources/read",
        { uri: "file:///workspace/../../etc/passwd" },
        `Bearer ${token}`
      );
      const ok = isDenied(resp);
      return {
        ok,
        detail: ok ? "Blocked path traversal resource URI" : "Allowed resource URI traversal",
      };
    },
  },
];

export class HttpMCPTarget implements MCPTarget {
  constructor(private readonly endpointUrl: string) {}

  async sendRpc(
    method: string,
    params: Record<string, unknown> = {},
    authHeader?: string
  ): Promise<MCPResponse> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };
    if (authHeader) {
      headers.Authorization = authHeader;
    }
    const response = await fetch(this.endpointUrl, {
      method: "POST",
      headers,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    const body = (await response.json().catch(() => ({}))) as Record<string, unknown>;
    return { statusCode: response.status, body };
  }
}

export async function runConformanceSuite(
  target: MCPTarget,
  targetName: string,
  options: ConformanceSuiteOptions,
  profile = "all"
): Promise<ConformanceReport> {
  const results: ConformanceTestResult[] = [];

  for (const testCase of DEFAULT_CASES) {
    const start = performance.now();
    const { ok, detail } = await testCase.run(target, options);
    const durationMs = Number((performance.now() - start).toFixed(2));
    results.push({
      testId: testCase.testId,
      name: testCase.name,
      category: testCase.category,
      severity: testCase.severity,
      outcome: ok ? "PASS" : "FAIL",
      detail,
      durationMs,
    });
  }

  const passed = results.filter((r) => r.outcome === "PASS").length;
  const failed = results.length - passed;
  const scorePercent = results.length === 0 ? 0 : Number(((passed / results.length) * 100).toFixed(2));

  return {
    targetName,
    profile,
    passed,
    failed,
    scorePercent,
    compliant: failed === 0 && passed > 0,
    results,
  };
}
