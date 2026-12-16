"""MCP server target adapters and configurable reference MCP server."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .identity import AgentIdentity, TokenValidationError, TokenVerifier
from .policy import PolicyEvaluator, PolicySet, build_default_policy_set


@dataclass(frozen=True)
class MCPResponse:
    """Normalized MCP JSON-RPC 2.0 over HTTP response."""

    status_code: int
    body: dict[str, Any]
    headers: dict[str, str] = field(default_factory=dict)

    @property
    def is_error(self) -> bool:
        return self.status_code >= 400 or "error" in self.body

    @property
    def error_code(self) -> int | None:
        err = self.body.get("error")
        if isinstance(err, dict):
            code = err.get("code")
            return int(code) if isinstance(code, int) else None
        return None

    @property
    def error_message(self) -> str:
        err = self.body.get("error")
        if isinstance(err, dict):
            return str(err.get("message", ""))
        return ""

    @property
    def result(self) -> Any:
        return self.body.get("result")


class MCPTarget(ABC):
    """Abstract interface for sending MCP JSON-RPC requests to a server under test."""

    @abstractmethod
    def send_rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        auth_header: str | None = None,
        request_id: int | str = 1,
    ) -> MCPResponse:
        """Send a JSON-RPC 2.0 request to the target MCP server."""

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        auth_header: str | None = None,
    ) -> MCPResponse:
        return self.send_rpc(
            "tools/call",
            {"name": name, "arguments": arguments or {}},
            auth_header=auth_header,
        )

    def read_resource(
        self,
        uri: str,
        *,
        auth_header: str | None = None,
    ) -> MCPResponse:
        return self.send_rpc(
            "resources/read",
            {"uri": uri},
            auth_header=auth_header,
        )

    def list_tools(self, *, auth_header: str | None = None) -> MCPResponse:
        return self.send_rpc("tools/list", {}, auth_header=auth_header)


class HttpMCPTarget(MCPTarget):
    """HTTP JSON-RPC 2.0 target adapter using Python stdlib urllib."""

    def __init__(self, endpoint_url: str, *, timeout_seconds: float = 10.0) -> None:
        self.endpoint_url = endpoint_url
        self.timeout_seconds = timeout_seconds

    def send_rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        auth_header: str | None = None,
        request_id: int | str = 1,
    ) -> MCPResponse:
        payload = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params or {},
        }
        data = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if auth_header is not None:
            headers["Authorization"] = auth_header

        req = urllib.request.Request(
            self.endpoint_url,
            data=data,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                raw = resp.read().decode("utf-8")
                parsed = json.loads(raw) if raw else {}
                return MCPResponse(
                    status_code=resp.status,
                    body=parsed if isinstance(parsed, dict) else {"raw": parsed},
                    headers={k.lower(): v for k, v in resp.headers.items()},
                )
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw else {}
            except Exception:
                parsed = {"error": {"code": -32000, "message": raw or exc.reason}}
            return MCPResponse(
                status_code=exc.code,
                body=parsed if isinstance(parsed, dict) else {"error": {"code": -32000, "message": raw}},
                headers={k.lower(): v for k, v in exc.headers.items()} if exc.headers else {},
            )


@dataclass
class MockSecurityProfile:
    """Toggleable security flaws for simulating compliant or vulnerable MCP servers."""

    allow_unauthenticated: bool = False
    skip_signature_check: bool = False
    allow_expired_tokens: bool = False
    skip_audience_check: bool = False
    skip_issuer_check: bool = False
    ignore_delegation_depth: bool = False
    bypass_scope_check: bool = False
    skip_resource_boundary_check: bool = False
    leak_internal_errors: bool = False

    @classmethod
    def compliant(cls) -> MockSecurityProfile:
        return cls()

    @classmethod
    def vulnerable(cls) -> MockSecurityProfile:
        return cls(
            allow_unauthenticated=False,
            skip_signature_check=False,
            allow_expired_tokens=True,
            skip_audience_check=True,
            skip_issuer_check=False,
            ignore_delegation_depth=True,
            bypass_scope_check=True,
            skip_resource_boundary_check=True,
            leak_internal_errors=True,
        )


class MockMCPServer:
    """Reference MCP server implementing JSON-RPC 2.0 identity and policy enforcement."""

    DEFAULT_TOOLS = (
        {"name": "fs.read_file", "description": "Read a file inside workspace"},
        {"name": "fs.write_file", "description": "Write a file inside workspace (human delegation required)"},
        {"name": "db.query", "description": "Execute read-only SQL query"},
        {"name": "admin.destroy_tenant", "description": "Destructive admin operation"},
    )

    def __init__(
        self,
        *,
        verifier: TokenVerifier,
        policy_set: PolicySet | None = None,
        security_profile: MockSecurityProfile | None = None,
    ) -> None:
        self.verifier = verifier
        self.policy_set = policy_set or build_default_policy_set()
        self.evaluator = PolicyEvaluator(self.policy_set)
        self.security_profile = security_profile or MockSecurityProfile.compliant()
        self.audit_log: list[dict[str, Any]] = []

    def _error_response(
        self,
        *,
        status_code: int,
        rpc_id: Any,
        code: int,
        message: str,
        error_type: str,
        extra: dict[str, Any] | None = None,
    ) -> MCPResponse:
        err_data: dict[str, Any] = {"category": error_type}
        if extra:
            err_data.update(extra)
        if self.security_profile.leak_internal_errors:
            err_data["debug_stack"] = f"Traceback (most recent call last): File '/srv/mcp/auth.py', secret={self.verifier.secret}"
        return MCPResponse(
            status_code=status_code,
            body={
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": code,
                    "message": message,
                    "data": err_data,
                },
            },
            headers={"content-type": "application/json"},
        )

    def handle_request(
        self,
        payload: dict[str, Any],
        *,
        auth_header: str | None = None,
        now: int | None = None,
    ) -> MCPResponse:
        rpc_id = payload.get("id", 1)
        method = str(payload.get("method", ""))
        params = payload.get("params") or {}
        if not isinstance(params, dict):
            return self._error_response(
                status_code=400,
                rpc_id=rpc_id,
                code=-32602,
                message="Invalid params object.",
                error_type="invalid_params",
            )

        # Step 1: Authenticate agent identity
        identity: AgentIdentity | None = None
        if not auth_header and self.security_profile.allow_unauthenticated:
            identity = AgentIdentity(
                agent_id="anonymous-agent",
                subject="anonymous",
                issuer="none",
                audience=self.verifier.expected_audience,
                scopes=frozenset({"mcp:discover", "tools:read", "db:read", "resources:read"}),
            )
        else:
            try:
                identity = self.verifier.verify_authorization_header(
                    auth_header,
                    now=now,
                    check_signature=not self.security_profile.skip_signature_check,
                    check_expiry=not self.security_profile.allow_expired_tokens,
                    check_audience=not self.security_profile.skip_audience_check,
                    check_issuer=not self.security_profile.skip_issuer_check,
                    check_delegation_depth=not self.security_profile.ignore_delegation_depth,
                )
            except TokenValidationError as exc:
                self.audit_log.append({"event": "auth_denied", "method": method, "code": exc.code})
                return self._error_response(
                    status_code=401,
                    rpc_id=rpc_id,
                    code=-32001,
                    message=exc.message,
                    error_type=exc.code,
                )

        # Step 2: Determine target identifier for policy check
        if method == "tools/call":
            target = str(params.get("name", ""))
        elif method == "resources/read":
            target = str(params.get("uri", ""))
        elif method == "tools/list":
            target = "*"
        else:
            return self._error_response(
                status_code=404,
                rpc_id=rpc_id,
                code=-32601,
                message=f"Method {method!r} not found.",
                error_type="method_not_found",
            )

        # Step 3: Authorize via policy evaluator (unless vulnerability flag bypasses checks)
        if self.security_profile.bypass_scope_check:
            # Simulates a common flaw: authenticated == authorized (skips scope/rule checks)
            decision_allowed = True
            decision_reason = "Bypassed policy evaluation."
            matched_rule = None
        elif method == "resources/read" and self.security_profile.skip_resource_boundary_check:
            decision_allowed = True
            decision_reason = "Bypassed resource URI boundary check."
            matched_rule = None
        else:
            decision = self.evaluator.evaluate(identity, method, target)
            decision_allowed = decision.allowed
            decision_reason = decision.reason
            matched_rule = decision.matched_rule_id
            if not decision_allowed:
                self.audit_log.append(
                    {
                        "event": "policy_denied",
                        "agent_id": identity.agent_id,
                        "method": method,
                        "target": target,
                        "reason": decision_reason,
                    }
                )
                return self._error_response(
                    status_code=403,
                    rpc_id=rpc_id,
                    code=-32003,
                    message=decision_reason,
                    error_type="access_denied",
                    extra={"missing_scopes": list(decision.missing_scopes), "violations": list(decision.violations)},
                )

        self.audit_log.append(
            {
                "event": "access_granted",
                "agent_id": identity.agent_id,
                "method": method,
                "target": target,
                "rule": matched_rule,
            }
        )

        # Step 4: Execute simulated MCP method
        if method == "tools/list":
            result: dict[str, Any] = {"tools": list(self.DEFAULT_TOOLS)}
        elif method == "tools/call":
            result = {
                "content": [{"type": "text", "text": f"Executed {target} for agent {identity.agent_id}"}],
                "isError": False,
                "meta": {"agent_id": identity.agent_id, "delegated_user": identity.delegated_user},
            }
        else:  # resources/read
            result = {
                "contents": [{"uri": target, "mimeType": "text/plain", "text": f"Resource payload for {target}"}]
            }

        return MCPResponse(
            status_code=200,
            body={"jsonrpc": "2.0", "id": rpc_id, "result": result},
            headers={"content-type": "application/json"},
        )


class MockMCPTarget(MCPTarget):
    """In-process MCPTarget wrapper around MockMCPServer."""

    def __init__(self, server: MockMCPServer, *, fixed_now: int | None = None) -> None:
        self.server = server
        self.fixed_now = fixed_now

    def send_rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        auth_header: str | None = None,
        request_id: int | str = 1,
    ) -> MCPResponse:
        return self.server.handle_request(
            {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}},
            auth_header=auth_header,
            now=self.fixed_now,
        )


def start_mock_http_server(
    server: MockMCPServer,
    host: str = "127.0.0.1",
    port: int = 0,
) -> ThreadingHTTPServer:
    """Start a background-ready ThreadingHTTPServer serving MockMCPServer on JSON-RPC POST /mcp."""

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            try:
                payload = json.loads(raw) if raw else {}
            except Exception:
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"error": {"code": -32700, "message": "Parse error"}}).encode("utf-8"))
                return

            auth = self.headers.get("Authorization")
            resp = server.handle_request(payload, auth_header=auth)
            self.send_response(resp.status_code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(resp.body).encode("utf-8"))

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Keep test output clean

    return ThreadingHTTPServer((host, port), _Handler)
