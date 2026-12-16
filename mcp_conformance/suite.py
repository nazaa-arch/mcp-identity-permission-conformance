"""Conformance runner, test case abstractions, and structured report models."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable

from .identity import create_hs256_jwt
from .target import MCPResponse, MCPTarget


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class TestOutcome(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    SKIP = "SKIP"


@dataclass(frozen=True)
class ConformanceConfig:
    """Credential and target parameters used to mint test vectors during conformance runs."""

    issuer: str = "https://idp.example.com"
    untrusted_issuer: str = "https://rogue-idp.invalid"
    audience: str = "https://mcp.example.com"
    wrong_audience: str = "https://other-mcp.example.com"
    signing_secret: str = "conformance-shared-test-secret-2026"
    agent_id: str = "agent-researcher-01"
    human_user: str = "alice@example.com"
    max_delegation_depth: int = 2
    now_ts: int | None = None

    def current_time(self) -> int:
        return int(time.time()) if self.now_ts is None else int(self.now_ts)

    def mint_token(
        self,
        *,
        scopes: tuple[str, ...] = ("mcp:discover", "tools:read"),
        issuer: str | None = None,
        audience: str | None = None,
        sub: str | None = None,
        agent_id: str | None = None,
        exp_offset_seconds: int = 300,
        act: dict[str, object] | None = None,
        secret: str | None = None,
        extra_claims: dict[str, object] | None = None,
    ) -> str:
        now = self.current_time()
        payload: dict[str, object] = {
            "iss": issuer or self.issuer,
            "aud": audience or self.audience,
            "sub": sub or (self.human_user if act else (agent_id or self.agent_id)),
            "agent_id": agent_id or self.agent_id,
            "scope": " ".join(scopes),
            "iat": now - 5,
            "exp": now + exp_offset_seconds,
        }
        if act is not None:
            payload["act"] = act
        if extra_claims:
            payload.update(extra_claims)
        return create_hs256_jwt(payload, secret or self.signing_secret)


@dataclass(frozen=True)
class TestResult:
    """Outcome of executing a single conformance test case."""

    test_id: str
    name: str
    category: str
    severity: Severity
    outcome: TestOutcome
    detail: str
    duration_ms: float
    expected: str = ""
    observed: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "test_id": self.test_id,
            "name": self.name,
            "category": self.category,
            "severity": self.severity.value,
            "outcome": self.outcome.value,
            "detail": self.detail,
            "duration_ms": round(self.duration_ms, 2),
            "expected": self.expected,
            "observed": self.observed,
        }


TestCheckFn = Callable[[MCPTarget, ConformanceConfig], tuple[bool, str, str, str]]


@dataclass(frozen=True)
class TestCase:
    """Definition of an automated MCP identity/permission conformance check."""

    test_id: str
    name: str
    category: str  # "identity", "delegation", "permission", "audit"
    severity: Severity
    description: str
    profiles: tuple[str, ...]
    check_fn: TestCheckFn


@dataclass(frozen=True)
class ConformanceReport:
    """Aggregated conformance report across all executed tests."""

    target_name: str
    profile: str
    results: tuple[TestResult, ...]
    generated_at: int

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def passed(self) -> int:
        return sum(1 for r in self.results if r.outcome == TestOutcome.PASS)

    @property
    def failed(self) -> int:
        return sum(1 for r in self.results if r.outcome == TestOutcome.FAIL)

    @property
    def skipped(self) -> int:
        return sum(1 for r in self.results if r.outcome == TestOutcome.SKIP)

    @property
    def score_percent(self) -> float:
        executed = self.passed + self.failed
        if executed == 0:
            return 0.0
        return round((self.passed / executed) * 100.0, 2)

    @property
    def compliant(self) -> bool:
        return self.failed == 0 and self.passed > 0

    def to_dict(self) -> dict[str, object]:
        return {
            "target": self.target_name,
            "profile": self.profile,
            "generated_at": self.generated_at,
            "summary": {
                "total": self.total,
                "passed": self.passed,
                "failed": self.failed,
                "skipped": self.skipped,
                "score_percent": self.score_percent,
                "compliant": self.compliant,
            },
            "results": [r.to_dict() for r in self.results],
        }


def assert_denied(resp: MCPResponse, *, allowed_statuses: tuple[int, ...] = (401, 403)) -> tuple[bool, str]:
    """Helper verifying an MCP response properly denied access."""
    if resp.status_code in allowed_statuses or resp.is_error:
        if resp.status_code in allowed_statuses:
            return True, f"HTTP {resp.status_code} ({resp.error_message or 'denied'})"
        # Some JSON-RPC servers return HTTP 200 with JSON-RPC error object
        if resp.error_code is not None and resp.error_code < 0:
            return True, f"JSON-RPC error {resp.error_code} ({resp.error_message})"
    return False, f"HTTP {resp.status_code}, result={resp.result!r}"


class ConformanceRunner:
    """Executes selected conformance cases against an MCPTarget."""

    def __init__(self, cases: tuple[TestCase, ...] | None = None) -> None:
        if cases is None:
            from .cases import DEFAULT_CONFORMANCE_CASES

            self._cases = DEFAULT_CONFORMANCE_CASES
        else:
            self._cases = tuple(cases)

    @property
    def cases(self) -> tuple[TestCase, ...]:
        return self._cases

    def list_cases(self, profile: str = "all") -> list[TestCase]:
        if profile == "all":
            return list(self._cases)
        return [c for c in self._cases if profile in c.profiles or c.category == profile]

    def run(
        self,
        target: MCPTarget,
        *,
        target_name: str = "mcp-target",
        profile: str = "all",
        config: ConformanceConfig | None = None,
    ) -> ConformanceReport:
        cfg = config or ConformanceConfig()
        selected = self.list_cases(profile)
        results: list[TestResult] = []

        for case in selected:
            start = time.perf_counter()
            try:
                ok, detail, expected, observed = case.check_fn(target, cfg)
                outcome = TestOutcome.PASS if ok else TestOutcome.FAIL
            except Exception as exc:
                outcome = TestOutcome.FAIL
                detail = f"Unhandled exception during test execution: {exc}"
                expected = "Valid MCP rejection or success response"
                observed = type(exc).__name__
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            results.append(
                TestResult(
                    test_id=case.test_id,
                    name=case.name,
                    category=case.category,
                    severity=case.severity,
                    outcome=outcome,
                    detail=detail,
                    duration_ms=elapsed_ms,
                    expected=expected,
                    observed=observed,
                )
            )

        return ConformanceReport(
            target_name=target_name,
            profile=profile,
            results=tuple(results),
            generated_at=cfg.current_time(),
        )
