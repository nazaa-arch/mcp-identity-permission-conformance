"""MCP Identity & Permission Conformance Test Suite.

Automated conformance harness validating agent identity tokens, delegation
chains, least-privilege permissions, and access policies on MCP servers.
"""

from .identity import (
    AgentIdentity,
    DelegationActor,
    TokenValidationError,
    TokenVerifier,
    create_hs256_jwt,
    decode_jwt_unverified,
)
from .policy import (
    PolicyDecision,
    PolicyEvaluator,
    PolicyRule,
    PolicySet,
    PolicyValidationIssue,
    validate_policy_set,
)
from .suite import (
    ConformanceConfig,
    ConformanceReport,
    ConformanceRunner,
    Severity,
    TestCase,
    TestOutcome,
    TestResult,
)
from .target import HttpMCPTarget, MCPResponse, MCPTarget, MockMCPServer, MockMCPTarget

__version__ = "0.1.0"

__all__ = [
    "AgentIdentity",
    "ConformanceConfig",
    "ConformanceReport",
    "ConformanceRunner",
    "DelegationActor",
    "HttpMCPTarget",
    "MCPResponse",
    "MCPTarget",
    "MockMCPServer",
    "MockMCPTarget",
    "PolicyDecision",
    "PolicyEvaluator",
    "PolicyRule",
    "PolicySet",
    "PolicyValidationIssue",
    "Severity",
    "TestCase",
    "TestOutcome",
    "TestResult",
    "TokenValidationError",
    "TokenVerifier",
    "create_hs256_jwt",
    "decode_jwt_unverified",
    "validate_policy_set",
]
