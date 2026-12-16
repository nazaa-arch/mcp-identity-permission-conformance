import unittest

from mcp_conformance.identity import AgentIdentity, DelegationActor
from mcp_conformance.policy import (
    PolicyEvaluator,
    PolicyRule,
    PolicySet,
    build_default_policy_set,
    validate_policy_set,
    validate_resource_uri,
)


class TestPolicyEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.policy_set = build_default_policy_set()
        self.evaluator = PolicyEvaluator(self.policy_set)

    def _identity(
        self,
        *,
        scopes: tuple[str, ...] = ("tools:read",),
        delegated_user: str | None = None,
        depth: int = 0,
    ) -> AgentIdentity:
        chain = tuple(DelegationActor(subject=f"agent-{i}") for i in range(depth))
        return AgentIdentity(
            agent_id="agent-01",
            subject=delegated_user or "agent-01",
            issuer="https://idp.example.com",
            audience="https://mcp.example.com",
            scopes=frozenset(scopes),
            delegation_chain=chain,
            delegated_user=delegated_user,
        )

    def test_explicit_deny_overrides_allow(self) -> None:
        custom = PolicySet(
            rules=(
                PolicyRule(id="allow-all", effect="allow", actions=("tools/call",), targets=("*",)),
                PolicyRule(id="deny-admin", effect="deny", actions=("tools/call",), targets=("admin.*",)),
            )
        )
        evaluator = PolicyEvaluator(custom)
        decision = evaluator.evaluate(self._identity(scopes=("*",)), "tools/call", "admin.destroy_tenant")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.matched_rule_id, "deny-admin")
        self.assertIn("explicit_deny", decision.violations)

    def test_scope_enforcement_and_missing_scopes_reported(self) -> None:
        decision = self.evaluator.evaluate(self._identity(scopes=("tools:read",)), "tools/call", "db.query")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.missing_scopes, ("db:read",))

        allowed = self.evaluator.evaluate(self._identity(scopes=("db:read",)), "tools/call", "db.query")
        self.assertTrue(allowed.allowed)
        self.assertEqual(allowed.matched_rule_id, "allow-db-query")

    def test_human_delegation_required_for_writes(self) -> None:
        no_human = self.evaluator.evaluate(
            self._identity(scopes=("tools:write",), delegated_user=None),
            "tools/call",
            "fs.write_file",
        )
        self.assertFalse(no_human.allowed)
        self.assertIn("missing_human_delegation", no_human.violations)

        with_human = self.evaluator.evaluate(
            self._identity(scopes=("tools:write",), delegated_user="alice@example.com", depth=1),
            "tools/call",
            "fs.write_file",
        )
        self.assertTrue(with_human.allowed)

    def test_resource_uri_boundary_and_traversal_blocking(self) -> None:
        roots = ("file:///workspace/", "mcp://docs/")
        self.assertTrue(validate_resource_uri("file:///workspace/README.md", roots)[0])
        self.assertTrue(validate_resource_uri("mcp://docs/architecture/overview.md", roots)[0])
        self.assertFalse(validate_resource_uri("file:///workspace/../../etc/passwd", roots)[0])
        self.assertFalse(validate_resource_uri("file:///workspace/%2e%2e/secret.txt", roots)[0])
        self.assertFalse(validate_resource_uri("file:///etc/shadow", roots)[0])
        self.assertFalse(validate_resource_uri("file:///workspace/sub\\file", roots)[0])

    def test_static_policy_validation(self) -> None:
        self.assertEqual(validate_policy_set(self.policy_set), [])

        bad = PolicySet(
            default_effect="allow",
            rules=(
                PolicyRule(id="dup", effect="allow", targets=("*",), agent_ids=("*",)),
                PolicyRule(id="dup", effect="bogus", max_delegation_depth=-1),
            ),
        )
        issues = validate_policy_set(bad)
        severities = {i.severity for i in issues}
        self.assertIn("ERROR", severities)
        self.assertIn("WARNING", severities)


if __name__ == "__main__":
    unittest.main()
