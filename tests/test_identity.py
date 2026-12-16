import time
import unittest

from mcp_conformance.identity import (
    TokenValidationError,
    TokenVerifier,
    create_hs256_jwt,
    decode_jwt_unverified,
)


class TestIdentityAndTokens(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = "unit-test-secret-key"
        self.now = 1_750_000_000
        self.verifier = TokenVerifier(
            secret=self.secret,
            trusted_issuers={"https://idp.example.com"},
            expected_audience="https://mcp.example.com",
            clock_skew_seconds=30,
            max_delegation_depth=2,
        )

    def _mint(self, **overrides: object) -> str:
        payload: dict[str, object] = {
            "iss": "https://idp.example.com",
            "aud": "https://mcp.example.com",
            "sub": "agent-alpha",
            "scope": "mcp:discover tools:read",
            "iat": self.now - 10,
            "exp": self.now + 300,
        }
        payload.update(overrides)
        return create_hs256_jwt(payload, self.secret)

    def test_valid_token_and_scopes(self) -> None:
        token = self._mint()
        identity = self.verifier.verify_authorization_header(f"Bearer {token}", now=self.now)
        self.assertEqual(identity.agent_id, "agent-alpha")
        self.assertEqual(identity.issuer, "https://idp.example.com")
        self.assertEqual(identity.audience, "https://mcp.example.com")
        self.assertEqual(identity.scopes, frozenset({"mcp:discover", "tools:read"}))
        self.assertEqual(identity.delegation_depth, 0)
        self.assertFalse(identity.has_human_delegation)

    def test_missing_or_malformed_authorization_header(self) -> None:
        for header in (None, "", "Basic abc123", "Bearer ", "Bearer not.a.jwt"):
            with self.assertRaises(TokenValidationError):
                self.verifier.verify_authorization_header(header, now=self.now)

    def test_invalid_signature_rejected(self) -> None:
        token = create_hs256_jwt(
            {
                "iss": "https://idp.example.com",
                "aud": "https://mcp.example.com",
                "sub": "agent-alpha",
                "exp": self.now + 300,
            },
            "attacker-secret",
        )
        with self.assertRaises(TokenValidationError) as ctx:
            self.verifier.verify_token(token, now=self.now)
        self.assertEqual(ctx.exception.code, "invalid_signature")

    def test_unsupported_alg_none_rejected(self) -> None:
        token = create_hs256_jwt(
            {"iss": "https://idp.example.com", "aud": "https://mcp.example.com", "sub": "x", "exp": self.now + 100},
            self.secret,
            headers={"alg": "none"},
        )
        with self.assertRaises(TokenValidationError) as ctx:
            self.verifier.verify_token(token, now=self.now)
        self.assertEqual(ctx.exception.code, "unsupported_algorithm")

    def test_expired_and_nbf_validation_with_skew(self) -> None:
        # Within 30s clock skew: allowed
        almost_expired = self._mint(exp=self.now - 10)
        identity = self.verifier.verify_token(almost_expired, now=self.now)
        self.assertEqual(identity.agent_id, "agent-alpha")

        # Beyond 30s skew: rejected
        expired = self._mint(exp=self.now - 31)
        with self.assertRaises(TokenValidationError) as ctx:
            self.verifier.verify_token(expired, now=self.now)
        self.assertEqual(ctx.exception.code, "token_expired")

        # Not valid yet beyond skew
        future_nbf = self._mint(nbf=self.now + 120)
        with self.assertRaises(TokenValidationError) as ctx_nbf:
            self.verifier.verify_token(future_nbf, now=self.now)
        self.assertEqual(ctx_nbf.exception.code, "token_not_yet_valid")

    def test_audience_and_issuer_checks(self) -> None:
        wrong_aud = self._mint(aud="https://other.example.com")
        with self.assertRaises(TokenValidationError) as ctx_aud:
            self.verifier.verify_token(wrong_aud, now=self.now)
        self.assertEqual(ctx_aud.exception.code, "audience_mismatch")

        wrong_iss = self._mint(iss="https://untrusted.example.com")
        with self.assertRaises(TokenValidationError) as ctx_iss:
            self.verifier.verify_token(wrong_iss, now=self.now)
        self.assertEqual(ctx_iss.exception.code, "untrusted_issuer")

    def test_delegation_chain_parsing_and_depth_limit(self) -> None:
        delegated = self._mint(
            sub="alice@example.com",
            act={"sub": "orchestrator-agent", "act": {"sub": "worker-agent"}},
        )
        identity = self.verifier.verify_token(delegated, now=self.now)
        self.assertTrue(identity.has_human_delegation)
        self.assertEqual(identity.delegated_user, "alice@example.com")
        self.assertEqual(identity.agent_id, "orchestrator-agent")
        self.assertEqual(identity.delegation_depth, 2)

        too_deep = self._mint(
            sub="alice@example.com",
            act={"sub": "a1", "act": {"sub": "a2", "act": {"sub": "a3"}}},
        )
        with self.assertRaises(TokenValidationError) as ctx:
            self.verifier.verify_token(too_deep, now=self.now)
        self.assertEqual(ctx.exception.code, "delegation_depth_exceeded")

    def test_decode_jwt_unverified(self) -> None:
        token = self._mint(exp=int(time.time()) + 60)
        header, payload, _, _ = decode_jwt_unverified(token)
        self.assertEqual(header["alg"], "HS256")
        self.assertEqual(payload["sub"], "agent-alpha")


if __name__ == "__main__":
    unittest.main()
