import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from mcp_conformance.cli import main
from mcp_conformance.identity import create_hs256_jwt


class TestCLI(unittest.TestCase):
    def test_run_compliant_json_and_strict(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["run", "--target", "mock-compliant", "--format", "json", "--strict"])
        self.assertEqual(code, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["summary"]["compliant"])
        self.assertEqual(parsed["summary"]["failed"], 0)

    def test_run_vulnerable_strict_returns_nonzero(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["run", "--target", "mock-vulnerable", "--format", "markdown", "--strict"])
        self.assertEqual(code, 1)
        self.assertIn("NON-COMPLIANT", buf.getvalue())

    def test_list_tests_json(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["list-tests", "--format", "json"])
        self.assertEqual(code, 0)
        cases = json.loads(buf.getvalue())
        self.assertGreaterEqual(len(cases), 12)

    def test_validate_policy_file(self) -> None:
        sample_policy = Path(__file__).resolve().parent.parent / "examples" / "sample_policy.json"
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["validate-policy", str(sample_policy), "--strict"])
        self.assertEqual(code, 0)

        with tempfile.TemporaryDirectory() as tmp:
            bad_path = Path(tmp) / "bad_policy.json"
            bad_path.write_text(
                json.dumps({"default_effect": "allow", "rules": []}),
                encoding="utf-8",
            )
            with redirect_stdout(io.StringIO()):
                bad_code = main(["validate-policy", str(bad_path)])
            self.assertEqual(bad_code, 1)

    def test_verify_token_command(self) -> None:
        import time

        now = int(time.time())
        secret = "cli-test-secret"
        token = create_hs256_jwt(
            {
                "iss": "https://idp.example.com",
                "aud": "https://mcp.example.com",
                "sub": "agent-cli",
                "scope": "tools:read",
                "exp": now + 120,
            },
            secret,
        )
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["verify-token", f"Bearer {token}", "--secret", secret])
        self.assertEqual(code, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["verified"])
        self.assertEqual(out["agent_id"], "agent-cli")


if __name__ == "__main__":
    unittest.main()
