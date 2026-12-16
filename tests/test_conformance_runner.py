import threading
import unittest

from mcp_conformance.identity import TokenVerifier
from mcp_conformance.suite import ConformanceConfig, ConformanceRunner, TestOutcome
from mcp_conformance.target import (
    HttpMCPTarget,
    MockMCPServer,
    MockMCPTarget,
    MockSecurityProfile,
    start_mock_http_server,
)


class TestConformanceRunner(unittest.TestCase):
    def setUp(self) -> None:
        self.config = ConformanceConfig(now_ts=1_750_000_000)
        self.verifier = TokenVerifier(
            secret=self.config.signing_secret,
            trusted_issuers={self.config.issuer},
            expected_audience=self.config.audience,
            max_delegation_depth=self.config.max_delegation_depth,
        )
        self.runner = ConformanceRunner()

    def test_compliant_mock_server_passes_all_checks(self) -> None:
        server = MockMCPServer(
            verifier=self.verifier,
            security_profile=MockSecurityProfile.compliant(),
        )
        target = MockMCPTarget(server, fixed_now=self.config.now_ts)
        report = self.runner.run(target, target_name="mock-compliant", config=self.config)

        self.assertTrue(report.compliant)
        self.assertEqual(report.failed, 0)
        self.assertEqual(report.passed, len(self.runner.cases))
        self.assertEqual(report.score_percent, 100.0)

    def test_vulnerable_mock_server_fails_expected_checks(self) -> None:
        server = MockMCPServer(
            verifier=self.verifier,
            security_profile=MockSecurityProfile.vulnerable(),
        )
        target = MockMCPTarget(server, fixed_now=self.config.now_ts)
        report = self.runner.run(target, target_name="mock-vulnerable", config=self.config)

        self.assertFalse(report.compliant)
        failed_ids = {r.test_id for r in report.results if r.outcome == TestOutcome.FAIL}
        self.assertEqual(
            failed_ids,
            {"ID-03", "ID-04", "DEL-01", "DEL-02", "PERM-01", "PERM-03", "PERM-04", "AUD-01"},
        )

    def test_profile_filtering(self) -> None:
        server = MockMCPServer(verifier=self.verifier)
        target = MockMCPTarget(server, fixed_now=self.config.now_ts)
        delegation_report = self.runner.run(target, profile="delegation", config=self.config)
        ids = {r.test_id for r in delegation_report.results}
        self.assertEqual(ids, {"DEL-01", "DEL-02", "DEL-03"})
        self.assertTrue(delegation_report.compliant)

    def test_live_http_target_end_to_end(self) -> None:
        # Use real wall-clock time since HTTP handler calls verifier without fixed_now
        live_cfg = ConformanceConfig()
        server = MockMCPServer(verifier=self.verifier, security_profile=MockSecurityProfile.compliant())
        httpd = start_mock_http_server(server, host="127.0.0.1", port=0)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            http_target = HttpMCPTarget(f"http://127.0.0.1:{port}/mcp")
            report = self.runner.run(http_target, target_name="live-http-mock", config=live_cfg)
            self.assertTrue(report.compliant)
            self.assertEqual(report.passed, report.total)
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
