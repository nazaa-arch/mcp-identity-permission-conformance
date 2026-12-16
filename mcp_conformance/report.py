"""Report formatters (terminal text, JSON, and Markdown) for conformance results."""

from __future__ import annotations

import json

from .suite import ConformanceReport, TestOutcome


def format_json_report(report: ConformanceReport) -> str:
    """Serialize a ConformanceReport as formatted JSON."""
    return json.dumps(report.to_dict(), indent=2)


def format_markdown_report(report: ConformanceReport) -> str:
    """Format a ConformanceReport as a Markdown summary table."""
    status_badge = "COMPLIANT" if report.compliant else "NON-COMPLIANT"
    lines = [
        f"# MCP Conformance Report: `{report.target_name}`",
        "",
        f"- **Status:** {status_badge}",
        f"- **Profile:** `{report.profile}`",
        f"- **Score:** {report.score_percent:.2f}% ({report.passed}/{report.total} passed)",
        "",
        "| ID | Category | Severity | Outcome | Check | Detail |",
        "|---|---|---|---|---|---|",
    ]
    for r in report.results:
        lines.append(
            f"| {r.test_id} | {r.category} | {r.severity.value} | {r.outcome.value} | {r.name} | {r.detail} |"
        )
    return "\n".join(lines)


def format_text_report(report: ConformanceReport) -> str:
    """Format a ConformanceReport for readable terminal output."""
    status_label = "COMPLIANT" if report.compliant else "NON-COMPLIANT"
    header = [
        f"MCP Identity & Permission Conformance Report",
        f"Target  : {report.target_name}",
        f"Profile : {report.profile}",
        f"Summary : {report.passed}/{report.total} passed, {report.failed} failed, "
        f"{report.skipped} skipped | Score: {report.score_percent:.2f}% | Status: {status_label}",
        "-" * 96,
        f"{'ID':<8} {'CAT':<12} {'SEV':<10} {'STATUS':<8} {'CHECK':<34} {'DETAIL'}",
        "-" * 96,
    ]
    rows = []
    for r in report.results:
        marker = "PASS" if r.outcome == TestOutcome.PASS else "FAIL" if r.outcome == TestOutcome.FAIL else "SKIP"
        rows.append(
            f"{r.test_id:<8} {r.category:<12} {r.severity.value:<10} {marker:<8} {r.name[:33]:<34} {r.detail}"
        )
    return "\n".join(header + rows)
