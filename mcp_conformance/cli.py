"""CLI entrypoint for the MCP Identity & Permission Conformance Test Suite."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .identity import TokenValidationError, TokenVerifier, decode_jwt_unverified
from .policy import PolicySet, build_default_policy_set, validate_policy_set
from .report import format_json_report, format_markdown_report, format_text_report
from .suite import ConformanceConfig, ConformanceRunner
from .target import HttpMCPTarget, MockMCPServer, MockMCPTarget, MockSecurityProfile


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-conformance",
        description="Automated conformance test suite for MCP agent identity, delegation, and access policies.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # run subcommand
    run_cmd = sub.add_parser("run", help="Run conformance tests against an MCP server target.")
    run_cmd.add_argument(
        "--target",
        choices=("mock-compliant", "mock-vulnerable", "http"),
        default="mock-compliant",
        help="Target mode to test (default: mock-compliant).",
    )
    run_cmd.add_argument("--url", help="HTTP JSON-RPC endpoint URL when --target=http.")
    run_cmd.add_argument(
        "--profile",
        default="all",
        help="Conformance profile or category (all, core, identity, delegation, least-privilege, audit).",
    )
    run_cmd.add_argument("--policy", help="Optional path to policy JSON file (for mock targets).")
    run_cmd.add_argument("--issuer", default="https://idp.example.com", help="Expected trusted token issuer.")
    run_cmd.add_argument("--audience", default="https://mcp.example.com", help="Expected MCP audience URI.")
    run_cmd.add_argument(
        "--secret",
        default="conformance-shared-test-secret-2026",
        help="HS256 signing secret used to mint test tokens.",
    )
    run_cmd.add_argument("--format", choices=("text", "json", "markdown"), default="text", help="Output format.")
    run_cmd.add_argument("--output", help="Optional output file path to write the report.")
    run_cmd.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any conformance check fails.",
    )

    # list-tests subcommand
    list_cmd = sub.add_parser("list-tests", help="List available conformance checks.")
    list_cmd.add_argument("--profile", default="all", help="Filter checks by profile or category.")
    list_cmd.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")

    # validate-policy subcommand
    val_cmd = sub.add_parser("validate-policy", help="Validate an MCP access policy JSON file.")
    val_cmd.add_argument("policy_path", help="Path to policy JSON file.")
    val_cmd.add_argument("--strict", action="store_true", help="Exit with code 1 if warnings or errors are found.")

    # verify-token subcommand
    tok_cmd = sub.add_parser("verify-token", help="Inspect and verify an HS256 agent JWT.")
    tok_cmd.add_argument("token", help="JWT string (with or without 'Bearer ' prefix).")
    tok_cmd.add_argument("--issuer", default="https://idp.example.com", help="Trusted issuer.")
    tok_cmd.add_argument("--audience", default="https://mcp.example.com", help="Expected audience.")
    tok_cmd.add_argument("--secret", help="HS256 secret; omit to decode header/payload without signature check.")

    return parser


def _cmd_run(args: argparse.Namespace) -> int:
    config = ConformanceConfig(
        issuer=args.issuer,
        audience=args.audience,
        signing_secret=args.secret,
    )
    policy_set: PolicySet | None = None
    if args.policy:
        policy_set = PolicySet.from_json_file(args.policy)

    if args.target == "http":
        if not args.url:
            print("Error: --url is required when --target=http.", file=sys.stderr)
            return 2
        target = HttpMCPTarget(args.url)
        target_name = args.url
    else:
        verifier = TokenVerifier(
            secret=args.secret,
            trusted_issuers={args.issuer},
            expected_audience=args.audience,
            max_delegation_depth=config.max_delegation_depth,
        )
        profile = MockSecurityProfile.compliant() if args.target == "mock-compliant" else MockSecurityProfile.vulnerable()
        server = MockMCPServer(
            verifier=verifier,
            policy_set=policy_set or build_default_policy_set(),
            security_profile=profile,
        )
        target = MockMCPTarget(server)
        target_name = args.target

    runner = ConformanceRunner()
    report = runner.run(target, target_name=target_name, profile=args.profile, config=config)

    if args.format == "json":
        rendered = format_json_report(report)
    elif args.format == "markdown":
        rendered = format_markdown_report(report)
    else:
        rendered = format_text_report(report)

    if args.output:
        Path(args.output).write_text(rendered + "\n", encoding="utf-8")
    print(rendered)

    if args.strict and not report.compliant:
        return 1
    return 0


def _cmd_list_tests(args: argparse.Namespace) -> int:
    runner = ConformanceRunner()
    cases = runner.list_cases(args.profile)
    if args.format == "json":
        payload = [
            {
                "test_id": c.test_id,
                "name": c.name,
                "category": c.category,
                "severity": c.severity.value,
                "profiles": list(c.profiles),
                "description": c.description,
            }
            for c in cases
        ]
        print(json.dumps(payload, indent=2))
    else:
        print(f"{'ID':<8} {'CAT':<12} {'SEV':<10} {'NAME':<34} {'DESCRIPTION'}")
        print("-" * 100)
        for c in cases:
            print(f"{c.test_id:<8} {c.category:<12} {c.severity.value:<10} {c.name[:33]:<34} {c.description}")
    return 0


def _cmd_validate_policy(args: argparse.Namespace) -> int:
    try:
        policy_set = PolicySet.from_json_file(args.policy_path)
    except Exception as exc:
        print(f"Failed to load policy: {exc}", file=sys.stderr)
        return 2

    issues = validate_policy_set(policy_set)
    if not issues:
        print(f"Policy {args.policy_path!r} is valid ({len(policy_set.rules)} rules, no issues found).")
        return 0

    has_error = False
    for issue in issues:
        if issue.severity == "ERROR":
            has_error = True
        rule_tag = f" [rule={issue.rule_id}]" if issue.rule_id else ""
        print(f"[{issue.severity}]{rule_tag} {issue.message}")

    if has_error or args.strict:
        return 1
    return 0


def _cmd_verify_token(args: argparse.Namespace) -> int:
    raw_token = args.token.strip()
    if raw_token.lower().startswith("bearer "):
        raw_token = raw_token.split(" ", 1)[1].strip()

    if not args.secret:
        try:
            header, payload, _, _ = decode_jwt_unverified(raw_token)
        except TokenValidationError as exc:
            print(f"Token decode failed [{exc.code}]: {exc.message}", file=sys.stderr)
            return 1
        print(json.dumps({"verified": False, "header": header, "payload": payload}, indent=2))
        return 0

    verifier = TokenVerifier(
        secret=args.secret,
        trusted_issuers={args.issuer},
        expected_audience=args.audience,
    )
    try:
        identity = verifier.verify_token(raw_token)
    except TokenValidationError as exc:
        print(f"Token verification failed [{exc.code}]: {exc.message}", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "verified": True,
                "agent_id": identity.agent_id,
                "subject": identity.subject,
                "issuer": identity.issuer,
                "audience": identity.audience,
                "scopes": sorted(identity.scopes),
                "delegated_user": identity.delegated_user,
                "delegation_depth": identity.delegation_depth,
            },
            indent=2,
        )
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "run":
        return _cmd_run(args)
    if args.command == "list-tests":
        return _cmd_list_tests(args)
    if args.command == "validate-policy":
        return _cmd_validate_policy(args)
    if args.command == "verify-token":
        return _cmd_verify_token(args)
    parser.print_help()
    return 2
