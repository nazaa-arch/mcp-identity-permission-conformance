# MCP Identity & Permission Conformance Test Suite

[![CI](https://github.com/nazaa-arch/mcp-identity-permission-conformance/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/mcp-identity-permission-conformance/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

Automated conformance test suite validating AI agent identity tokens, RFC 8693 delegation chains, least-privilege permission checks, and access policies on Model Context Protocol (MCP) servers.

Inspired by **OpenID Foundation & Gartner** AI agent security interoperability testing, this repository provides a zero-dependency Python CLI test harness alongside a mirror TypeScript library for integrating conformance checks into MCP gateways and CI pipelines.

## Purpose

Autonomous AI agents calling MCP servers introduce critical authorization challenges:
- **Confused-deputy token replay** when servers ignore `aud` (audience) or `iss` (issuer) claims.
- **Over-privileged agent execution** when authentication is treated as authorization (`authenticated == authorized`).
- **Unbounded agent-to-agent delegation** without depth limits or human principal context (`act` claims).
- **Resource boundary escapes** via path traversal in `resources/read` requests.

This suite automates reproducible conformance checks against any HTTP JSON-RPC 2.0 MCP endpoint or the built-in configurable reference server.

## Key Features

- **Zero-Dependency Python Core & CLI**: Built strictly with the Python standard library (`hmac`, `hashlib`, `urllib`, `http.server`, `argparse`, `unittest`) — runs immediately with no `pip install`.
- **13 Automated Conformance Checks** across 4 categories:
  - **Identity (`ID-01`..`ID-05`)**: Missing credentials, invalid HS256 signatures, expired tokens, audience mismatch, untrusted issuer.
  - **Delegation (`DEL-01`..`DEL-03`)**: RFC 8693 nested `act` delegation chain depth limits, human delegation requirements for sensitive writes, and positive delegated write verification.
  - **Permissions (`PERM-01`..`PERM-04`)**: Least-privilege scope enforcement, authorized read verification, explicit deny override over wildcards, and resource URI path-traversal protection.
  - **Audit & Error Hygiene (`AUD-01`)**: Ensures error payloads never leak stack traces, internal file paths, or signing secrets.
- **Declarative Policy Engine & Static Validator**: Evaluates JSON access policies with default-deny semantics and flags overly permissive wildcard rules.
- **Reference Mock Server (`mock-compliant` & `mock-vulnerable`)**: Built-in JSON-RPC 2.0 server supporting both compliant enforcement and simulated misconfigurations, plus live HTTP testing (`HttpMCPTarget`).
- **Multi-Format Reporting**: Terminal tables, machine-readable JSON, and Markdown summaries.
- **TypeScript Starter Library**: Strict-typed TypeScript definitions, `PolicyEvaluator`, and `runConformanceSuite` in `src/` mirroring the core conformance model.

## Architecture

```text
mcp-identity-permission-conformance/
├── mcp_conformance/           # Zero-dependency Python package
│   ├── __init__.py
│   ├── __main__.py            # `python -m mcp_conformance` entrypoint
│   ├── identity.py            # HS256 JWT verifier & RFC 8693 `act` parser
│   ├── policy.py              # Declarative PolicySet evaluator & validator
│   ├── target.py              # MCPTarget, HttpMCPTarget, MockMCPServer
│   ├── suite.py               # ConformanceRunner & ConformanceReport
│   ├── cases.py               # 13 built-in conformance test cases
│   ├── report.py              # Text, JSON, and Markdown formatters
│   └── cli.py                 # CLI subcommands (run, list-tests, validate-policy, verify-token)
├── src/                       # TypeScript starter mirror
│   ├── index.ts
│   └── lib/
│       ├── types.ts
│       ├── policy.ts
│       └── conformance.ts
├── examples/
│   ├── sample_policy.json
│   └── sample_suite_config.json
├── tests/                     # Python unittest suite
├── package.json
├── tsconfig.json
└── pyproject.toml
```

## Installation & Quick Start

### Python CLI (Zero Dependencies)

Requires Python 3.10+ (tested on Python 3.13). Run directly from the repository root:

```bash
# List all conformance checks
python -m mcp_conformance list-tests

# Run against the built-in compliant reference MCP server
python -m mcp_conformance run --target mock-compliant --strict

# Run against the intentionally misconfigured vulnerable server (exits 1 under --strict)
python -m mcp_conformance run --target mock-vulnerable

# Run only delegation checks and output Markdown
python -m mcp_conformance run --target mock-compliant --profile delegation --format markdown

# Run against a live HTTP JSON-RPC 2.0 MCP endpoint
python -m mcp_conformance run --target http --url http://127.0.0.1:8080/mcp --secret my-shared-secret --strict

# Validate an MCP access policy file
python -m mcp_conformance validate-policy examples/sample_policy.json --strict
```

### TypeScript Library

```bash
npm install
npm run typecheck
npm run build
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT License — Copyright (c) 2026 Muhammad Naza Firmansyah. See [LICENSE](LICENSE).
