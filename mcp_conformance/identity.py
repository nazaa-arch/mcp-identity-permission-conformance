"""Agent identity, delegation chain, and JWT verification utilities (stdlib-only)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from typing import Any


class TokenValidationError(Exception):
    """Raised when an agent authentication token fails validation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class DelegationActor:
    """Represents one hop in an RFC 8693 `act` delegation chain."""

    subject: str
    issuer: str | None = None
    actor_type: str = "agent"


@dataclass(frozen=True)
class AgentIdentity:
    """Verified identity context extracted from an agent credential."""

    agent_id: str
    subject: str
    issuer: str
    audience: str
    scopes: frozenset[str] = field(default_factory=frozenset)
    delegation_chain: tuple[DelegationActor, ...] = field(default_factory=tuple)
    delegated_user: str | None = None
    issued_at: int | None = None
    expires_at: int | None = None
    key_id: str | None = None
    claims: dict[str, Any] = field(default_factory=dict)

    @property
    def delegation_depth(self) -> int:
        """Number of delegation hops recorded in the `act` chain."""
        return len(self.delegation_chain)

    @property
    def has_human_delegation(self) -> bool:
        """Whether the token carries a human principal (`sub` or delegated user)."""
        return bool(self.delegated_user)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    if not segment or not isinstance(segment, str):
        raise TokenValidationError("malformed_token", "Empty or invalid token segment.")
    padding = "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode((segment + padding).encode("ascii"))
    except Exception as exc:
        raise TokenValidationError("malformed_token", f"Invalid base64url encoding: {exc}") from exc


def create_hs256_jwt(
    payload: dict[str, Any],
    secret: str,
    *,
    headers: dict[str, Any] | None = None,
) -> str:
    """Create a signed HS256 JWT using Python's standard library."""
    header = {"alg": "HS256", "typ": "JWT"}
    if headers:
        header.update(headers)
    encoded_header = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    encoded_payload = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{encoded_header}.{encoded_payload}".encode("ascii")
    signature = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{encoded_header}.{encoded_payload}.{_b64url_encode(signature)}"


def decode_jwt_unverified(token: str) -> tuple[dict[str, Any], dict[str, Any], bytes, bytes]:
    """Split and decode a JWT without verifying its signature."""
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenValidationError("malformed_token", "JWT must contain exactly 3 dot-separated segments.")
    raw_header = _b64url_decode(parts[0])
    raw_payload = _b64url_decode(parts[1])
    raw_sig = _b64url_decode(parts[2])
    try:
        header = json.loads(raw_header.decode("utf-8"))
        payload = json.loads(raw_payload.decode("utf-8"))
    except Exception as exc:
        raise TokenValidationError("malformed_token", f"JWT JSON decoding failed: {exc}") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise TokenValidationError("malformed_token", "JWT header and payload must be JSON objects.")
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    return header, payload, signing_input, raw_sig


def _extract_scopes(payload: dict[str, Any]) -> frozenset[str]:
    scope_val = payload.get("scope")
    scopes: set[str] = set()
    if isinstance(scope_val, str):
        scopes.update(part.strip() for part in scope_val.split() if part.strip())
    elif isinstance(scope_val, list):
        scopes.update(str(item).strip() for item in scope_val if str(item).strip())
    scp_val = payload.get("scp")
    if isinstance(scp_val, list):
        scopes.update(str(item).strip() for item in scp_val if str(item).strip())
    return frozenset(scopes)


def _extract_delegation_chain(payload: dict[str, Any], max_walk: int = 16) -> tuple[DelegationActor, ...]:
    """Parse nested RFC 8693 `act` claims into an ordered tuple (outermost to innermost)."""
    chain: list[DelegationActor] = []
    node = payload.get("act")
    seen = 0
    while isinstance(node, dict):
        seen += 1
        if seen > max_walk:
            raise TokenValidationError("delegation_depth_exceeded", "Delegation chain exceeds structural limit.")
        sub = node.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            raise TokenValidationError("invalid_delegation", "Each `act` claim must include a non-empty `sub`.")
        actor_type = str(node.get("actor_type") or "agent")
        issuer = node.get("iss")
        chain.append(
            DelegationActor(
                subject=sub.strip(),
                issuer=str(issuer).strip() if isinstance(issuer, str) and issuer.strip() else None,
                actor_type=actor_type,
            )
        )
        node = node.get("act")
    if node is not None:
        raise TokenValidationError("invalid_delegation", "Nested `act` claim must be a JSON object.")
    return tuple(chain)


class TokenVerifier:
    """Validates Bearer JWT credentials for MCP agent requests."""

    def __init__(
        self,
        *,
        secret: str,
        trusted_issuers: set[str] | frozenset[str],
        expected_audience: str,
        clock_skew_seconds: int = 30,
        max_delegation_depth: int = 3,
    ) -> None:
        self.secret = secret
        self.trusted_issuers = frozenset(trusted_issuers)
        self.expected_audience = expected_audience
        self.clock_skew_seconds = clock_skew_seconds
        self.max_delegation_depth = max_delegation_depth

    def verify_authorization_header(
        self,
        auth_header: str | None,
        *,
        now: int | None = None,
        check_signature: bool = True,
        check_expiry: bool = True,
        check_audience: bool = True,
        check_issuer: bool = True,
        check_delegation_depth: bool = True,
    ) -> AgentIdentity:
        """Extract and verify a Bearer JWT from an Authorization header."""
        if not auth_header or not isinstance(auth_header, str):
            raise TokenValidationError("missing_credentials", "Authorization header is required.")
        parts = auth_header.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise TokenValidationError("malformed_credentials", "Authorization header must use Bearer scheme.")
        return self.verify_token(
            parts[1].strip(),
            now=now,
            check_signature=check_signature,
            check_expiry=check_expiry,
            check_audience=check_audience,
            check_issuer=check_issuer,
            check_delegation_depth=check_delegation_depth,
        )

    def verify_token(
        self,
        token: str,
        *,
        now: int | None = None,
        check_signature: bool = True,
        check_expiry: bool = True,
        check_audience: bool = True,
        check_issuer: bool = True,
        check_delegation_depth: bool = True,
    ) -> AgentIdentity:
        """Verify an HS256 JWT and construct an `AgentIdentity`."""
        header, payload, signing_input, raw_sig = decode_jwt_unverified(token)

        alg = header.get("alg")
        if alg != "HS256":
            raise TokenValidationError("unsupported_algorithm", f"Unsupported JWT algorithm: {alg!r}.")

        if check_signature:
            expected_sig = hmac.new(self.secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
            if not hmac.compare_digest(raw_sig, expected_sig):
                raise TokenValidationError("invalid_signature", "Token signature verification failed.")

        current_ts = int(time.time()) if now is None else int(now)

        exp = payload.get("exp")
        if check_expiry:
            if not isinstance(exp, (int, float)):
                raise TokenValidationError("missing_exp", "Token must include a numeric `exp` claim.")
            if current_ts > int(exp) + self.clock_skew_seconds:
                raise TokenValidationError("token_expired", "Agent token has expired.")

        nbf = payload.get("nbf")
        if isinstance(nbf, (int, float)) and current_ts + self.clock_skew_seconds < int(nbf):
            raise TokenValidationError("token_not_yet_valid", "Agent token is not valid yet (`nbf`).")

        iss = payload.get("iss")
        if not isinstance(iss, str) or not iss.strip():
            raise TokenValidationError("missing_issuer", "Token must include an `iss` claim.")
        if check_issuer and iss not in self.trusted_issuers:
            raise TokenValidationError("untrusted_issuer", f"Issuer {iss!r} is not trusted.")

        aud = payload.get("aud")
        aud_list = [aud] if isinstance(aud, str) else list(aud) if isinstance(aud, list) else []
        if check_audience:
            if not aud_list or self.expected_audience not in aud_list:
                raise TokenValidationError(
                    "audience_mismatch",
                    f"Token audience {aud!r} does not match expected {self.expected_audience!r}.",
                )

        sub = payload.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            raise TokenValidationError("missing_subject", "Token must include a non-empty `sub` claim.")

        delegation_chain = _extract_delegation_chain(payload)
        if check_delegation_depth and len(delegation_chain) > self.max_delegation_depth:
            raise TokenValidationError(
                "delegation_depth_exceeded",
                f"Delegation depth {len(delegation_chain)} exceeds limit {self.max_delegation_depth}.",
            )

        # In RFC 8693 delegation, `sub` is the user/principal being represented when `act` is present,
        # or `agent_id` / `client_id` identifies the calling workload directly.
        explicit_agent_id = payload.get("agent_id") or payload.get("azp") or payload.get("client_id")
        if delegation_chain:
            agent_id = str(explicit_agent_id or delegation_chain[0].subject)
            delegated_user = str(payload.get("delegated_user") or sub)
        else:
            agent_id = str(explicit_agent_id or sub)
            delegated_user = str(payload["delegated_user"]) if isinstance(payload.get("delegated_user"), str) else None

        return AgentIdentity(
            agent_id=agent_id,
            subject=sub,
            issuer=iss,
            audience=aud_list[0] if aud_list else "",
            scopes=_extract_scopes(payload),
            delegation_chain=delegation_chain,
            delegated_user=delegated_user,
            issued_at=int(payload["iat"]) if isinstance(payload.get("iat"), (int, float)) else None,
            expires_at=int(exp) if isinstance(exp, (int, float)) else None,
            key_id=str(header["kid"]) if isinstance(header.get("kid"), str) else None,
            claims=dict(payload),
        )
