"""Signed identity assertions for ingress-nginx auth subrequests.

An ingress forwards ``X-Auth-Request-User`` from Customers' ``auth-url`` answer.
A service that trusts that header alone also trusts anything that reaches it
without passing the ingress, such as another workload in the same namespace.
When assertion keys are configured, Customers also answers a service-scoped
subrequest (``?service=<key>``) with ``X-Auth-Request-Assertion``::

    v1.<kid>.<payload>.<mac>

``payload`` is unpadded base64url JSON ``{"sub", "aud", "lvl", "iat", "exp"}``:
the user, the service key the ingress asked for (the audience), the level it
asked for, and the issue and expiry times in whole seconds. ``mac`` is unpadded
base64url HMAC-SHA256 over ``v1.<kid>.<payload>`` under the audience's key.

Customers holds one master secret per key id. Each service gets only its own
audience key, ``derive_service_key(master, audience)``, so a key read out of
one service's pod can mint assertions for that service and no other. A service
verifies the MAC in constant time, its own service key as the audience, and
the times within a clock-skew bound. The lifetime is short (one auth
subrequest per request), so a captured assertion can be replayed only until it
expires, never longer than ``MAX_TTL_SECONDS``.

Rotation uses two overlapping key ids: give every verifier the new audience
key next to the old one, switch Customers' active key id, and drop the old key
once ``MAX_TTL_SECONDS`` plus the skew have passed.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional

VERSION = "v1"
HEADER = "X-Auth-Request-Assertion"
DEFAULT_TTL_SECONDS = 60
MAX_TTL_SECONDS = 300
DEFAULT_CLOCK_SKEW_SECONDS = 30
MIN_KEY_LENGTH = 32
KEY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_MAX_ASSERTION_LENGTH = 2048


def derive_service_key(master: str, audience: str) -> str:
    """The key one service (``audience``) verifies with, derived from a master.

    Unpadded base64url HMAC-SHA256 of ``customers-authz-assertion/v1/<audience>``
    under the master secret: 43 characters, distinct per audience.
    """
    audience = str(audience or "").strip()
    if not audience:
        raise ValueError("a service key needs an audience")
    digest = hmac.new(
        str(master).encode("utf-8"),
        f"customers-authz-assertion/{VERSION}/{audience}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return _b64url(digest)


class AssertionConfigError(ValueError):
    """The configured assertion keys cannot be used."""


class AssertionInvalid(ValueError):
    """An assertion failed verification. ``reason`` is safe to log."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def parse_keys(raw: str) -> Dict[str, str]:
    """Parse ``kid:secret[,kid:secret]`` (``=`` also separates) into a dict.

    Raises ``AssertionConfigError`` for a malformed key id, a short or repeated
    key, so a typo stops start-up instead of turning assertions off.
    """
    keys: Dict[str, str] = {}
    for part in str(raw or "").split(","):
        chunk = part.strip()
        if not chunk:
            continue
        separator = ":" if ":" in chunk else "="
        if separator not in chunk:
            raise AssertionConfigError("each assertion key must be written as <key id>:<secret>")
        key_id, secret = (item.strip() for item in chunk.split(separator, 1))
        if not KEY_ID_RE.fullmatch(key_id):
            raise AssertionConfigError("an assertion key id must be 1-32 letters, digits, '_' or '-'")
        if len(secret) < MIN_KEY_LENGTH:
            raise AssertionConfigError(f"assertion key {key_id!r} must be at least {MIN_KEY_LENGTH} characters")
        if key_id in keys:
            raise AssertionConfigError(f"assertion key id {key_id!r} is repeated")
        keys[key_id] = secret
    return keys


@dataclass(frozen=True, slots=True)
class AssertionSigner:
    keys: Mapping[str, str]
    active_key_id: str
    ttl_seconds: int = DEFAULT_TTL_SECONDS

    @classmethod
    def from_settings(cls, keys: Mapping[str, str], active_key_id: str, ttl_seconds: int) -> Optional["AssertionSigner"]:
        """A signer, or ``None`` when no keys are configured (assertions off)."""
        if not keys:
            return None
        active = str(active_key_id or "").strip() or next(iter(keys))
        if active not in keys:
            raise AssertionConfigError(f"the active assertion key id {active!r} has no key")
        ttl = int(ttl_seconds)
        if ttl < 1 or ttl > MAX_TTL_SECONDS:
            raise AssertionConfigError(f"the assertion lifetime must be 1-{MAX_TTL_SECONDS} seconds")
        return cls(keys=dict(keys), active_key_id=active, ttl_seconds=ttl)

    def sign(self, *, user: str, audience: str, level: str, now: Optional[float] = None) -> str:
        user = str(user or "").strip()
        audience = str(audience or "").strip()
        if not user or not audience:
            raise ValueError("an assertion needs a user and an audience")
        issued = int(time.time() if now is None else now)
        claims = {
            "sub": user,
            "aud": audience,
            "lvl": str(level or "").strip(),
            "iat": issued,
            "exp": issued + self.ttl_seconds,
        }
        payload = _b64url(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        signing_input = f"{VERSION}.{self.active_key_id}.{payload}"
        service_key = derive_service_key(self.keys[self.active_key_id], audience)
        return f"{signing_input}.{_mac(service_key, signing_input)}"


def verify(
    assertion: str,
    *,
    keys: Mapping[str, str],
    audience: str,
    now: Optional[float] = None,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
) -> Dict[str, Any]:
    """Return the claims of a valid assertion for ``audience``.

    ``keys`` maps key id to that audience's key (``derive_service_key``), as a
    service holds them. Raises ``AssertionInvalid`` with a short reason
    otherwise. The MAC is checked (in constant time) before the payload is
    parsed.
    """
    value = str(assertion or "").strip()
    if not value or len(value) > _MAX_ASSERTION_LENGTH:
        raise AssertionInvalid("missing")
    parts = value.split(".")
    if len(parts) != 4 or parts[0] != VERSION:
        raise AssertionInvalid("malformed")
    _, key_id, payload, mac = parts
    secret = keys.get(key_id) if KEY_ID_RE.fullmatch(key_id) else None
    if secret is None:
        raise AssertionInvalid("unknown_key")
    if not _B64URL_RE.fullmatch(payload) or not _B64URL_RE.fullmatch(mac):
        raise AssertionInvalid("malformed")
    expected = _mac(secret, f"{VERSION}.{key_id}.{payload}")
    if not hmac.compare_digest(expected.encode("ascii"), mac.encode("ascii")):
        raise AssertionInvalid("bad_mac")
    try:
        claims = json.loads(_b64url_decode(payload))
    except (ValueError, binascii.Error):
        raise AssertionInvalid("malformed") from None
    if not isinstance(claims, dict):
        raise AssertionInvalid("malformed")
    sub = claims.get("sub")
    aud = claims.get("aud")
    iat = claims.get("iat")
    exp = claims.get("exp")
    if not isinstance(sub, str) or not sub.strip() or not isinstance(aud, str):
        raise AssertionInvalid("malformed")
    if not _is_int(iat) or not _is_int(exp):
        raise AssertionInvalid("malformed")
    if not hmac.compare_digest(aud.encode("utf-8"), str(audience or "").encode("utf-8")):
        raise AssertionInvalid("wrong_audience")
    current = time.time() if now is None else now
    skew = max(0, int(clock_skew_seconds))
    if exp <= iat or exp - iat > MAX_TTL_SECONDS:
        raise AssertionInvalid("bad_lifetime")
    if iat > current + skew:
        raise AssertionInvalid("not_yet_valid")
    if exp + skew <= current:
        raise AssertionInvalid("expired")
    return claims


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _mac(secret: str, signing_input: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256).digest()
    return _b64url(digest)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
