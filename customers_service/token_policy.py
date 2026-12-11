"""Bearer-token lifetime and scope policy (estate MCP plan M0, gap G3).

Three rules, all configurable in :class:`customers_service.config.Settings`:

* Service-account tokens always expire. A caller that names no lifetime gets
  the default; asking for more than the maximum is refused.
* Orchestrator (personal) tokens are scoped and always expire. Their scope set
  is a subset of the issuing user's grants at issue time, and every request is
  clamped again to the user's grants at that moment, so revoking a grant also
  narrows every token the user holds.
* Tokens issued before these rules (no expiry, unscoped orchestrator tokens, a
  remaining lifetime above the maximum) are "legacy". The legacy policy decides
  whether they still work (``warn``) or not (``deny``), and the grace deadline
  ends them regardless.

Nothing here ever logs or returns a token value.
"""

from __future__ import annotations

import datetime as dt
import logging
import re
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .authorization import (
    SERVICE_ACCESS_CONTROL,
    SERVICE_ACCESS_NONE,
    SERVICE_ACCESS_OBSERVE,
    SERVICE_ACCESS_USE,
    max_service_access_level,
    min_service_access_level,
    normalize_service_access_level,
    normalize_service_key,
    service_access_at_least,
    service_access_flags,
)
from .config import Settings, parse_utc_instant

logger = logging.getLogger(__name__)

SCOPE_LEVELS = (SERVICE_ACCESS_OBSERVE, SERVICE_ACCESS_USE, SERVICE_ACCESS_CONTROL)
MAX_SCOPES = 32
# Orchestrator tokens exist for a user's AARNN clients. A request that names no
# scopes gets the user's current AARNN grant and nothing else.
DEFAULT_ORCHESTRATOR_SCOPE_SERVICE = "aarnn"

REASON_NO_EXPIRY = "no_expiry"
REASON_UNSCOPED = "unscoped"
REASON_EXCEEDS_MAX_TTL = "exceeds_max_ttl"
# Clock skew and request latency allowance when comparing an expiry to a maximum.
EXPIRY_SLACK_SECONDS = 300

_SCOPE_SPLIT_RE = re.compile(r"[\s,]+")


class TokenPolicyError(ValueError):
    """A token request broke the policy; ``payload()`` is the 400 response body."""

    def __init__(self, code: str, details: str, **extra: Any) -> None:
        super().__init__(code)
        self.code = code
        self.details = details
        self.extra = extra

    def payload(self) -> Dict[str, Any]:
        return {"error": self.code, "details": self.details, **self.extra}


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _positive_seconds(raw: Any, *, code: str) -> int:
    try:
        if isinstance(raw, bool):
            raise ValueError
        seconds = int(raw)
    except (TypeError, ValueError):
        raise TokenPolicyError(code, "Token lifetime must be a whole number of seconds.") from None
    if seconds <= 0:
        raise TokenPolicyError(code, "Token lifetime must be positive; tokens can no longer be issued without an expiry.")
    return seconds


def _exceeds(max_ttl: int) -> TokenPolicyError:
    return TokenPolicyError(
        "token_ttl_exceeds_maximum",
        f"Token lifetime may not exceed {max_ttl} seconds.",
        max_ttl_seconds=max_ttl,
    )


def service_account_token_ttl(raw: Any, settings: Settings, *, code: str = "invalid_ttl_seconds") -> int:
    """Lifetime in seconds for a new service-account token."""
    if raw in (None, ""):
        return settings.service_account_token_default_ttl_seconds
    seconds = _positive_seconds(raw, code=code)
    if seconds > settings.service_account_token_max_ttl_seconds:
        raise _exceeds(settings.service_account_token_max_ttl_seconds)
    return seconds


def orchestrator_token_ttl(payload: Mapping[str, Any], settings: Settings) -> Tuple[Optional[int], List[str]]:
    """Requested orchestrator-token lifetime and any warnings.

    ``expires_in_seconds`` (or ``ttl_seconds``) is strict: above the maximum is
    refused. The account page's older ``expires_in_days`` field is clamped to
    the maximum instead, and its ``0`` ("does not expire") becomes the default,
    so the existing page keeps working while every token expires. Returns
    ``(None, [])`` when the payload names no lifetime at all.
    """
    max_ttl = settings.orchestrator_token_max_ttl_seconds
    for field in ("expires_in_seconds", "ttl_seconds"):
        raw = payload.get(field)
        if raw not in (None, ""):
            seconds = _positive_seconds(raw, code="invalid_token_expiry")
            if seconds > max_ttl:
                raise _exceeds(max_ttl)
            return seconds, []
    raw_days = payload.get("expires_in_days")
    if raw_days in (None, ""):
        return None, []
    try:
        if isinstance(raw_days, bool):
            raise ValueError
        days = int(raw_days)
    except (TypeError, ValueError):
        raise TokenPolicyError("invalid_token_expiry", "Expiry must be a whole number of days.") from None
    if days < 0:
        raise TokenPolicyError("invalid_token_expiry", "Expiry must not be negative.")
    if days == 0:
        return settings.orchestrator_token_default_ttl_seconds, ["expiry_required_default_applied"]
    seconds = days * 86400
    if seconds > max_ttl:
        return max_ttl, ["expiry_clamped_to_maximum"]
    return seconds, []


def parse_scopes(raw: Any) -> Dict[str, str]:
    """Parse ``"aarnn:use gail:observe"``, ``["aarnn:use"]`` or ``{"aarnn": "use"}``.

    Duplicate services keep the highest level. Raises ``TokenPolicyError``.
    """
    items: List[Tuple[Any, Any]] = []
    if isinstance(raw, str):
        for chunk in _SCOPE_SPLIT_RE.split(raw.strip()):
            if chunk:
                service, _, level = chunk.partition(":")
                items.append((service, level))
    elif isinstance(raw, (list, tuple)):
        for chunk in raw:
            if not isinstance(chunk, str):
                raise TokenPolicyError("invalid_scope", "Each scope must be a '<service>:<level>' string.")
            service, _, level = chunk.strip().partition(":")
            items.append((service, level))
    elif isinstance(raw, dict):
        items.extend(raw.items())
    else:
        raise TokenPolicyError("invalid_scope", "Scopes must be a string, a list of strings or an object.")
    if not items:
        raise TokenPolicyError("scopes_required", "Name at least one '<service>:<level>' scope.")
    if len(items) > MAX_SCOPES:
        raise TokenPolicyError("invalid_scope", f"At most {MAX_SCOPES} scopes are allowed.")
    scopes: Dict[str, str] = {}
    for raw_service, raw_level in items:
        try:
            service_key = normalize_service_key(raw_service)
            level = normalize_service_access_level(raw_level, default="")
        except ValueError:
            raise TokenPolicyError(
                "invalid_scope",
                "Scopes look like '<service>:<level>' with level observe, use or control.",
                scope=f"{raw_service}:{raw_level}",
            ) from None
        if level not in SCOPE_LEVELS:
            raise TokenPolicyError(
                "invalid_scope",
                "Scope levels are observe, use or control.",
                scope=f"{service_key}:{level}",
            )
        scopes[service_key] = max_service_access_level(scopes.get(service_key), level)
    return scopes


def _held_level(held_access: Mapping[str, Any], service_key: str) -> str:
    record = held_access.get(service_key)
    if not isinstance(record, Mapping):
        return SERVICE_ACCESS_NONE
    try:
        return normalize_service_access_level(record.get("access_level"))
    except ValueError:
        return SERVICE_ACCESS_NONE


def validate_scopes(requested: Mapping[str, str], held_access: Mapping[str, Any]) -> Dict[str, str]:
    """Refuse any scope above what the user holds right now."""
    for service_key, level in requested.items():
        held = _held_level(held_access, service_key)
        if not service_access_at_least(held, level):
            raise TokenPolicyError(
                "scope_exceeds_grant",
                "A token can only carry access you hold yourself.",
                scope=f"{service_key}:{level}",
                held_access_level=held,
            )
    return dict(requested)


def default_orchestrator_scopes(held_access: Mapping[str, Any]) -> Dict[str, str]:
    held = _held_level(held_access, DEFAULT_ORCHESTRATOR_SCOPE_SERVICE)
    if not service_access_at_least(held, SERVICE_ACCESS_OBSERVE):
        raise TokenPolicyError(
            "scopes_required",
            "Name the '<service>:<level>' scopes this token needs.",
        )
    return {DEFAULT_ORCHESTRATOR_SCOPE_SERVICE: held}


def token_scopes(meta: Any) -> Dict[str, str]:
    """Scopes stored on a token record; empty for legacy (unscoped) tokens."""
    if not isinstance(meta, Mapping):
        return {}
    raw = meta.get("scopes")
    if not isinstance(raw, Mapping):
        return {}
    scopes: Dict[str, str] = {}
    for raw_service, raw_level in raw.items():
        try:
            service_key = normalize_service_key(raw_service)
            level = normalize_service_access_level(raw_level)
        except ValueError:
            continue
        if level in SCOPE_LEVELS:
            scopes[service_key] = level
    return scopes


def scope_string(scopes: Mapping[str, str]) -> str:
    return " ".join(f"{key}:{scopes[key]}" for key in sorted(scopes))


def clamp_identity_to_scopes(identity: Dict[str, Any], scopes: Mapping[str, str]) -> Dict[str, Any]:
    """Narrow a user identity to a scoped token's grants.

    Each service's level becomes the lower of the user's current grant and the
    token's scope (``none`` for services outside the scope). The identity
    loses its admin role and group memberships, because downstream services
    also derive access from those (Billing maps the admin group to
    ``billing:control``). It cannot manage groups.
    """
    clamped_access: Dict[str, Any] = {}
    raw_access = identity.get("service_access")
    for service_key, record in (raw_access.items() if isinstance(raw_access, dict) else []):
        if not isinstance(record, dict):
            continue
        held = _held_level({service_key: record}, service_key)
        level = min_service_access_level(held, scopes.get(service_key, SERVICE_ACCESS_NONE))
        try:
            public_level = normalize_service_access_level(record.get("public_access_level"))
        except ValueError:
            public_level = SERVICE_ACCESS_NONE
        updated = dict(record)
        updated.update(
            {
                "access_level": level,
                "visible_access_level": max_service_access_level(level, public_level),
                "granted": level != SERVICE_ACCESS_NONE,
                **service_access_flags(level, public_level),
            }
        )
        if level == SERVICE_ACCESS_NONE:
            updated["source_groups"] = []
        clamped_access[service_key] = updated
    narrowed = dict(identity)
    narrowed["service_access"] = clamped_access
    narrowed["visible_services"] = [key for key, value in clamped_access.items() if value.get("visible")]
    narrowed["role"] = "user"
    narrowed["is_admin"] = False
    narrowed["groups"] = ["user"]
    narrowed["group_memberships"] = []
    narrowed["manageable_groups"] = []
    narrowed["visible_groups"] = []
    narrowed["can_manage_access"] = False
    narrowed["token_scoped"] = True
    return narrowed


def _parse_expiry(value: Any) -> Optional[dt.datetime]:
    if value in (None, ""):
        return None
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
    try:
        return parse_utc_instant(str(value))
    except ValueError:
        return None


def policy_violations(
    record: Mapping[str, Any],
    *,
    service_account: bool,
    settings: Settings,
    now: Optional[dt.datetime] = None,
) -> List[str]:
    """Why a verified bearer token does not meet the G3 rules (empty if it does)."""
    reasons: List[str] = []
    kind = str(record.get("kind") or "access").strip().lower()
    expires_at = _parse_expiry(record.get("expires_at"))
    if expires_at is None:
        reasons.append(REASON_NO_EXPIRY)
    max_ttl: Optional[int] = None
    if kind == "orchestrator":
        if not token_scopes(record.get("meta")):
            reasons.append(REASON_UNSCOPED)
        max_ttl = settings.orchestrator_token_max_ttl_seconds
    elif service_account:
        max_ttl = settings.service_account_token_max_ttl_seconds
    if expires_at is not None and max_ttl is not None:
        current = now or _utcnow()
        if expires_at > current + dt.timedelta(seconds=max_ttl + EXPIRY_SLACK_SECONDS):
            reasons.append(REASON_EXCEEDS_MAX_TTL)
    return reasons


def legacy_tokens_denied(settings: Settings, now: Optional[dt.datetime] = None) -> bool:
    if settings.legacy_token_policy == "deny":
        return True
    deadline = settings.legacy_token_grace_until
    return bool(deadline and (now or _utcnow()) >= deadline)


class LegacyTokenLog:
    """Log each legacy token at most once per interval, without its value."""

    def __init__(self, interval_seconds: float = 3600.0) -> None:
        self.interval_seconds = interval_seconds
        self._last: Dict[str, float] = {}
        self._lock = threading.Lock()

    def record(
        self,
        record: Mapping[str, Any],
        *,
        principal: str,
        reasons: List[str],
        denied: bool,
    ) -> None:
        token_id = str(record.get("id") or "")
        key = f"{token_id}:{int(denied)}"
        now = time.monotonic()
        with self._lock:
            last = self._last.get(key)
            if last is not None and now - last < self.interval_seconds:
                return
            self._last[key] = now
        logger.warning(
            "legacy bearer token %s: id=%s kind=%s principal=%s label=%s bootstrap=%s reasons=%s",
            "DENIED" if denied else "accepted (warn-only)",
            token_id or "?",
            record.get("kind") or "access",
            principal or "?",
            record.get("label") or "",
            bool((record.get("meta") or {}).get("bootstrap")) if isinstance(record.get("meta"), Mapping) else False,
            ",".join(reasons),
        )


def policy_summary(settings: Settings) -> Dict[str, Any]:
    """Public, non-secret description of the token policy for discovery."""
    return {
        "service_account_token_default_ttl_seconds": settings.service_account_token_default_ttl_seconds,
        "service_account_token_max_ttl_seconds": settings.service_account_token_max_ttl_seconds,
        "orchestrator_token_default_ttl_seconds": settings.orchestrator_token_default_ttl_seconds,
        "orchestrator_token_max_ttl_seconds": settings.orchestrator_token_max_ttl_seconds,
        "orchestrator_tokens_scoped": True,
        "token_rotation_max_overlap_seconds": settings.token_rotation_max_overlap_seconds,
        "legacy_token_policy": settings.legacy_token_policy,
        "legacy_token_grace_until": (
            settings.legacy_token_grace_until.strftime("%Y-%m-%dT%H:%M:%SZ")
            if settings.legacy_token_grace_until
            else None
        ),
        "bearer_prefix_required": settings.require_bearer_prefix,
    }


__all__ = [
    "DEFAULT_ORCHESTRATOR_SCOPE_SERVICE",
    "LegacyTokenLog",
    "REASON_EXCEEDS_MAX_TTL",
    "REASON_NO_EXPIRY",
    "REASON_UNSCOPED",
    "SCOPE_LEVELS",
    "TokenPolicyError",
    "clamp_identity_to_scopes",
    "default_orchestrator_scopes",
    "legacy_tokens_denied",
    "orchestrator_token_ttl",
    "parse_scopes",
    "policy_summary",
    "policy_violations",
    "scope_string",
    "service_account_token_ttl",
    "token_scopes",
    "validate_scopes",
]
