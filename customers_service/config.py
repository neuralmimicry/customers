from __future__ import annotations

import datetime as dt
import os
import re
from dataclasses import dataclass, field
from importlib.metadata import PackageNotFoundError, version as package_version
from typing import Dict, List, Optional

from .identity_assertion import (
    DEFAULT_TTL_SECONDS as ASSERTION_DEFAULT_TTL_SECONDS,
    MAX_TTL_SECONDS as ASSERTION_MAX_TTL_SECONDS,
    AssertionConfigError,
    parse_keys as parse_assertion_keys,
)


def env_first(*names: str, default: str = "") -> str:
    for name in names:
        value = os.getenv(name)
        if value is None:
            continue
        cleaned = value.strip()
        if cleaned:
            return cleaned
    return default


def env_bool(*names: str, default: bool = False) -> bool:
    raw = env_first(*names, default="")
    if not raw:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def env_int(*names: str, default: int) -> int:
    raw = env_first(*names, default="")
    if not raw:
        return default
    try:
        return int(raw)
    except Exception:
        return default


_DURATION_RE = re.compile(r"^\s*(\d+)\s*([smhd]?)\s*$", re.IGNORECASE)
_DURATION_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration_seconds(raw: str) -> int:
    """Parse ``"86400"``, ``"90d"``, ``"24h"``, ``"30m"`` or ``"45s"`` into seconds."""
    match = _DURATION_RE.match(str(raw or ""))
    if not match:
        raise ValueError(f"invalid duration: {raw!r}")
    return int(match.group(1)) * _DURATION_UNITS[match.group(2).lower()]


def env_duration(*names: str, default: int) -> int:
    """A duration setting; a malformed value stops start-up instead of guessing."""
    raw = env_first(*names, default="")
    if not raw:
        return default
    try:
        return parse_duration_seconds(raw)
    except ValueError as exc:
        raise RuntimeError(f"{names[0]}: {exc}") from exc


def parse_utc_instant(raw: str) -> dt.datetime:
    """Parse an ISO-8601 date or date-time; naive values are UTC."""
    cleaned = str(raw or "").strip()
    if not cleaned:
        raise ValueError("empty timestamp")
    if cleaned.endswith(("Z", "z")):
        cleaned = cleaned[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(cleaned)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def env_list(*names: str) -> List[str]:
    raw = env_first(*names, default="")
    if not raw:
        return []
    values = [item.strip() for item in raw.split(",")]
    return [item for item in values if item]


def parse_app_tokens(raw: str) -> Dict[str, str]:
    tokens: Dict[str, str] = {}
    for part in (raw or "").split(","):
        chunk = part.strip()
        if not chunk:
            continue
        if "=" in chunk:
            app_id, token = chunk.split("=", 1)
        elif ":" in chunk:
            app_id, token = chunk.split(":", 1)
        else:
            continue
        app_id = app_id.strip()
        token = token.strip()
        if app_id and token:
            tokens[app_id] = token
    return tokens


# Internal platform services. A service account bound to one of these keys can be
# created only by a platform admin (IDPAY-G03); trust still needs the explicit
# ``internal_service`` flag, never the key alone.
DEFAULT_RESERVED_SERVICE_KEYS = (
    "refiner",
    "billing",
    "customers",
    "nmchain",
    "aarnn",
    "conductor",
    "continuum",
    "gail",
    "tracey",
)


# Token lifetime defaults (estate MCP plan M0, G3). The owner chooses the final
# values; every one is configurable through the environment variable named in
# Settings.from_env. Durations accept seconds or an s/m/h/d suffix.
DEFAULT_SERVICE_ACCOUNT_TOKEN_TTL_SECONDS = 90 * 86400
MAX_SERVICE_ACCOUNT_TOKEN_TTL_SECONDS = 365 * 86400
DEFAULT_ORCHESTRATOR_TOKEN_TTL_SECONDS = 24 * 3600
MAX_ORCHESTRATOR_TOKEN_TTL_SECONDS = 24 * 3600
MAX_TOKEN_ROTATION_OVERLAP_SECONDS = 7 * 86400

LEGACY_TOKEN_POLICIES = ("warn", "deny")


def _default_service_version() -> str:
    try:
        return package_version("neuralmimicry-customers")
    except PackageNotFoundError:
        return "0.1.0"


@dataclass(slots=True)
class Settings:
    service_name: str
    version: str
    host: str
    port: int
    secret_key: str
    require_secret_key: bool
    session_cookie_name: str
    site_base: str
    api_base: str
    cookie_domain: Optional[str]
    cookie_samesite: str
    secure_cookies: bool
    enforce_https: bool
    cors_origins: List[str]
    state_dir: str
    auth_mode: str
    password_min_length: int
    oidc_enabled: bool
    oidc_exchange_enabled: bool
    oidc_issuer: str
    oidc_client_id: str
    oidc_client_secret: str
    oidc_redirect_uri: str
    oidc_scope: str
    oidc_username_claim: str
    oidc_email_claim: str
    oidc_groups_claim: str
    oidc_admin_domains: List[str]
    oidc_admin_groups: List[str]
    oidc_discovery_ttl: int
    oidc_jwt_leeway: int
    oidc_skip_jwt_verify: bool
    oidc_use_userinfo: bool
    oidc_button_label: str
    oidc_require_config: bool
    oidc_client_auth: str
    oidc_allowed_audiences: List[str]
    oidc_allowed_redirect_uris: List[str]
    oidc_extra_params: str
    sso_ttl_seconds: int
    sso_store_mode: str
    sso_redis_url: Optional[str]
    sso_redis_prefix: str
    app_tokens: Dict[str, str]
    allow_setup: bool
    self_registration_enabled: bool
    auth_challenge_ttl_seconds: int
    totp_issuer: str
    passkey_rp_id: str
    passkey_rp_name: str
    passkey_allowed_origins: List[str]
    # Proxy hops whose X-Forwarded-For entries are believed (CIDR strings). Empty
    # means X-Forwarded-For is ignored and the TCP peer is the client address.
    trusted_proxies: List[str] = field(default_factory=list)
    # Failed sign-ins per client address, and per account whatever the address.
    login_max_attempts: int = 6
    login_account_max_attempts: int = 20
    login_window_seconds: int = 600
    # Wrong TOTP codes accepted for one pending sign-in before it is discarded.
    totp_challenge_max_attempts: int = 5
    # Lifetime of a browser session record and of its signed cookie.
    session_ttl_seconds: int = 31 * 24 * 3600
    # Fernet keys for TOTP secrets, primary first; older keys decrypt only.
    mfa_encryption_keys: List[str] = field(default_factory=list)
    # Previous CUSTOMERS_SECRET_KEY values, used only to decrypt TOTP secrets
    # written before CUSTOMERS_MFA_ENCRYPTION_KEY existed.
    mfa_legacy_secret_keys: List[str] = field(default_factory=list)
    # Service keys that name internal platform services. Only admins may bind a
    # service account to one of these (the app-token names are always included).
    reserved_service_keys: List[str] = field(default_factory=list)
    # Service-account bearer tokens: lifetime when the caller names none, and
    # the longest a caller may ask for (G3).
    service_account_token_default_ttl_seconds: int = DEFAULT_SERVICE_ACCOUNT_TOKEN_TTL_SECONDS
    service_account_token_max_ttl_seconds: int = MAX_SERVICE_ACCOUNT_TOKEN_TTL_SECONDS
    # Scoped orchestrator (personal) tokens: always expire, never longer than this.
    orchestrator_token_default_ttl_seconds: int = DEFAULT_ORCHESTRATOR_TOKEN_TTL_SECONDS
    orchestrator_token_max_ttl_seconds: int = MAX_ORCHESTRATOR_TOKEN_TTL_SECONDS
    # How long a rotated service-account token may keep working next to its
    # replacement, so a service can roll without an outage.
    token_rotation_max_overlap_seconds: int = MAX_TOKEN_ROTATION_OVERLAP_SECONDS
    # Tokens issued before G3 (no expiry, unscoped orchestrator tokens, or a
    # lifetime above the maximum): "warn" accepts and logs them, "deny" refuses
    # them. After legacy_token_grace_until they are refused whatever the policy.
    legacy_token_policy: str = "warn"
    legacy_token_grace_until: Optional[dt.datetime] = None
    # Accept only "Authorization: Bearer <token>". Turning this off is a
    # rollback switch that also accepts a bare token value.
    require_bearer_prefix: bool = True
    # HMAC keys (key id -> secret) for the X-Auth-Request-Assertion a
    # service-scoped /api/authz/nginx answer carries; empty turns it off. The
    # active key signs; services verify with every listed key, so a new key is
    # added everywhere before it becomes active (identity_assertion.py).
    authz_assertion_keys: Dict[str, str] = field(default_factory=dict)
    authz_assertion_active_key_id: str = ""
    authz_assertion_ttl_seconds: int = 60

    @classmethod
    def from_env(cls) -> "Settings":
        auth_mode = env_first("CUSTOMERS_AUTH_MODE", "NM_AUTH_MODE", default="local").lower()
        if auth_mode not in {"local", "oidc", "mixed"}:
            auth_mode = "local"

        api_base = env_first("CUSTOMERS_API_BASE", "NEURALMIMICRY_API_BASE")
        site_base = env_first("NEURALMIMICRY_SITE_BASE", default="https://neuralmimicry.ai")
        cookie_samesite = env_first("CUSTOMERS_COOKIE_SAMESITE", default="") or (
            "None" if env_list("CUSTOMERS_CORS_ORIGINS") else "Lax"
        )
        secure_cookies = env_bool("CUSTOMERS_SECURE_COOKIES", default=(cookie_samesite == "None"))
        secret_key = env_first("CUSTOMERS_SECRET_KEY", "REFINER_SECRET_KEY")
        require_secret_key = env_bool("CUSTOMERS_REQUIRE_SECRET_KEY", default=False)
        if require_secret_key and not secret_key:
            raise RuntimeError("CUSTOMERS_SECRET_KEY is required when CUSTOMERS_REQUIRE_SECRET_KEY is enabled.")
        if not secret_key:
            secret_key = "customers-dev-secret-key-change-me"

        oidc_enabled = env_bool(
            "CUSTOMERS_OIDC_ENABLED",
            "NM_OIDC_ENABLED",
            default=(auth_mode in {"oidc", "mixed"}),
        )
        oidc_exchange_enabled = env_bool(
            "CUSTOMERS_OIDC_EXCHANGE_ENABLED",
            "NM_OIDC_EXCHANGE_ENABLED",
            default=oidc_enabled,
        )

        service_account_max_ttl = max(
            300,
            env_duration("CUSTOMERS_SERVICE_ACCOUNT_TOKEN_MAX_TTL", default=MAX_SERVICE_ACCOUNT_TOKEN_TTL_SECONDS),
        )
        service_account_default_ttl = min(
            service_account_max_ttl,
            max(
                300,
                env_duration(
                    "CUSTOMERS_SERVICE_ACCOUNT_TOKEN_DEFAULT_TTL",
                    default=DEFAULT_SERVICE_ACCOUNT_TOKEN_TTL_SECONDS,
                ),
            ),
        )
        orchestrator_max_ttl = max(
            300,
            env_duration("CUSTOMERS_ORCHESTRATOR_TOKEN_MAX_TTL", default=MAX_ORCHESTRATOR_TOKEN_TTL_SECONDS),
        )
        orchestrator_default_ttl = min(
            orchestrator_max_ttl,
            max(
                300,
                env_duration(
                    "CUSTOMERS_ORCHESTRATOR_TOKEN_DEFAULT_TTL",
                    default=DEFAULT_ORCHESTRATOR_TOKEN_TTL_SECONDS,
                ),
            ),
        )
        legacy_token_policy = env_first("CUSTOMERS_LEGACY_TOKEN_POLICY", default="warn").lower()
        if legacy_token_policy not in LEGACY_TOKEN_POLICIES:
            raise RuntimeError(
                "CUSTOMERS_LEGACY_TOKEN_POLICY must be one of: " + ", ".join(LEGACY_TOKEN_POLICIES)
            )
        raw_grace_until = env_first("CUSTOMERS_LEGACY_TOKEN_GRACE_UNTIL")
        legacy_token_grace_until: Optional[dt.datetime] = None
        if raw_grace_until:
            try:
                legacy_token_grace_until = parse_utc_instant(raw_grace_until)
            except ValueError as exc:
                raise RuntimeError(
                    "CUSTOMERS_LEGACY_TOKEN_GRACE_UNTIL must be an ISO-8601 date or date-time"
                ) from exc

        try:
            authz_assertion_keys = parse_assertion_keys(env_first("CUSTOMERS_AUTHZ_ASSERTION_KEYS", default=""))
        except AssertionConfigError as exc:
            raise RuntimeError(f"CUSTOMERS_AUTHZ_ASSERTION_KEYS: {exc}") from exc
        authz_assertion_active_key_id = env_first("CUSTOMERS_AUTHZ_ASSERTION_ACTIVE_KEY_ID", default="")
        if authz_assertion_keys and not authz_assertion_active_key_id:
            authz_assertion_active_key_id = next(iter(authz_assertion_keys))
        if authz_assertion_active_key_id and authz_assertion_active_key_id not in authz_assertion_keys:
            raise RuntimeError("CUSTOMERS_AUTHZ_ASSERTION_ACTIVE_KEY_ID names no key in CUSTOMERS_AUTHZ_ASSERTION_KEYS")
        authz_assertion_ttl = env_duration("CUSTOMERS_AUTHZ_ASSERTION_TTL", default=ASSERTION_DEFAULT_TTL_SECONDS)
        if authz_assertion_ttl < 1 or authz_assertion_ttl > ASSERTION_MAX_TTL_SECONDS:
            raise RuntimeError(f"CUSTOMERS_AUTHZ_ASSERTION_TTL must be 1-{ASSERTION_MAX_TTL_SECONDS} seconds")

        return cls(
            service_name=env_first("CUSTOMERS_SERVICE_NAME", default="customers"),
            version=env_first("CUSTOMERS_VERSION", default=_default_service_version()),
            host=env_first("CUSTOMERS_HOST", default="0.0.0.0"),
            port=env_int("CUSTOMERS_PORT", default=5010),
            secret_key=secret_key,
            require_secret_key=require_secret_key,
            session_cookie_name=env_first("CUSTOMERS_SESSION_COOKIE_NAME", default="nm_customers_session"),
            site_base=site_base.rstrip("/"),
            api_base=api_base.rstrip("/"),
            cookie_domain=(env_first("CUSTOMERS_COOKIE_DOMAIN") or None),
            cookie_samesite=cookie_samesite,
            secure_cookies=secure_cookies,
            enforce_https=env_bool("CUSTOMERS_ENFORCE_HTTPS", default=False),
            cors_origins=env_list("CUSTOMERS_CORS_ORIGINS") or ([site_base.rstrip("/")] if site_base else []),
            state_dir=env_first("CUSTOMERS_STATE_DIR", default="data"),
            auth_mode=auth_mode,
            password_min_length=max(12, env_int("CUSTOMERS_PASSWORD_MIN_LENGTH", default=12)),
            oidc_enabled=oidc_enabled,
            oidc_exchange_enabled=oidc_exchange_enabled,
            oidc_issuer=env_first("CUSTOMERS_OIDC_ISSUER", "NM_OIDC_ISSUER"),
            oidc_client_id=env_first("CUSTOMERS_OIDC_CLIENT_ID", "NM_OIDC_CLIENT_ID"),
            oidc_client_secret=env_first("CUSTOMERS_OIDC_CLIENT_SECRET", "NM_OIDC_CLIENT_SECRET"),
            oidc_redirect_uri=env_first("CUSTOMERS_OIDC_REDIRECT_URI", "NM_OIDC_REDIRECT_URI", "NM_OIDC_REDIRECT_URL"),
            oidc_scope=env_first("CUSTOMERS_OIDC_SCOPE", "NM_OIDC_SCOPE", default="openid email profile"),
            oidc_username_claim=env_first("CUSTOMERS_OIDC_USERNAME_CLAIM", "NM_OIDC_USERNAME_CLAIM", default="email"),
            oidc_email_claim=env_first("CUSTOMERS_OIDC_EMAIL_CLAIM", "NM_OIDC_EMAIL_CLAIM", default="email"),
            oidc_groups_claim=env_first("CUSTOMERS_OIDC_GROUPS_CLAIM", "NM_OIDC_GROUPS_CLAIM", default="groups"),
            oidc_admin_domains=env_list("CUSTOMERS_OIDC_ADMIN_DOMAINS", "NM_OIDC_ADMIN_DOMAINS"),
            oidc_admin_groups=env_list("CUSTOMERS_OIDC_ADMIN_GROUPS", "NM_OIDC_ADMIN_GROUPS"),
            oidc_discovery_ttl=max(60, env_int("CUSTOMERS_OIDC_DISCOVERY_TTL", default=3600)),
            oidc_jwt_leeway=max(0, env_int("CUSTOMERS_OIDC_JWT_LEEWAY", default=120)),
            oidc_skip_jwt_verify=env_bool("CUSTOMERS_OIDC_SKIP_JWT_VERIFY", "NM_OIDC_SKIP_JWT_VERIFY", default=False),
            oidc_use_userinfo=env_bool("CUSTOMERS_OIDC_USE_USERINFO", "NM_OIDC_USE_USERINFO", default=False),
            oidc_button_label=env_first("CUSTOMERS_OIDC_BUTTON_LABEL", "NM_OIDC_BUTTON_LABEL", default="Sign in with SSO"),
            oidc_require_config=env_bool("CUSTOMERS_OIDC_REQUIRE_CONFIG", "NM_OIDC_REQUIRE_CONFIG", default=True),
            oidc_client_auth=env_first("CUSTOMERS_OIDC_CLIENT_AUTH", "NM_OIDC_CLIENT_AUTH", default="basic").lower(),
            oidc_allowed_audiences=env_list(
                "CUSTOMERS_OIDC_ALLOWED_AUDIENCES",
                "CUSTOMERS_OIDC_AUDIENCE",
                "NM_OIDC_ALLOWED_AUDIENCES",
                "NM_OIDC_AUDIENCE",
            ),
            oidc_allowed_redirect_uris=env_list("CUSTOMERS_OIDC_ALLOWED_REDIRECT_URIS", "NM_OIDC_ALLOWED_REDIRECT_URIS"),
            oidc_extra_params=env_first("CUSTOMERS_OIDC_EXTRA_PARAMS", default=""),
            sso_ttl_seconds=max(30, env_int("CUSTOMERS_SSO_TTL", default=300)),
            sso_store_mode=env_first("CUSTOMERS_SSO_STORE", default="auto").lower(),
            sso_redis_url=(env_first("CUSTOMERS_SSO_REDIS_URL", "REDIS_URL") or None),
            sso_redis_prefix=env_first("CUSTOMERS_SSO_REDIS_PREFIX", default="customers:sso:"),
            app_tokens=parse_app_tokens(env_first("CUSTOMERS_APP_TOKENS", default="")),
            allow_setup=env_bool("CUSTOMERS_ALLOW_SETUP", default=True),
            self_registration_enabled=env_bool("CUSTOMERS_SELF_REGISTRATION_ENABLED", default=False),
            auth_challenge_ttl_seconds=max(60, env_int("CUSTOMERS_AUTH_CHALLENGE_TTL", default=300)),
            totp_issuer=env_first("CUSTOMERS_TOTP_ISSUER", default="NeuralMimicry"),
            passkey_rp_id=env_first("CUSTOMERS_PASSKEY_RP_ID", default=""),
            passkey_rp_name=env_first("CUSTOMERS_PASSKEY_RP_NAME", default="NeuralMimicry"),
            passkey_allowed_origins=env_list("CUSTOMERS_PASSKEY_ALLOWED_ORIGINS"),
            trusted_proxies=env_list("CUSTOMERS_TRUSTED_PROXIES"),
            login_max_attempts=max(1, env_int("CUSTOMERS_LOGIN_MAX_ATTEMPTS", default=6)),
            login_account_max_attempts=max(1, env_int("CUSTOMERS_LOGIN_ACCOUNT_MAX_ATTEMPTS", default=20)),
            login_window_seconds=max(1, env_int("CUSTOMERS_LOGIN_WINDOW_SEC", default=600)),
            totp_challenge_max_attempts=max(1, env_int("CUSTOMERS_TOTP_CHALLENGE_MAX_ATTEMPTS", default=5)),
            session_ttl_seconds=max(300, env_int("CUSTOMERS_SESSION_TTL", default=31 * 24 * 3600)),
            mfa_encryption_keys=env_list("CUSTOMERS_MFA_ENCRYPTION_KEY", "CUSTOMERS_MFA_ENCRYPTION_KEYS"),
            mfa_legacy_secret_keys=env_list("CUSTOMERS_MFA_LEGACY_SECRET_KEYS"),
            reserved_service_keys=[
                item.lower()
                for item in (
                    env_list("CUSTOMERS_RESERVED_SERVICE_KEYS")
                    or list(DEFAULT_RESERVED_SERVICE_KEYS)
                )
            ],
            service_account_token_default_ttl_seconds=service_account_default_ttl,
            service_account_token_max_ttl_seconds=service_account_max_ttl,
            orchestrator_token_default_ttl_seconds=orchestrator_default_ttl,
            orchestrator_token_max_ttl_seconds=orchestrator_max_ttl,
            token_rotation_max_overlap_seconds=max(
                0,
                env_duration("CUSTOMERS_TOKEN_ROTATION_MAX_OVERLAP", default=MAX_TOKEN_ROTATION_OVERLAP_SECONDS),
            ),
            legacy_token_policy=legacy_token_policy,
            legacy_token_grace_until=legacy_token_grace_until,
            require_bearer_prefix=env_bool("CUSTOMERS_REQUIRE_BEARER_PREFIX", default=True),
            authz_assertion_keys=authz_assertion_keys,
            authz_assertion_active_key_id=authz_assertion_active_key_id,
            authz_assertion_ttl_seconds=authz_assertion_ttl,
        )
