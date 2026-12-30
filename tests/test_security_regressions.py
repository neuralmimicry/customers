"""Negative regression tests for the identity gaps in the IDPAY audit register.

Each test reproduces an attack that worked before the fix (the audit proofs of
concept test_g01, g02, g04, g06 and g09) and asserts that it is now refused.
The tests are store-agnostic: they run on the file store by default and on
PostgreSQL when ``CUSTOMERS_TEST_POSTGRES_DSN`` is set (see ``conftest.py``).
"""

from __future__ import annotations

import json
import threading

import pyotp
import pytest
from cryptography.fernet import Fernet

from customers_service.app import create_app
from customers_service.auth_security import (
    MfaSecretCipher,
    metadata_with_security_state,
    security_state_from_metadata,
)
from customers_service.login_security import TrustedProxies
from test_app import (
    _add_group_member,
    _admin_create_user,
    _build_app,
    _create_group,
    _login,
    _setup_admin,
)

PW = "Bob password 123!"
ADMIN_PW = "Correct horse battery staple 12!"
COOKIE = "nm_customers_session"


def _admin_with_manager(monkeypatch, tmp_path, *, parent_key="admin"):
    app = _build_app(monkeypatch, tmp_path)
    admin = app.test_client()
    _setup_admin(admin)
    _admin_create_user(admin, "bob", PW)
    _create_group(admin, "ops", parent_key=parent_key)
    _add_group_member(admin, "ops", "bob", membership_role="manager")
    bob = app.test_client()
    assert _login(bob, "bob", PW).status_code == 200
    return app, admin, bob


def _session(app, *, token=None, cookie=None):
    client = app.test_client()
    if cookie is not None:
        client.set_cookie(COOKIE, cookie)
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return client.get("/api/session", headers=headers).get_json()


def _enrol_totp(client):
    secret = client.post("/api/profile/mfa/totp/start", json={}).get_json()["totp"]["secret"]
    assert client.post("/api/profile/mfa/totp/verify", json={"code": pyotp.TOTP(secret).now()}).status_code == 200
    return secret


# --- IDPAY-G03: internal service identities -----------------------------------


def test_g03_group_manager_cannot_mint_trusted_internal_service_token(monkeypatch, tmp_path):
    app, _admin, bob = _admin_with_manager(monkeypatch, tmp_path)

    reserved = bob.post(
        "/api/service-accounts",
        json={"service_account_id": "evil-bot", "group_keys": ["ops"], "service_key": "billing"},
    )
    assert reserved.status_code == 403
    assert reserved.get_json()["error"] == "reserved_service_key"

    flagged = bob.post(
        "/api/service-accounts",
        json={"service_account_id": "evil-bot", "group_keys": ["ops"], "internal_service": True},
    )
    assert flagged.status_code == 403

    # An ordinary account in the manager's own scope is still allowed, but its
    # token is not an internal actor.
    plain = bob.post("/api/service-accounts", json={"service_account_id": "evil-bot", "group_keys": ["ops"]})
    assert plain.status_code == 201
    token = plain.get_json()["access_token"]
    assert _session(app, token=token)["internal_service"] is False
    other = app.test_client()
    headers = {"Authorization": f"Bearer {token}"}
    assert other.get("/api/internal/users/alice", headers=headers).status_code == 403
    assert other.post(
        "/api/internal/credentials/verify",
        json={"username": "alice", "password": "wrong"},
        headers=headers,
    ).status_code == 403


def test_g03_manager_cannot_take_over_or_mint_for_internal_accounts(monkeypatch, tmp_path):
    app, admin, bob = _admin_with_manager(monkeypatch, tmp_path)
    created = admin.post(
        "/api/service-accounts",
        json={
            "service_account_id": "ops-sync",
            "service_key": "billing",
            "group_keys": ["ops"],
            "internal_service": True,
            "issue_token": False,
        },
    )
    assert created.status_code == 201
    assert created.get_json()["service_account"]["internal_service"] is True

    assert bob.post("/api/service-accounts/ops-sync/tokens", json={}).status_code == 403
    assert bob.post("/api/service-accounts/ops-sync/disable", json={"disabled": False}).status_code == 403
    takeover = bob.post("/api/service-accounts", json={"service_account_id": "ops-sync", "group_keys": ["ops"]})
    assert takeover.status_code == 409


def test_g03_bootstrap_accounts_are_internal_unless_declared_otherwise(monkeypatch, tmp_path):
    monkeypatch.setenv(
        "CUSTOMERS_BOOTSTRAP_SERVICE_ACCOUNTS",
        json.dumps(
            [
                {"service_account_id": "billing", "service_key": "billing", "groups": ["admin"],
                 "metadata": {"scope": "internal"}},
                {"service_account_id": "billing-helper", "service_key": "billing", "groups": ["admin"],
                 "internal_service": False},
            ]
        ),
    )
    monkeypatch.setenv(
        "CUSTOMERS_BOOTSTRAP_SERVICE_ACCOUNT_TOKENS",
        json.dumps(
            [
                {"service_account_id": "billing", "token": "boot-billing-token"},
                {"service_account_id": "billing-helper", "token": "boot-helper-token"},
            ]
        ),
    )
    app = _build_app(monkeypatch, tmp_path)
    _setup_admin(app.test_client())

    trusted = app.test_client().get(
        "/api/internal/users/alice", headers={"Authorization": "Bearer boot-billing-token"}
    )
    assert trusted.status_code == 200
    assert _session(app, token="boot-billing-token")["internal_service"] is True
    assert app.test_client().get(
        "/api/internal/users/alice", headers={"Authorization": "Bearer boot-helper-token"}
    ).status_code == 403


# --- IDPAY-G05: throttles cannot be bypassed with X-Forwarded-For -------------


def test_g05_forwarded_for_rotation_is_ignored_without_trusted_proxies(monkeypatch, tmp_path):
    app, _admin, _bob = _admin_with_manager(monkeypatch, tmp_path)
    client = app.test_client()
    codes = [
        client.post(
            "/api/login",
            json={"username": "bob", "password": f"nope{i}"},
            headers={"X-Forwarded-For": f"10.0.0.{i}"},
        ).status_code
        for i in range(30)
    ]
    assert codes[:6] == [401] * 6
    assert set(codes[6:]) == {429}
    blocked = client.post("/api/login", json={"username": "bob", "password": PW}, headers={"X-Forwarded-For": "192.0.2.99"})
    assert blocked.status_code == 429


def test_g05_account_limit_holds_behind_a_trusted_proxy(monkeypatch, tmp_path):
    # The test client's peer (127.0.0.1) is the trusted proxy, so each request
    # appears to come from a different client; the per-account limit still holds.
    monkeypatch.setenv("CUSTOMERS_TRUSTED_PROXIES", "127.0.0.1/32")
    monkeypatch.setenv("CUSTOMERS_LOGIN_ACCOUNT_MAX_ATTEMPTS", "12")
    app, _admin, _bob = _admin_with_manager(monkeypatch, tmp_path)
    client = app.test_client()
    codes = [
        client.post(
            "/api/login",
            json={"username": "bob", "password": f"nope{i}"},
            headers={"X-Forwarded-For": f"10.0.0.{i}"},
        ).status_code
        for i in range(20)
    ]
    assert codes[:12] == [401] * 12
    assert set(codes[12:]) == {429}
    assert client.post(
        "/api/login", json={"username": "bob", "password": PW}, headers={"X-Forwarded-For": "192.0.2.99"}
    ).status_code == 429
    # Other accounts are unaffected.
    assert _login(app.test_client(), "alice", ADMIN_PW).status_code == 200


def test_g05_trusted_proxies_resolve_the_client_right_to_left():
    proxies = TrustedProxies(["10.42.0.0/16", "192.0.2.10/32", "not-a-cidr"])
    assert len(proxies.networks) == 2
    # Untrusted peer: the header is ignored entirely.
    assert proxies.client_ip("203.0.113.7", "1.1.1.1") == "203.0.113.7"
    # Trusted peer: skip trusted hops from the right; spoofed left entries lose.
    assert proxies.client_ip("10.42.1.5", "6.6.6.6, 198.51.100.4, 192.0.2.10") == "198.51.100.4"
    assert proxies.client_ip("10.42.1.5", "198.51.100.4:4431") == "198.51.100.4"
    # A malformed entry ends the walk at the last vouched-for hop.
    assert proxies.client_ip("10.42.1.5", "garbage, 192.0.2.10") == "192.0.2.10"
    assert proxies.client_ip("10.42.1.5", "") == "10.42.1.5"
    assert TrustedProxies([]).client_ip("127.0.0.1", "6.6.6.6") == "127.0.0.1"


def test_g05_totp_challenge_is_discarded_after_wrong_codes_even_when_replayed(monkeypatch, tmp_path):
    monkeypatch.setenv("CUSTOMERS_TOTP_CHALLENGE_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("CUSTOMERS_LOGIN_MAX_ATTEMPTS", "50")
    monkeypatch.setenv("CUSTOMERS_LOGIN_ACCOUNT_MAX_ATTEMPTS", "50")
    app, _admin, bob = _admin_with_manager(monkeypatch, tmp_path)
    secret = _enrol_totp(bob)

    attacker = app.test_client()
    assert _login(attacker, "bob", PW).status_code == 202
    pending_cookie = attacker.get_cookie(COOKIE).value
    first = attacker.post("/api/login/mfa/totp", json={"code": "abcdef"})
    second = attacker.post("/api/login/mfa/totp", json={"code": "abcdef"})
    third = attacker.post("/api/login/mfa/totp", json={"code": "abcdef"})
    assert [first.status_code, second.status_code, third.status_code] == [401, 401, 401]
    assert third.get_json()["error"] == "mfa_challenge_expired"

    # Replaying the pending-challenge cookie does not restore the allowance.
    attacker.set_cookie(COOKIE, pending_cookie)
    replay = attacker.post("/api/login/mfa/totp", json={"code": pyotp.TOTP(secret).now()})
    assert replay.status_code == 401
    assert replay.get_json()["error"] == "mfa_challenge_expired"

    # The owner can still sign in with a fresh password step.
    owner = app.test_client()
    assert _login(owner, "bob", PW).status_code == 202
    assert owner.post("/api/login/mfa/totp", json={"code": pyotp.TOTP(secret).now()}).status_code == 200


def test_g05_login_audit_records_the_resolved_client_address(monkeypatch, tmp_path):
    app = _build_app(monkeypatch, tmp_path)
    _setup_admin(app.test_client())
    seen = {}
    done = threading.Event()

    class _RecordingChain:
        def upsert_identity(self, *_args, **_kwargs):
            return {}

        def observe_login(self, *_args, **kwargs):
            seen.update(kwargs)
            done.set()
            return {}

    app.extensions["nmchain"] = _RecordingChain()
    response = app.test_client().post(
        "/api/login",
        json={"username": "alice", "password": ADMIN_PW},
        headers={"X-Forwarded-For": "6.6.6.6"},
    )
    assert response.status_code == 200
    assert done.wait(timeout=5.0)
    assert seen["remote_addr"] == "127.0.0.1"


# --- IDPAY-G06: browser sessions are revocable ---------------------------------


def test_g06_logout_revokes_a_copied_session_cookie(monkeypatch, tmp_path):
    app, _admin, bob = _admin_with_manager(monkeypatch, tmp_path)
    stolen = bob.get_cookie(COOKIE).value
    assert _session(app, cookie=stolen)["user"] == "bob"
    assert bob.post("/api/logout").status_code == 200
    assert _session(app, cookie=stolen)["authenticated"] is False


def test_g06_password_change_revokes_other_sessions_and_login_tokens(monkeypatch, tmp_path):
    app, _admin, bob = _admin_with_manager(monkeypatch, tmp_path)
    stolen = bob.get_cookie(COOKIE).value
    access = _login(app.test_client(), "bob", PW).get_json()["access_token"]
    current = app.test_client()
    assert _login(current, "bob", PW).status_code == 200
    orchestrator = current.post(
        "/api/profile/orchestrator-tokens", json={"label": "laptop", "scopes": ["refiner:use"]}
    ).get_json()["token"]

    new_pw = "Another password 456!"
    changed = current.post(
        "/api/profile/password",
        json={"current_password": PW, "new_password": new_pw, "confirm": new_pw},
    )
    assert changed.status_code == 200

    assert _session(app, cookie=stolen)["authenticated"] is False
    assert bob.get("/api/session").get_json()["authenticated"] is False
    assert _session(app, token=access)["authenticated"] is False
    # The browser that made the change stays signed in and gets a new token.
    assert current.get("/api/session").get_json()["user"] == "bob"
    assert _session(app, token=changed.get_json()["access_token"])["user"] == "bob"
    # Orchestrator tokens are user-managed credentials; a self-service change keeps them.
    assert _session(app, token=orchestrator)["user"] == "bob"


def test_g06_admin_reset_revokes_every_credential(monkeypatch, tmp_path):
    app, admin, bob = _admin_with_manager(monkeypatch, tmp_path)
    access = _login(app.test_client(), "bob", PW).get_json()["access_token"]
    orchestrator = bob.post(
        "/api/profile/orchestrator-tokens", json={"label": "laptop", "scopes": ["refiner:use"]}
    ).get_json()["token"]

    temporary = "Temporary password 789!"
    reset = admin.post("/api/users/bob/password", json={"new_password": temporary, "confirm": temporary})
    assert reset.status_code == 200

    assert bob.get("/api/session").get_json()["authenticated"] is False
    assert _session(app, token=access)["authenticated"] is False
    assert _session(app, token=orchestrator)["authenticated"] is False
    # The admin's own session is untouched.
    assert admin.get("/api/session").get_json()["user"] == "alice"


def test_g06_cookies_without_a_live_server_session_are_rejected(monkeypatch, tmp_path):
    app, _admin, bob = _admin_with_manager(monkeypatch, tmp_path)
    serializer = app.session_interface.get_signing_serializer(app)
    # A cookie signed before this release carries no session id.
    legacy = serializer.dumps({"user": "bob"})
    assert _session(app, cookie=legacy)["authenticated"] is False
    # A live session id cannot be re-pointed at another user.
    bob_state = serializer.loads(bob.get_cookie(COOKIE).value)
    forged = serializer.dumps({"user": "alice", "sid": bob_state["sid"]})
    assert _session(app, cookie=forged)["authenticated"] is False
    # Session records are not bearer tokens.
    assert _session(app, token=bob_state["sid"])["authenticated"] is False


# --- IDPAY-G07: restarts do not undo revocations -------------------------------


def _bootstrap_billing_sync(monkeypatch, display_name="Billing Sync"):
    monkeypatch.setenv(
        "CUSTOMERS_BOOTSTRAP_SERVICE_ACCOUNTS",
        json.dumps([{"service_account_id": "billing-sync", "display_name": display_name,
                     "service_key": "billing", "groups": ["admin"]}]),
    )
    monkeypatch.setenv(
        "CUSTOMERS_BOOTSTRAP_SERVICE_ACCOUNT_TOKENS",
        json.dumps([{"service_account_id": "billing-sync", "token": "boot-token-value"}]),
    )


def test_g07_restart_keeps_revoked_bootstrap_token_and_disabled_account(monkeypatch, tmp_path):
    _bootstrap_billing_sync(monkeypatch)
    app = _build_app(monkeypatch, tmp_path)
    admin = app.test_client()
    _setup_admin(admin)
    assert _session(app, token="boot-token-value")["authenticated"] is True
    for token in admin.get("/api/service-accounts/billing-sync").get_json()["access_tokens"]:
        assert admin.delete(f"/api/service-accounts/billing-sync/tokens/{token['id']}").status_code == 200
    assert admin.post("/api/service-accounts/billing-sync/disable", json={}).status_code == 200

    restarted = create_app()  # pod restart: bootstrap runs again
    admin2 = restarted.test_client()
    assert _login(admin2, "alice", ADMIN_PW).status_code == 200
    detail = admin2.get("/api/service-accounts/billing-sync").get_json()
    assert detail["disabled"] is True
    assert detail["access_tokens"] and all(item["disabled"] for item in detail["access_tokens"])

    # Re-enabling the account (an explicit admin action) does not revive the
    # revoked bootstrap token, before or after another restart.
    assert admin2.post("/api/service-accounts/billing-sync/disable", json={"disabled": False}).status_code == 200
    assert _session(restarted, token="boot-token-value")["authenticated"] is False
    third = create_app()
    assert _session(third, token="boot-token-value")["authenticated"] is False
    assert third.test_client().get("/api/health").status_code == 200


def test_g07_bootstrap_updates_still_apply_on_restart(monkeypatch, tmp_path):
    # The file store used to raise on the second boot and skip every account.
    _bootstrap_billing_sync(monkeypatch)
    app = _build_app(monkeypatch, tmp_path)
    admin = app.test_client()
    _setup_admin(admin)
    _bootstrap_billing_sync(monkeypatch, display_name="Billing Sync v2")
    restarted = create_app()
    admin2 = restarted.test_client()
    assert _login(admin2, "alice", ADMIN_PW).status_code == 200
    detail = admin2.get("/api/service-accounts/billing-sync").get_json()
    assert detail["display_name"] == "Billing Sync v2"
    assert detail["disabled"] is False
    assert detail["internal_service"] is True
    assert _session(restarted, token="boot-token-value")["authenticated"] is True


# --- IDPAY-G08: TOTP never fails open --------------------------------------------


def _bob_with_totp(monkeypatch, tmp_path):
    app = _build_app(monkeypatch, tmp_path)
    admin = app.test_client()
    _setup_admin(admin)
    _admin_create_user(admin, "bob", PW)
    bob = app.test_client()
    assert _login(bob, "bob", PW).status_code == 200
    secret = _enrol_totp(bob)
    assert _login(app.test_client(), "bob", PW).status_code == 202
    return app, secret


def _complete_login(app, secret):
    """Sign bob in; the password step must demand the second factor first."""
    client = app.test_client()
    first = _login(client, "bob", PW)
    assert first.status_code == 202, first.get_json()  # never password-only
    return client.post("/api/login/mfa/totp", json={"code": pyotp.TOTP(secret).now()})


def test_g08_rotating_the_secret_key_does_not_disable_totp(monkeypatch, tmp_path):
    _app, _secret = _bob_with_totp(monkeypatch, tmp_path)
    monkeypatch.setenv("CUSTOMERS_SECRET_KEY", "rotated-secret-key")
    rotated = create_app()
    response = _login(rotated.test_client(), "bob", PW)
    assert response.status_code == 503
    assert response.get_json()["error"] == "mfa_unavailable"
    assert "access_token" not in response.get_json()


def test_g08_legacy_secret_keys_keep_existing_enrolments(monkeypatch, tmp_path):
    _app, secret = _bob_with_totp(monkeypatch, tmp_path)
    monkeypatch.setenv("CUSTOMERS_SECRET_KEY", "rotated-secret-key")
    monkeypatch.setenv("CUSTOMERS_MFA_LEGACY_SECRET_KEYS", "test-secret-key")
    rotated = create_app()
    assert _complete_login(rotated, secret).status_code == 200


def test_g08_dedicated_key_rekeys_lazily_and_survives_secret_rotation(monkeypatch, tmp_path):
    _app, secret = _bob_with_totp(monkeypatch, tmp_path)
    monkeypatch.setenv("CUSTOMERS_MFA_ENCRYPTION_KEY", Fernet.generate_key().decode())
    upgraded = create_app()
    # Decrypts under the legacy key, then re-encrypts under the dedicated key.
    assert _complete_login(upgraded, secret).status_code == 200
    monkeypatch.setenv("CUSTOMERS_SECRET_KEY", "rotated-secret-key")
    rotated = create_app()
    assert _complete_login(rotated, secret).status_code == 200


def test_g08_unreadable_secret_survives_unrelated_security_writes():
    writer = MfaSecretCipher(secret_key="old-key")
    stored = metadata_with_security_state(
        {}, {"totp": {"enabled": True, "secret": "JBSWY3DPEHPK3PXP"}}, cipher=writer
    )
    reader = MfaSecretCipher(secret_key="new-key")
    state = security_state_from_metadata(stored, cipher=reader)
    assert state["totp"]["enabled"] is True
    assert state["totp"]["secret_unreadable"] is True
    state["passkeys"]["user_id"] = "changed"
    rewritten = metadata_with_security_state(stored, state, cipher=reader)
    assert rewritten["security"]["totp"]["enabled"] is True
    assert rewritten["security"]["totp"]["secret"] == stored["security"]["totp"]["secret"]
    restored = security_state_from_metadata(rewritten, cipher=MfaSecretCipher(secret_key="old-key"))
    assert restored["totp"]["secret"] == "JBSWY3DPEHPK3PXP"


def test_g08_invalid_mfa_key_refuses_to_start(monkeypatch, tmp_path):
    monkeypatch.setenv("CUSTOMERS_MFA_ENCRYPTION_KEY", "not-a-fernet-key")
    with pytest.raises(RuntimeError):
        _build_app(monkeypatch, tmp_path)
