"""G3 (estate MCP plan M0): token lifetimes, scoped orchestrator tokens, Bearer prefix.

Covers service-account token default and maximum lifetimes and rotation,
scoped and expiring orchestrator tokens, the legacy-token grace mechanism for
tokens issued before these rules, and the ``Bearer `` prefix requirement.
"""

from __future__ import annotations

import datetime as dt
import json
import logging

import pytest

from customers_service.config import parse_duration_seconds
from customers_service.token_policy import TokenPolicyError, parse_scopes
from test_app import (
    _add_group_member,
    _admin_create_user,
    _build_app,
    _create_group,
    _grant_group_service,
    _login,
    _setup_admin,
)

PW = "Bob password 123!"
DAY = 86400


def _parse(ts):
    return dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _seconds_from_now(ts):
    return (_parse(ts) - dt.datetime.now(dt.timezone.utc)).total_seconds()


def _session(app, token, *, scheme="Bearer"):
    header = f"{scheme} {token}" if scheme else token
    return app.test_client().get("/api/session", headers={"Authorization": header}).get_json()


def _create_service_account(admin, account_id="tracey-sync", **extra):
    body = {
        "service_account_id": account_id,
        "service_key": "tracey",
        "group_keys": ["partners"],
        "issue_token": True,
        **extra,
    }
    return admin.post("/api/service-accounts", json=body)


def _admin_with_partners(monkeypatch, tmp_path):
    app = _build_app(monkeypatch, tmp_path)
    admin = app.test_client()
    _setup_admin(admin)
    _create_group(admin, "partners", parent_key="admin")
    _grant_group_service(admin, "partners", "tracey", "observe")
    return app, admin


def _user_with_aarnn(monkeypatch, tmp_path, level="use"):
    """Alice (admin) plus Bob, a plain user holding aarnn at ``level``."""
    app = _build_app(monkeypatch, tmp_path)
    admin = app.test_client()
    _setup_admin(admin)
    _admin_create_user(admin, "bob", PW)
    _create_group(admin, "aarnn-users", parent_key="admin")
    _grant_group_service(admin, "aarnn-users", "aarnn", level)
    _add_group_member(admin, "aarnn-users", "bob")
    bob = app.test_client()
    assert _login(bob, "bob", PW).status_code == 200
    return app, admin, bob


# --- Bearer prefix ------------------------------------------------------------


def test_bare_authorization_header_is_not_a_token(monkeypatch, tmp_path):
    app, admin = _admin_with_partners(monkeypatch, tmp_path)
    token = _create_service_account(admin).get_json()["access_token"]

    assert _session(app, token)["authenticated"] is True
    assert _session(app, token, scheme="bearer")["authenticated"] is True
    assert _session(app, token, scheme=None) == {"authenticated": False, "user": None}
    assert _session(app, token, scheme="Token") == {"authenticated": False, "user": None}
    assert _session(app, token, scheme="Basic") == {"authenticated": False, "user": None}


def test_bare_app_token_no_longer_opens_internal_routes(monkeypatch, tmp_path):
    app = _build_app(monkeypatch, tmp_path)
    _setup_admin(app.test_client())
    client = app.test_client()
    assert client.get("/api/internal/users/alice", headers={"Authorization": "Bearer test-refiner-token"}).status_code == 200
    assert client.get("/api/internal/users/alice", headers={"Authorization": "test-refiner-token"}).status_code == 403


def test_bearer_prefix_rollback_switch_accepts_bare_tokens(monkeypatch, tmp_path, caplog):
    monkeypatch.setenv("CUSTOMERS_REQUIRE_BEARER_PREFIX", "0")
    app, admin = _admin_with_partners(monkeypatch, tmp_path)
    token = _create_service_account(admin).get_json()["access_token"]
    with caplog.at_level(logging.WARNING):
        assert _session(app, token, scheme=None)["authenticated"] is True
    assert "without the Bearer scheme" in caplog.text
    assert token not in caplog.text


# --- Service-account lifetimes ------------------------------------------------


def test_service_account_tokens_get_the_default_lifetime(monkeypatch, tmp_path):
    app, admin = _admin_with_partners(monkeypatch, tmp_path)
    created = _create_service_account(admin)
    assert created.status_code == 201
    remaining = _seconds_from_now(created.get_json()["access_expires_at"])
    assert 90 * DAY - 120 < remaining <= 90 * DAY

    issued = admin.post("/api/service-accounts/tracey-sync/tokens", json={"label": "second"})
    assert issued.status_code == 201
    assert 90 * DAY - 120 < _seconds_from_now(issued.get_json()["access_expires_at"]) <= 90 * DAY

    session = _session(app, created.get_json()["access_token"])
    assert session["credential"]["kind"] == "access"
    assert session["credential"]["policy_warnings"] == []
    assert session["credential"]["expires_at"] == created.get_json()["access_expires_at"]


@pytest.mark.parametrize("ttl", [366 * DAY, 0, -5, "soon", True])
def test_service_account_token_lifetime_is_bounded(monkeypatch, tmp_path, ttl):
    _app, admin = _admin_with_partners(monkeypatch, tmp_path)
    assert _create_service_account(admin, issue_token=False).status_code == 201
    response = admin.post("/api/service-accounts/tracey-sync/tokens", json={"ttl_seconds": ttl})
    assert response.status_code == 400
    if ttl == 366 * DAY:
        assert response.get_json()["error"] == "token_ttl_exceeds_maximum"
        assert response.get_json()["max_ttl_seconds"] == 365 * DAY
    else:
        assert response.get_json()["error"] == "invalid_ttl_seconds"


def test_service_account_create_validates_lifetime_before_creating(monkeypatch, tmp_path):
    _app, admin = _admin_with_partners(monkeypatch, tmp_path)
    response = _create_service_account(admin, token_ttl_seconds=400 * DAY)
    assert response.status_code == 400
    assert response.get_json()["error"] == "token_ttl_exceeds_maximum"
    # Nothing was created, so the same id is still free.
    assert admin.get("/api/service-accounts/tracey-sync").status_code == 404
    assert _create_service_account(admin, token_ttl_seconds=3600).status_code == 201


def test_service_account_lifetimes_are_configurable(monkeypatch, tmp_path):
    monkeypatch.setenv("CUSTOMERS_SERVICE_ACCOUNT_TOKEN_DEFAULT_TTL", "2h")
    monkeypatch.setenv("CUSTOMERS_SERVICE_ACCOUNT_TOKEN_MAX_TTL", "1d")
    app, admin = _admin_with_partners(monkeypatch, tmp_path)
    created = _create_service_account(admin)
    assert 7200 - 60 < _seconds_from_now(created.get_json()["access_expires_at"]) <= 7200
    too_long = admin.post("/api/service-accounts/tracey-sync/tokens", json={"ttl_seconds": DAY + 1})
    assert too_long.get_json()["max_ttl_seconds"] == DAY
    policy = app.test_client().get("/api/auth/config").get_json()["token_policy"]
    assert policy["service_account_token_default_ttl_seconds"] == 7200
    assert policy["service_account_token_max_ttl_seconds"] == DAY
    assert policy["bearer_prefix_required"] is True


def test_malformed_policy_settings_stop_startup(monkeypatch, tmp_path):
    monkeypatch.setenv("CUSTOMERS_LEGACY_TOKEN_POLICY", "maybe")
    with pytest.raises(RuntimeError, match="CUSTOMERS_LEGACY_TOKEN_POLICY"):
        _build_app(monkeypatch, tmp_path)
    monkeypatch.setenv("CUSTOMERS_LEGACY_TOKEN_POLICY", "warn")
    monkeypatch.setenv("CUSTOMERS_LEGACY_TOKEN_GRACE_UNTIL", "next tuesday")
    with pytest.raises(RuntimeError, match="GRACE_UNTIL"):
        _build_app(monkeypatch, tmp_path)
    monkeypatch.delenv("CUSTOMERS_LEGACY_TOKEN_GRACE_UNTIL")
    monkeypatch.setenv("CUSTOMERS_SERVICE_ACCOUNT_TOKEN_MAX_TTL", "a year")
    with pytest.raises(RuntimeError, match="CUSTOMERS_SERVICE_ACCOUNT_TOKEN_MAX_TTL"):
        _build_app(monkeypatch, tmp_path)


def test_duration_parser():
    assert parse_duration_seconds("90d") == 90 * DAY
    assert parse_duration_seconds("24h") == DAY
    assert parse_duration_seconds("30m") == 1800
    assert parse_duration_seconds("45") == 45
    with pytest.raises(ValueError):
        parse_duration_seconds("1w")


# --- Service-account rotation -------------------------------------------------


def test_rotate_service_account_token_revokes_the_old_one(monkeypatch, tmp_path):
    app, admin = _admin_with_partners(monkeypatch, tmp_path)
    created = _create_service_account(admin).get_json()
    old_token, old_id = created["access_token"], created["access_token_record"]["id"]

    rotated = admin.post(f"/api/service-accounts/tracey-sync/tokens/{old_id}/rotate", json={"ttl_seconds": 30 * DAY})
    assert rotated.status_code == 201
    body = rotated.get_json()
    assert body["previous_token_status"] == "revoked"
    assert body["access_token_record"]["meta"]["rotated_from"] == old_id
    assert 30 * DAY - 120 < _seconds_from_now(body["access_expires_at"]) <= 30 * DAY
    assert _session(app, old_token)["authenticated"] is False
    assert _session(app, body["access_token"])["user"] == "tracey-sync"

    again = admin.post(f"/api/service-accounts/tracey-sync/tokens/{old_id}/rotate", json={})
    assert again.status_code == 409
    assert again.get_json()["error"] == "token_revoked"
    assert admin.post("/api/service-accounts/tracey-sync/tokens/nope/rotate", json={}).status_code == 404


def test_rotate_with_overlap_keeps_the_old_token_briefly(monkeypatch, tmp_path):
    app, admin = _admin_with_partners(monkeypatch, tmp_path)
    created = _create_service_account(admin).get_json()
    old_token, old_id = created["access_token"], created["access_token_record"]["id"]

    rotated = admin.post(
        f"/api/service-accounts/tracey-sync/tokens/{old_id}/rotate",
        json={"overlap_seconds": 3600},
    ).get_json()
    assert rotated["previous_token_status"] == "expiring"
    assert 3600 - 60 < _seconds_from_now(rotated["previous_token_expires_at"]) <= 3600
    assert _session(app, old_token)["authenticated"] is True
    assert _session(app, rotated["access_token"])["authenticated"] is True

    too_long = admin.post(
        f"/api/service-accounts/tracey-sync/tokens/{rotated['access_token_record']['id']}/rotate",
        json={"overlap_seconds": 8 * DAY},
    )
    assert too_long.status_code == 400
    assert too_long.get_json()["error"] == "invalid_overlap_seconds"


def test_rotate_needs_a_manager_of_the_account(monkeypatch, tmp_path):
    app, admin = _admin_with_partners(monkeypatch, tmp_path)
    created = _create_service_account(admin).get_json()
    _admin_create_user(admin, "bob", PW)
    bob = app.test_client()
    assert _login(bob, "bob", PW).status_code == 200
    response = bob.post(
        f"/api/service-accounts/tracey-sync/tokens/{created['access_token_record']['id']}/rotate",
        json={},
    )
    assert response.status_code == 403
    # A service-account token cannot rotate tokens either.
    response = app.test_client().post(
        f"/api/service-accounts/tracey-sync/tokens/{created['access_token_record']['id']}/rotate",
        headers={"Authorization": f"Bearer {created['access_token']}"},
        json={},
    )
    assert response.status_code == 401


# --- Legacy tokens: grace mechanism -------------------------------------------


def _bootstrap_env(monkeypatch, *, token_item=None, user_token_item=None):
    monkeypatch.setenv(
        "CUSTOMERS_BOOTSTRAP_SERVICE_ACCOUNTS",
        json.dumps([{"service_account_id": "conductor", "service_key": "conductor", "groups": ["admin"]}]),
    )
    monkeypatch.setenv(
        "CUSTOMERS_BOOTSTRAP_SERVICE_ACCOUNT_TOKENS",
        json.dumps([{"service_account_id": "conductor", "token": "legacy-conductor-token-value", **(token_item or {})}]),
    )
    if user_token_item is not None:
        monkeypatch.setenv(
            "CUSTOMERS_BOOTSTRAP_ACCESS_TOKENS",
            json.dumps([{"user": "ops-admin", "token": "legacy-admin-token-value", "role": "admin", **user_token_item}]),
        )


def test_legacy_non_expiring_bootstrap_token_is_accepted_and_flagged_in_warn_mode(monkeypatch, tmp_path, caplog):
    _bootstrap_env(monkeypatch)
    app = _build_app(monkeypatch, tmp_path)
    with caplog.at_level(logging.WARNING):
        session = _session(app, "legacy-conductor-token-value")
        _session(app, "legacy-conductor-token-value")
    assert session["authenticated"] is True
    assert session["user"] == "conductor"
    assert session["credential"]["policy_warnings"] == ["no_expiry"]
    # Logged once per interval, with the account and reason but never the value.
    lines = [r.getMessage() for r in caplog.records if "legacy bearer token" in r.getMessage()]
    assert len(lines) == 1
    assert "principal=conductor" in lines[0] and "no_expiry" in lines[0]
    assert "legacy-conductor-token-value" not in caplog.text


def test_legacy_tokens_are_refused_under_deny(monkeypatch, tmp_path):
    _bootstrap_env(monkeypatch, user_token_item={})
    monkeypatch.setenv("CUSTOMERS_LEGACY_TOKEN_POLICY", "deny")
    app = _build_app(monkeypatch, tmp_path)
    assert _session(app, "legacy-conductor-token-value") == {"authenticated": False, "user": None}
    assert _session(app, "legacy-admin-token-value") == {"authenticated": False, "user": None}


@pytest.mark.parametrize(("deadline", "accepted"), [("2000-01-01", False), ("2999-01-01T00:00:00Z", True)])
def test_grace_deadline_ends_legacy_tokens(monkeypatch, tmp_path, deadline, accepted):
    _bootstrap_env(monkeypatch)
    monkeypatch.setenv("CUSTOMERS_LEGACY_TOKEN_GRACE_UNTIL", deadline)
    app = _build_app(monkeypatch, tmp_path)
    assert _session(app, "legacy-conductor-token-value")["authenticated"] is accepted


def test_bootstrap_token_with_absolute_expiry_is_compliant(monkeypatch, tmp_path):
    expiry = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _bootstrap_env(monkeypatch, token_item={"expires_at": expiry})
    monkeypatch.setenv("CUSTOMERS_LEGACY_TOKEN_POLICY", "deny")
    app = _build_app(monkeypatch, tmp_path)
    session = _session(app, "legacy-conductor-token-value")
    assert session["authenticated"] is True
    assert session["credential"]["expires_at"] == expiry
    assert session["credential"]["policy_warnings"] == []


def test_bootstrap_ttl_does_not_slide_forward_on_restart(monkeypatch, tmp_path):
    _bootstrap_env(monkeypatch, token_item={"ttl_seconds": 30 * DAY})
    first = _session(_build_app(monkeypatch, tmp_path), "legacy-conductor-token-value")["credential"]["expires_at"]
    _bootstrap_env(monkeypatch, token_item={"ttl_seconds": 60 * DAY})
    second = _session(_build_app(monkeypatch, tmp_path), "legacy-conductor-token-value")["credential"]["expires_at"]
    assert first == second
    # An absolute expiry is the operator's decision and always applies.
    later = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=45)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _bootstrap_env(monkeypatch, token_item={"expires_at": later})
    third = _session(_build_app(monkeypatch, tmp_path), "legacy-conductor-token-value")["credential"]["expires_at"]
    assert third == later


def test_service_account_token_above_the_maximum_is_legacy(monkeypatch, tmp_path):
    far = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=800)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _bootstrap_env(monkeypatch, token_item={"expires_at": far})
    app = _build_app(monkeypatch, tmp_path)
    assert _session(app, "legacy-conductor-token-value")["credential"]["policy_warnings"] == ["exceeds_max_ttl"]


def test_admin_token_audit_lists_legacy_tokens_without_values(monkeypatch, tmp_path):
    _bootstrap_env(monkeypatch, user_token_item={"label": "continuum-static"})
    app = _build_app(monkeypatch, tmp_path)
    # The operator's bootstrap admin token (itself legacy) drives the admin API.
    admin_headers = {"Authorization": "Bearer legacy-admin-token-value"}
    admin = app.test_client()

    response = admin.get("/api/admin/token-audit", headers=admin_headers)
    assert response.status_code == 200
    body = response.get_json()
    by_owner = {(item["service_account_id"] or item["principal"]): item for item in body["tokens"]}
    assert by_owner["conductor"]["principal_type"] == "service_account"
    assert by_owner["conductor"]["policy_warnings"] == ["no_expiry"]
    assert by_owner["ops-admin"]["principal_type"] == "user"
    assert by_owner["ops-admin"]["label"] == "continuum-static"
    assert all(item["bootstrap"] for item in body["tokens"])
    assert body["summary"] == {"active_tokens": 2, "non_compliant": 2, "by_reason": {"no_expiry": 2}}
    assert body["legacy_tokens_denied_now"] is False
    text = response.get_data(as_text=True)
    assert "legacy-conductor-token-value" not in text
    assert "legacy-admin-token-value" not in text
    assert "token_hint" not in text

    # A compliant token only shows with ?all=1.
    issued = admin.post(
        "/api/service-accounts/conductor/tokens",
        headers=admin_headers,
        json={"label": "rotated"},
    )
    assert issued.status_code == 201
    assert len(admin.get("/api/admin/token-audit", headers=admin_headers).get_json()["tokens"]) == 2
    assert len(admin.get("/api/admin/token-audit?all=1", headers=admin_headers).get_json()["tokens"]) == 3

    temporary = PW + "-Temporary"
    created = admin.post("/api/users", headers=admin_headers, json={
        "username": "bob", "password": temporary, "confirm": temporary, "role": "user", "email": "bob@example.com",
    })
    assert created.status_code == 201
    bob = app.test_client()
    assert _login(bob, "bob", temporary).status_code == 200
    changed = bob.post("/api/profile/password", json={"current_password": temporary, "new_password": PW, "confirm": PW})
    assert changed.status_code == 200
    assert bob.get("/api/admin/token-audit").status_code == 403
    assert app.test_client().get("/api/admin/token-audit").status_code == 401


# --- Scoped orchestrator tokens -----------------------------------------------


def test_scoped_orchestrator_token_carries_only_its_scopes(monkeypatch, tmp_path):
    app, _admin, bob = _user_with_aarnn(monkeypatch, tmp_path, level="use")
    created = bob.post(
        "/api/profile/orchestrator-tokens",
        json={"label": "laptop", "scopes": "aarnn:observe"},
    )
    assert created.status_code == 201
    record = created.get_json()["token_record"]
    assert record["scope"] == "aarnn:observe"
    assert record["policy_warnings"] == []
    assert 0 < _seconds_from_now(record["expires_at"]) <= DAY

    session = _session(app, created.get_json()["token"])
    assert session["user"] == "bob"
    assert session["token_scoped"] is True
    assert session["credential"]["scope"] == "aarnn:observe"
    assert session["service_access"]["aarnn"]["access_level"] == "observe"
    assert session["service_access"]["aarnn"]["can_use"] is False
    # Services outside the scope are gone, including the default user grants.
    assert session["service_access"]["refiner"]["access_level"] == "none"
    assert session["service_access"]["billing"]["access_level"] == "none"
    assert "billing" not in session["visible_services"]

    token = created.get_json()["token"]
    client = app.test_client()
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/api/authz/nginx?service=aarnn&level=observe", headers=headers).status_code == 204
    assert client.get("/api/authz/nginx?service=aarnn&level=use", headers=headers).status_code == 403
    assert client.get("/api/authz/nginx?service=billing&level=use", headers=headers).status_code == 403
    # It cannot act on Customers' own account API.
    assert client.get("/api/profile", headers=headers).status_code == 401


def test_admin_scoped_token_loses_admin(monkeypatch, tmp_path):
    app = _build_app(monkeypatch, tmp_path)
    admin = app.test_client()
    _setup_admin(admin)
    created = admin.post("/api/profile/orchestrator-tokens", json={"scopes": ["aarnn:use"]}).get_json()
    session = _session(app, created["token"])
    assert session["role"] == "user"
    assert session["is_admin"] is False
    assert session["groups"] == ["user"]
    assert session["service_access"]["aarnn"]["access_level"] == "use"
    assert session["service_access"]["billing"]["access_level"] == "none"
    headers = {"Authorization": f"Bearer {created['token']}"}
    authz = app.test_client().get("/api/authz/nginx?service=aarnn&level=use", headers=headers)
    assert authz.status_code == 204
    assert authz.headers["X-Auth-Request-Role"] == "user"
    assert authz.headers["X-Auth-Request-Groups"] == "user"
    assert app.test_client().get("/api/users", headers=headers).status_code == 401
    assert app.test_client().get("/api/admin/token-audit", headers=headers).status_code == 401


def test_scope_must_be_held_by_the_issuer(monkeypatch, tmp_path):
    _app, _admin, bob = _user_with_aarnn(monkeypatch, tmp_path, level="observe")
    response = bob.post("/api/profile/orchestrator-tokens", json={"scopes": ["aarnn:use"]})
    assert response.status_code == 400
    assert response.get_json()["error"] == "scope_exceeds_grant"
    assert response.get_json()["held_access_level"] == "observe"
    response = bob.post("/api/profile/orchestrator-tokens", json={"scopes": ["gail:observe"]})
    assert response.get_json()["error"] == "scope_exceeds_grant"
    response = bob.post("/api/profile/orchestrator-tokens", json={"scopes": []})
    assert response.get_json()["error"] == "scopes_required"
    response = bob.post("/api/profile/orchestrator-tokens", json={"scopes": ["aarnn:request"]})
    assert response.get_json()["error"] == "invalid_scope"


def test_revoking_a_grant_narrows_existing_scoped_tokens(monkeypatch, tmp_path):
    app, admin, bob = _user_with_aarnn(monkeypatch, tmp_path, level="use")
    token = bob.post("/api/profile/orchestrator-tokens", json={"scopes": ["aarnn:use"]}).get_json()["token"]
    assert _session(app, token)["service_access"]["aarnn"]["access_level"] == "use"
    _grant_group_service(admin, "aarnn-users", "aarnn", "observe")
    assert _session(app, token)["service_access"]["aarnn"]["access_level"] == "observe"


def test_default_scope_is_the_users_aarnn_grant(monkeypatch, tmp_path):
    app, _admin, bob = _user_with_aarnn(monkeypatch, tmp_path, level="use")
    created = bob.post("/api/profile/orchestrator-tokens", json={"label": "AARNN Rust UI", "expires_in_days": 0})
    assert created.status_code == 201
    assert created.get_json()["token_record"]["scope"] == "aarnn:use"
    assert created.get_json()["warnings"] == ["expiry_required_default_applied"]

    plain = app.test_client()
    _admin_create_user(_admin, "carol", PW)
    assert _login(plain, "carol", PW).status_code == 200
    refused = plain.post("/api/profile/orchestrator-tokens", json={"label": "AARNN Rust UI"})
    assert refused.status_code == 400
    assert refused.get_json()["error"] == "scopes_required"


def test_orchestrator_expiry_is_bounded(monkeypatch, tmp_path):
    _app, _admin, bob = _user_with_aarnn(monkeypatch, tmp_path)
    too_long = bob.post("/api/profile/orchestrator-tokens", json={"scopes": ["aarnn:use"], "expires_in_seconds": DAY + 1})
    assert too_long.status_code == 400
    assert too_long.get_json() == {
        "error": "token_ttl_exceeds_maximum",
        "details": f"Token lifetime may not exceed {DAY} seconds.",
        "max_ttl_seconds": DAY,
    }
    short = bob.post("/api/profile/orchestrator-tokens", json={"scopes": ["aarnn:use"], "expires_in_seconds": 3600})
    assert 3500 < _seconds_from_now(short.get_json()["token_record"]["expires_at"]) <= 3600
    clamped = bob.post("/api/profile/orchestrator-tokens", json={"scopes": ["aarnn:use"], "expires_in_days": 730})
    assert clamped.get_json()["warnings"] == ["expiry_clamped_to_maximum"]
    assert _seconds_from_now(clamped.get_json()["token_record"]["expires_at"]) <= DAY


def test_editing_never_extends_an_orchestrator_token(monkeypatch, tmp_path):
    _app, _admin, bob = _user_with_aarnn(monkeypatch, tmp_path)
    created = bob.post(
        "/api/profile/orchestrator-tokens",
        json={"scopes": ["aarnn:use"], "expires_in_seconds": 3600},
    ).get_json()["token_record"]
    longer = bob.patch(
        f"/api/profile/orchestrator-tokens/{created['id']}",
        json={"label": "renamed", "expires_in_days": 1},
    ).get_json()
    assert longer["token_record"]["expires_at"] == created["expires_at"]
    assert longer["token_record"]["label"] == "renamed"
    assert longer["warnings"] == ["expiry_not_extended"]
    shorter = bob.patch(
        f"/api/profile/orchestrator-tokens/{created['id']}",
        json={"label": "renamed", "expires_in_seconds": 600},
    ).get_json()
    assert _seconds_from_now(shorter["token_record"]["expires_at"]) <= 600


def test_rotation_keeps_scopes_and_scopes_legacy_tokens(monkeypatch, tmp_path):
    app, _admin, bob = _user_with_aarnn(monkeypatch, tmp_path, level="control")
    created = bob.post("/api/profile/orchestrator-tokens", json={"scopes": ["aarnn:observe"]}).get_json()
    rotated = bob.post(f"/api/profile/orchestrator-tokens/{created['token_record']['id']}/rotate", json={}).get_json()
    assert rotated["token_record"]["scope"] == "aarnn:observe"
    assert _session(app, created["token"])["authenticated"] is False

    # A token issued before G3: no expiry, no scopes, full user access.
    store = app.extensions["nm_store"]
    legacy = store.access_tokens.issue_orchestrator("bob", label="old laptop", ttl_seconds=None)
    session = _session(app, legacy["token"])
    assert session["authenticated"] is True
    assert sorted(session["credential"]["policy_warnings"]) == ["no_expiry", "unscoped"]
    assert session["service_access"]["refiner"]["access_level"] == "use"
    listed = {item["id"]: item for item in bob.get("/api/profile/orchestrator-tokens").get_json()["tokens"]}
    assert sorted(listed[legacy["id"]]["policy_warnings"]) == ["no_expiry", "unscoped"]

    fixed = bob.post(f"/api/profile/orchestrator-tokens/{legacy['id']}/rotate", json={}).get_json()
    assert fixed["token_record"]["scope"] == "aarnn:control"
    assert fixed["token_record"]["policy_warnings"] == []


def test_legacy_orchestrator_token_refused_under_deny(monkeypatch, tmp_path):
    monkeypatch.setenv("CUSTOMERS_LEGACY_TOKEN_POLICY", "deny")
    app, _admin, _bob = _user_with_aarnn(monkeypatch, tmp_path)
    legacy = app.extensions["nm_store"].access_tokens.issue_orchestrator("bob", label="old", ttl_seconds=None)
    assert _session(app, legacy["token"]) == {"authenticated": False, "user": None}


def test_login_access_tokens_are_unchanged(monkeypatch, tmp_path):
    """A normal sign-in token keeps the user's full access and its short expiry."""
    monkeypatch.setenv("CUSTOMERS_LEGACY_TOKEN_POLICY", "deny")
    app, _admin, _bob = _user_with_aarnn(monkeypatch, tmp_path)
    token = _login(app.test_client(), "bob", PW).get_json()["access_token"]
    session = _session(app, token)
    assert session["authenticated"] is True
    assert session["credential"]["policy_warnings"] == []
    assert session["service_access"]["refiner"]["access_level"] == "use"
    assert "token_scoped" not in session


def test_parse_scopes_shapes():
    assert parse_scopes("aarnn:use gail:observe") == {"aarnn": "use", "gail": "observe"}
    assert parse_scopes("aarnn:use,aarnn:control") == {"aarnn": "control"}
    assert parse_scopes({"aarnn": "observe"}) == {"aarnn": "observe"}
    for bad in ("aarnn", "aarnn:none", "AARNN USE", 7, [1]):
        with pytest.raises(TokenPolicyError):
            parse_scopes(bad)
