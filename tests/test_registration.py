"""Registration never replaces an existing account, and setup makes one administrator."""

from __future__ import annotations

import threading

import pytest

import customers_service.store as store_module
from customers_service.app import create_app

PASSWORDS = ("First-Passw0rd-for-tests", "Second-Passw0rd-for-tests")


@pytest.fixture
def app(monkeypatch, tmp_path):
    settings = {
        "CUSTOMERS_SECRET_KEY": "test-secret-key",
        "CUSTOMERS_STATE_DIR": str(tmp_path / "customers-state"),
        "CUSTOMERS_ALLOW_SETUP": "1",
        "CUSTOMERS_SELF_REGISTRATION_ENABLED": "1",
        "CUSTOMERS_SECURE_COOKIES": "0",
        "CUSTOMERS_ENFORCE_HTTPS": "0",
    }
    for name, value in settings.items():
        monkeypatch.setenv(name, value)
    return create_app()


@pytest.fixture
def users(app):
    return app.extensions["nm_store"].users


def _post(app, path, username, password):
    body = {"username": username, "password": password, "confirm": password, "email": f"{username}@example.test"}
    response = app.test_client().post(path, json=body)
    return response.status_code, response.get_json().get("error")


def _post_together(app, monkeypatch, path, accounts):
    """Send the requests at the same time; each waits for the other before it writes."""
    meet = threading.Barrier(len(accounts))
    original = store_module.generate_password_hash

    def hash_and_wait(password):
        hashed = original(password)
        try:
            meet.wait(timeout=5)
        except threading.BrokenBarrierError:
            pass
        return hashed

    results = {}
    threads = [
        threading.Thread(target=lambda account=account: results.update({account: _post(app, path, *account)}))
        for account in accounts
    ]
    with monkeypatch.context() as patch:
        patch.setattr(store_module, "generate_password_hash", hash_and_wait)
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
    return results


def _setup(app):
    assert _post(app, "/api/setup", "alice", PASSWORDS[0]) == (201, None)


def test_second_registration_for_a_name_is_refused(app, users):
    _setup(app)
    assert _post(app, "/api/register", "bob", PASSWORDS[0]) == (201, None)
    before = users.get_user("bob")
    assert _post(app, "/api/register", "bob", PASSWORDS[1]) == (409, "user_exists")
    assert users.get_user("bob") == before
    assert users.verify("bob", PASSWORDS[0]) is True
    assert users.verify("bob", PASSWORDS[1]) is False


def test_two_registrations_at_the_same_moment(app, users, monkeypatch):
    _setup(app)
    for name in ("bob", "carol", "dave"):
        results = _post_together(app, monkeypatch, "/api/register", [(name, password) for password in PASSWORDS])
        assert sorted(results.values()) == [(201, None), (409, "user_exists")]
        for (_name, password), (status, _error) in results.items():
            assert users.verify(name, password) is (status == 201)


def test_two_setups_at_the_same_moment(app, users, monkeypatch):
    accounts = [("alice", PASSWORDS[0]), ("bob", PASSWORDS[1])]
    results = _post_together(app, monkeypatch, "/api/setup", accounts)
    assert sorted(results.values()) == [(201, None), (409, "setup_not_allowed")]
    winner = next(name for (name, _password), (status, _error) in results.items() if status == 201)
    assert [(user["username"], user["role"]) for user in users.list_users()] == [(winner, "admin")]


def test_admin_does_not_replace_an_account_made_just_now(app, users, monkeypatch):
    admin = app.test_client()
    body = {"username": "alice", "password": PASSWORDS[0], "confirm": PASSWORDS[0]}
    assert admin.post("/api/setup", json=body).status_code == 201
    users.create_user("bob", PASSWORDS[0])
    get_user = users.get_user
    looked_up = []

    def not_there_yet(name):
        if name == "bob" and not looked_up:
            looked_up.append(name)
            return None
        return get_user(name)

    monkeypatch.setattr(users, "get_user", not_there_yet)
    response = admin.post("/api/users", json={"username": "bob", "password": PASSWORDS[1], "role": "admin"})
    assert (response.status_code, response.get_json()["error"]) == (409, "user_exists")
    assert looked_up == ["bob"]
    assert users.verify("bob", PASSWORDS[0]) is True
    assert users.get_role("bob") == "user"


def test_only_replace_user_overwrites(users):
    users.create_user("bob", PASSWORDS[0], email="bob@example.test")
    with pytest.raises(ValueError, match="^user_exists$"):
        users.create_user("bob", PASSWORDS[1], role="admin")
    assert users.verify("bob", PASSWORDS[0]) is True
    assert users.get_role("bob") == "user"
    users.replace_user("bob", PASSWORDS[1], role="admin", email="new@example.test")
    assert users.verify("bob", PASSWORDS[1]) is True
    assert (users.get_role("bob"), users.get_email("bob")) == ("admin", "new@example.test")
    users.replace_user("carol", PASSWORDS[0])
    assert users.verify("carol", PASSWORDS[0]) is True


@pytest.mark.parametrize("method", ["create_user", "replace_user"])
def test_service_accounts_are_never_replaced(app, users, method):
    app.extensions["nm_store"].service_accounts.upsert_service_account("example-service", display_name="Example")
    name = store_module.service_account_principal_username("example-service")
    before = users.get_user(name)
    with pytest.raises(ValueError, match="^principal_username_conflict$"):
        getattr(users, method)(name, PASSWORDS[0])
    assert users.get_user(name) == before


def test_start_continues_when_another_instance_made_the_administrator(users, monkeypatch):
    monkeypatch.setenv("CUSTOMERS_ADMIN_USER", "alice")
    monkeypatch.setenv("CUSTOMERS_ADMIN_PASS", PASSWORDS[1])
    users.create_user("alice", PASSWORDS[0], role="admin")
    has_users = users.has_users
    answers = iter([False])
    monkeypatch.setattr(users, "has_users", lambda: next(answers, None) is not False and has_users())
    users.ensure_admin_from_env()
    assert users.verify("alice", PASSWORDS[0]) is True
