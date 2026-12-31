"""The OIDC sign-in: which tokens it accepts, and which account they open.

The provider is a stand-in: RSA keys made for the test run, served through the
two HTTP helpers the service uses. No request leaves the process.
"""

from __future__ import annotations

import base64
import json
import threading
import time
from urllib.parse import parse_qs, urlparse

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from customers_service import app as app_module

ISSUER = "https://idp.example.test"
CLIENT_ID = "customers-test-client"
MISSING = object()


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _number(value: int) -> str:
    return _b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))


@pytest.fixture(scope="module")
def rsa_keys():
    return {name: rsa.generate_private_key(public_exponent=65537, key_size=2048) for name in ("key-1", "key-2")}


class _Response:
    status_code = 200

    def __init__(self, payload):
        self._payload = payload

    def json(self):
        return self._payload

    def raise_for_status(self):
        return None


class _Provider:
    """Serves discovery, keys and tokens, and signs what a test asks for."""

    def __init__(self, keys):
        self._keys = keys
        self.published = ["key-1"]
        self.key_set_requests = 0
        self.key_set_available = True
        self.id_token = ""
        self.userinfo = {}

    def get(self, url, **_kwargs):
        if url.endswith("/.well-known/openid-configuration"):
            return _Response(
                {
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/authorize",
                    "token_endpoint": f"{ISSUER}/token",
                    "userinfo_endpoint": f"{ISSUER}/userinfo",
                    "jwks_uri": f"{ISSUER}/keys",
                }
            )
        if url == f"{ISSUER}/userinfo":
            return _Response(self.userinfo)
        assert url == f"{ISSUER}/keys"
        self.key_set_requests += 1
        if not self.key_set_available:
            raise ConnectionError("the provider does not answer")
        return _Response({"keys": [self._public(name) for name in self.published]})

    def post(self, url, **_kwargs):
        assert url == f"{ISSUER}/token"
        return _Response({"id_token": self.id_token, "access_token": "not-used"})

    def _public(self, name):
        numbers = self._keys[name].public_key().public_numbers()
        return {"kty": "RSA", "kid": name, "n": _number(numbers.n), "e": _number(numbers.e)}

    def sign(self, *, key="key-1", kid=None, **changes):
        claims = {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "exp": int(time.time()) + 300,
            "sub": "subject-1",
            "email": "person@example.test",
        }
        claims.update(changes)
        claims = {name: value for name, value in claims.items() if value is not MISSING}
        header = {"alg": "RS256", "kid": key if kid is None else kid}
        if header["kid"] is MISSING:
            del header["kid"]
        signed = ".".join(_b64(json.dumps(part).encode("utf-8")) for part in (header, claims))
        signature = self._keys[key].sign(signed.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        return f"{signed}.{_b64(signature)}"


@pytest.fixture
def provider(rsa_keys, monkeypatch):
    provider = _Provider(rsa_keys)
    monkeypatch.setattr(app_module, "_oidc_http_get", provider.get)
    monkeypatch.setattr(app_module, "_oidc_http_post", provider.post)
    monkeypatch.setattr(app_module, "_OIDC_CACHE", {"config_ts": 0.0, "jwks_ts": 0.0, "config": None, "jwks": None})
    return provider


@pytest.fixture
def build_client(provider, monkeypatch, tmp_path):
    def build(**changes):
        settings = {
            "CUSTOMERS_SECRET_KEY": "test-secret-key",
            "CUSTOMERS_STATE_DIR": str(tmp_path / "customers-state"),
            "CUSTOMERS_SECURE_COOKIES": "0",
            "CUSTOMERS_ENFORCE_HTTPS": "0",
            "CUSTOMERS_AUTH_MODE": "mixed",
            "CUSTOMERS_OIDC_ISSUER": ISSUER,
            "CUSTOMERS_OIDC_CLIENT_ID": CLIENT_ID,
            "CUSTOMERS_OIDC_USERNAME_CLAIM": "preferred_username",
        }
        settings.update(changes)
        for name, value in settings.items():
            monkeypatch.setenv(name, value)
        return app_module.create_app().test_client()

    return build


def _signed_in(client):
    return client.get("/api/session").get_json()["authenticated"]


def _exchange(client, token):
    return client.post("/api/oidc/exchange", json={"id_token": token})


def _assert_refused(client, token):
    response = _exchange(client, token)
    assert (response.status_code, response.get_json()) == (401, {"error": "invalid_id_token"})
    assert _signed_in(client) is False


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param({}, id="string audience"),
        pytest.param({"aud": ["another-client", CLIENT_ID]}, id="audience list"),
        pytest.param({"iss": f"{ISSUER}/"}, id="issuer with a trailing slash"),
        pytest.param({"exp": time.time() + 3600.5}, id="fractional expiry"),
        pytest.param({"kid": MISSING}, id="no key ID"),
    ],
)
def test_complete_token_signs_in(build_client, provider, changes):
    client = build_client()
    response = _exchange(client, provider.sign(**changes))
    assert response.status_code == 200, response.get_json()
    assert _signed_in(client) is True


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param({"iss": MISSING}, id="no issuer"),
        pytest.param({"iss": "https://other.example.test"}, id="wrong issuer"),
        pytest.param({"iss": ""}, id="empty issuer"),
        pytest.param({"aud": MISSING}, id="no audience"),
        pytest.param({"aud": "another-client"}, id="wrong audience"),
        pytest.param({"aud": ""}, id="empty audience"),
        pytest.param({"aud": []}, id="empty audience list"),
        pytest.param({"exp": MISSING}, id="no expiry"),
        pytest.param({"exp": 0}, id="zero expiry"),
        pytest.param({"exp": ""}, id="empty expiry"),
        pytest.param({"exp": str(int(time.time()) + 3600)}, id="expiry as text"),
        pytest.param({"exp": "soon"}, id="expiry not a number"),
        pytest.param({"exp": True}, id="expiry true"),
        pytest.param({"exp": float("nan")}, id="expiry NaN"),
        pytest.param({"exp": int(time.time()) - 3600}, id="expired"),
        pytest.param({"sub": MISSING}, id="no subject"),
        pytest.param({"sub": ""}, id="empty subject"),
        pytest.param({"sub": 1}, id="subject not text"),
    ],
)
def test_incomplete_or_wrong_claim_is_refused(build_client, provider, changes):
    _assert_refused(build_client(), provider.sign(**changes))


def test_no_configured_audience_refuses_every_token(build_client, provider):
    client = build_client(CUSTOMERS_OIDC_CLIENT_ID="", CUSTOMERS_OIDC_REQUIRE_CONFIG="0")
    _assert_refused(client, provider.sign(aud="another-client"))


def test_no_configured_issuer_refuses_every_token(build_client, provider):
    client = build_client(CUSTOMERS_OIDC_ISSUER="", CUSTOMERS_OIDC_REQUIRE_CONFIG="0")
    _assert_refused(client, provider.sign())


def test_unknown_key_id_is_refused(build_client, provider):
    _assert_refused(build_client(), provider.sign(kid="not-published"))


@pytest.mark.parametrize("setting", ["CUSTOMERS_OIDC_SKIP_JWT_VERIFY", "NM_OIDC_SKIP_JWT_VERIFY"])
def test_no_setting_turns_off_the_signature_check(build_client, provider, setting):
    client = build_client(**{setting: "1"})
    _assert_refused(client, provider.sign(key="key-2", kid="key-1"))


@pytest.fixture
def clock(monkeypatch):
    """Move the service's clock forward by a little over the refresh interval of a minute."""
    start, offset = time.time(), [0.0]
    monkeypatch.setattr(app_module.time, "time", lambda: start + offset[0])

    def advance():
        offset[0] += 61

    return advance


def test_new_signing_key_is_fetched_once_per_interval(build_client, provider, clock):
    client = build_client()
    assert _exchange(client, provider.sign()).status_code == 200
    assert provider.key_set_requests == 1

    provider.published = ["key-1", "key-2"]
    # Within the interval the service keeps the key set it has.
    assert _exchange(client, provider.sign(key="key-2")).status_code == 401
    assert provider.key_set_requests == 1

    clock()
    assert _exchange(client, provider.sign(key="key-2")).status_code == 200
    assert provider.key_set_requests == 2
    assert _exchange(client, provider.sign(kid="not-published")).status_code == 401
    assert provider.key_set_requests == 2


def test_failed_key_refresh_counts_towards_the_limit(build_client, provider, clock):
    client = build_client()
    assert _exchange(client, provider.sign()).status_code == 200
    provider.key_set_available = False
    clock()
    for number in range(3):
        assert _exchange(client, provider.sign(kid=f"not-published-{number}")).status_code == 401
    assert provider.key_set_requests == 2
    # The keys fetched before the failure still work.
    assert _exchange(client, provider.sign()).status_code == 200


@pytest.mark.parametrize(
    ("userinfo", "expected"),
    [
        pytest.param({"sub": "subject-1", "email": "new@example.test"}, "new@example.test", id="same person"),
        pytest.param({"sub": "subject-2", "email": "new@example.test"}, "subject-1", id="another person"),
        pytest.param({"email": "new@example.test"}, "subject-1", id="no subject"),
    ],
)
def test_userinfo_counts_only_for_the_same_subject(build_client, provider, userinfo, expected):
    client = build_client()
    provider.userinfo = userinfo
    token = provider.sign(email=MISSING)
    response = client.post("/api/oidc/exchange", json={"id_token": token, "access_token": "access-1"})
    assert response.status_code == 200, response.get_json()
    assert client.get("/api/session").get_json()["user"] == expected


def _start_login(client):
    location = urlparse(client.get("/oidc/login").headers["Location"])
    return {name: values[0] for name, values in parse_qs(location.query).items()}


def _callback(client, state):
    client.get("/oidc/callback", query_string={"code": "code-1", "state": state})
    return _signed_in(client)


def test_callback_accepts_the_nonce_it_sent(build_client, provider):
    client = build_client()
    sent = _start_login(client)
    provider.id_token = provider.sign(nonce=sent["nonce"])
    assert _callback(client, sent["state"]) is True


@pytest.mark.parametrize("nonce", [MISSING, "", "another-nonce"], ids=["missing", "empty", "wrong"])
def test_callback_refuses_any_other_nonce(build_client, provider, nonce):
    client = build_client()
    sent = _start_login(client)
    provider.id_token = provider.sign(nonce=nonce)
    assert _callback(client, sent["state"]) is False


def test_callback_refuses_a_session_without_a_nonce(build_client, provider):
    client = build_client()
    sent = _start_login(client)
    with client.session_transaction() as session:
        del session["oidc_nonce"]
    provider.id_token = provider.sign(nonce=sent["nonce"])
    assert _callback(client, sent["state"]) is False


def test_extra_parameters_cannot_replace_our_own(build_client, provider):
    own = (
        "response_type",
        "client_id",
        "redirect_uri",
        "scope",
        "state",
        "nonce",
        "code_challenge",
        "code_challenge_method",
    )
    extras = ",".join(f"{name}=replaced" for name in own)
    sent = _start_login(build_client(CUSTOMERS_OIDC_EXTRA_PARAMS=f"prompt=login,{extras}"))
    assert sent["prompt"] == "login"
    assert sorted(name for name in own if sent.get(name) in (None, "replaced")) == []


def _store(client):
    return client.application.extensions["nm_store"]


def _account(client, name):
    """Everything stored about the account that a sign-in could change."""
    store = _store(client)
    if hasattr(store, "pool"):
        with store.pool.connection() as conn:
            row = conn.execute("SELECT * FROM nm_users WHERE username = %s", (name,)).fetchone()
        return dict(row) if row else None
    entry = store.users.data.get(name)
    return dict(entry) if entry else None


def _identity(account):
    return tuple(account[key] for key in ("external", "provider", "issuer", "subject"))


def test_same_person_gets_the_same_account(build_client, provider):
    client = build_client(CUSTOMERS_OIDC_ADMIN_GROUPS="operators")
    assert _exchange(client, provider.sign(preferred_username="alex")).status_code == 200
    first = _account(client, "alex")
    assert _identity(first) == (True, "oidc", ISSUER, "subject-1")
    assert first["role"] == "user"
    token = provider.sign(preferred_username="alex", iss=f"{ISSUER}/", groups=["operators"], email="new@example.test")
    assert _exchange(client, token).status_code == 200
    second = _account(client, "alex")
    assert _identity(second) == _identity(first)
    assert (second["role"], second["email"]) == ("admin", "new@example.test")
    assert second["created_at"] == first["created_at"]


def _local_account(store):
    store.users.create_user("alex", "Local-Passw0rd-1", role="user", email="local@example.test")


def _external_account(**changes):
    identity = {"provider": "oidc", "issuer": ISSUER, "subject": "subject-1", **changes}

    def create(store):
        store.users.upsert_external_user("alex", email="other@example.test", **identity)

    return create


def _external_account_without(field):
    """An account as an earlier version stored it."""

    def create(store):
        _external_account()(store)
        if hasattr(store, "pool"):
            with store.pool.connection() as conn:
                conn.execute(f"UPDATE nm_users SET {field} = NULL WHERE username = 'alex'")
        else:
            store.users.data["alex"][field] = None

    return create


other_accounts = pytest.mark.parametrize(
    "create",
    [
        pytest.param(_local_account, id="local account"),
        pytest.param(_external_account(subject="subject-2"), id="another subject"),
        pytest.param(_external_account(subject="SUBJECT-1"), id="subject in other case"),
        pytest.param(_external_account(issuer="https://other.example.test"), id="another issuer"),
        pytest.param(_external_account(provider="other"), id="another provider"),
        pytest.param(_external_account_without("subject"), id="no stored subject"),
        pytest.param(_external_account_without("issuer"), id="no stored issuer"),
    ],
)


@other_accounts
def test_exchange_does_not_open_another_account(build_client, provider, caplog, create):
    client = build_client(CUSTOMERS_OIDC_ADMIN_GROUPS="operators")
    create(_store(client))
    before = _account(client, "alex")
    response = _exchange(client, provider.sign(preferred_username="alex", groups=["operators"]))
    assert (response.status_code, response.get_json()) == (409, {"error": "account_conflict"})
    assert _signed_in(client) is False
    assert _account(client, "alex") == before
    entries = [record.getMessage() for record in caplog.records if record.getMessage().startswith("audit:")]
    assert len(entries) == 1
    assert "source=api_oidc_exchange reason=external_identity_conflict user='alex'" in entries[0]


@other_accounts
def test_callback_does_not_open_another_account(build_client, provider, caplog, create):
    client = build_client(CUSTOMERS_OIDC_ADMIN_GROUPS="operators")
    create(_store(client))
    before = _account(client, "alex")
    sent = _start_login(client)
    provider.id_token = provider.sign(nonce=sent["nonce"], preferred_username="alex", groups=["operators"])
    assert _callback(client, sent["state"]) is False
    assert _account(client, "alex") == before
    entries = [record.getMessage() for record in caplog.records if record.getMessage().startswith("audit:")]
    assert len(entries) == 1
    assert "source=oidc_callback reason=external_identity_conflict user='alex'" in entries[0]


def test_two_first_sign_ins_for_one_name(build_client):
    """Whoever is second is refused, however close together the two are."""
    store = _store(build_client())
    for attempt in range(20):
        name = f"person-{attempt}"
        start = threading.Barrier(2)
        results = {}

        def sign_in(subject, name=name, start=start, results=results):
            start.wait(timeout=10)
            try:
                store.users.upsert_external_user(name, provider="oidc", issuer=ISSUER, subject=subject)
                results[subject] = "created"
            except ValueError as exc:
                results[subject] = str(exc)

        threads = [threading.Thread(target=sign_in, args=(subject,)) for subject in ("subject-1", "subject-2")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        assert sorted(results.values()) == ["created", "external_identity_conflict"]
        winner = next(subject for subject, result in results.items() if result == "created")
        assert store.users.get_user(name)["subject"] == winner


@pytest.mark.parametrize("missing", ["issuer", "subject"])
def test_store_needs_the_whole_identity(build_client, missing):
    client = build_client()
    with pytest.raises(ValueError, match="external_identity_incomplete"):
        _external_account(**{missing: ""})(_store(client))
    assert _account(client, "alex") is None


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        pytest.param({"email_verified": True}, "admin", id="verified"),
        pytest.param({"email_verified": "true"}, "admin", id="verified, as text"),
        pytest.param({}, "user", id="claim missing"),
        pytest.param({"email_verified": False}, "user", id="not verified"),
        pytest.param({"email_verified": "false"}, "user", id="not verified, as text"),
        pytest.param({"email_verified": 1}, "user", id="number"),
        pytest.param({"email_verified": True, "email": "person@other.test"}, "user", id="another domain"),
        pytest.param({"groups": ["operators"]}, "admin", id="admin group"),
    ],
)
def test_admin_domain_needs_a_verified_address(build_client, provider, changes, expected):
    client = build_client(CUSTOMERS_OIDC_ADMIN_DOMAINS="example.test", CUSTOMERS_OIDC_ADMIN_GROUPS="operators")
    assert _exchange(client, provider.sign(preferred_username="alex", **changes)).status_code == 200
    assert _signed_in(client) is True
    assert _account(client, "alex")["role"] == expected


def test_admin_domain_reads_the_standard_address(build_client, provider):
    client = build_client(CUSTOMERS_OIDC_ADMIN_DOMAINS="example.test", CUSTOMERS_OIDC_EMAIL_CLAIM="mail")
    token = provider.sign(
        preferred_username="alex", mail="person@example.test", email="person@other.test", email_verified=True
    )
    assert _exchange(client, token).status_code == 200
    assert _account(client, "alex")["role"] == "user"


@pytest.mark.parametrize(
    ("userinfo", "expected"),
    [
        pytest.param({"email": "person@example.test"}, "user", id="new address"),
        pytest.param({"email": "person@example.test", "email_verified": True}, "admin", id="new address, verified"),
        pytest.param({"name": "Person"}, "user", id="no address"),
    ],
)
def test_verified_address_from_userinfo(build_client, provider, userinfo, expected):
    client = build_client(CUSTOMERS_OIDC_ADMIN_DOMAINS="example.test", CUSTOMERS_OIDC_USE_USERINFO="1")
    provider.userinfo = {"sub": "subject-1", **userinfo}
    token = provider.sign(preferred_username="alex", email="person@other.test", email_verified=True)
    response = client.post("/api/oidc/exchange", json={"id_token": token, "access_token": "access-1"})
    assert response.status_code == 200, response.get_json()
    assert _account(client, "alex")["role"] == expected
