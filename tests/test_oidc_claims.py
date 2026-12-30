"""The OIDC sign-in accepts a token only if every configured claim is in it.

The provider is a stand-in: RSA keys made for the test run, served through the
two HTTP helpers the service uses. No request leaves the process.
"""

from __future__ import annotations

import base64
import json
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
