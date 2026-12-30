"""X-Auth-Request-Assertion: a signed, short-lived, audience-bound identity.

A service behind the ingress verifies the assertion instead of trusting the
bare X-Auth-Request-User header, which anything that bypasses the ingress can
send. These tests pin the format, the verification rules (MAC, audience,
expiry, skew, lifetime bound, key rotation) and the authz answer that issues it.
"""

from __future__ import annotations

import base64
import json

import pytest

from customers_service import identity_assertion as ia
from test_app import _OCTOBOT_CATALOG, _authz, _build_app, _setup_admin

KEY_A = "a" * 40
KEY_B = "b" * 40
NOW = 1_800_000_000
# What each service holds: its own audience key, never the master.
NMIDE_A = ia.derive_service_key(KEY_A, "nmide")
NMIDE_B = ia.derive_service_key(KEY_B, "nmide")


def _signer(keys=None, active="k1", ttl=60):
    return ia.AssertionSigner.from_settings(keys or {"k1": KEY_A}, active, ttl)


def _reason(assertion, **kwargs):
    kwargs.setdefault("keys", {"k1": NMIDE_A})
    kwargs.setdefault("audience", "nmide")
    kwargs.setdefault("now", NOW)
    with pytest.raises(ia.AssertionInvalid) as caught:
        ia.verify(assertion, **kwargs)
    return caught.value.reason


def _forge(payload: dict, key=NMIDE_A, key_id="k1"):
    body = ia._b64url(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"v1.{key_id}.{body}"
    return f"{signing_input}.{ia._mac(key, signing_input)}"


def test_round_trip_carries_user_audience_level_and_short_lifetime():
    assertion = _signer().sign(user="alice", audience="nmide", level="control", now=NOW)
    version, key_id, payload, mac = assertion.split(".")
    assert (version, key_id) == ("v1", "k1")
    claims = ia.verify(assertion, keys={"k1": NMIDE_A}, audience="nmide", now=NOW + 1)
    assert claims == {"sub": "alice", "aud": "nmide", "lvl": "control", "iat": NOW, "exp": NOW + 60}
    # Unpadded base64url throughout, so the value is a single header token.
    assert "=" not in assertion and "+" not in assertion and "/" not in assertion
    assert json.loads(base64.urlsafe_b64decode(payload + "==="))["sub"] == "alice"


def test_expired_assertion_is_refused_after_the_skew_bound():
    assertion = _signer(ttl=60).sign(user="alice", audience="nmide", level="control", now=NOW)
    # Within expiry plus skew a replay is accepted (bounded by the lifetime).
    assert ia.verify(assertion, keys={"k1": NMIDE_A}, audience="nmide", now=NOW + 60 + 29)["sub"] == "alice"
    assert ia.verify(assertion, keys={"k1": NMIDE_A}, audience="nmide", now=NOW + 60 + 29)["sub"] == "alice"
    assert _reason(assertion, now=NOW + 60 + 30) == "expired"
    assert _reason(assertion, now=NOW + 60 + 1, clock_skew_seconds=0) == "expired"


def test_future_assertion_is_refused_beyond_the_skew_bound():
    assertion = _signer().sign(user="alice", audience="nmide", level="control", now=NOW + 29)
    assert ia.verify(assertion, keys={"k1": NMIDE_A}, audience="nmide", now=NOW)["sub"] == "alice"
    later = _signer().sign(user="alice", audience="nmide", level="control", now=NOW + 31)
    assert _reason(later) == "not_yet_valid"


def test_wrong_audience_is_refused():
    # Signed for another service, it does not even authenticate here: that
    # service's audience key made the MAC.
    for_ollama = _signer().sign(user="alice", audience="ollama", level="use", now=NOW)
    assert _reason(for_ollama, audience="nmide") == "bad_mac"
    # The audience claim is still checked on its own.
    claims = {"sub": "alice", "aud": "ollama", "lvl": "use", "iat": NOW, "exp": NOW + 60}
    assert _reason(_forge(claims), audience="nmide") == "wrong_audience"
    for_nmide = _signer().sign(user="alice", audience="nmide", level="control", now=NOW)
    assert _reason(for_nmide, audience="") == "wrong_audience"


def test_bad_mac_is_refused():
    assertion = _signer().sign(user="alice", audience="nmide", level="control", now=NOW)
    version, key_id, payload, mac = assertion.split(".")
    # Another user's payload under the original MAC.
    swapped = ia._b64url(json.dumps({"sub": "mallory", "aud": "nmide", "lvl": "control", "iat": NOW, "exp": NOW + 60}).encode())
    assert _reason(f"{version}.{key_id}.{swapped}.{mac}") == "bad_mac"
    # A flipped MAC character.
    flipped = ("A" if mac[0] != "A" else "B") + mac[1:]
    assert _reason(f"{version}.{key_id}.{payload}.{flipped}") == "bad_mac"
    # Signed with a key the verifier does not hold under that id.
    assert _reason(_forge({"sub": "alice", "aud": "nmide", "iat": NOW, "exp": NOW + 60}, key=NMIDE_B)) == "bad_mac"
    # The master itself is not the service key.
    assert _reason(_forge({"sub": "alice", "aud": "nmide", "iat": NOW, "exp": NOW + 60}, key=KEY_A)) == "bad_mac"
    # A truncated MAC.
    assert _reason(f"{version}.{key_id}.{payload}.{mac[:-4]}") == "bad_mac"


def test_unknown_key_and_malformed_values_are_refused():
    assertion = _signer().sign(user="alice", audience="nmide", level="control", now=NOW)
    assert _reason(assertion, keys={"k2": NMIDE_B}) == "unknown_key"
    assert _reason("") == "missing"
    assert _reason("x" * 3000) == "missing"
    assert _reason("v2" + assertion[2:]) == "malformed"
    assert _reason(assertion + ".extra") == "malformed"
    assert _reason("v1.k1.not+base64.mac") == "malformed"
    assert _reason(_forge(["not", "an", "object"])) == "malformed"
    assert _reason(_forge({"sub": "", "aud": "nmide", "iat": NOW, "exp": NOW + 60})) == "malformed"
    assert _reason(_forge({"sub": "alice", "aud": "nmide", "iat": "now", "exp": NOW + 60})) == "malformed"
    assert _reason(_forge({"sub": "alice", "aud": "nmide", "iat": True, "exp": NOW + 60})) == "malformed"


def test_lifetime_is_bounded_even_when_correctly_signed():
    too_long = _forge({"sub": "alice", "aud": "nmide", "iat": NOW, "exp": NOW + ia.MAX_TTL_SECONDS + 1})
    assert _reason(too_long) == "bad_lifetime"
    backwards = _forge({"sub": "alice", "aud": "nmide", "iat": NOW, "exp": NOW})
    assert _reason(backwards) == "bad_lifetime"


def test_rotation_with_two_overlapping_keys():
    old = _signer({"k1": KEY_A}, "k1").sign(user="alice", audience="nmide", level="control", now=NOW)
    new = _signer({"k1": KEY_A, "k2": KEY_B}, "k2").sign(user="alice", audience="nmide", level="control", now=NOW)
    assert new.split(".")[1] == "k2"
    both = {"k1": NMIDE_A, "k2": NMIDE_B}
    # Verifiers carrying both keys accept assertions made before and after the switch.
    assert ia.verify(old, keys=both, audience="nmide", now=NOW)["sub"] == "alice"
    assert ia.verify(new, keys=both, audience="nmide", now=NOW)["sub"] == "alice"
    # A verifier that has not yet been given the new key refuses it, so the
    # new key goes to every verifier before Customers signs with it.
    assert _reason(new, keys={"k1": NMIDE_A}) == "unknown_key"


def test_each_audience_gets_its_own_key():
    nmide = ia.derive_service_key(KEY_A, "nmide")
    assert nmide == ia.derive_service_key(KEY_A, "nmide")
    assert len(nmide) == 43 and len(nmide) >= ia.MIN_KEY_LENGTH
    assert nmide not in (ia.derive_service_key(KEY_A, "ollama"), ia.derive_service_key(KEY_B, "nmide"), KEY_A)
    # A key taken from the nmide pod cannot mint an assertion another service accepts.
    stolen = _forge({"sub": "alice", "aud": "ollama", "lvl": "use", "iat": NOW, "exp": NOW + 60}, key=nmide)
    assert _reason(stolen, keys={"k1": ia.derive_service_key(KEY_A, "ollama")}, audience="ollama") == "bad_mac"
    # The interoperability vector the IDE's verifier pins (services/shared/test).
    assert nmide == "pL520sN5yro3W9orSoMSWdsgza5Ov_aSp1_Fs9YX4Nc"
    assert _signer().sign(user="alice", audience="nmide", level="control", now=NOW) == (
        "v1.k1.eyJhdWQiOiJubWlkZSIsImV4cCI6MTgwMDAwMDA2MCwiaWF0IjoxODAwMDAwMDAwLCJsdmwiOiJjb250cm9sIiwic3ViIjoiYWxpY2UifQ.L-ZpDyjI6_PPkCqyEQel4gBXPakZQ2NK_44w5WOa6PE"
    )


def test_key_configuration_errors_stop_start_up():
    assert ia.parse_keys("") == {}
    assert ia.parse_keys(f"k1:{KEY_A}, k2={KEY_B}") == {"k1": KEY_A, "k2": KEY_B}
    for raw in (f"k1:{'a' * 31}", f"bad.id:{KEY_A}", f"k1:{KEY_A},k1:{KEY_B}", KEY_A):
        with pytest.raises(ia.AssertionConfigError):
            ia.parse_keys(raw)
    assert ia.AssertionSigner.from_settings({}, "", 60) is None
    with pytest.raises(ia.AssertionConfigError):
        ia.AssertionSigner.from_settings({"k1": KEY_A}, "k2", 60)
    with pytest.raises(ia.AssertionConfigError):
        ia.AssertionSigner.from_settings({"k1": KEY_A}, "k1", ia.MAX_TTL_SECONDS + 1)


# -- the authz answer ------------------------------------------------------


def _assertion_app(monkeypatch, tmp_path, keys=f"k1:{KEY_A}", active=""):
    monkeypatch.setenv("CUSTOMERS_BOOTSTRAP_SERVICE_CATALOG", _OCTOBOT_CATALOG)
    monkeypatch.setenv("CUSTOMERS_AUTHZ_ASSERTION_KEYS", keys)
    if active:
        monkeypatch.setenv("CUSTOMERS_AUTHZ_ASSERTION_ACTIVE_KEY_ID", active)
    return _build_app(monkeypatch, tmp_path, self_registration=True)


def test_service_scoped_authz_answer_carries_an_assertion_for_that_service(monkeypatch, tmp_path):
    app = _assertion_app(monkeypatch, tmp_path)
    admin = app.test_client()
    _setup_admin(admin)

    allowed = _authz(admin, "?service=OctoBot&level=control")
    assert allowed.status_code == 204
    assertion = allowed.headers[ia.HEADER]
    claims = ia.verify(assertion, keys={"k1": ia.derive_service_key(KEY_A, "octobot")}, audience="octobot")
    assert claims["sub"] == allowed.headers["X-Auth-Request-User"] == "alice"
    assert claims["lvl"] == "control"
    assert 0 < claims["exp"] - claims["iat"] <= 60
    # Not valid for another service behind another ingress.
    with pytest.raises(ia.AssertionInvalid):
        ia.verify(assertion, keys={"k1": NMIDE_A}, audience="nmide")


def test_no_assertion_without_a_service_requirement_or_on_refusal(monkeypatch, tmp_path):
    app = _assertion_app(monkeypatch, tmp_path)
    admin = app.test_client()
    _setup_admin(admin)

    bare = _authz(admin)
    assert bare.status_code == 204
    assert ia.HEADER not in bare.headers

    anonymous = _authz(app.test_client(), "?service=octobot&level=control")
    assert anonymous.status_code == 401
    assert ia.HEADER not in anonymous.headers

    newcomer = app.test_client()
    registered = newcomer.post(
        "/api/register",
        json={
            "username": "mallory",
            "email": "mallory@example.com",
            "password": "Mallory password 123!",
            "confirm": "Mallory password 123!",
        },
    )
    assert registered.status_code == 201
    denied = _authz(newcomer, "?service=octobot&level=control")
    assert denied.status_code == 403
    assert ia.HEADER not in denied.headers


def test_no_assertion_when_keys_are_not_configured(monkeypatch, tmp_path):
    monkeypatch.setenv("CUSTOMERS_BOOTSTRAP_SERVICE_CATALOG", _OCTOBOT_CATALOG)
    monkeypatch.delenv("CUSTOMERS_AUTHZ_ASSERTION_KEYS", raising=False)
    app = _build_app(monkeypatch, tmp_path)
    admin = app.test_client()
    _setup_admin(admin)
    allowed = _authz(admin, "?service=octobot&level=control")
    assert allowed.status_code == 204
    assert ia.HEADER not in allowed.headers


def test_active_key_signs_during_rotation(monkeypatch, tmp_path):
    app = _assertion_app(monkeypatch, tmp_path, keys=f"k1:{KEY_A},k2:{KEY_B}", active="k2")
    admin = app.test_client()
    _setup_admin(admin)
    assertion = _authz(admin, "?service=octobot&level=control").headers[ia.HEADER]
    assert assertion.split(".")[1] == "k2"
    octobot_keys = {kid: ia.derive_service_key(master, "octobot") for kid, master in (("k1", KEY_A), ("k2", KEY_B))}
    assert ia.verify(assertion, keys=octobot_keys, audience="octobot")["sub"] == "alice"


def test_misconfigured_keys_stop_start_up(monkeypatch, tmp_path):
    with pytest.raises(RuntimeError):
        _assertion_app(monkeypatch, tmp_path, keys=f"k1:{KEY_A}", active="k9")
    with pytest.raises(RuntimeError):
        _assertion_app(monkeypatch, tmp_path, keys="k1:short")
