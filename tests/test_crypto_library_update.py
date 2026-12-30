"""Checks that stored data and passkeys keep working when cryptography is updated.

The constants were made with cryptography 47.0.0. The RSA private key was not kept.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import logging

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from webauthn.helpers import encode_cbor
from webauthn.registration.formats import apple

from customers_service.app import _jwk_to_public_key
from customers_service.auth_security import MfaSecretCipher, b64url_decode, b64url_encode
from test_app import _build_app, _setup_admin

TOTP_SECRET = "JBSWY3DPEHPK3PXP"
# Encrypted under the key that is derived from "test-secret-key".
LEGACY_TOKEN = (
    "gAAAAABrNXFxKL8HiL4p140oJGQVJwENq5V8eQZyqJTIOYVdXKgh-YVb6dH1lXhDpnSlMHhDULLapuk5QN3wbH8S"
    "RTFSPNN6-exBe8vZjniaU0tt96U-zEo="
)
# Encrypted under the key in odd_key().
DEDICATED_TOKEN = (
    "gAAAAABrNXFxkOq7d9pS9ySDAh8r4i4jcoupObcW3RWBMCnz-2XHVl0SVE-kr0UFwuMnDoJlK-H9Hh8IEn3cqCDZ"
    "o1gKyRFR3yUz3bgnOSBPVb4VBwFeIKQ="
)
RSA_MODULUS = (
    "wF0BmBK2jXJefPDBg_cY-me7-44yfJEAxw3_5TFxy1hiNVdB-_f4HksAu8GIbrE0tqEGzsXgDcEBMfgYsMB_WIoH"
    "gM_cnjY9zF82ztFpY7umPcT1AwWdDiwbRoJCxcq1sZ8pSFy99IyYQptr7fN5apiF2ZJ9ybc2Y7_ZWcID-kXm902Y"
    "2nPdzTc0lNhyqxrGhXkCtU6xpqwiGzB4GO4lmAz3w5eB_4ytF_SXK3e9SwpRLu43l2NVk6Mj98mEXntZSSE8c5mL"
    "ltac7PZa4-w51JeRdSUhyQ4sRkSY-x8MCwS8cI8xUxH5aL94aslecYkOrygi2DuXu968esygCIoCEQ"
)
RSA_SIGNATURE = (
    "EkTqS0j-vfU28d1JottY1JTkno1CReC8YHjF6pVHO32zw0ojEunCV1Jp3KW2q2ZQ5BUFVCbBI-nz-ZA8iNKP6Thk"
    "9Q3Dg8tfZN-yGXk_fGyU2lJxkq7fpSxDoy84XwTmqel4d0vRtaUcj7ALf7e7NH0BJgqrMx_k7kOARdUgyoFPYnU2"
    "6iNt86hhUCz8bjJFyXQGbEXPz7q7JIVDEzojXHX6-ovHoSzL15ked1r_DhIsPUeFIUTMrYPI0rv5TBLSGGdKweiM"
    "rNlzpSNVCigyKzRJyCNt7r-kP3H_D32nLlD-Ta1TksosCiW_ZlreW7zFRSBmTspcVxXcqCbW1zrDjQ"
)  # of b"header.payload", PKCS #1 v1.5 with SHA-256

ORIGIN = "http://localhost"


def odd_key() -> str:
    """The bytes 0 to 31 as a Fernet key whose last character has unused bits set."""
    key = base64.urlsafe_b64encode(bytes(range(32))).decode()
    assert key.endswith("8=")
    return key[:-2] + "9="


def test_totp_secrets_from_the_previous_version_can_be_read():
    old = MfaSecretCipher(secret_key="test-secret-key")
    assert old.decrypt(LEGACY_TOKEN) == (TOTP_SECRET, False)
    ring = MfaSecretCipher(mfa_keys=[odd_key()], secret_key="test-secret-key")
    assert ring.decrypt(DEDICATED_TOKEN) == (TOTP_SECRET, False)
    assert ring.decrypt(LEGACY_TOKEN) == (TOTP_SECRET, True)


def test_an_rsa_signature_from_the_previous_version_verifies():
    key = _jwk_to_public_key({"kty": "RSA", "n": RSA_MODULUS, "e": "AQAB"})
    signature = b64url_decode(RSA_SIGNATURE)
    key.verify(signature, b"header.payload", padding.PKCS1v15(), hashes.SHA256())
    with pytest.raises(InvalidSignature):
        key.verify(signature, b"header.payloae", padding.PKCS1v15(), hashes.SHA256())


class Authenticator:
    """A passkey device in software. Nothing on the server side is replaced."""

    def __init__(self, kind: str = "ES256") -> None:
        self.id = b"software-passkey"
        self.count = 0
        if kind == "ES256":
            self.key = ec.generate_private_key(ec.SECP256R1())
            point = self.key.public_key().public_numbers()
            self.cose = {1: 2, 3: -7, -1: 1, -2: point.x.to_bytes(32, "big"), -3: point.y.to_bytes(32, "big")}
        else:
            self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            modulus = self.key.public_key().public_numbers().n
            self.cose = {1: 3, 3: -257, -1: modulus.to_bytes(256, "big"), -2: b"\1\0\1"}

    def _sign(self, data: bytes) -> bytes:
        if isinstance(self.key, rsa.RSAPrivateKey):
            return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256())
        return self.key.sign(data, ec.ECDSA(hashes.SHA256()))

    def _credential(self, **response: bytes) -> dict:
        cid = b64url_encode(self.id)
        body = {name: b64url_encode(value) for name, value in response.items()}
        return {"credential": {"id": cid, "rawId": cid, "type": "public-key", "response": body}}

    @staticmethod
    def _client_data(kind: str, challenge: str) -> bytes:
        return json.dumps({"type": kind, "challenge": challenge, "origin": ORIGIN}).encode()

    def register(self, options: dict, statement=lambda *_: ("none", {})) -> dict:
        client_data = self._client_data("webauthn.create", options["challenge"])
        auth_data = (
            hashlib.sha256(options["rp"]["id"].encode()).digest()
            + bytes([0x45])  # user present, user verified, credential included
            + self.count.to_bytes(4, "big")
            + bytes(16)
            + len(self.id).to_bytes(2, "big")
            + self.id
            + encode_cbor(self.cose)
        )
        fmt, att_stmt = statement(self, auth_data + hashlib.sha256(client_data).digest())
        attestation = encode_cbor({"fmt": fmt, "attStmt": att_stmt, "authData": auth_data})
        return self._credential(clientDataJSON=client_data, attestationObject=attestation)

    def sign_in(self, options: dict) -> dict:
        self.count += 1
        client_data = self._client_data("webauthn.get", options["challenge"])
        auth_data = hashlib.sha256(options["rpId"].encode()).digest() + bytes([0x05]) + self.count.to_bytes(4, "big")
        signature = self._sign(auth_data + hashlib.sha256(client_data).digest())
        return self._credential(clientDataJSON=client_data, authenticatorData=auth_data, signature=signature)


@pytest.fixture
def client(monkeypatch, tmp_path):
    client = _build_app(monkeypatch, tmp_path).test_client()
    _setup_admin(client)
    return client


def _register(client, device, **kwargs):
    options = client.post("/api/profile/passkeys/register/options", json={}).get_json()["public_key"]
    return client.post("/api/profile/passkeys/register/verify", json=device.register(options, **kwargs))


def _sign_in(client, device, change=lambda credential: credential):
    client.post("/api/logout")
    options = client.post("/api/passkeys/authenticate/options", json={"username": "alice"}).get_json()["public_key"]
    return client.post("/api/passkeys/authenticate/verify", json=change(device.sign_in(options)))


@pytest.mark.parametrize("kind", ["ES256", "RS256"])
def test_a_passkey_registers_and_signs_in(client, kind):
    device = Authenticator(kind)
    assert _register(client, device).status_code == 201
    response = _sign_in(client, device)
    assert response.status_code == 200
    assert response.get_json()["user"] == "alice"
    assert client.get("/api/profile").status_code == 200


def test_a_passkey_with_a_wrong_signature_is_refused(client):
    assert _register(client, Authenticator()).status_code == 201
    # The same credential id, but another private key.
    assert _sign_in(client, Authenticator()).status_code == 401
    assert client.get("/api/profile").status_code == 401


def _certificate(subject: str, key, issuer: str, issuer_key, *extensions) -> x509.Certificate:
    now = datetime.datetime.now(datetime.timezone.utc)
    name = lambda text: x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, text)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(subject))
        .issuer_name(name(issuer))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
    )
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical)
    return builder.sign(issuer_key, hashes.SHA256())


CA = (x509.BasicConstraints(ca=True, path_length=None), True)


@pytest.fixture
def apple_root(monkeypatch):
    """Lets webauthn trust a test root for Apple's certificate format."""
    key = ec.generate_private_key(ec.SECP256R1())
    root = _certificate("Test root", key, "Test root", key, CA)
    monkeypatch.setattr(apple, "apple_webauthn_root_ca", root.public_bytes(Encoding.PEM))
    return key


def _apple_statement(root_key, change=lambda chain: chain):
    """The device certificate and the intermediate certificate, as an Apple device sends them."""

    def statement(device, signed_data):
        middle_key = ec.generate_private_key(ec.SECP256R1())
        middle = _certificate("Test intermediate", middle_key, "Test root", root_key, CA)
        nonce = b"\x30\x24\xa1\x22\x04\x20" + hashlib.sha256(signed_data).digest()
        extension = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.840.113635.100.8.2"), nonce)
        leaf = _certificate("Test device", device.key, "Test intermediate", middle_key, (extension, False))
        chain = [cert.public_bytes(Encoding.DER) for cert in (leaf, middle)]
        return "apple", {"x5c": change(chain)}

    return statement


def test_a_passkey_with_a_good_certificate_chain_registers_and_signs_in(client, apple_root):
    device = Authenticator()
    assert _register(client, device, statement=_apple_statement(apple_root)).status_code == 201
    assert _sign_in(client, device).status_code == 200


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (lambda chain: chain[:1], "chain could not be validated"),
        (lambda chain: [chain[0], chain[0]], "chain could not be validated"),
        (lambda chain: [chain[0], chain[1][:-1] + bytes([chain[1][-1] ^ 1])], "chain could not be validated"),
        (lambda chain: [chain[0][:40], chain[1]], "Could not prepare leaf cert"),
        (lambda chain: [chain[0], chain[1][:40]], "Could not prepare intermediate certs"),
        (lambda chain: [b"", b""], "Could not prepare leaf cert"),
    ],
    ids=["intermediate missing", "wrong intermediate", "changed signature", "cut leaf", "cut intermediate", "empty"],
)
def test_a_broken_certificate_chain_is_refused(client, apple_root, caplog, change, reason):
    with caplog.at_level(logging.WARNING):
        response = _register(client, Authenticator(), statement=_apple_statement(apple_root, change))
    assert response.status_code == 400
    assert reason in caplog.text
    assert client.get("/api/profile").get_json()["security"]["passkey_count"] == 0
    # The server still accepts a good registration afterwards.
    assert _register(client, Authenticator(), statement=_apple_statement(apple_root)).status_code == 201


def test_a_chain_from_an_unknown_root_is_refused(client, apple_root, caplog):
    other_root = ec.generate_private_key(ec.SECP256R1())
    with caplog.at_level(logging.WARNING):
        response = _register(client, Authenticator(), statement=_apple_statement(other_root))
    assert response.status_code == 400
    assert "chain could not be validated" in caplog.text
