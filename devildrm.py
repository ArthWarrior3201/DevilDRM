"""DevilDRM client SDK: fixed HTTPS origin and signed authorization leases."""
from __future__ import annotations

import base64
import http.client
import hashlib
import hmac
import json
import re
import secrets
import ssl
import time
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PATH = "/v1/authorize"
MAX_BODY = 4096
LEASE_SECONDS = 10
POLL_SECONDS = 1
DOMAIN = "devildrm/authorization/v1"
IDENTIFIER = re.compile(r"[a-zA-Z0-9_-]{1,64}")
TOKEN = re.compile(r"[a-zA-Z0-9_-]{32,128}")


class Denied(Exception):
    """The protected application must stop using protected features."""


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def decode_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result
    if len(raw) > MAX_BODY:
        raise ValueError("message too large")
    return json.loads(raw, object_pairs_hook=pairs)


def valid_request(obj):
    return (isinstance(obj, dict) and set(obj) == {"product", "build", "nonce"}
            and isinstance(obj["product"], str) and IDENTIFIER.fullmatch(obj["product"])
            and type(obj["build"]) is int and 1 <= obj["build"] <= 2**31-1
            and isinstance(obj["nonce"], str) and re.fullmatch(r"[0-9a-f]{64}", obj["nonce"]))


@dataclass(frozen=True)
class Trust:
    # Build-time publisher values, not a URL accepted from a server response.
    host: str
    public_key: bytes
    product: str
    build: int
    tls_key_sha256: str

    def __post_init__(self):
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+", self.host):
            raise ValueError("configure an exact DNS hostname")
        if not re.fullmatch(r"[0-9a-f]{64}", self.tls_key_sha256):
            raise ValueError("configure TLS public key SHA-256 pin")
        Ed25519PublicKey.from_public_bytes(self.public_key)
        if not valid_request({"product": self.product, "build": self.build, "nonce": "0"*64}):
            raise ValueError("invalid product/build")


def verify_response(trust, challenge, raw):
    envelope = decode_json(raw)
    if not isinstance(envelope, dict) or set(envelope) != {"lease", "signature"}:
        raise ValueError("invalid envelope")
    lease = envelope["lease"]
    sig = base64.b64decode(envelope["signature"], validate=True)
    Ed25519PublicKey.from_public_bytes(trust.public_key).verify(sig, canonical(lease))
    expected = {"domain": DOMAIN, "host": trust.host, **challenge, "allow": True,
                "ttl": LEASE_SECONDS}
    # Compare canonical encoding, so booleans and numbers cannot alias.
    if canonical(lease) != canonical(expected):
        raise ValueError("authorization does not match challenge")


class Client:
    """Call check() at launch, then on a dedicated worker every second.
    Call require() before protected work; close gracefully on Denied.
    """
    def __init__(self, trust: Trust, token: str):
        if not isinstance(token, str) or not TOKEN.fullmatch(token):
            raise ValueError("invalid entitlement token")
        self.trust = trust
        self._token = token
        self._expires = 0.0
        self._failed = False

    def check(self):
        if self._failed:
            raise Denied("Restart required after authorization failure")
        challenge = {"product": self.trust.product, "build": self.trust.build,
                     "nonce": secrets.token_hex(32)}
        start = time.monotonic()
        conn = None
        try:
            ctx = ssl.create_default_context()
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            # Direct TLS connection: no URL redirects, proxy environment or
            # user-supplied destination. TLS checks the exact hostname.
            conn = http.client.HTTPSConnection(self.trust.host, 443, timeout=3, context=ctx)
            conn.connect()
            cert = x509.load_der_x509_certificate(conn.sock.getpeercert(binary_form=True))
            spki = cert.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            if not hmac.compare_digest(hashlib.sha256(spki).hexdigest(), self.trust.tls_key_sha256):
                raise ValueError("unexpected TLS public key")
            conn.request("POST", PATH, body=canonical(challenge), headers={
                "Content-Type": "application/json", "Authorization": "Bearer "+self._token})
            response = conn.getresponse()
            if response.status != 200:
                raise ValueError("server rejected authorization")
            raw = response.read(MAX_BODY + 1)
            verify_response(self.trust, challenge, raw)
            if time.monotonic() >= start + LEASE_SECONDS:
                raise ValueError("authorization expired")
            self._expires = start + LEASE_SECONDS
        except (OSError, http.client.HTTPException, InvalidSignature, ValueError, TypeError, KeyError) as exc:
            self._expires = 0.0
            self._failed = True
            raise Denied("DevilDRM could not verify authorization") from exc
        finally:
            if conn is not None:
                conn.close()

    def require(self):
        if self._failed or time.monotonic() >= self._expires:
            raise Denied("DevilDRM authorization unavailable; please restart")
