"""ASGI authorization service. Run behind an HTTPS reverse proxy."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from devildrm import (DOMAIN, LEASE_SECONDS, MAX_BODY, PATH, TOKEN, Trust,
                      canonical, decode_json, valid_request)


class Service:
    def __init__(self, host, key, entitlements):
        Trust(host, key.public_key().public_bytes_raw(), "validate", 1, "0"*64)
        self.host, self.key, self.entitlements = host, key, entitlements

    def authorize(self, auth, raw):
        if not auth.startswith("Bearer ") or not TOKEN.fullmatch(auth[7:]):
            return 401, {}
        digest = hashlib.sha256(auth[7:].encode()).hexdigest()
        grant = self.entitlements.get(digest)
        if not grant:
            return 403, {}
        try:
            req = decode_json(raw)
            if not valid_request(req):
                return 400, {}
        except (ValueError, TypeError, UnicodeError):
            return 400, {}
        if req["product"] != grant["product"] or req["build"] < grant["minimum_build"]:
            return 403, {}
        lease = {"domain": DOMAIN, "host": self.host, **req, "allow": True,
                 "ttl": LEASE_SECONDS}
        return 200, {"lease": lease, "signature": base64.b64encode(
            self.key.sign(canonical(lease))).decode("ascii")}

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            raise RuntimeError("HTTP only")
        status, result = 400, {}
        try:
            headers = scope.get("headers", [])
            auths = [v for k,v in headers if k == b"authorization"]
            hosts = [v for k,v in headers if k == b"host"]
            if scope["method"] != "POST" or scope["path"] != PATH or scope["query_string"]:
                status = 404
            elif hosts != [self.host.encode()] or len(auths) != 1 or len(auths[0]) > 140:
                status = 400
            else:
                async def read():
                    data = bytearray()
                    while True:
                        event = await receive()
                        if event["type"] != "http.request":
                            raise ValueError("disconnected")
                        data.extend(event["body"])
                        if len(data) > MAX_BODY:
                            raise ValueError("too large")
                        if not event.get("more_body"):
                            return bytes(data)
                raw = await asyncio.wait_for(read(), timeout=3)
                status, result = self.authorize(auths[0].decode("ascii"), raw)
        except (ValueError, UnicodeError, asyncio.TimeoutError):
            status, result = 400, {}
        await send({"type":"http.response.start", "status":status,
                    "headers":[(b"content-type",b"application/json"), (b"cache-control",b"no-store")]})
        await send({"type":"http.response.body", "body":canonical(result)})


def create_app():
    key = serialization.load_pem_private_key(
        Path(os.environ["DEVIL_SIGNING_KEY"]).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected Ed25519 signing key")
    grants = json.loads(Path(os.environ["DEVIL_ENTITLEMENTS"]).read_text())
    for digest, grant in grants.items():
        if (len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest)
                or not valid_request({"nonce":"0"*64, "product":grant["product"],
                                      "build":grant["minimum_build"]})):
            raise ValueError("Invalid entitlement")
    return Service(os.environ["DEVIL_HOST"], key, grants)
