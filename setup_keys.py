"""Generate an operator signing key and one random demo entitlement."""
import hashlib
import json
import os
import secrets
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

if __name__ == "__main__":
    directory = Path("private")
    directory.mkdir(mode=0o700, exist_ok=False)
    key = Ed25519PrivateKey.generate()
    token = secrets.token_urlsafe(32)
    with os.fdopen(os.open(directory / "signing.pem", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    for name, value in {
        "entitlements.json": json.dumps({hashlib.sha256(token.encode()).hexdigest():
                                        {"product":"demo","minimum_build":1}}, indent=2),
        "demo-token.txt": token,
        "public-key.txt": key.public_key().public_bytes_raw().hex()
    }.items():
        with os.fdopen(os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(value+"\n")
    print("Created private/; deploy signing.pem and entitlements.json privately.")
    print("Embed public-key.txt into the client. Issue demo-token.txt only to an authorized tester.")
