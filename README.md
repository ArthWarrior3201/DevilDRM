# DevilDRM 0.1

A user-mode DRM SDK for software and games. No kernel driver, administrator access, changes to Windows driver enforcement, or system-wide monitoring. This initial version is a working authorization protocol and integration example, not a universal tamper-proof executable wrapper.

## Two independent trust checks

1. The publisher embeds one exact HTTPS hostname and SHA-256 pin of the TLS certificate's public key. The client uses standard certificate chain and hostname validation, checks the pin before transmitting the entitlement token, and never follows redirects or uses proxy environment variables.
2. The server validates the entitlement and minimum build. It signs a fresh random request nonce, product, build, hostname and ten-second lease using Ed25519. The client verifies the signature against an embedded publisher public key. Old responses cannot authorize a new nonce.

The reference app checks on launch and every second. On a rejected or failed request it stops protected work and exits with a message. Integrations should call require() before protected work and handle Denied by saving safe state and exiting. A revoked entitlement stops authorizing requests once the server loads the changed entitlement list. A missed poll never extends the existing lease.

## Setup

Use Python 3.10+.

Windows: run Build-Windows.bat to install dependencies and run tests.

Other platforms:

    python -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt
    python -m unittest discover -s tests -v

Generate publisher keys and a demo entitlement once:

    python setup_keys.py

Keep private/signing.pem, private/entitlements.json and private/demo-token.txt confidential. Never commit them. Transfer the signing key and entitlement database to the operator's server securely. The database contains token hashes; the random demo token is only for the authorized tester.

Configure DEVIL_HOST to your actual HTTPS hostname, DEVIL_SIGNING_KEY to the private PEM path, and DEVIL_ENTITLEMENTS to the database path. For example, on a Linux server:

    export DEVIL_HOST=drm.your-domain.example
    export DEVIL_SIGNING_KEY=/secure/signing.pem
    export DEVIL_ENTITLEMENTS=/secure/entitlements.json
    python -m uvicorn server:create_app --factory --host 127.0.0.1 --port 8000 --limit-concurrency 100 --timeout-keep-alive 2 --no-access-log --lifespan off

Configure an HTTPS reverse proxy on port 443 with a real certificate for the exact hostname, forward the original Host header to the loopback service, and set appropriate request rate, size, connection and header limits. Do not expose port 8000 publicly. Keep credentials out of access logs. Use a managed secret store and restricted service account. This repo does not provision a domain, certificate or hosted server.

Obtain the TLS public key pin from your trusted certificate file (not from an unverified network connection):

    openssl x509 -in server-cert.pem -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256

Set HOST, PUBLIC_KEY_HEX (from private/public-key.txt), and TLS_KEY_SHA256 in examples/protected_app.py to the publisher's actual values before distributing the app. Run from the root:

Windows PowerShell:

    $env:PYTHONPATH = "."
    python examples/protected_app.py

Linux/macOS:

    PYTHONPATH=. python examples/protected_app.py

Enter the demo token. The example exits when authorization fails.

## Integration and limits

Use Client(Trust(host, signing_public_key_bytes, product, build, tls_key_sha256), entitlement_token). Use one worker to call check() every second and call require() before protected work on the application side. Denied is terminal for that client instance. Do not allow network failures to grant access.

Production deployment needs store/account entitlement integration, persistent entitlement administration, monitoring, availability planning, credential revocation and coordinated key rotation. Changing a pinned TLS key requires an updated client; renewing the certificate with the same key preserves the pin. Plan recovery before expiry or rotation. All client-side checks and build identifiers can be changed by somebody who controls the executable. Keep valuable operations or content authorization on the real backend where feasible. This is not kernel anti-tamper or a guarantee against reverse engineering. No client files are damaged, and unrelated apps are never stopped.

Tests use a locally generated signing key and mocked HTTPS connections to verify the protocol, pin enforcement before credentials, redirects, expiration and invalid responses. They do not claim live production TLS or Windows testing.
