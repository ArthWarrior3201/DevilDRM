"""Minimal protected application. Replace publisher settings before shipping."""
import getpass
import time
from devildrm import Client, Denied, Trust, POLL_SECONDS

HOST = "drm.example.com"
PUBLIC_KEY_HEX = ""  # Paste your generated public key at build time.
TLS_KEY_SHA256 = ""  # SHA-256 of the server certificate public key.
PRODUCT = "demo"
BUILD = 1

def main():
    if not PUBLIC_KEY_HEX or not TLS_KEY_SHA256:
        raise SystemExit("Publisher must configure the trusted hostname and public key.")
    client = Client(Trust(HOST, bytes.fromhex(PUBLIC_KEY_HEX), PRODUCT, BUILD, TLS_KEY_SHA256),
                    getpass.getpass("Entitlement token: "))
    try:
        while True:
            client.check()
            client.require()
            print("Protected app running")
            time.sleep(POLL_SECONDS)
    except Denied as exc:
        print(exc)
        return 1
    except KeyboardInterrupt:
        return 0

if __name__ == "__main__":
    raise SystemExit(main())
