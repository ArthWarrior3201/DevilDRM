import datetime
import hashlib
import http.client
import unittest
from unittest.mock import patch, MagicMock

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from devildrm import Client, Denied, Trust, canonical, verify_response
from server import Service


class DRMTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.tls = Ed25519PrivateKey.generate()
        self.host = "drm.example.com"
        self.token = "a"*43
        self.req = {"product":"demo","build":2,"nonce":"1"*64}
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, self.host)])
        now = datetime.datetime.now(datetime.timezone.utc)
        self.cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                     .public_key(self.tls.public_key()).serial_number(1)
                     .not_valid_before(now).not_valid_after(now+datetime.timedelta(days=1))
                     .sign(self.tls, None)).public_bytes(serialization.Encoding.DER)
        pin = hashlib.sha256(self.tls.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        self.trust = Trust(self.host, self.key.public_key().public_bytes_raw(), "demo", 2, pin)
        self.service = Service(self.host, self.key, {hashlib.sha256(self.token.encode()).hexdigest():
                                                       {"product":"demo","minimum_build":2}})

    def response(self, req=None):
        status, obj = self.service.authorize("Bearer "+self.token, canonical(req or self.req))
        self.assertEqual(status, 200)
        return obj

    def test_valid(self):
        verify_response(self.trust, self.req, canonical(self.response()))

    def test_wrong_nonce(self):
        with self.assertRaises(ValueError):
            verify_response(self.trust, {**self.req, "nonce":"2"*64}, canonical(self.response()))

    def test_modified_lease(self):
        obj = self.response()
        obj["lease"]["allow"] = False
        from cryptography.exceptions import InvalidSignature
        with self.assertRaises(InvalidSignature):
            verify_response(self.trust, self.req, canonical(obj))

    def test_wrong_signer(self):
        fake = Service(self.host, Ed25519PrivateKey.generate(), self.service.entitlements)
        _, obj = fake.authorize("Bearer "+self.token, canonical(self.req))
        from cryptography.exceptions import InvalidSignature
        with self.assertRaises(InvalidSignature):
            verify_response(self.trust, self.req, canonical(obj))

    def test_signed_wrong_host(self):
        fake = Service("other.example.com", self.key, self.service.entitlements)
        _, obj = fake.authorize("Bearer "+self.token, canonical(self.req))
        with self.assertRaises(ValueError):
            verify_response(self.trust, self.req, canonical(obj))

    def test_server_denies_unlicensed_and_old_build(self):
        for token, req in [("b"*43,self.req), (self.token,{**self.req,"build":1}),
                           (self.token,{**self.req,"product":"other"})]:
            self.assertEqual(self.service.authorize("Bearer "+token, canonical(req))[0],403)

    def test_malformed(self):
        for raw in [b"[]",b'{"product":"demo","product":"demo"}',b"x"*4097,
                    canonical({**self.req,"build":True})]:
            self.assertEqual(self.service.authorize("Bearer "+self.token,raw)[0],400)

    def connection(self):
        conn = MagicMock()
        conn.sock.getpeercert.return_value = self.cert
        conn.getresponse.return_value.status = 200
        def read(n):
            import json
            req = json.loads(conn.request.call_args.kwargs["body"])
            return canonical(self.response(req))
        conn.getresponse.return_value.read.side_effect = read
        return conn

    def test_launch_poll_and_loss(self):
        c = Client(self.trust,self.token)
        with self.assertRaises(Denied): c.require()
        conn = self.connection()
        with patch("devildrm.http.client.HTTPSConnection", return_value=conn) as factory:
            c.check()
            c.require()
            self.assertEqual(factory.call_args.args, (self.host,443))
            self.assertTrue(factory.call_args.kwargs["context"].check_hostname)
            first = conn.request.call_args.kwargs["body"]
            c.check()
            self.assertNotEqual(first, conn.request.call_args.kwargs["body"])
            conn.getresponse.return_value.status = 302
            with self.assertRaises(Denied): c.check()
            self.assertEqual(factory.call_count,3)
            with self.assertRaises(Denied): c.require()
            with self.assertRaises(Denied): c.check()

    def test_wrong_tls_pin_no_token_sent(self):
        trust = Trust(self.host,self.trust.public_key,"demo",2,"0"*64)
        conn = self.connection()
        with patch("devildrm.http.client.HTTPSConnection",return_value=conn):
            with self.assertRaises(Denied): Client(trust,self.token).check()
        conn.request.assert_not_called()

    def test_tls_failure_no_token_sent(self):
        import ssl
        conn = self.connection()
        conn.connect.side_effect = ssl.SSLCertVerificationError("wrong hostname")
        with patch("devildrm.http.client.HTTPSConnection",return_value=conn):
            with self.assertRaises(Denied): Client(self.trust,self.token).check()
        conn.request.assert_not_called()

    def test_lease_expiry(self):
        c = Client(self.trust,self.token)
        with patch("devildrm.http.client.HTTPSConnection",return_value=self.connection()):
            with patch("devildrm.time.monotonic", return_value=100): c.check()
        with patch("devildrm.time.monotonic",return_value=110):
            with self.assertRaises(Denied): c.require()


if __name__ == "__main__":
    unittest.main()
