"""Offline unit tests (no network): policy, target parsing, ClientHello encoding, SSH KEXINIT parsing."""

import struct
import unittest

from cnsa2scan import policy
from cnsa2scan.models import CNSA1, CNSA2, PQC, WEAK
from cnsa2scan.targets import expand, parse_ports
from cnsa2scan.tlsraw import HRR_RANDOM, ServerReply, _parse_server_hello, build_client_hello


class PolicyTests(unittest.TestCase):
    def test_groups(self):
        self.assertEqual(policy.rate_group(514, "MLKEM1024")[0], CNSA2)
        self.assertEqual(policy.rate_group(4589, "SecP384r1MLKEM1024")[0], CNSA2)
        self.assertEqual(policy.rate_group(4588, "X25519MLKEM768")[0], PQC)
        self.assertEqual(policy.rate_group(24, "secp384r1")[0], CNSA1)
        self.assertEqual(policy.rate_group(29, "x25519")[0], WEAK)
        self.assertEqual(policy.rate_group(25497, "X25519Kyber768Draft00")[0], WEAK)

    def test_tls_ciphers(self):
        self.assertEqual(policy.rate_tls13_cipher("TLS_AES_256_GCM_SHA384")[0], CNSA2)
        self.assertEqual(policy.rate_tls13_cipher("TLS_AES_128_GCM_SHA256")[0], WEAK)
        self.assertEqual(policy.rate_tls12_cipher("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")[0], CNSA1)
        self.assertEqual(policy.rate_tls12_cipher("TLS_RSA_WITH_AES_256_GCM_SHA384")[0], WEAK)
        self.assertEqual(policy.rate_tls12_cipher("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384")[0], WEAK)
        self.assertEqual(policy.rate_tls12_cipher("TLS_RSA_WITH_3DES_EDE_CBC_SHA")[0], WEAK)

    def test_certs(self):
        self.assertEqual(policy.rate_cert_key("RSA", 2048)[0], WEAK)
        self.assertEqual(policy.rate_cert_key("RSA", 3072)[0], CNSA1)
        self.assertEqual(policy.rate_cert_key("EC", 384, "secp384r1")[0], CNSA1)
        self.assertEqual(policy.rate_cert_key("EC", 256, "secp256r1")[0], WEAK)
        self.assertEqual(policy.rate_cert_key("ED25519")[0], WEAK)
        self.assertEqual(policy.rate_cert_key("ML-DSA-87")[0], CNSA2)
        self.assertEqual(policy.rate_cert_key("ML-DSA-65")[0], PQC)
        self.assertEqual(policy.rate_cert_signature("sha384WithRSAEncryption")[0], CNSA1)
        self.assertEqual(policy.rate_cert_signature("sha256WithRSAEncryption")[0], WEAK)
        self.assertEqual(policy.rate_cert_signature("ML-DSA-87")[0], CNSA2)

    def test_ssh(self):
        self.assertEqual(policy.rate_ssh_kex("mlkem1024nistp384-sha384")[0], CNSA2)
        self.assertEqual(policy.rate_ssh_kex("mlkem768x25519-sha256")[0], PQC)
        self.assertEqual(policy.rate_ssh_kex("sntrup761x25519-sha512@openssh.com")[0], PQC)
        self.assertEqual(policy.rate_ssh_kex("ecdh-sha2-nistp384")[0], CNSA1)
        self.assertEqual(policy.rate_ssh_kex("curve25519-sha256")[0], WEAK)
        self.assertEqual(policy.rate_ssh_kex("diffie-hellman-group14-sha256")[0], WEAK)
        self.assertEqual(policy.rate_ssh_hostkey("ssh-ed25519")[0], WEAK)
        self.assertEqual(policy.rate_ssh_hostkey("ecdsa-sha2-nistp384")[0], CNSA1)
        self.assertEqual(policy.rate_ssh_cipher("aes256-gcm@openssh.com")[0], CNSA2)
        self.assertEqual(policy.rate_ssh_cipher("chacha20-poly1305@openssh.com")[0], WEAK)
        self.assertEqual(policy.rate_ssh_mac("hmac-sha2-512-etm@openssh.com")[0], CNSA2)


class TargetTests(unittest.TestCase):
    def test_cidr(self):
        self.assertEqual([t.ip for t in expand("192.0.2.0/30")], ["192.0.2.1", "192.0.2.2"])

    def test_range(self):
        self.assertEqual(len(expand("192.0.2.10-20")), 11)

    def test_url_and_hostport(self):
        t = expand("https://127.0.0.1:8443/path")[0]
        self.assertEqual((t.ip, t.port), ("127.0.0.1", 8443))
        t = expand("ssh://127.0.0.1")[0]
        self.assertEqual(t.port, 22)
        t = expand("127.0.0.1:636")[0]
        self.assertEqual(t.port, 636)
        t = expand("[::1]:443")[0]
        self.assertEqual((t.ip, t.port), ("::1", 443))

    def test_ports(self):
        self.assertEqual(parse_ports("22,443,1-3"), [1, 2, 3, 22, 443])
        self.assertIn(443, parse_ports("crypto"))
        with self.assertRaises(ValueError):
            parse_ports("abc")


class TlsEncodingTests(unittest.TestCase):
    def test_client_hello_structure(self):
        rec = build_client_hello("example.com", 0x0303, [0x1302], [514, 4589], tls13=True)
        self.assertEqual(rec[0], 22)
        self.assertEqual(struct.unpack("!H", rec[3:5])[0], len(rec) - 5)
        self.assertEqual(rec[5], 1)  # ClientHello
        self.assertIn(b"example.com", rec)
        self.assertIn(struct.pack("!H", 514), rec)
        self.assertNotIn(len(rec) - 5, range(256, 512))  # padding workaround

    def test_parse_hrr(self):
        body = struct.pack("!H", 0x0303) + HRR_RANDOM + b"\x00" + struct.pack("!H", 0x1302) + b"\x00"
        exts = struct.pack("!HHH", 43, 2, 0x0304) + struct.pack("!HHH", 51, 2, 4588)
        body += struct.pack("!H", len(exts)) + exts
        r = ServerReply()
        _parse_server_hello(body, r)
        self.assertTrue(r.hrr)
        self.assertEqual((r.version, r.group, r.cipher), (0x0304, 4588, 0x1302))


if __name__ == "__main__":
    unittest.main()
