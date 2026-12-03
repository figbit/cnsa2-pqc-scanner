"""Integration tests against throw-away local TLS and SSH servers on 127.0.0.1 (no internet needed)."""

import datetime
import os
import socket
import ssl
import struct
import tempfile
import threading
import unittest

from cnsa2scan.models import CNSA1, CNSA2, PQC, WEAK
from cnsa2scan.report import export_csv, export_json, export_txt, render
from cnsa2scan.scanner import Options, analyze_port
from cnsa2scan.targets import Target

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    HAVE_CRYPTO = False


def _make_cert(tmp):
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365)).sign(key, hashes.SHA384()))
    cert_path, key_path = os.path.join(tmp, "c.pem"), os.path.join(tmp, "k.pem")
    with open(cert_path, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as fh:
        fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    return cert_path, key_path


class _Server(threading.Thread):
    def __init__(self, handler):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(50)
        self.port = self.sock.getsockname()[1]
        self.handler = handler

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        try:
            conn.settimeout(5)
            self.handler(conn)
        except Exception:
            pass
        finally:
            conn.close()

    def stop(self):
        self.sock.close()


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class LocalTlsTest(unittest.TestCase):
    def test_tls_server(self):
        tmp = tempfile.mkdtemp()
        cert, key = _make_cert(tmp)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)

        def handler(conn):
            with ctx.wrap_socket(conn, server_side=True) as s:
                s.recv(1)

        srv = _Server(handler)
        srv.start()
        try:
            svc = analyze_port(Target("localhost", "127.0.0.1"), srv.port, Options(ports=[srv.port], timeout=3))
        finally:
            srv.stop()
        self.assertEqual(svc.service, "tls", svc.error)
        found = {(f.category, f.item.strip(), f.value): f.rating for f in svc.findings}
        self.assertEqual(found.get(("Protocol", "TLS 1.2", "supported")), CNSA1)
        self.assertNotIn(("Protocol", "TLS 1.0", "supported"), found)
        self.assertTrue(any(k[0] == "Certificate" and k[2] == "ECDSA secp384r1" and v == CNSA1
                            for k, v in found.items()), found)
        if ssl.HAS_TLSv1_3:
            self.assertEqual(found.get(("Protocol", "TLS 1.3", "supported")), CNSA2)
        lines = render([svc], 120)
        self.assertTrue(any("localhost" in ln for ln in lines))
        for exporter, ext in ((export_csv, "csv"), (export_txt, "txt"), (export_json, "json")):
            path = os.path.join(tmp, "out." + ext)
            exporter([svc], path)
            self.assertGreater(os.path.getsize(path), 100)


class LocalSshTest(unittest.TestCase):
    def test_ssh_kexinit(self):
        lists = ["mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp384,kex-strict-s-v00@openssh.com",
                 "ssh-ed25519,ecdsa-sha2-nistp384", "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com",
                 "aes256-gcm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
                 "none", "none", "", ""]
        payload = b"\x14" + os.urandom(16)
        for item in lists:
            payload += struct.pack("!I", len(item)) + item.encode()
        payload += b"\x00" + b"\x00\x00\x00\x00"
        pad = 8 - ((len(payload) + 5) % 8) + 4
        packet = struct.pack("!IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad

        def handler(conn):
            conn.sendall(b"SSH-2.0-OpenSSH_9.9 test\r\n")
            conn.recv(100)
            conn.sendall(packet)

        srv = _Server(handler)
        srv.start()
        try:
            svc = analyze_port(Target("127.0.0.1", "127.0.0.1"), srv.port, Options(ports=[srv.port], timeout=3))
        finally:
            srv.stop()
        self.assertEqual(svc.service, "ssh", svc.error)
        r = {f.item: f.rating for f in svc.findings}
        self.assertEqual(r["mlkem768x25519-sha256"], PQC)
        self.assertEqual(r["curve25519-sha256"], WEAK)
        self.assertEqual(r["ecdh-sha2-nistp384"], CNSA1)
        self.assertEqual(r["aes256-gcm@openssh.com"], CNSA2)
        self.assertNotIn("kex-strict-s-v00@openssh.com", r)
        self.assertTrue(any(f.category == "Verdict" and f.rating == PQC for f in svc.findings))


if __name__ == "__main__":
    unittest.main()
