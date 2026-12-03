"""Tests for the IKE, SMB, local-file, DNS parsing and export modules using fake local servers / fixtures."""

import csv
import datetime
import json
import os
import socket
import struct
import tempfile
import threading
import unittest

from cnsa2scan import dnssec, exports, ike_scan, local_scan, oidc, smb_scan
from cnsa2scan.models import CNSA1, CNSA2, PQC, WEAK, Service

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.hazmat.primitives.serialization import pkcs7
    from cryptography.x509.oid import NameOID

    HAVE_CRYPTO = True
except ImportError:  # pragma: no cover
    HAVE_CRYPTO = False


# --------------------------------------------------------------------------- fake IKEv2 responder

def _parse_request(data):
    """Return (offered transforms per type from all proposals, ke_group)."""
    offered, ke = {}, 0
    nxt, p = data[16], 28
    while nxt and p + 4 <= len(data):
        ptype = nxt
        nxt, _c, plen = struct.unpack_from("!BBH", data, p)
        body = data[p + 4:p + plen]
        if ptype == 33:
            q = 0
            while q < len(body):
                plen2 = struct.unpack_from("!H", body, q + 2)[0]
                ntrans = body[q + 7]
                t = q + 8
                for _ in range(ntrans):
                    tlen = struct.unpack_from("!H", body, t + 2)[0]
                    ttype, tid = body[t + 4], struct.unpack_from("!H", body, t + 6)[0]
                    keylen = struct.unpack_from("!H", body, t + 10)[0] if tlen > 8 else 0
                    offered.setdefault(ttype, []).append((tid, keylen))
                    t += tlen
                q += plen2
        elif ptype == 34:
            ke = struct.unpack_from("!H", body, 0)[0]
        p += plen
    return offered, ke


def fake_ike_responder(sock, supported_dh=(20, 14), supported_addke=(37,), ppk=True):
    while True:
        try:
            data, addr = sock.recvfrom(65535)
        except OSError:
            return
        if data[17] != 0x20:            # IKEv1 -> ignore (disabled)
            continue
        offered, ke = _parse_request(data)
        dh = [g for g, _ in offered.get(4, []) if g in supported_dh]
        encr = [e for e in offered.get(1, []) if e == (20, 256) or e == (12, 256)]
        prf = [x for x in offered.get(2, []) if x[0] in (6, 7)]
        addke = [a for a, _ in offered.get(6, []) if a in supported_addke or a == 0]
        if 6 in offered and not addke:
            dh = []
        hdr = data[:8] + os.urandom(8)
        if not dh or not encr or not prf:
            payload = struct.pack("!BBH", 0, 0, 8) + struct.pack("!BBH", 0, 0, 14)
            first = 41
        elif ke != dh[0]:
            payload = struct.pack("!BBH", 0, 0, 10) + struct.pack("!BBHH", 0, 0, 17, dh[0])
            first = 41
        else:
            chosen = [(1, encr[0][0], encr[0][1]), (2, prf[0][0], 0), (4, dh[0], 0)]
            if encr[0][0] == 12:
                chosen.insert(2, (3, 13, 0))
            if addke and addke[0]:
                chosen.append((6, addke[0], 0))
            trans = b"".join(ike_scan._transform(t, i, k, idx == len(chosen) - 1) for idx, (t, i, k) in enumerate(chosen))
            prop = struct.pack("!BBHBBBB", 0, 0, 8 + len(trans), 1, 1, 0, len(chosen)) + trans
            chain = [(33, prop), (34, struct.pack("!HH", dh[0], 0) + b"\x01" * 96), (40, os.urandom(32))]
            if ppk:
                chain.append(ike_scan._notify(16435))
            chain.append(ike_scan._notify(16431, struct.pack("!HHH", 2, 3, 4)))
            first, payload = ike_scan._payloads(chain)
        resp = hdr + struct.pack("!BBBBII", first, 0x20, 34, 0x20, 0, 28 + len(payload)) + payload
        sock.sendto(resp, addr)


class IkeTests(unittest.TestCase):
    def test_roundtrip_and_fake_responder(self):
        pkt = ike_scan.build_sa_init(os.urandom(8), ike_scan._proposals(), 20)
        offered, ke = _parse_request(pkt)
        self.assertEqual(ke, 20)
        self.assertIn((37, 0), offered[6])
        self.assertIn((22, 0), offered[4])

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        threading.Thread(target=fake_ike_responder, args=(sock,), daemon=True).start()
        svc = Service("127.0.0.1", "127.0.0.1", port)
        try:
            found = ike_scan.analyze_ike("127.0.0.1", svc, timeout=0.5, ports=(port,))
        finally:
            sock.close()
        self.assertTrue(found)
        r = {f.item: f.rating for f in svc.findings}
        self.assertEqual(r["IKEv2"], CNSA2)
        self.assertEqual(r["IKEv2 ECP-384"], CNSA1)
        self.assertEqual(r["IKEv2 MODP-2048"], WEAK)
        self.assertEqual(r["IKEv2 ADDKE ML-KEM-1024"], CNSA2)
        self.assertEqual(r["IKEv2 USE_PPK (RFC 8784)"], PQC)
        self.assertEqual(r["IKEv2 AES-GCM-16-256"], CNSA2)
        self.assertNotIn("IKEv2 MODP-1024-160 (grp 22)", r)
        self.assertEqual(svc.pqc_kex[0], "IKEv2 ADDKE ML-KEM-1024")


# --------------------------------------------------------------------------- fake SMB server

def fake_smb(listener):
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        try:
            data = smb_scan._read_nbss(conn)
            if data[:4] != b"\xfeSMB":
                conn.close()
                continue
            ciphers, signing = [], []
            ctx_off, ctx_cnt = struct.unpack_from("<IH", data, 64 + 28)
            p = ctx_off
            for _ in range(ctx_cnt):
                ctype, dlen = struct.unpack_from("<HH", data, p)
                d = data[p + 8:p + 8 + dlen]
                vals = [struct.unpack_from("<H", d, 2 + 2 * i)[0] for i in range(struct.unpack_from("<H", d, 0)[0])]
                if ctype == 2:
                    ciphers = vals
                elif ctype == 8:
                    signing = vals
                p += 8 + dlen
                p += (8 - p % 8) % 8
            chosen_c = [c for c in ciphers if c in (4, 2)][:1]
            chosen_s = [s for s in signing if s in (2, 1)][:1]
            ctxs = [smb_scan._ctx(2, struct.pack("<HH", 1, chosen_c[0]) if chosen_c else struct.pack("<HH", 1, 0)),
                    smb_scan._ctx(8, struct.pack("<HH", 1, chosen_s[0]) if chosen_s else struct.pack("<HH", 1, 0))]
            blob = ctxs[0] + b"\x00" * ((8 - len(ctxs[0]) % 8) % 8) + ctxs[1]
            body = struct.pack("<HHHH16sIIIIQQHHI", 65, 0x03, 0x0311, 2, b"S" * 16, 0x40, 65536, 65536, 65536, 0, 0,
                               128, 0, 128)
            header = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, b"\x00" * 16)
            msg = header + body
            msg += b"\x00" * (128 - len(msg)) + blob
            conn.sendall(struct.pack("!I", len(msg)) + msg)
        except Exception:
            pass
        finally:
            conn.close()


class SmbTests(unittest.TestCase):
    def test_fake_smb(self):
        ls = socket.socket()
        ls.bind(("127.0.0.1", 0))
        ls.listen(20)
        port = ls.getsockname()[1]
        threading.Thread(target=fake_smb, args=(ls,), daemon=True).start()
        svc = Service("127.0.0.1", "127.0.0.1", port)
        try:
            self.assertTrue(smb_scan.analyze_smb("127.0.0.1", port, 2, svc))
        finally:
            ls.close()
        r = {f.item: f.rating for f in svc.findings}
        self.assertEqual(r["SMB 3.1.1"], CNSA1)
        self.assertEqual(r["SMB encryption AES-256-GCM"], CNSA2)
        self.assertEqual(r["SMB encryption AES-128-GCM"], WEAK)
        self.assertNotIn("SMB encryption AES-128-CCM", r)
        self.assertIn("SMB signing AES-GMAC", r)


# --------------------------------------------------------------------------- local files

@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class LocalFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "code signer")])
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "issuing CA")])
        now = datetime.datetime.now(datetime.timezone.utc)
        self.cert = (x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(key.public_key())
                     .serial_number(7).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=90))
                     .sign(key, hashes.SHA256()))
        self.key = key

    def _write(self, name, data):
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def test_pem_cert_and_keys(self):
        pem = self.cert.public_bytes(serialization.Encoding.PEM)
        ec_key = ec.generate_private_key(ec.SECP384R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        self._write("server.pem", pem + ec_key)
        svc = local_scan.analyze_file(os.path.join(self.tmp, "server.pem"))
        values = {(f.value, f.rating) for f in svc.findings}
        self.assertIn(("RSA 2048", WEAK), values)
        self.assertIn(("ECDSA secp384r1", CNSA1), values)

    def test_ssh_pub(self):
        self._write("id_ed25519.pub", b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDk2s0mWv3cXl2pQyyhdh7lNSZp2bL9cVZn6m0mTe+Vf x\n")
        svc = local_scan.analyze_file(os.path.join(self.tmp, "id_ed25519.pub"))
        self.assertEqual(svc.findings[0].rating, WEAK)

    def test_authenticode_pe(self):
        cms = (pkcs7.PKCS7SignatureBuilder().set_data(b"pe-image-hash").add_signer(self.cert, self.key, hashes.SHA256())
               .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature]))
        pe_off = 0x80
        opt = pe_off + 24
        dd = opt + 112
        sec_off = 0x200
        img = bytearray(sec_off)
        img[0:2] = b"MZ"
        struct.pack_into("<I", img, 0x3C, pe_off)
        img[pe_off:pe_off + 4] = b"PE\x00\x00"
        struct.pack_into("<H", img, opt, 0x20B)
        wc = struct.pack("<IHH", 8 + len(cms), 0x0200, 2) + cms
        struct.pack_into("<II", img, dd + 32, sec_off, len(wc))
        self._write("tool.exe", bytes(img) + wc)
        results = local_scan.scan_paths([self.tmp])
        exe = [s for s in results if s.target.endswith("tool.exe")][0]
        r = {(f.item.strip(), f.value): f.rating for f in exe.findings}
        self.assertEqual(r[("Authenticode digest", "SHA256")], WEAK)
        self.assertEqual(r[("signer cert #1 key", "RSA 2048")], WEAK)


class ParserTests(unittest.TestCase):
    def test_dnskey_parse(self):
        q = dnssec.build_query("example.com", 48, 0x1234)
        key = b"\x03\x01\x00\x01" + b"\xaa" * 384                          # RSA 3072, e=65537
        rdata = struct.pack("!HBB", 257, 3, 10) + key
        ans = b"\xc0\x0c" + struct.pack("!HHIH", 48, 1, 300, len(rdata)) + rdata
        msg = struct.pack("!HHHHHH", 0x1234, 0x81A0, 1, 1, 0, 0) + q[12:q.index(b"\x00\x00\x29")] + ans
        keys, ad = dnssec.parse_dnskeys(msg)
        self.assertEqual(keys, [(257, 10, 3072)])
        self.assertTrue(ad)
        self.assertEqual(dnssec.rate_alg(10, 3072)[0], CNSA1)
        self.assertEqual(dnssec.rate_alg(13, 256)[0], WEAK)

    def test_jwk_rating(self):
        self.assertEqual(oidc.rate_jwk({"kty": "AKP", "alg": "ML-DSA-87"})[1], CNSA2)
        self.assertEqual(oidc.rate_jwk({"kty": "EC", "crv": "P-384"})[1], CNSA1)
        self.assertEqual(oidc.rate_jwk({"kty": "RSA", "n": "A" * 342, "alg": "RS256"})[1], WEAK)


class ExportTests(unittest.TestCase):
    def test_cbom_and_plan(self):
        s = Service("vpn.example", "203.0.113.5", 500, proto="udp", service="ike", label="IPsec IKE",
                    internet_facing=True)
        s.add("Protocol", "IKEv1", "ENABLED", WEAK, "deprecated", "A2")
        s.add("KeyExchange", "IKEv2 MODP-2048", "accepted", WEAK, "weak", "A2")
        t = Service("web.example", "203.0.113.6", 443, service="tls", label="HTTPS")
        t.add("KeyExchange", "X25519MLKEM768", "TLS 1.3", PQC, "hybrid", "A2")
        tmp = tempfile.mkdtemp()
        exports.export_cbom([s, t], os.path.join(tmp, "c.json"))
        with open(os.path.join(tmp, "c.json")) as fh:
            bom = json.load(fh)
        self.assertEqual(bom["specVersion"], "1.6")
        names = [c["name"] for c in bom["components"]]
        self.assertIn("X25519MLKEM768", names)
        lvl = [c for c in bom["components"] if c["name"] == "X25519MLKEM768"][0]
        self.assertEqual(lvl["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 3)
        exports.export_plan([s, t], os.path.join(tmp, "p.csv"))
        with open(os.path.join(tmp, "p.csv"), encoding="utf-8-sig") as fh:
            rows = list(csv.reader(fh))
        self.assertEqual(len(rows), 2)
        self.assertIn("Disable IKEv1", rows[1][exports.PLAN_FIELDS.index("proposed_path")])
        self.assertEqual(rows[1][exports.PLAN_FIELDS.index("internet_facing")], "yes")


if __name__ == "__main__":
    unittest.main()
