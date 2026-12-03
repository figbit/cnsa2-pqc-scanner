"""Identity credentials: OpenID Connect / OAuth discovery and JWKS signing keys (NSA advisory Action 1 & 4)."""

from __future__ import annotations

import base64
import json
import socket
import ssl
from typing import Dict, Tuple
from urllib.parse import urlparse

from .models import CNSA1, CNSA2, INFO, PQC, WEAK, Service
from .net import Endpoint

WELL_KNOWN = ("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server")


def https_get(ep: Endpoint, path: str, max_bytes: int = 512 * 1024) -> Tuple[int, Dict[str, str], bytes]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = ep.connect()
    with ctx.wrap_socket(raw, server_hostname=ep.sni) as s:
        host = ep.sni or ep.ip
        s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: cnsa2scan\r\nAccept: application/json\r\n"
                   "Accept-Encoding: identity\r\nConnection: close\r\n\r\n" % (path, host)).encode())
        data = b""
        try:
            while len(data) < max_bytes:
                chunk = s.recv(16384)
                if not chunk:
                    break
                data += chunk
        except (socket.timeout, OSError, ssl.SSLError):
            pass
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        return 0, {}, b""
    headers = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        headers[k.strip().lower()] = v.strip()
    if headers.get("transfer-encoding", "").lower() == "chunked":
        out, p = b"", 0
        while p < len(body):
            end = body.find(b"\r\n", p)
            if end < 0:
                break
            try:
                size = int(body[p:end].split(b";")[0], 16)
            except ValueError:
                break
            if size == 0:
                break
            out += body[end + 2:end + 2 + size]
            p = end + 2 + size + 2
        body = out
    return status, headers, body


def _b64len(v: str) -> int:
    return len(base64.urlsafe_b64decode(v + "=" * (-len(v) % 4)))


def rate_jwk(jwk: Dict[str, object]) -> Tuple[str, str, str]:
    kty = str(jwk.get("kty", ""))
    alg = str(jwk.get("alg", ""))
    if kty == "AKP" or alg.startswith("ML-DSA"):
        if alg == "ML-DSA-87":
            return "ML-DSA-87", CNSA2, "ML-DSA-87 token signing key (CNSA 2.0)"
        return alg or "AKP", PQC, "PQC signing key, CNSA 2.0 requires ML-DSA-87"
    if kty == "RSA":
        bits = _b64len(str(jwk.get("n", ""))) * 8
        desc = "RSA %d%s" % (bits, " " + alg if alg else "")
        if bits < 3072:
            return desc, WEAK, "RSA < 3072 token signing key - not CNSA; plan ML-DSA-87"
        if alg in ("RS256", "PS256"):
            return desc, WEAK, "SHA-256 based JWS alg - CNSA needs SHA-384+ (RS384/PS384)"
        return desc, CNSA1, "RSA >= 3072 (CNSA 1.0, quantum-vulnerable) - plan ML-DSA-87"
    if kty == "EC":
        crv = str(jwk.get("crv", ""))
        if crv in ("P-384", "P-521"):
            return "EC %s" % crv, CNSA1, "ECDSA P-384/521 (CNSA 1.0, quantum-vulnerable) - plan ML-DSA-87"
        return "EC %s" % crv, WEAK, "Curve not CNSA approved (P-384 required)"
    if kty == "OKP":
        return "OKP %s" % jwk.get("crv", ""), WEAK, "EdDSA token signing - not approved in CNSA"
    if kty == "oct":
        return "symmetric (oct)", INFO, "Symmetric key published in JWKS - verify this is intended"
    return kty or "?", WEAK, "Unknown key type"


def analyze_oidc(ep: Endpoint, svc: Service) -> bool:
    """Look for an OIDC / OAuth issuer on this HTTPS service and grade its token signing keys."""
    for path in WELL_KNOWN:
        try:
            status, headers, body = https_get(ep, path)
        except Exception:
            return False
        if status != 200 or "json" not in headers.get("content-type", "") and not body.lstrip().startswith(b"{"):
            continue
        try:
            conf = json.loads(body.decode("utf-8", "replace"))
        except ValueError:
            continue
        if not isinstance(conf, dict) or "issuer" not in conf:
            continue
        svc.add("Identity", "OIDC/OAuth issuer", str(conf.get("issuer"))[:60], INFO,
                "Identity provider found (%s) - identity credentials are in scope of NSA Action 1" % path, "A1")
        algs = conf.get("id_token_signing_alg_values_supported") or []
        if algs:
            pq = [a for a in algs if str(a).startswith("ML-DSA")]
            strong = [a for a in algs if a in ("ES384", "ES512", "RS384", "RS512", "PS384", "PS512")]
            rating = CNSA2 if "ML-DSA-87" in algs else PQC if pq else CNSA1 if strong else WEAK
            svc.add("Identity", "ID token signing algs", ",".join(map(str, algs))[:40], rating,
                    "Advertised JWS algorithms; add ML-DSA-87 when your IdP supports it", "A4")
        jwks_uri = str(conf.get("jwks_uri", ""))
        u = urlparse(jwks_uri)
        if not jwks_uri or (u.hostname and ep.sni and u.hostname.lower() != ep.sni.lower()):
            if jwks_uri:
                svc.add("Identity", "JWKS", jwks_uri[:60], INFO, "JWKS on another host - scan it separately", "A1")
            return True
        try:
            status, _h, body = https_get(ep, u.path + ("?" + u.query if u.query else ""))
            keys = json.loads(body.decode("utf-8", "replace")).get("keys", []) if status == 200 else []
        except Exception:
            keys = []
        for jwk in keys[:20]:
            if not isinstance(jwk, dict) or jwk.get("use") == "enc":
                continue
            desc, rating, comment = rate_jwk(jwk)
            svc.add("Identity", "JWKS key %s" % str(jwk.get("kid", "?"))[:16], desc, rating, comment, "A4")
        return True
    return False
