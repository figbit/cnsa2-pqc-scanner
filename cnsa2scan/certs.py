"""X.509 certificate analysis (key type/size, signature, validity) for the inventory."""

from __future__ import annotations

import datetime as _dt
import hashlib
from typing import List

from . import policy
from .models import CNSA1, INFO, WEAK, Service

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    HAVE_CRYPTOGRAPHY = True
except Exception:  # pragma: no cover - optional at runtime
    HAVE_CRYPTOGRAPHY = False


def _cn(name) -> str:
    try:
        attrs = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        if attrs:
            return str(attrs[0].value)
        return name.rfc4514_string()[:60]
    except Exception:
        return "?"


def _not_after(cert):
    if hasattr(cert, "not_valid_after_utc"):
        return cert.not_valid_after_utc
    return cert.not_valid_after.replace(tzinfo=_dt.timezone.utc)


def _key_info(cert):
    """Return (kind, bits, curve)."""
    try:
        pub = cert.public_key()
    except Exception:
        oid = getattr(cert, "public_key_algorithm_oid", None)
        dotted = getattr(oid, "dotted_string", "")
        if dotted in policy.ML_DSA_OIDS:
            return policy.ML_DSA_OIDS[dotted], 0, ""
        if dotted.startswith(policy.SLH_DSA_PREFIX):
            return "SLH-DSA", 0, ""
        return "UNKNOWN(%s)" % (dotted or "?"), 0, ""
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size, ""
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return "EC", pub.key_size, pub.curve.name
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "ED25519", 256, ""
    if isinstance(pub, ed448.Ed448PublicKey):
        return "ED448", 456, ""
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size, ""
    return type(pub).__name__, 0, ""


def _sig_name(cert) -> str:
    oid = cert.signature_algorithm_oid
    dotted = oid.dotted_string
    if dotted in policy.ML_DSA_OIDS:
        return policy.ML_DSA_OIDS[dotted]
    name = getattr(oid, "_name", "") or dotted
    return name


def analyze_chain(svc: Service, ders: List[bytes], source: str = "", role_prefix: str = "",
                  category: str = "Certificate") -> None:
    """Append certificate findings for every certificate in the served chain."""
    if not ders:
        return
    if not HAVE_CRYPTOGRAPHY:
        svc.add("Certificate", "chain", "%d cert(s)" % len(ders), INFO,
                "Install 'cryptography' for certificate analysis")
        return
    now = _dt.datetime.now(_dt.timezone.utc)
    for idx, der in enumerate(ders):
        try:
            cert = x509.load_der_x509_certificate(der)
        except Exception as exc:
            svc.add(category, "cert #%d" % idx, "unparsable", INFO, str(exc)[:80])
            continue
        role = ("%s #%d" % (role_prefix, idx + 1)) if role_prefix else ("leaf" if idx == 0 else "CA #%d" % idx)
        subject, issuer = _cn(cert.subject), _cn(cert.issuer)
        fp = hashlib.sha256(der).hexdigest()[:16]
        self_signed = cert.subject == cert.issuer
        svc.add(category, "%s: CN=%s" % (role, subject), "X.509", INFO,
                "%s: %s | SHA256:%s%s%s" % ("issuer", issuer, fp,
                                            " | self-signed" if self_signed else "",
                                            " | %s" % source if source and idx == 0 else ""), "A1")
        kind, bits, curve = _key_info(cert)
        rating, comment, action = policy.rate_cert_key(kind, bits, curve)
        if kind == "RSA":
            value = "RSA %d" % bits
        elif kind == "EC":
            value = "ECDSA %s" % curve
        else:
            value = kind
        if idx > 0 and kind == "RSA" and bits < 3072:
            comment += " | CA/root should be RSA 3K or P-384 (A3)"
        svc.add(category, "  %s %s" % (role, "key"), value, rating, comment, action)
        sig = _sig_name(cert)
        rating, comment, action = policy.rate_cert_signature(sig)
        if self_signed and rating in (WEAK, CNSA1):
            rating, comment = INFO, "Self-signed: signature hash is not security relevant (trust comes from the key)"
        svc.add(category, "  %s %s" % (role, "signature"), sig, rating, comment, action)
        days = (_not_after(cert) - now).days
        if days < 0:
            svc.add(category, "  %s %s" % (role, "expiry"), "%d d" % days, WEAK,
                    "EXPIRED", "A4")
        elif days < 30:
            svc.add(category, "  %s %s" % (role, "expiry"), "%d d" % days, CNSA1,
                    "Expires soon - reissue with approved algorithms",
                    "A4")
        elif idx == 0:
            svc.add(category, "  %s %s" % (role, "expiry"),
                    _not_after(cert).strftime("%Y-%m-%d"), INFO, "%d days left" % days, "A4")
