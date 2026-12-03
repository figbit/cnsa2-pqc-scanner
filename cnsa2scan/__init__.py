"""cnsa2scan - Post-Quantum Cryptography (PQC) inventory scanner.

Discovers TLS / SSH / STARTTLS / IPsec-IKE / SMB / DNSSEC / OIDC services and local
certificates, keys, code signatures, trust stores and Wi-Fi settings, and grades every
algorithm against NSA CNSA 2.0 / CNSA 1.0 (CNSS Policy 15), following the NSA
Cybersecurity Advisory "Immediate Actions to Push Toward Post-Quantum"
(PP-26-4956, December 2026).

Not affiliated with or endorsed by the NSA or any government agency.
"""

__version__ = "1.1.0"
__all__ = ["__version__"]
