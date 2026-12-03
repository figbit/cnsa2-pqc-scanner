# cnsa2scan: CNSA 2.0 Post-Quantum Cryptography Inventory Scanner

**Find every place your organisation still uses cryptography that a quantum computer will break, and get a colour-coded CNSA 2.0 / PQC readiness report, a CycloneDX CBOM and a ready-to-fill mitigation plan.**

`cnsa2scan` is an interactive, cross-platform (Windows, macOS, Linux) Python terminal tool for **cryptographic inventory and post-quantum (PQC) migration**. It implements the **NSA Cybersecurity Advisory *"Immediate Actions to Push Toward Post-Quantum"* (PP-26-4956, December 2026)**. Its first action is *"inventory where cryptography is currently used"*, covering TLS, IPsec, SSH, PKI/certificates, code signing, Wi-Fi and identity credentials. For each of these, the tool records which algorithms are used for **key establishment, signatures and certificates** and flags what is not approved in **CNSA 2.0 / CNSA 1.0 (CNSS Policy 15)**.

| Rating | Meaning | Examples |
|---|---|---|
| 🟢 **CNSA 2.0** | Post-quantum / CNSA 2.0 approved | ML-KEM-1024, SecP384r1MLKEM1024, ML-DSA-87, AES-256, SHA-384/512 |
| 🟢 **PQC** | Quantum-resistant hybrid, but not CNSA 2.0 parameters | X25519MLKEM768, mlkem768x25519-sha256, sntrup761, IKEv2 PPK |
| 🟡 **CNSA 1.0** | Classical and approved for now, but quantum-vulnerable; plan the migration | P-384, RSA ≥ 3072, TLS 1.2 AES-256-GCM-SHA384 |
| 🔴 **WEAK** | Not approved, deprecated or broken | RSA-2048, P-256, X25519, Ed25519, SHA-1/SHA-256 signatures, AES-128, TLS ≤ 1.1, IKEv1, DH groups 22-24, SMB1 |

Every finding has a plain-language comment and the NSA action it belongs to (**A1** to **A6**).

> Not affiliated with, endorsed by, or produced by the NSA or any government agency. The tool implements public guidance only.

---

## What it scans

### Network (remote, unauthenticated)

| Module | What it does | NSA action |
|---|---|---|
| **TLS** (any port) | SSL 3.0 to TLS 1.3. Every TLS 1.3 group, including **ML-KEM-512/768/1024, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024**, obsolete Kyber drafts and the server-preferred group. Full TLS 1.2 cipher suite enumeration over all IANA suites, ECDHE curves, DHE size, dual RSA/ECDSA certificates, full certificate chain, trust status. | A2, A4 |
| **STARTTLS** | SMTP, IMAP, POP3, FTP, LDAP, XMPP (client and server), NNTP, ManageSieve, MySQL, PostgreSQL, RDP (X.224). | A2 |
| **SSH** | Banner and KEXINIT: kex (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `mlkem1024nistp384-sha384`, ...), host keys, ciphers, MACs, strict-kex. | A2, A4 |
| **IPsec / IKE** (UDP 500/4500) | IKEv2 IKE_SA_INIT probing. DH groups, including the deprecated **groups 22-24** named in the advisory. **RFC 9370 ML-KEM additional key exchanges**, **RFC 8784 PPK**, RFC 9242 intermediate exchange, ENCR/PRF/INTEG, RFC 7427 signature hashes, vendor IDs. **IKEv1** detection. | A2, A6 |
| **SMB** (445) | SMB1 exposure, highest dialect, SMB 3.1.1 encryption ciphers (AES-128/256-GCM/CCM), signing algorithms, signing required. | A2 |
| **DNSSEC** | DNSKEY algorithms and sizes (KSK/ZSK) of every host name's zone. | A4 |
| **Identity (OIDC / OAuth)** | `/.well-known/openid-configuration`: ID token signing algorithms and **JWKS signing keys** (RSA size, curve, EdDSA, ML-DSA). | A1, A4 |
| **Products** | OpenSSH, Dropbear and OpenSSL versions from banners and headers, with notes on whether they can do PQC. | A1, A5 |
| **Exposure** | Internet-facing (public IP) flag and remediation priority score. Cleartext HTTP, FTP, Telnet, POP3 and IMAP are flagged. | A1 |

### Local (this machine, files and folders)

| Module | What it does | NSA action |
|---|---|---|
| **Crypto libraries** | OS, Python TLS library, OpenSSL CLI and whether it supports **ML-KEM / ML-DSA**, OpenSSH client version. | A1, A5 |
| **Roots of trust** | System trust store (Windows, macOS, Linux) grouped by key type and size; flags missing PQC roots. | A3 |
| **SSH config & keys** | `sshd_config` / `ssh_config` algorithm lists, host keys, user keys. | A2, A4 |
| **IPsec / VPN config** | strongSwan / Libreswan `ike=`, `esp=` and `proposals` lines, IKEv1 usage. | A2, A6 |
| **Wi-Fi** | Current network security (WPA2, WPA3, WPA3-Enterprise 192-bit). | A1 |
| **Certificates & keys** | PEM/DER/PKCS#7/PKCS#12, CSRs, public and private keys (only the type is reported, never the key material), OpenSSH keys, **Java keystores (JKS/JCEKS)**, **OpenPGP** keys including PQC composites. | A4 |
| **Code signing** | **Windows Authenticode** (PE), **Apple Mach-O** code signatures and code-directory hashes, **JAR/APK** v1 signatures, **PowerShell** signature blocks: digest algorithm and signer chain. | A4 |

### Outputs

* **Colour terminal report** with a built-in, colour-preserving `more` pager (Space, Enter, b, a, q) that works the same on Windows, macOS and Linux.
* **Executive summary**: PQC readiness percentage, priority list (internet-facing first), certificates and keys to reissue, signing, roots, deprecated protocols, software to update.
* **CSV** inventory (Excel friendly, with `owner`/`notes` columns), **TXT**, **JSON**.
* **CycloneDX 1.6 CBOM**: a cryptographic bill of materials with algorithms, protocols, NIST quantum security levels and occurrences.
* **Mitigation plan / POA&M CSV** for NSA Action 6: priority, system, owner, internet-facing, affected algorithms, PQC key exchange status, auto-generated proposed path, plus empty isolation and milestone columns for you to fill.
* **CI/CD gate**: one-shot mode exits with code `2` if anything is red.

## Install

Requires Python 3.8+. The only dependency is `cryptography` (plus `colorama` on Windows).

```bash
git clone https://github.com/<you>/cnsa2-pqc-scanner.git
cd cnsa2-pqc-scanner
pip install .
```

```bash
cnsa2scan
```

You can also run it without installing:

```bash
pip install -r requirements.txt
python -m cnsa2scan
```

On Windows, use `py -m cnsa2scan` in Windows Terminal or PowerShell.

## Usage

### Interactive (default)

```text
$ cnsa2scan
  1) Scan a single target (IP / host name / URL)
  2) Scan an IP block (CIDR 10.0.0.0/24 or range 10.0.0.1-50)
  3) Scan targets from a file (one per line)
  4) Scan THIS machine (crypto libraries, SSH, trust store, Wi-Fi, IPsec, keys)
  5) Scan files / folders (certificates, keys, keystores, code signing)
  6) Show last results again
  7) Export last results (CSV / TXT / JSON / CBOM / mitigation plan)
  8) Settings
  9) CNSA 2.0 / NSA advisory reference
  0) Quit
```

### One-shot / automation

```bash
cnsa2scan -t example.com                                   # 'crypto' port profile + UDP 500/4500 + DNSSEC
cnsa2scan -t https://portal.example.com:8443               # only that port
cnsa2scan -t 10.0.0.0/24 --csv inv.csv --cbom inv.cdx.json --plan poam.csv --owner "DC-1"
cnsa2scan -f targets.txt -p 22,443,500,3389 --txt report.txt --no-pager
cnsa2scan --local --path /etc/ssl --path ~/release-artifacts --csv local.csv
cnsa2scan --path "C:\Program Files\MyApp" --path C:\certs --plan local-poam.csv
```

| Option | Meaning |
|---|---|
| `-t/--target` | IP, host, URL, `host:port`, `[v6]:port`, CIDR or range. Repeatable and comma-separated. |
| `-f/--file` | Target list file (`#` comments allowed). |
| `-p/--ports` | `auto` (default), `quick`, `crypto`, `web`, `all`, `1-1024`, `22,443,500`. |
| `--local` | Inventory this machine. |
| `--path`, `--all-files` | Scan files and folders. `--all-files` also inspects files without a known extension. |
| `--csv/--txt/--json/--cbom/--plan` | Write exports. |
| `--quick` | Skip full suite, group and transform enumeration. |
| `--no-ike`, `--no-dnssec`, `--no-oidc`, `--dns-server` | Module control. |
| `--timeout`, `--connect-timeout`, `--threads`, `--scan-threads` | Tuning. |
| `--no-color`, `--no-pager` | Output options. |

### Sample output (abridged)

```text
##### google.com (192.178.24.174) ###########################################
  +-- Port 192.178.24.174:443/tcp  HTTPS  [gws]
  |   [ CNSA 2.0 ] Protocol     TLS 1.3                  supported   Target protocol; required for ML-KEM / PQC key exchange (A2)
  |   [ WEAK     ] Protocol     TLS 1.1                  supported   Deprecated protocol - disable it (A2/A6)
  |   [ CNSA 2.0 ] KeyExchange  MLKEM1024                TLS 1.3     Pure ML-KEM-1024 - CNSA 2.0 key establishment (A2)
  |   [ PQC      ] KeyExchange  X25519MLKEM768           TLS 1.3     Quantum-resistant hybrid, but not CNSA 2.0 parameters (A2)
  |   [ WEAK     ] Certificate    leaf key               ECDSA secp256r1  Curve not approved (only P-384/P-521) - reissue (A4)
  |   [ CNSA 2.0 ] Verdict      Quantum-safe key exchange YES (CNSA 2.0 grade)
##### Local system build-01 #################################################
  +-- Check Roots of trust (system trust store)
  |   [ WEAK     ] TrustStore   roots: RSA 2048          42          RSA < 3072 - below CNSA 1.0 (A3)
  |   [ WEAK     ] TrustStore   PQC roots (ML-DSA)       0           No post-quantum roots of trust yet (A3)
==============================================================================
  EXECUTIVE SUMMARY
  Post-quantum key exchange readiness: [##########################------] 66% (4/6)
  PRIORITY - no PQC key exchange (harvest-now-decrypt-later risk), highest priority first:
    - [p8] vpn.example.com:500/udp IPsec IKE  -> no ML-KEM ADDKE / PPK  (internet-facing)
    - [p6] 10.0.0.12:3389/tcp RDP STARTTLS    -> no TLS 1.3
```

## Grading rules (summary)

| Area | 🟢 CNSA 2.0 / PQC | 🟡 CNSA 1.0 (interim) | 🔴 Not approved |
|---|---|---|---|
| TLS version | TLS 1.3 | TLS 1.2 | SSL 3.0, TLS 1.0, 1.1 |
| TLS 1.3 group | MLKEM1024, SecP384r1MLKEM1024; X25519MLKEM768, SecP256r1MLKEM768 (hybrid) | secp384r1, secp521r1, ffdhe3072+ | x25519, x448, secp256r1, ffdhe2048, Kyber drafts |
| IKE | IKEv2 + ML-KEM-1024 ADDKE; ML-KEM-768 / PPK (hybrid) | ECP-384/521, MODP ≥ 3072 | IKEv1, MODP < 3072, groups 22-24, Curve25519, ECP-256 |
| Symmetric | AES-256 (GCM/CCM/CTR/CBC in IPsec), SHA-384/512 | TLS 1.2 ECDHE/DHE + AES_256_GCM_SHA384 | AES-128, ChaCha20, 3DES, RC4, CBC in TLS, static RSA |
| Signatures / certificates / keys | ML-DSA-87 (ML-DSA-44/65, SLH-DSA = PQC) | RSA ≥ 3072, ECDSA P-384/P-521, SHA-384/512 | RSA < 3072, P-256, Ed25519/Ed448, DSA, SHA-1/SHA-256 |
| SSH | mlkem1024nistp384-sha384; mlkem768x25519, sntrup761 (hybrid); aes256-gcm, hmac-sha2-512 | ecdh-sha2-nistp384/521, DH group16/18-sha512, ECDSA P-384 host keys | curve25519, nistp256, group14/1, ssh-rsa, ssh-ed25519, chacha20, hmac-sha2-256 |
| DNSSEC | (no PQC algorithm standardised yet) | ECDSAP384SHA384, RSASHA512 ≥ 3072 | RSASHA1, RSASHA256, ECDSAP256SHA256, ED25519/448 |
| Wi-Fi | (no PQC standard yet) | WPA3-Enterprise 192-bit | WPA3-Personal, WPA2, WEP, open |

Sources: NSA CSA PP-26-4956 Appendix (CNSA 2.0 Table I and CNSA 1.0 Table II, CNSS Policy 15), RFC 10024 (PQ/T hybrid TLS), draft-becker-cnsa2-tls-profile, RFC 9370 and RFC-ietf-ipsecme-ikev2-mlkem (ML-KEM in IKEv2), RFC 8784 (PPK), RFC 9395 (IKEv1 deprecation), RFC 8624 (DNSSEC algorithms), and the IANA TLS and IKEv2 registries.

## How it works

* **TLS:** raw ClientHello probes, the same technique used by [testssl.sh](https://github.com/testssl/testssl.sh) and [sslyze](https://github.com/nabla-c0d3/sslyze). To test a TLS 1.3 group, the tool offers only that group with an empty `key_share`. A server that supports the group must answer with a HelloRetryRequest that names it. This detects ML-KEM support even if your local OpenSSL has no PQC.
* **SSH:** like [ssh-audit](https://github.com/jtesta/ssh-audit), the tool reads the server's `SSH_MSG_KEXINIT`. There is no login.
* **IKE:** like [ike-scan](https://github.com/royhills/ike-scan), the tool sends IKE_SA_INIT requests with chosen transforms. The responder's SA, INVALID_KE_PAYLOAD or NO_PROPOSAL_CHOSEN answer reveals what it supports. No tunnel is ever established.
* **SMB:** unauthenticated NEGOTIATE with SMB 3.1.1 negotiate contexts.
* **Local:** pure-Python parsers for PE, Mach-O, JKS and OpenPGP, plus `cryptography` for X.509, PKCS#7 and PKCS#12. Private key material is never printed.

## Limitations and roadmap

* SSH RSA host key size is not measured remotely. The tool reminds you to verify it with `ssh-keyscan`.
* QUIC/HTTP3, DTLS, OpenVPN and WireGuard are not probed yet. WireGuard is Curve25519-only, so record it as 🔴.
* APK v2/v3 signing blocks, MSI and RPM/DEB package signatures are not parsed yet. OpenPGP keys are.
* Kerberos/NTLM and SNMPv3 need credentials and are out of scope.
* Planned: HTML report, QUIC probe, Windows SChannel registry audit.

## Legal

Only scan systems you own or are explicitly authorised to test. The tool performs normal TLS/SSH/IKE/SMB handshakes and TCP connect scans, but port scanning networks you do not own may be illegal in your jurisdiction.

## License

MIT
