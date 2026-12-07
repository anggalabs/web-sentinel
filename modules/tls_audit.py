"""
TLS/SSL & Certificate Security Audit Module (Module 10).
Pure Python standard library (ssl, socket, datetime).

Inspects:
- Certificate expiration (expired / expiring within 30 days)
- Hostname / SAN mismatch & self-signed certificates
- Subject Alternative Names (SANs) — extracts in-scope subdomains for correlation
- Deprecated TLS protocol versions (TLSv1.0 / TLSv1.1 / SSLv*)
- Weak cipher suites (RC4, 3DES, DES, NULL, EXPORT, MD5)
"""

import ssl
import socket
import datetime
from urllib.parse import urlparse

from core.config import DEFAULT_TIMEOUT
from core.ui import print_info, print_success, print_warning, print_danger, print_table, Colors

WEAK_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1")
WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "ANON")


def _flatten_dn(dn_tuples) -> dict:
    """Convert ssl cert subject/issuer tuple-of-tuples to a flat dict."""
    out = {}
    for rdn in dn_tuples or ():
        for k, v in rdn:
            out[k] = v
    return out


def _matches_hostname(hostname: str, pattern: str) -> bool:
    """RFC-style hostname / wildcard SAN match."""
    h = (hostname or "").lower().rstrip(".")
    p = (pattern or "").lower().rstrip(".")
    if not h or not p:
        return False
    if p == h:
        return True
    if p.startswith("*."):
        suffix = p[1:]  # '.example.com'
        if h.endswith(suffix) and "." not in h[: -len(suffix)]:
            return True
    return False


def analyze_tls_metadata(
    cert: dict,
    protocol: str,
    cipher: tuple,
    hostname: str,
    now_ts: float = None,
    verified: bool = True,
    verify_error: str = None,
) -> dict:
    """Pure analyzer for TLS handshake metadata and certificate dict (testable offline)."""
    findings = []
    subject = _flatten_dn(cert.get("subject")) if cert else {}
    issuer = _flatten_dn(cert.get("issuer")) if cert else {}
    sans = [val for kind, val in (cert.get("subjectAltName") or ()) if kind == "DNS"] if cert else []

    cipher_name = cipher[0] if cipher and len(cipher) >= 1 else "Unknown"
    cipher_bits = cipher[2] if cipher and len(cipher) >= 3 else 0
    proto = str(protocol or "Unknown")

    days_remaining = None
    not_after_str = (cert or {}).get("notAfter", "")
    not_before_str = (cert or {}).get("notBefore", "")

    if not_after_str:
        try:
            expiry_ts = ssl.cert_time_to_seconds(not_after_str)
            ref_ts = now_ts if now_ts is not None else datetime.datetime.now(datetime.timezone.utc).timestamp()
            days_remaining = int((expiry_ts - ref_ts) // 86400)
            if days_remaining < 0:
                findings.append({
                    "name": "Expired TLS Certificate",
                    "severity": "CRITICAL",
                    "url": f"https://{hostname}",
                    "evidence": f"Certificate expired {abs(days_remaining)} day(s) ago (notAfter: {not_after_str}).",
                })
            elif days_remaining <= 30:
                findings.append({
                    "name": "TLS Certificate Expiring Soon",
                    "severity": "MEDIUM",
                    "url": f"https://{hostname}",
                    "evidence": f"Certificate expires in {days_remaining} day(s) (notAfter: {not_after_str}).",
                })
        except Exception:
            pass

    if not verified and verify_error:
        is_self_signed = bool(subject and issuer and subject == issuer)
        findings.append({
            "name": "Self-Signed TLS Certificate" if is_self_signed else "Untrusted TLS Certificate Chain",
            "severity": "HIGH",
            "url": f"https://{hostname}",
            "evidence": verify_error,
        })

    # Hostname match against SANs (or CN fallback)
    if cert and hostname:
        candidates = sans if sans else ([subject.get("commonName")] if subject.get("commonName") else [])
        if candidates and not any(_matches_hostname(hostname, c) for c in candidates):
            findings.append({
                "name": "TLS Certificate Hostname Mismatch",
                "severity": "HIGH",
                "url": f"https://{hostname}",
                "evidence": f"Hostname '{hostname}' does not match certificate SAN/CN: {', '.join(candidates[:5])}.",
            })

    if proto in WEAK_PROTOCOLS:
        findings.append({
            "name": f"Deprecated TLS Protocol ({proto})",
            "severity": "HIGH",
            "url": f"https://{hostname}",
            "evidence": f"Server negotiated deprecated protocol {proto}; upgrade to TLS 1.2+ / TLS 1.3.",
        })

    upper_cipher = cipher_name.upper()
    if any(tok in upper_cipher for tok in WEAK_CIPHER_TOKENS) or (cipher_bits and cipher_bits < 128):
        findings.append({
            "name": f"Weak TLS Cipher Suite ({cipher_name})",
            "severity": "HIGH",
            "url": f"https://{hostname}",
            "evidence": f"Negotiated weak cipher {cipher_name} ({cipher_bits}-bit).",
        })

    # Extract in-scope SAN subdomains (excluding wildcards)
    base_parts = (hostname or "").lower().split(".")
    root_domain = ".".join(base_parts[-2:]) if len(base_parts) >= 2 else (hostname or "").lower()
    san_subdomains = sorted({
        s.lower() for s in sans
        if "*" not in s and (s.lower() == root_domain or s.lower().endswith("." + root_domain))
    })

    return {
        "hostname": hostname,
        "protocol": proto,
        "cipher": cipher_name,
        "cipher_bits": cipher_bits,
        "verified": verified,
        "verify_error": verify_error,
        "subject_cn": subject.get("commonName", "-"),
        "issuer_cn": issuer.get("commonName") or issuer.get("organizationName") or "-",
        "not_before": not_before_str,
        "not_after": not_after_str,
        "days_remaining": days_remaining,
        "san_count": len(sans),
        "sans": sans[:50],
        "san_subdomains": san_subdomains,
        "findings": findings,
    }


def run_tls_audit(target: str, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Connect to target TLS endpoint and audit certificate, protocol, and cipher strength."""
    parsed = urlparse(target if "://" in target else f"https://{target}")
    hostname = parsed.hostname or target
    scheme = (parsed.scheme or "https").lower()
    port = parsed.port or (443 if scheme == "https" else 80)

    print_info(f"Auditing TLS/SSL Configuration for: {Colors.BOLD}{hostname}:{port}{Colors.RESET}")

    if scheme == "http" and parsed.port and parsed.port != 443:
        print_warning(f"Target uses plain HTTP ({target}) — skipping TLS handshake.")
        return {
            "hostname": hostname,
            "port": port,
            "tls_enabled": False,
            "note": "Target uses plain HTTP",
            "findings": [{
                "name": "Unencrypted HTTP Target (No TLS)",
                "severity": "MEDIUM",
                "url": target,
                "evidence": f"Target {target} is served over unencrypted HTTP without TLS.",
            }],
        }

    verified = True
    verify_error = None
    cert = {}
    protocol = "Unknown"
    cipher = ("Unknown", "", 0)

    # First try verified handshake to detect trust / chain issues cleanly
    try:
        ctx_verify = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx_verify.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert() or {}
                protocol = ssock.version() or "Unknown"
                cipher = ssock.cipher() or ("Unknown", "", 0)
    except ssl.SSLCertVerificationError as exc:
        verified = False
        verify_error = str(exc)
        # Reconnect unverified to still inspect protocol, cipher, and cert details where possible
        try:
            ctx_unverified = ssl.create_default_context()
            ctx_unverified.check_hostname = False
            ctx_unverified.verify_mode = ssl.CERT_NONE
            with socket.create_connection((hostname, port), timeout=timeout) as sock:
                with ctx_unverified.wrap_socket(sock, server_hostname=hostname) as ssock:
                    protocol = ssock.version() or "Unknown"
                    cipher = ssock.cipher() or ("Unknown", "", 0)
                    cert = ssock.getpeercert() or {}
        except Exception:
            pass
    except Exception as exc:
        print_warning(f"TLS handshake failed on {hostname}:{port}: {exc}")
        return {
            "hostname": hostname,
            "port": port,
            "tls_enabled": False,
            "error": str(exc),
            "findings": [],
        }

    result = analyze_tls_metadata(
        cert=cert,
        protocol=protocol,
        cipher=cipher,
        hostname=hostname,
        verified=verified,
        verify_error=verify_error,
    )
    result["port"] = port
    result["tls_enabled"] = True

    rows = [
        ["Protocol", result["protocol"]],
        ["Cipher Suite", f"{result['cipher']} ({result['cipher_bits']} bit)"],
        ["Subject CN", result["subject_cn"]],
        ["Issuer", result["issuer_cn"]],
        ["Valid Until", f"{result['not_after']} ({result['days_remaining']} days left)" if result["days_remaining"] is not None else result["not_after"] or "-"],
        ["Chain Verified", "YES" if result["verified"] else f"NO ({result['verify_error']})"],
        ["SAN Entries", str(result["san_count"])],
    ]
    print("\n")
    print_table(["TLS Property", "Value"], rows)

    if result["findings"]:
        for f in result["findings"]:
            fn = print_danger if f["severity"] in ("CRITICAL", "HIGH") else print_warning
            fn(f"[{f['severity']}] {f['name']}: {f['evidence']}")
    else:
        print_success("TLS/SSL configuration and certificate look healthy.")

    return result
