"""
High-signal secret detector for JavaScript, HTML, and other response bodies.

Scans text for hardcoded credentials (cloud keys, tokens, private keys, DB URIs) using
a curated pattern set plus Shannon entropy filtering for generic assignments so reports
have minimal false positives and never carry full secrets in clear text.
"""

import math
import re
from collections import Counter

# Each pattern: (name, regex, severity, confidence).
_PATTERNS = [
    ("AWS Access Key ID", r"\bAKIA[0-9A-Z]{16}\b", "HIGH", "high"),
    ("AWS Secret Access Key", r"(?i)aws_secret[^\n]{0,24}['\"][0-9a-zA-Z/+]{40}['\"]", "CRITICAL", "high"),
    ("Google API Key", r"\bAIza[0-9A-Za-z\-_]{35}\b", "HIGH", "high"),
    ("Google OAuth Token", r"\bya29\.[0-9A-Za-z\-_]+", "HIGH", "medium"),
    ("Firebase Cloud Messaging Key", r"\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140,}", "HIGH", "high"),
    ("Slack Token", r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b", "HIGH", "high"),
    ("Slack Webhook", r"https://hooks\.slack\.com/services/T[0-9A-Za-z_]+/B[0-9A-Za-z_]+/[0-9A-Za-z_]+", "MEDIUM", "high"),
    ("Stripe Live Secret Key", r"\bsk_live_[0-9a-zA-Z]{24,}\b", "CRITICAL", "high"),
    ("Stripe Live Publishable Key", r"\bpk_live_[0-9a-zA-Z]{24,}\b", "LOW", "high"),
    ("GitHub Token", r"\bgh[posru]_[0-9A-Za-z]{36,}\b", "HIGH", "high"),
    ("GitHub Fine-grained PAT", r"\bgithub_pat_[0-9A-Za-z_]{22,}\b", "HIGH", "high"),
    ("GitLab PAT", r"\bglpat-[0-9A-Za-z\-_]{20}\b", "HIGH", "high"),
    ("npm Token", r"\bnpm_[0-9A-Za-z]{36}\b", "HIGH", "high"),
    ("SendGrid API Key", r"\bSG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}\b", "HIGH", "high"),
    ("Mailgun API Key", r"\bkey-[0-9a-zA-Z]{32}\b", "MEDIUM", "medium"),
    ("Twilio Account SID", r"\bAC[0-9a-fA-F]{32}\b", "MEDIUM", "medium"),
    ("Twilio API Key", r"\bSK[0-9a-fA-F]{32}\b", "MEDIUM", "medium"),
    ("DigitalOcean PAT", r"\bdop_v1_[a-f0-9]{64}\b", "HIGH", "high"),
    ("Database Connection URI with Credentials",
     r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@'\"<>]+:[^/\s@'\"<>]{4,}@[^\s'\"<>]+",
     "CRITICAL", "high"),
    ("Private Key Block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----", "CRITICAL", "high"),
    ("JSON Web Token (JWT)", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "LOW", "medium"),
    ("Generic Secret Assignment",
     r"(?i)(?:api[_-]?key|apikey|secret|access[_-]?token|auth[_-]?token|client[_-]?secret|passwd|password)"
     r"['\"]?\s*[:=]\s*['\"]([0-9a-zA-Z\-_./+=]{12,})['\"]",
     "MEDIUM", "low"),
]

_COMPILED = [(name, re.compile(rx), sev, conf) for name, rx, sev, conf in _PATTERNS]

_IGNORE = re.compile(
    r"(?i)(example|xxxx|your[_-]?|changeme|placeholder|dummy|test[_-]?key|000000|<[a-z]|\$\{|%[0-9a-f]{2}|null|undefined|abcdef|123456)"
)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def mask_secret(value: str) -> str:
    """Mask a secret for safe display: keep a short prefix and suffix only."""
    value = value.strip().strip("'\"")
    if len(value) <= 12:
        return value[:2] + "***"
    return f"{value[:4]}…{value[-4:]} ({len(value)} chars)"


def scan_secrets(text: str, source: str = "", min_generic_entropy: float = 3.2) -> list:
    """Return a list of secret findings in `text`.

    Each finding: {type, severity, confidence, source, evidence (masked), entropy}.
    Results are deduplicated per (type, masked value).
    """
    if not text:
        return []
    findings = []
    seen = set()
    for name, rx, sev, conf in _COMPILED:
        for m in rx.finditer(text):
            raw = m.group(0)
            extracted_val = m.group(1) if m.lastindex else raw
            entropy = round(shannon_entropy(extracted_val), 2)

            if conf == "low":
                if _IGNORE.search(raw) or entropy < min_generic_entropy:
                    continue
            masked = mask_secret(raw)
            key = (name, masked)
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "type": name,
                "severity": sev,
                "confidence": conf,
                "entropy": entropy,
                "source": source,
                "evidence": masked,
            })
            if len(findings) >= 100:
                return findings
    return findings
