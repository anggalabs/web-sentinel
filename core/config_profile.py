"""
Scan profile configuration and finding suppression baseline loader.
Pure Python standard library (JSON + fnmatch).

- Config profile (`--config profile.json`): reusable target/module/header/scope settings.
- Suppression baseline (`--ignore .websentinel-ignore.json`): silence accepted risks
  or verified false positives across CLI, CI `--fail-on`, and reports.
"""

import os
import json
import fnmatch
import hashlib


def finding_fingerprint(finding: dict) -> str:
    """Stable SHA-256 (16-hex) fingerprint for a normalized security finding."""
    parts = (
        str(finding.get("module", "")).strip().lower(),
        str(finding.get("title", "")).strip().lower(),
        str(finding.get("location", "")).strip().lower(),
    )
    raw = "|".join(parts).encode("utf-8", errors="ignore")
    return hashlib.sha256(raw).hexdigest()[:16]


def load_config_profile(filepath: str) -> dict:
    """Load a JSON scan configuration profile from disk."""
    if not filepath:
        return {}
    path = os.path.expanduser(filepath)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Config profile tidak ditemukan: {filepath}")
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("Config profile harus berupa JSON object.")
    return data


def load_ignore_rules(filepath: str) -> list:
    """Load suppression rules from a JSON ignore file.

    Supported formats:
      {"ignore": [ ... ]}  or  [ ... ]
    Each rule may specify any subset of:
      - fingerprint: exact 16-hex finding fingerprint
      - module: glob pattern (case-insensitive)
      - title: glob pattern (case-insensitive)
      - location: glob pattern (case-insensitive)
      - cwe: exact CWE id (e.g. 'CWE-693')
      - severity: exact severity (e.g. 'LOW')
      - reason: optional human note
    """
    if not filepath:
        return []
    path = os.path.expanduser(filepath)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File ignore/suppression tidak ditemukan: {filepath}")
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    rules = raw.get("ignore", []) if isinstance(raw, dict) else raw
    if not isinstance(rules, list):
        raise ValueError("Format ignore file tidak valid (harus list atau {'ignore': [...]})")
    return [r for r in rules if isinstance(r, dict)]


def matches_ignore_rule(finding: dict, rule: dict) -> bool:
    """Return True if a finding matches every specified criterion in a suppression rule."""
    if not rule:
        return False
    fp = finding.get("fingerprint") or finding_fingerprint(finding)

    checked = False
    if rule.get("fingerprint"):
        checked = True
        if str(rule["fingerprint"]).strip().lower() != fp.lower():
            return False

    for field in ("module", "title", "location"):
        pat = rule.get(field)
        if pat:
            checked = True
            val = str(finding.get(field, "")).lower()
            if not fnmatch.fnmatch(val, str(pat).lower()):
                return False

    if rule.get("cwe"):
        checked = True
        if str(finding.get("cwe", "")).upper() != str(rule["cwe"]).upper():
            return False

    if rule.get("severity"):
        checked = True
        if str(finding.get("severity", "")).upper() != str(rule["severity"]).upper():
            return False

    return checked


def apply_suppressions(findings: list, rules: list = None, triage_map: dict = None) -> tuple:
    """Split findings into (active_findings, suppressed_findings).

    Also marks suppressed items with `suppressed_reason` and attaches `fingerprint`
    and `triage_status` to every finding.
    """
    rules = rules or []
    triage_map = triage_map or {}
    active = []
    suppressed = []

    for f in findings:
        fp = f.get("fingerprint") or finding_fingerprint(f)
        f["fingerprint"] = fp

        tri = triage_map.get(fp)
        if tri:
            f["triage_status"] = tri.get("status", "open")
            if tri.get("note"):
                f["triage_note"] = tri["note"]
        else:
            f.setdefault("triage_status", "open")

        matched_reason = None
        if f["triage_status"] in ("false_positive", "accepted_risk"):
            matched_reason = f"triage:{f['triage_status']}"
        else:
            for rule in rules:
                if matches_ignore_rule(f, rule):
                    matched_reason = rule.get("reason") or "ignore-rule"
                    break

        if matched_reason:
            f["suppressed"] = True
            f["suppressed_reason"] = matched_reason
            suppressed.append(f)
        else:
            f["suppressed"] = False
            active.append(f)

    return active, suppressed
