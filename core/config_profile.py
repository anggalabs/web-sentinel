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


def build_ignore_entry(
    fingerprint: str,
    reason: str = "accepted-risk",
    module: str = "",
    title: str = "",
    location: str = "",
    severity: str = "",
    target: str = "",
) -> dict:
    """Build a normalized fingerprint-based suppression rule entry.

    Human-readable context is stored under informational keys (`reason`, `comment`, `target`)
    rather than matcher keys (`module`/`title`/`location`) so special characters
    like `[` or `?` in URLs never alter `fnmatch` matching behavior.
    """
    fp = str(fingerprint or "").strip().lower()
    if not fp:
        raise ValueError("Fingerprint tidak boleh kosong.")
    entry = {
        "fingerprint": fp,
        "reason": str(reason or "accepted-risk").strip() or "accepted-risk",
    }
    sev = str(severity or "").strip().upper()
    meta_parts = [p for p in (sev, str(module or "").strip(), str(title or "").strip(), str(location or "").strip()) if p]
    if meta_parts:
        entry["comment"] = " | ".join(meta_parts)[:240]
    if target:
        entry["target"] = str(target).strip()
    return entry


def _rule_dedup_key(rule: dict) -> tuple:
    fp = str(rule.get("fingerprint") or "").strip().lower()
    if fp:
        return ("fp", fp)
    return (
        "pat",
        str(rule.get("module") or "").strip().lower(),
        str(rule.get("title") or "").strip().lower(),
        str(rule.get("location") or "").strip().lower(),
        str(rule.get("cwe") or "").strip().upper(),
        str(rule.get("severity") or "").strip().upper(),
    )


def save_ignore_rules(filepath: str, new_rules: list) -> dict:
    """Merge and persist suppression rules to a `.websentinel-ignore.json` file."""
    if not filepath:
        raise ValueError("Path file ignore wajib diisi.")
    path = os.path.expanduser(filepath)
    existing = load_ignore_rules(path) if os.path.isfile(path) else []

    merged = list(existing)
    seen = {_rule_dedup_key(r) for r in existing if isinstance(r, dict)}
    added = 0
    for rule in new_rules or []:
        if not isinstance(rule, dict):
            continue
        key = _rule_dedup_key(rule)
        if key in seen:
            continue
        seen.add(key)
        merged.append(rule)
        added += 1

    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"ignore": merged}, fh, indent=2)

    return {"path": path, "added": added, "total": len(merged)}


def export_ignore_from_triage(triage_map: dict) -> list:
    """Convert `false_positive` and `accepted_risk` SQLite triage entries into ignore rules."""
    rules = []
    for fp in sorted((triage_map or {}).keys()):
        entry = triage_map.get(fp) or {}
        status = str(entry.get("status") or "").strip().lower()
        if status not in ("false_positive", "accepted_risk"):
            continue
        note = str(entry.get("note") or "").strip()
        reason = f"triage:{status} - {note}" if note else f"triage:{status}"
        rules.append(
            build_ignore_entry(
                fingerprint=fp,
                reason=reason,
                target=str(entry.get("target") or "").strip(),
            )
        )
    return rules


def export_ignore_from_report(
    report_json_path: str,
    severities: list = None,
    reason: str = "baseline",
) -> list:
    """Build fingerprint-based suppression rules from a saved Web-Sentinel JSON report."""
    if not report_json_path:
        raise ValueError("Path report JSON wajib diisi.")
    path = os.path.expanduser(report_json_path)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File report JSON tidak ditemukan: {report_json_path}")

    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    target = ""
    if isinstance(data, dict):
        target = str(data.get("target") or "").strip()
        summary = data.get("summary")
        if isinstance(summary, dict) and isinstance(summary.get("aggregated_findings"), list):
            findings = summary["aggregated_findings"]
        elif isinstance(data.get("findings"), list):
            findings = data["findings"]
        else:
            findings = []
    elif isinstance(data, list):
        findings = data
    else:
        raise ValueError("Format report JSON tidak dikenali.")

    allowed_sevs = {str(s).strip().upper() for s in (severities or []) if str(s).strip()}
    rules = []
    seen_fps = set()
    for f in findings:
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity") or "").strip().upper()
        if allowed_sevs and sev not in allowed_sevs:
            continue
        fp = str(f.get("fingerprint") or finding_fingerprint(f)).strip().lower()
        if not fp or fp in seen_fps:
            continue
        seen_fps.add(fp)
        rules.append(
            build_ignore_entry(
                fingerprint=fp,
                reason=reason or "baseline",
                module=str(f.get("module") or ""),
                title=str(f.get("title") or ""),
                location=str(f.get("location") or ""),
                severity=sev,
                target=target,
            )
        )
    return rules
