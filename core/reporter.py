"""
Enterprise Report Generator v3 for Web-Sentinel.
Generates Markdown, JSON, Executive HTML (with Compliance Scorecard & PoC curl),
SARIF 2.1.0, JUnit XML (CI test integration), and CSV (formula-injection safe).
"""

import os
import re
import csv
import json
import html
import xml.etree.ElementTree as ET
from datetime import datetime
from urllib.parse import urlparse

from core.config import VERSION
from core.knowledge import enrich_finding
from core.config_profile import apply_suppressions, finding_fingerprint
from core.storage import compute_risk_score, DEFAULT_WORKSPACE

ANSI_CLEANER = re.compile(r"\x1b\[[0-9;]*m")


def strip_ansi(obj):
    """Recursively strip ANSI color codes from nested dicts, lists, and strings."""
    if isinstance(obj, str):
        return ANSI_CLEANER.sub("", obj)
    if isinstance(obj, dict):
        return {strip_ansi(k): strip_ansi(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [strip_ansi(elem) for elem in obj]
    return obj


def _security_severity(sev: str) -> str:
    return {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0", "INFO": "1.0"}.get(
        str(sev or "INFO").upper(), "1.0"
    )


def esc(value) -> str:
    """Safely HTML-escape any value before rendering into HTML reports."""
    return html.escape(str(value if value is not None else ""), quote=True)


def csv_safe(value) -> str:
    """Neutralize spreadsheet formula injection (=, +, -, @, tab, CR) in CSV cells."""
    s = str(value if value is not None else "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _normalize_finding_url(loc: str) -> str:
    """Canonicalize an HTTP(S) URL for cross-module correlation."""
    raw = str(loc or "").strip()
    if not raw.startswith(("http://", "https://")):
        return raw.lower().rstrip("/")
    p = urlparse(raw)
    path = (p.path or "/").rstrip("/") or "/"
    return f"{p.scheme.lower()}://{(p.netloc or '').lower()}{path.lower()}"


def correlate_cross_module_findings(findings: list) -> list:
    """Merge redundant cross-module findings referencing the exact same URL/issue.

    - Correlates generic Directory Fuzzer path hits with richer Template / API / Crawler
      findings on the exact same URL, keeping the highest-severity verified entry and
      attaching `corroborated_by`.
    - Deduplicates identical `(normalized_url, title)` hits across root & Subdomain Deep Scan.
    """
    if not findings:
        return []

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    rich_modules = {
        "Template Vulnerability Audit",
        "API Security Audit",
        "DAST Injection Audit",
        "Web Crawler",
    }

    # Index highest-severity specific finding per normalized URL
    rich_by_url = {}
    for idx, f in enumerate(findings):
        if f.get("module") not in rich_modules:
            continue
        loc = _normalize_finding_url(f.get("location", ""))
        if not loc or not loc.startswith(("http://", "https://")):
            continue
        # Only correlate path-specific findings (not root "/" generic findings)
        if urlparse(loc).path in ("", "/"):
            continue
        prev_idx = rich_by_url.get(loc)
        if prev_idx is None:
            rich_by_url[loc] = idx
        else:
            cur_r = sev_rank.get(str(f.get("severity", "INFO")).upper(), 5)
            prv_r = sev_rank.get(str(findings[prev_idx].get("severity", "INFO")).upper(), 5)
            if cur_r < prv_r:
                rich_by_url[loc] = idx

    merged_indices = set()
    # Pass 1: Correlate generic Directory Fuzzer path hits into richer same-URL findings
    for idx, f in enumerate(findings):
        if f.get("module") != "Directory Fuzzer":
            continue
        loc = _normalize_finding_url(f.get("location", ""))
        target_idx = rich_by_url.get(loc)
        if target_idx is not None and target_idx != idx:
            primary = findings[target_idx]
            corrob = list(primary.get("corroborated_by") or [])
            if "Directory Fuzzer" not in corrob:
                corrob.append("Directory Fuzzer")
                primary["corroborated_by"] = corrob
                primary["confidence"] = "confirmed"
                detail = str(primary.get("detail") or "")
                note = "[Corroborated by Directory Fuzzer]"
                if note not in detail:
                    primary["detail"] = f"{detail} {note}".strip()
            merged_indices.add(idx)

    # Pass 1b: Correlate overlapping OpenAPI/Swagger & GraphQL Introspection hits on the exact same URL
    # between API Security Audit (richer schema metrics) and Template Vulnerability Audit.
    def _schema_kind(title: str) -> str:
        low = str(title or "").lower()
        if ("openapi" in low or "swagger" in low) and "missing" not in low:
            return "openapi"
        if "graphql" in low and "introspection" in low:
            return "graphql_introspection"
        return ""

    api_schema_by_key = {}
    for idx, f in enumerate(findings):
        if idx in merged_indices or f.get("module") != "API Security Audit":
            continue
        loc = _normalize_finding_url(f.get("location", ""))
        kind = _schema_kind(f.get("title", ""))
        if loc.startswith(("http://", "https://")) and kind:
            api_schema_by_key[(loc, kind)] = idx

    for idx, f in enumerate(findings):
        if idx in merged_indices or f.get("module") != "Template Vulnerability Audit":
            continue
        loc = _normalize_finding_url(f.get("location", ""))
        kind = _schema_kind(f.get("title", ""))
        target_idx = api_schema_by_key.get((loc, kind)) if kind else None
        if target_idx is not None and target_idx != idx:
            primary = findings[target_idx]
            corrob = list(primary.get("corroborated_by") or [])
            if "Template Vulnerability Audit" not in corrob:
                corrob.append("Template Vulnerability Audit")
                primary["corroborated_by"] = corrob
                primary["confidence"] = "confirmed"
                detail = str(primary.get("detail") or "")
                note = "[Corroborated by Template Vulnerability Audit]"
                if note not in detail:
                    primary["detail"] = f"{detail} {note}".strip()
            if sev_rank.get(str(f.get("severity", "INFO")).upper(), 5) < sev_rank.get(str(primary.get("severity", "INFO")).upper(), 5):
                primary["severity"] = f["severity"]
            merged_indices.add(idx)

    # Pass 2: Deduplicate exact same (normalized_url, title) across Subdomain Deep Scan & root modules
    seen_exact = {}
    out = []
    for idx, f in enumerate(findings):
        if idx in merged_indices:
            continue
        loc = _normalize_finding_url(f.get("location", ""))
        title_key = str(f.get("title", "")).strip().lower()
        exact_key = (loc, title_key)
        if loc.startswith(("http://", "https://")) and exact_key in seen_exact:
            existing = seen_exact[exact_key]
            mod = str(f.get("module", ""))
            if mod and mod != existing.get("module"):
                corrob = list(existing.get("corroborated_by") or [])
                if mod not in corrob:
                    corrob.append(mod)
                    existing["corroborated_by"] = corrob
            if sev_rank.get(str(f.get("severity", "INFO")).upper(), 5) < sev_rank.get(str(existing.get("severity", "INFO")).upper(), 5):
                existing["severity"] = f["severity"]
            continue
        seen_exact[exact_key] = f
        out.append(f)

    return out


_SYSTEMIC_GROUP_PATTERNS = (
    "missing ",
    "recommended security headers",
    "weak security header:",
    "missing flags",
    "clickjacking",
    "cors",
    "post form missing anti-csrf token",
)

_NON_GROUPABLE_MODULES = {
    "DAST Injection Audit",
    "Template Vulnerability Audit",
    "Authentication & Access Control",
    "Threat Intelligence & CVE Hunter",
    "API Security Audit",
}


def normalize_confidence(finding: dict) -> str:
    """Normalize finding confidence strictly into confirmed / firm / tentative."""
    raw = str(finding.get("confidence") or "").strip().lower()
    mod = str(finding.get("module") or "")
    title = str(finding.get("title") or "").lower()
    detail = str(finding.get("detail") or "").lower()

    # Multi-module corroboration or verified OAST callback always upgrades to confirmed
    if finding.get("corroborated_by") or "oast callback" in detail or "out-of-band" in detail:
        conf = "confirmed"
    elif raw in ("confirmed", "high", "certain"):
        # Unverified 401/403 directory existence is firm rather than confirmed exposure
        if mod == "Directory Fuzzer" and ("http 401" in detail or "http 403" in detail):
            conf = "firm"
        else:
            conf = "confirmed"
    elif raw in ("tentative", "low", "possible", "speculative"):
        conf = "tentative"
    elif raw == "firm":
        conf = "firm"
    else:
        # Map legacy "likely" / "medium" / unset values rigorously by signal quality
        if any(
            kw in title or kw in detail
            for kw in (
                "anti-csrf",
                "potential",
                "dangling",
                "heuristic",
                "dom sink",
                "unverified",
            )
        ):
            conf = "tentative"
        elif mod == "Threat Intelligence & CVE Hunter" and "banner" in detail and "confirmed" not in detail:
            conf = "tentative"
        elif "verified" in detail and "unverified" not in detail:
            conf = "confirmed"
        elif finding.get("poc_curl") and mod in ("DAST Injection Audit", "Authentication & Access Control", "Misconfiguration Audit"):
            conf = "confirmed"
        else:
            conf = "firm"

    finding["confidence"] = conf
    if not finding.get("evidence_snippet"):
        raw_det = str(finding.get("detail") or "").strip()
        clean_det = re.sub(r"\s*\[Corroborated by [^\]]+\]", "", raw_det).strip()
        clean_det = " ".join(clean_det.split())
        if len(clean_det) > 180:
            clean_det = clean_det[:177] + "..."
        finding["evidence_snippet"] = clean_det
    return conf


def _is_systemic_root_cause(finding: dict) -> bool:
    """Return True if finding is a systemic hygiene/config issue eligible for root-cause grouping."""
    mod = str(finding.get("module") or "")
    if mod in _NON_GROUPABLE_MODULES:
        return False
    title = str(finding.get("title") or "").lower()
    if "hardcoded secret" in title or "sourcemap" in title or "takeover" in title or "sensitive path" in title:
        return False
    return any(pat in title for pat in _SYSTEMIC_GROUP_PATTERNS)


def group_root_cause_findings(findings: list) -> list:
    """Collapse repeated systemic misconfigurations across >=2 locations into 1 root-cause finding.

    Distinct active vulnerabilities (DAST, Templates, AuthZ, Secrets, CVEs, Exposed Paths)
    are never collapsed so every vulnerable endpoint remains individually actionable.
    """
    if not findings:
        return []

    buckets = {}
    order = []
    for f in findings:
        if not _is_systemic_root_cause(f):
            order.append(("single", f))
            continue
        title_norm = str(f.get("title") or "").strip().lower()
        sev = str(f.get("severity") or "INFO").upper()
        key = (title_norm, sev)
        if key not in buckets:
            buckets[key] = [f]
            order.append(("group", key))
        else:
            buckets[key].append(f)

    out = []
    for kind, item in order:
        if kind == "single":
            out.append(item)
            continue
        group = buckets[item]
        if len(group) == 1:
            out.append(group[0])
            continue

        primary = dict(group[0])
        locs = []
        seen_locs = set()
        for member in group:
            loc = str(member.get("location") or "").strip()
            if loc and loc not in seen_locs:
                seen_locs.add(loc)
                locs.append(loc)
            # Merge any corroborations
            if member.get("corroborated_by"):
                corrob = list(primary.get("corroborated_by") or [])
                for c in member["corroborated_by"]:
                    if c not in corrob:
                        corrob.append(c)
                primary["corroborated_by"] = corrob

        if len(locs) <= 1:
            out.append(primary)
            continue

        primary["affected_locations"] = locs[:50]
        primary["affected_count"] = len(locs)
        preview = ", ".join(locs[:3])
        extra = f" (+{len(locs) - 3} more)" if len(locs) > 3 else ""
        note = f"[Root-cause group: {len(locs)} locations — {preview}{extra}]"
        det = str(primary.get("detail") or "").strip()
        if "[Root-cause group:" not in det:
            primary["detail"] = f"{det} {note}".strip()
        out.append(primary)

    return out


def _is_bugbounty_noise(finding: dict) -> bool:
    """Return True for compliance/informational findings typically N/A in bug bounty programs."""
    mod = str(finding.get("module", ""))
    title = str(finding.get("title", "")).lower()
    sev = str(finding.get("severity", "INFO")).upper()

    if mod == "Security Headers & Tech":
        return True
    if mod == "Subdomain Deep Scan" and "security headers" in title:
        return True
    if mod == "Misconfiguration Audit":
        if "clickjacking" in title:
            return True
        if "http methods" in title and sev in ("LOW", "INFO"):
            return True
    if mod == "DNS & Email Security":
        if any(k in title for k in ("spf", "dmarc", "caa", "nameserver")) and sev in ("LOW", "INFO"):
            return True
    if mod == "Directory Fuzzer" and sev == "INFO":
        return True
    if mod == "Web Crawler" and "anti-csrf" in title:
        return True
    if mod == "TLS/SSL Audit" and sev in ("LOW", "INFO"):
        return True
    if mod == "Threat Intelligence & CVE Hunter" and (
        sev in ("LOW", "INFO") or finding.get("confidence") in ("likely", "tentative")
    ):
        return True
    if mod == "API Security Audit" and sev in ("LOW", "INFO"):
        return True
    return False


class Reporter:
    def __init__(
        self,
        target: str,
        timestamp_filenames: bool = True,
        ignore_rules: list = None,
        triage_map: dict = None,
        profile: str = "appsec",
        workspace: str = DEFAULT_WORKSPACE,
        org_name: str = "",
        report_title: str = "",
    ):
        self.target = target
        self.ignore_rules = list(ignore_rules or [])
        self.triage_map = dict(triage_map or {})
        self.profile = str(profile or "appsec").lower().strip()
        self.workspace = str(workspace or DEFAULT_WORKSPACE).strip().lower() or DEFAULT_WORKSPACE
        self.org_name = str(org_name or "").strip()[:120]
        self.report_title = str(report_title or "").strip()[:160]
        now = datetime.now()
        self.timestamp = now.strftime("%Y-%m-%d %H:%M:%S")
        self.file_timestamp = now.strftime("%Y%m%d_%H%M%S") if timestamp_filenames else ""
        self.report_data = {
            "target": target,
            "workspace": self.workspace,
            "branding": {"org_name": self.org_name, "report_title": self.report_title},
            "scan_time": self.timestamp,
            "telemetry": {},
            "coverage": {},
            "profiling": {},
            "modules": {},
        }

    def add_result(self, module_name: str, data: dict):
        self.report_data["modules"][module_name] = strip_ansi(data)

    def set_telemetry(self, telemetry: dict):
        self.report_data["telemetry"] = strip_ansi(telemetry or {})

    def set_coverage(self, coverage: dict):
        self.report_data["coverage"] = strip_ansi(coverage or {})

    def set_profile(self, profile: dict):
        self.report_data["profiling"] = strip_ansi(profile or {})

    def _build_filepath(self, output_dir: str, ext: str, filename_prefix: str = None) -> str:
        os.makedirs(output_dir, exist_ok=True)
        if filename_prefix:
            base = filename_prefix
        else:
            safe_name = self.target.replace("://", "_").replace("/", "_").replace(":", "_")
            suffix = f"_{self.file_timestamp}" if self.file_timestamp else ""
            base = f"report_{safe_name}{suffix}"
        return os.path.join(output_dir, f"{base}.{ext}")

    def extract_security_findings(self, include_suppressed: bool = False) -> list:
        """Aggregate normalized security findings across all completed modules & plugins."""
        findings = []
        modules = self.report_data.get("modules", {})

        finding_list_mods = [
            "Template Vulnerability Audit", "DAST Injection Audit", "TLS/SSL Audit",
            "DNS & Email Security", "API Security Audit", "Authentication & Access Control",
            "SPA Crawler", "Critical Hunt", "Critical Checks",
        ]
        for mk in modules.keys():
            if mk.startswith("Plugin:") and mk not in finding_list_mods:
                finding_list_mods.append(mk)

        for mod_key in finding_list_mods:
            mod = modules.get(mod_key, {})
            for f in mod.get("findings", []) if isinstance(mod, dict) else []:
                detail = f.get("evidence") or f.get("description") or f.get("detail") or "-"
                extracted = f.get("extracted")
                if extracted:
                    ext_str = ", ".join(str(x) for x in extracted[:5])
                    detail = f"{detail} | Extracted: {ext_str}" if detail and detail != "-" else f"Extracted: {ext_str}"
                entry = {
                    "severity": str(f.get("severity", "INFO")).upper(),
                    "module": mod_key,
                    "title": f.get("name") or f.get("title") or f.get("type") or "Vulnerability",
                    "location": f.get("url") or f.get("location") or f.get("path") or self.target,
                    "detail": detail,
                    "confidence": f.get("confidence", "confirmed" if mod_key == "Template Vulnerability Audit" else "likely"),
                }
                if f.get("poc_curl"):
                    entry["poc_curl"] = f["poc_curl"]
                if f.get("cwe"):
                    entry["cwe"] = f["cwe"]
                if f.get("references"):
                    entry["references"] = list(f["references"])
                for _k in ("chain_type", "chain_ingredients", "affected_locations", "affected_count", "remediation"):
                    if f.get(_k):
                        entry[_k] = f[_k]
                findings.append(entry)

        mis = modules.get("Misconfiguration Audit", {})
        if isinstance(mis, dict):
            _mis_titles = {
                "host_header": "Host Header Reflection (X-Forwarded-Host)",
                "cache_control": "Cache-Control Hygiene on Authenticated Response",
            }
            for check_name, item in mis.items():
                if isinstance(item, dict) and item.get("vulnerable"):
                    entry = {
                        "severity": str(item.get("severity", "MEDIUM")).upper(),
                        "module": "Misconfiguration Audit",
                        "title": _mis_titles.get(check_name, check_name.replace("_", " ").title()),
                        "location": self.target,
                        "detail": item.get("detail", "-"),
                        "confidence": item.get("confidence", "confirmed"),
                    }
                    if item.get("cwe"):
                        entry["cwe"] = item["cwe"]
                    if item.get("poc_curl"):
                        entry["poc_curl"] = item["poc_curl"]
                    findings.append(entry)

        hdr = modules.get("Security Headers & Tech", {})
        if isinstance(hdr, dict):
            if hdr.get("missing_headers_count", 0) > 0:
                missing = [k for k, v in hdr.get("headers_audit", {}).items() if v == "MISSING"]
                findings.append({
                    "severity": "LOW",
                    "module": "Security Headers & Tech",
                    "title": f"Missing {len(missing)} Recommended Security Headers",
                    "location": hdr.get("final_url", self.target),
                    "detail": ", ".join(missing),
                    "confidence": "confirmed",
                })
            for hw in hdr.get("header_warnings", []):
                findings.append({
                    "severity": str(hw.get("severity", "LOW")).upper(),
                    "module": "Security Headers & Tech",
                    "title": f"Weak Security Header: {hw.get('header', 'Header')}",
                    "location": hdr.get("final_url", self.target),
                    "detail": hw.get("issue", "-"),
                    "confidence": "confirmed",
                })
            for ci in hdr.get("cookie_issues", []):
                findings.append({
                    "severity": "LOW",
                    "module": "Security Headers & Tech",
                    "title": f"Cookie '{ci.get('cookie')}' Missing Flags",
                    "location": hdr.get("final_url", self.target),
                    "detail": ", ".join(ci.get("missing_flags", [])),
                    "confidence": "confirmed",
                })

        crawl = modules.get("Web Crawler", {})
        if isinstance(crawl, dict):
            for sm in crawl.get("exposed_sourcemaps", []):
                findings.append({
                    "severity": "MEDIUM",
                    "module": "Web Crawler",
                    "title": "Publicly Exposed JS SourceMap",
                    "location": sm.get("url", "-"),
                    "detail": f"Exposes {sm.get('sources_count', 0)} original source paths",
                    "confidence": "confirmed",
                })
            for sec in crawl.get("exposed_secrets", []):
                ent = f", entropy: {sec['entropy']}" if sec.get("entropy") is not None else ""
                findings.append({
                    "severity": str(sec.get("severity", "MEDIUM")).upper(),
                    "module": "Web Crawler",
                    "title": f"Hardcoded Secret: {sec.get('type', 'Secret')}",
                    "location": sec.get("source", "-"),
                    "detail": f"{sec.get('evidence', '')} (confidence: {sec.get('confidence', 'medium')}{ent})",
                    "confidence": "confirmed" if sec.get("confidence") == "high" else "likely",
                })
            for csrf in crawl.get("csrf_issues", []):
                findings.append({
                    "severity": str(csrf.get("severity", "LOW")).upper(),
                    "module": "Web Crawler",
                    "title": "POST Form Missing Anti-CSRF Token",
                    "location": csrf.get("action", "-"),
                    "detail": csrf.get("detail", "No CSRF token field detected in POST form"),
                    "confidence": "tentative",
                })
            for ws_url in crawl.get("insecure_websockets", []):
                findings.append({
                    "severity": "MEDIUM",
                    "module": "Web Crawler",
                    "title": "Insecure Cleartext WebSocket (ws://) on HTTPS Origin",
                    "location": ws_url,
                    "detail": "Cleartext ws:// WebSocket endpoint referenced from an HTTPS application (use wss://).",
                    "cwe": "CWE-319",
                    "confidence": "confirmed",
                })
            for dl in crawl.get("directory_listings", []):
                dl_url = dl.get("url", "-") if isinstance(dl, dict) else str(dl)
                dl_title = dl.get("title", "Directory listing") if isinstance(dl, dict) else "Directory listing"
                findings.append({
                    "severity": "MEDIUM",
                    "module": "Web Crawler",
                    "title": "Open Directory Listing Enabled",
                    "location": dl_url,
                    "detail": f"Web server returned browsable directory index ('{dl_title}').",
                    "cwe": "CWE-548",
                    "confidence": "confirmed",
                })

        _public_metadata_paths = {
            "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
            "/security.txt", "/favicon.ico", "/humans.txt", "/ads.txt",
        }
        fuzz = modules.get("Directory Fuzzer", {})
        if isinstance(fuzz, dict):
            for entry in fuzz.get("entries", []):
                status = entry.get("status")
                path = entry.get("path", "-")
                norm_p = str(path or "").split("?", 1)[0].lower()
                if norm_p in _public_metadata_paths:
                    continue
                if status in (401, 403):
                    sev = "INFO"
                    detail = f"Restricted (HTTP {status}) — path exists but requires auth."
                else:
                    sev = "MEDIUM"
                    detail = f"Accessible sensitive path (HTTP {status})."
                findings.append({
                    "severity": sev,
                    "module": "Directory Fuzzer",
                    "title": f"Exposed Sensitive Path: {path}",
                    "location": entry.get("url", path),
                    "detail": detail,
                    "confidence": "confirmed",
                })

        subscan = modules.get("Subdomain Deep Scan", {})
        if isinstance(subscan, dict):
            for f in subscan.get("findings", []):
                host = f.get("host", "")
                detail = f.get("evidence") or f.get("description") or "-"
                if f.get("extracted"):
                    detail += " | Extracted: " + ", ".join(str(x) for x in f["extracted"][:5])
                findings.append({
                    "severity": str(f.get("severity", "MEDIUM")).upper(),
                    "module": "Subdomain Deep Scan",
                    "title": f.get("name") or f.get("type") or "Finding",
                    "location": f.get("url") or host or "-",
                    "detail": (f"[{host}] " if host else "") + detail,
                    "confidence": f.get("confidence", "confirmed"),
                })

        intel = modules.get("Threat Intelligence & CVE Hunter", {})
        if isinstance(intel, dict):
            structured = intel.get("cve_findings")
            if structured:
                for cve in structured:
                    findings.append({
                        "severity": str(cve.get("severity", "MEDIUM")).upper(),
                        "module": "Threat Intelligence & CVE Hunter",
                        "title": f"Known CVE / Advisory: {cve.get('cve', '-')}",
                        "location": cve.get("source") or intel.get("ip", self.target),
                        "detail": cve.get("detail", "-"),
                        "confidence": "confirmed",
                    })
            else:
                for cve_entry in intel.get("cve_list", []):
                    findings.append({
                        "severity": "MEDIUM",
                        "module": "Threat Intelligence & CVE Hunter",
                        "title": "Known CVE / Advisory",
                        "location": intel.get("ip", self.target),
                        "detail": cve_entry,
                        "confidence": "likely",
                    })

        findings = correlate_cross_module_findings(findings)
        findings = group_root_cause_findings(findings)

        for f in findings:
            normalize_confidence(f)
            enrich_finding(f)
            f["fingerprint"] = finding_fingerprint(f)

        active, suppressed = apply_suppressions(findings, self.ignore_rules, self.triage_map)
        if self.profile in ("bugbounty", "critical"):
            bounty_active = []
            for f in active:
                if _is_bugbounty_noise(f):
                    f["suppressed"] = True
                    f["suppressed_reason"] = f"profile:{self.profile}"
                    suppressed.append(f)
                else:
                    bounty_active.append(f)
            active = bounty_active

        result = (active + suppressed) if include_suppressed else active

        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        result.sort(key=lambda x: sev_order.get(x["severity"], 5))
        return result

    def summarize_severities(self, findings: list = None) -> dict:
        items = findings if findings is not None else self.extract_security_findings()
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in items:
            if f.get("suppressed"):
                continue
            sev = f.get("severity", "INFO")
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def compliance_summary(self, findings: list = None) -> dict:
        """Aggregate findings by OWASP Top 10 (2021), OWASP API (2023), and ASVS v4.0 controls."""
        items = [f for f in (findings if findings is not None else self.extract_security_findings()) if not f.get("suppressed")]
        owasp = {}
        owasp_api = {}
        asvs = {}
        for f in items:
            if f.get("owasp"):
                owasp[f["owasp"]] = owasp.get(f["owasp"], 0) + 1
            if f.get("owasp_api"):
                owasp_api[f["owasp_api"]] = owasp_api.get(f["owasp_api"], 0) + 1
            if f.get("asvs"):
                asvs[f["asvs"]] = asvs.get(f["asvs"], 0) + 1
        return {
            "owasp_top10": dict(sorted(owasp.items(), key=lambda kv: -kv[1])),
            "owasp_api": dict(sorted(owasp_api.items(), key=lambda kv: -kv[1])),
            "asvs": dict(sorted(asvs.items(), key=lambda kv: -kv[1])),
        }

    def save_json(self, output_dir: str = "reports", filename_prefix: str = None) -> str:
        filepath = self._build_filepath(output_dir, "json", filename_prefix)
        all_findings = self.extract_security_findings(include_suppressed=True)
        active = [f for f in all_findings if not f.get("suppressed")]
        suppressed = [f for f in all_findings if f.get("suppressed")]
        counts = self.summarize_severities(active)
        payload = {
            **self.report_data,
            "summary": {
                "risk_score": compute_risk_score(counts),
                "severity_counts": counts,
                "suppressed_count": len(suppressed),
                "coverage": self.report_data.get("coverage") or {},
                "compliance": self.compliance_summary(active),
                "aggregated_findings": active,
                "suppressed_findings": suppressed,
            },
        }
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        return filepath

    def _format_md_item(self, item) -> str:
        if isinstance(item, dict):
            parts = [f"**{k}**: `{v}`" for k, v in item.items() if v not in (None, "", [], {})]
            return "; ".join(parts)
        return str(item)

    def save_markdown(self, output_dir: str = "reports", filename_prefix: str = None) -> str:
        filepath = self._build_filepath(output_dir, "md", filename_prefix)
        findings = self.extract_security_findings()
        counts = self.summarize_severities(findings)
        comp = self.compliance_summary(findings)
        risk_score = compute_risk_score(counts)
        tel = self.report_data.get("telemetry") or {}

        heading = self.report_title or "Web-Sentinel Security Audit Report"
        md_lines = [
            f"# {heading}",
            f"- **Target:** `{self.target}`",
        ]
        if self.org_name:
            md_lines.append(f"- **Organization / Client:** {self.org_name}")
        if self.workspace and self.workspace != DEFAULT_WORKSPACE:
            md_lines.append(f"- **Workspace:** `{self.workspace}`")
        md_lines.extend([
            f"- **Scan Date:** {self.timestamp}",
            f"- **Risk Score:** `{risk_score}/100`",
            f"- **Generated By:** Web-Sentinel v{VERSION}",
        ])
        if tel.get("requests"):
            md_lines.append(
                f"- **HTTP Telemetry:** `{tel['requests']}` requests | "
                f"avg `{tel.get('avg_latency_ms', 0)} ms` | "
                f"`{tel.get('errors', 0)}` errors | `{tel.get('throttled', 0)}` throttled"
            )
        cov = self.report_data.get("coverage") or {}
        if cov.get("status"):
            md_lines.append(
                f"- **Scan Coverage:** `{cov.get('status')}` ({cov.get('coverage_score', 100)}/100)"
            )
        if cov.get("status") in ("DEGRADED", "BLOCKED"):
            md_lines.extend([
                "",
                f"## Scan Coverage Warning ({cov.get('status')} — {cov.get('coverage_score', 0)}/100)",
                f"> {cov.get('summary', 'Scan coverage was degraded by target blocks or errors.')}",
            ])
            for w in cov.get("warnings") or []:
                md_lines.append(f"- **Warning:** {w}")
        md_lines.extend([
            "",
            "## Executive Severity Summary",
            "| CRITICAL | HIGH | MEDIUM | LOW | INFO |",
            "| :---: | :---: | :---: | :---: | :---: |",
            f"| {counts['CRITICAL']} | {counts['HIGH']} | {counts['MEDIUM']} | {counts['LOW']} | {counts['INFO']} |",
            "",
        ])

        if comp["owasp_top10"]:
            md_lines.append("## Compliance Scorecard (OWASP Top 10 / ASVS)")
            for cat, n in comp["owasp_top10"].items():
                md_lines.append(f"- **{cat}**: {n} finding(s)")
            if comp["asvs"]:
                md_lines.append("- **ASVS Controls Impacted:** " + ", ".join(f"`{k}` ({v})" for k, v in comp["asvs"].items()))
            md_lines.append("")

        _crit_mod = self.report_data.get("modules", {}).get("Critical Hunt") or {}
        if isinstance(_crit_mod, dict) and _crit_mod.get("summary_markdown"):
            md_lines.append(str(_crit_mod["summary_markdown"]).rstrip())
            md_lines.append("")

        if findings:
            md_lines.append("## Aggregated Findings")
            md_lines.append("| Severity | CVSS | Confidence | Module | Finding | OWASP / ASVS / CWE | Location | Detail |")
            md_lines.append("| :--- | :---: | :--- | :--- | :--- | :--- | :--- | :--- |")
            for f in findings:
                ref = " / ".join(x for x in (f.get("owasp"), f.get("asvs"), f.get("cwe")) if x) or "-"
                loc_str = f["location"]
                if int(f.get("affected_count") or 1) > 1:
                    loc_str = f"{loc_str} (x{f['affected_count']} locations)"
                md_lines.append(
                    f"| **{f['severity']}** | {f.get('cvss_score', '-')} | {f.get('confidence', 'firm')} "
                    f"| {f['module']} | {f['title']} | {ref} | `{loc_str}` | {f['detail']} |"
                )
            md_lines.append("")

            pocs = [f for f in findings if f.get("poc_curl")]
            if pocs:
                md_lines.append("### Proof-of-Concept Reproducers (`curl`)")
                for f in pocs[:20]:
                    md_lines.append(f"- **{f['title']}** (`{f['location']}`):\n  ```bash\n  {f['poc_curl']}\n  ```")
                md_lines.append("")

            md_lines.append("### Remediation Guidance")
            seen_remed = set()
            for f in findings:
                remed = f.get("remediation")
                if not remed or remed in seen_remed:
                    continue
                seen_remed.add(remed)
                ref = " / ".join(x for x in (f.get("owasp"), f.get("cwe")) if x)
                md_lines.append(f"- **{f['title']}**{f' ({ref})' if ref else ''}: {remed}")
                for link in f.get("references", []):
                    md_lines.append(f"  - {link}")
            md_lines.append("")

        md_lines.extend(["---", ""])

        prof = self.report_data.get("profiling") or {}
        if prof.get("stages"):
            md_lines.append("## Scan Performance Profile")
            md_lines.append(
                f"- **Total Wall Time:** `{prof.get('total_wall_s', 0)}s` "
                f"(CPU `{prof.get('total_cpu_s', 0)}s`) | "
                f"**Requests:** `{prof.get('total_requests', 0)}` (`{prof.get('overall_rps', 0)} req/s`)"
            )
            md_lines.append("")
            md_lines.append("| Stage / Module | Wall Time | % | Requests | Req/s | Err / 429 | Transport |")
            md_lines.append("| :--- | :---: | :---: | :---: | :---: | :---: | :---: |")
            for st in prof["stages"]:
                md_lines.append(
                    f"| {st.get('label', '-')} | {st.get('wall_s', 0)}s | {st.get('pct_wall', 0)}% "
                    f"| {st.get('requests', 0)} | {st.get('rps', 0)} "
                    f"| {st.get('errors', 0)}/{st.get('throttled', 0)} | `{st.get('transport', 'stdlib-h1')}` |"
                )
            for rec in prof.get("recommendations") or []:
                md_lines.append(f"- **Hint:** {rec}")
            md_lines.append("")

        for mod_name, mod_data in self.report_data["modules"].items():
            md_lines.append(f"## {mod_name.upper()}")
            if isinstance(mod_data, dict):
                for k, v in mod_data.items():
                    if isinstance(v, list):
                        md_lines.append(f"### {k.replace('_', ' ').title()}")
                        if v:
                            for item in v:
                                md_lines.append(f"- {self._format_md_item(item)}")
                        else:
                            md_lines.append("_None detected._")
                    elif isinstance(v, dict):
                        md_lines.append(f"### {k.replace('_', ' ').title()}")
                        if v:
                            for sk, sv in v.items():
                                md_lines.append(f"- **{sk}:** {sv}")
                        else:
                            md_lines.append("_None._")
                    else:
                        md_lines.append(f"- **{k}:** {v}")
            md_lines.append("")

        with open(filepath, "w", encoding="utf-8") as f:
            f.write("\n".join(md_lines))
        return filepath

    def save_html(self, output_dir: str = "reports", filename_prefix: str = None) -> str:
        """Render a self-contained executive HTML security report with Compliance Scorecard & PoC curl."""
        filepath = self._build_filepath(output_dir, "html", filename_prefix)
        findings = self.extract_security_findings()
        counts = self.summarize_severities(findings)
        comp = self.compliance_summary(findings)
        risk_score = compute_risk_score(counts)
        tel = self.report_data.get("telemetry") or {}
        tel_html = ""
        if tel.get("requests"):
            tel_html = (
                f" &nbsp;|&nbsp; Requests: <strong>{esc(tel['requests'])}</strong> "
                f"(avg {esc(tel.get('avg_latency_ms', 0))} ms)"
            )
        cov = self.report_data.get("coverage") or {}
        coverage_html = ""
        if cov.get("status") in ("DEGRADED", "BLOCKED"):
            cov_cls = "cov-blocked" if cov.get("status") == "BLOCKED" else "cov-degraded"
            warn_items = "".join(f"<li>{esc(w)}</li>" for w in (cov.get("warnings") or []))
            warn_ul = f"<ul>{warn_items}</ul>" if warn_items else ""
            coverage_html = (
                f"<section class='coverage-banner {cov_cls}'>"
                f"<strong>Scan Coverage {esc(cov.get('status'))} ({esc(cov.get('coverage_score', 0))}/100)</strong>"
                f"<div>{esc(cov.get('summary', ''))}</div>"
                f"{warn_ul}"
                "</section>"
            )

        comp_items = "".join(
            f"<span class='ref'>{esc(cat)}: <strong>{n}</strong></span> "
            for cat, n in comp["owasp_top10"].items()
        )
        asvs_items = "".join(
            f"<span class='ref'>ASVS {esc(ctrl)}: <strong>{n}</strong></span> "
            for ctrl, n in comp["asvs"].items()
        )
        crit_html = ""
        _crit_mod = self.report_data.get("modules", {}).get("Critical Hunt") or {}
        if isinstance(_crit_mod, dict) and _crit_mod.get("summary"):
            _cs = _crit_mod["summary"]
            _cc = _cs.get("counts") or {}
            _notes = "".join(f"<li>{esc(n)}</li>" for n in (_cs.get("coverage_notes") or []))
            _notes_ul = f"<ul>{_notes}</ul>" if _notes else ""
            crit_html = (
                "<section class='module-card'><strong>Critical Hunt</strong>"
                f"<div style='margin-top:8px'>Confirmed critical: <strong>{esc(_cc.get('critical_confirmed', 0))}</strong>"
                f" &nbsp;|&nbsp; Exploit chains: <strong>{esc(_cc.get('chains', 0))}</strong>"
                f" (critical {esc(_cc.get('chains_critical', 0))}, high {esc(_cc.get('chains_high', 0))})"
                f" &nbsp;|&nbsp; High: <strong>{esc(_cc.get('high', 0))}</strong></div>{_notes_ul}</section>"
            )
        compliance_html = ""
        if comp_items or asvs_items:
            compliance_html = (
                "<section class='module-card'><strong>Compliance Scorecard</strong>"
                f"<div style='margin-top:8px'>{comp_items}{asvs_items}</div></section>"
            )

        prof = self.report_data.get("profiling") or {}
        prof_html = ""
        if prof.get("stages"):
            p_rows = "".join(
                "<tr>"
                f"<td>{esc(st.get('label', '-'))}</td>"
                f"<td>{esc(st.get('wall_s', 0))}s ({esc(st.get('pct_wall', 0))}%)</td>"
                f"<td>{esc(st.get('requests', 0))}</td>"
                f"<td>{esc(st.get('rps', 0))}</td>"
                f"<td>{esc(st.get('errors', 0))} / {esc(st.get('throttled', 0))}</td>"
                f"<td><code>{esc(st.get('transport', 'stdlib-h1'))}</code></td>"
                "</tr>"
                for st in prof["stages"]
            )
            hints_html = "".join(
                f"<div class='remed'><strong>Hint:</strong> {esc(rec)}</div>"
                for rec in (prof.get("recommendations") or [])
            )
            prof_html = (
                "<details class='module-card'>"
                f"<summary>Scan Performance Profile ({esc(prof.get('total_wall_s', 0))}s · "
                f"{esc(prof.get('total_requests', 0))} req · {esc(prof.get('overall_rps', 0))} req/s)</summary>"
                "<table style='margin-top:10px'><thead><tr><th>Stage / Module</th><th>Wall Time</th>"
                "<th>Requests</th><th>Req/s</th><th>Err / 429</th><th>Transport</th></tr></thead>"
                f"<tbody>{p_rows}</tbody></table>{hints_html}</details>"
            )

        sev_rows = []
        for f in findings:
            sev = f["severity"]
            ref_bits = []
            if f.get("owasp"):
                ref_bits.append(f"<span class='ref'>{esc(f['owasp'])}</span>")
            if f.get("asvs"):
                ref_bits.append(f"<span class='ref'>ASVS {esc(f['asvs'])}</span>")
            if f.get("cwe"):
                ref_bits.append(f"<span class='ref'>{esc(f['cwe'])}</span>")
            if f.get("cvss_score"):
                ref_bits.append(f"<span class='ref'>CVSS {esc(f['cvss_score'])}</span>")
            ref_html = "<br>".join(ref_bits) or "-"
            remed = esc(f.get("remediation") or "-")
            links = "".join(
                f"<a href='{esc(u)}' target='_blank' rel='noopener noreferrer'>ref</a> "
                for u in f.get("references", [])
            )
            detail_html = esc(f["detail"])
            if f.get("poc_curl"):
                detail_html += f"<details class='remed'><summary>PoC (curl)</summary><code>{esc(f['poc_curl'])}</code></details>"
            if f.get("remediation"):
                detail_html += f"<div class='remed'><strong>Perbaikan:</strong> {remed} {links}</div>"
            loc_html = f"<code>{esc(f['location'])}</code>"
            if int(f.get("affected_count") or 1) > 1:
                loc_html += f"<div class='meta' style='font-size:0.75rem;margin-top:4px'>Affects {esc(f['affected_count'])} locations</div>"
            sev_rows.append(
                "<tr>"
                f"<td><span class='badge sev-{esc(sev.lower())}'>{esc(sev)}</span>"
                f"<div class='meta' style='font-size:0.75rem;margin-top:4px'>{esc(f.get('confidence', 'firm'))}</div></td>"
                f"<td>{esc(f['module'])}</td>"
                f"<td><strong>{esc(f['title'])}</strong></td>"
                f"<td>{ref_html}</td>"
                f"<td>{loc_html}</td>"
                f"<td>{detail_html}</td>"
                "</tr>"
            )

        findings_html = (
            "<table><thead><tr><th>Severity</th><th>Module</th><th>Finding</th>"
            "<th>Compliance / CVSS</th><th>Location</th><th>Detail, PoC &amp; Remediation</th></tr></thead>"
            f"<tbody>{''.join(sev_rows)}</tbody></table>"
            if sev_rows
            else "<p class='empty'>No security findings flagged across executed modules.</p>"
        )

        module_sections = []
        for mod_name, mod_data in self.report_data["modules"].items():
            pretty_json = esc(json.dumps(mod_data, indent=2))
            module_sections.append(
                f"<details class='module-card'><summary>{esc(mod_name)}</summary>"
                f"<pre>{pretty_json}</pre></details>"
            )

        risk_color = "#f87171" if risk_score >= 60 else "#fb923c" if risk_score >= 30 else "#34d399"
        doc_title = self.report_title or "Web-Sentinel Security Audit Report"
        org_html = f" &nbsp;|&nbsp; Organization: <strong>{esc(self.org_name)}</strong>" if self.org_name else ""
        ws_html = f" &nbsp;|&nbsp; Workspace: <strong>{esc(self.workspace)}</strong>" if self.workspace and self.workspace != DEFAULT_WORKSPACE else ""
        html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{esc(doc_title)} - {esc(self.target)}</title>
<style>
  :root {{ --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --border:#334155; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; padding:24px; }}
  .container {{ max-width:1160px; margin:0 auto; }}
  header {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:20px 24px; margin-bottom:20px; }}
  h1 {{ margin:0 0 8px 0; font-size:1.6rem; color:#38bdf8; }}
  h2 {{ margin:24px 0 12px 0; font-size:1.2rem; border-bottom:1px solid var(--border); padding-bottom:6px; }}
  .meta {{ color:var(--muted); font-size:0.92rem; }}
  .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:12px; margin-bottom:20px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:8px; padding:14px; text-align:center; }}
  .card .num {{ font-size:1.8rem; font-weight:700; }}
  .card .lbl {{ font-size:0.8rem; color:var(--muted); letter-spacing:0.05em; }}
  table {{ width:100%; border-collapse:collapse; background:var(--card); border-radius:8px; overflow:hidden; margin-bottom:24px; }}
  th, td {{ padding:10px 12px; border-bottom:1px solid var(--border); text-align:left; vertical-align:top; font-size:0.9rem; }}
  th {{ background:#0b1220; color:#cbd5e1; }}
  code {{ background:#0b1220; padding:2px 6px; border-radius:4px; word-break:break-all; color:#7dd3fc; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:4px; font-weight:700; font-size:0.75rem; }}
  .sev-critical {{ background:#7f1d1d; color:#fecaca; }}
  .sev-high {{ background:#7c2d12; color:#fed7aa; }}
  .sev-medium {{ background:#713f12; color:#fef08a; }}
  .sev-low {{ background:#1e3a8a; color:#bfdbfe; }}
  .sev-info {{ background:#334155; color:#e2e8f0; }}
  .module-card {{ background:var(--card); border:1px solid var(--border); border-radius:8px; margin-bottom:12px; padding:12px 14px; }}
  .module-card summary {{ cursor:pointer; font-weight:600; color:#38bdf8; }}
  pre {{ background:#0b1220; padding:12px; border-radius:6px; overflow-x:auto; white-space:pre-wrap; word-break:break-word; font-size:0.82rem; }}
  .empty {{ color:var(--muted); font-style:italic; }}
  .ref {{ display:inline-block; font-size:0.72rem; background:#0b1220; color:#cbd5e1; padding:2px 6px; border-radius:4px; white-space:nowrap; margin:2px 2px 0 0; }}
  .remed {{ margin-top:6px; font-size:0.82rem; color:#cbd5e1; border-left:2px solid #334155; padding-left:8px; }}
  .remed a {{ color:#7dd3fc; margin-right:4px; }}
  .coverage-banner {{ border-radius:8px; padding:14px 16px; margin-bottom:16px; border:1px solid; }}
  .coverage-banner ul {{ margin:8px 0 0 18px; padding:0; font-size:0.86rem; }}
  .cov-degraded {{ background:#422006; border-color:#f59e0b; color:#fef3c7; }}
  .cov-blocked {{ background:#450a0a; border-color:#ef4444; color:#fecaca; }}
  @media print {{
    body {{ background:#ffffff; color:#0f172a; padding:0; }}
    header, .card, table, .module-card {{ background:#ffffff; border-color:#cbd5e1; color:#0f172a; }}
    th {{ background:#f1f5f9; color:#0f172a; }}
    pre, code, .ref {{ background:#f8fafc; color:#0f172a; }}
  }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>{esc(doc_title)}</h1>
    <div class="meta">Target: <strong>{esc(self.target)}</strong>{org_html}{ws_html} &nbsp;|&nbsp; Scan Date: {esc(self.timestamp)} &nbsp;|&nbsp; v{esc(VERSION)}{tel_html}</div>
  </header>
  {coverage_html}
  <section class="cards">
    <div class="card"><div class="num" style="color:{risk_color}">{risk_score}</div><div class="lbl">RISK SCORE</div></div>
    <div class="card"><div class="num" style="color:#f87171">{counts['CRITICAL']}</div><div class="lbl">CRITICAL</div></div>
    <div class="card"><div class="num" style="color:#fb923c">{counts['HIGH']}</div><div class="lbl">HIGH</div></div>
    <div class="card"><div class="num" style="color:#facc15">{counts['MEDIUM']}</div><div class="lbl">MEDIUM</div></div>
    <div class="card"><div class="num" style="color:#60a5fa">{counts['LOW']}</div><div class="lbl">LOW</div></div>
    <div class="card"><div class="num" style="color:#94a3b8">{counts['INFO']}</div><div class="lbl">INFO</div></div>
  </section>
  {crit_html}
  {compliance_html}
  {prof_html}
  <h2>Aggregated Security Findings</h2>
  {findings_html}
  <h2>Module Details</h2>
  {''.join(module_sections) if module_sections else "<p class='empty'>No module outputs recorded.</p>"}
</div>
</body>
</html>
"""
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html_doc)
        return filepath

    def save_sarif(self, output_dir: str = "reports", filename_prefix: str = None) -> str:
        """Write findings as SARIF 2.1.0 for GitHub Code Scanning / CI ingestion."""
        filepath = self._build_filepath(output_dir, "sarif", filename_prefix)
        findings = self.extract_security_findings()
        sarif_level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning",
                       "LOW": "note", "INFO": "note"}

        rules = {}
        results = []
        for f in findings:
            rule_id = (f.get("cwe") or f.get("module") or "finding").replace(" ", "-")
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": f.get("title", rule_id)[:120],
                    "shortDescription": {"text": (f.get("owasp") or f.get("title") or rule_id)[:200]},
                    "fullDescription": {"text": (f.get("remediation") or f.get("title") or "")[:1000]},
                    "helpUri": (f.get("references") or [""])[0],
                    "properties": {"security-severity": _security_severity(f.get("severity"))},
                }
            results.append({
                "ruleId": rule_id,
                "level": sarif_level.get(f.get("severity", "INFO"), "note"),
                "message": {"text": f"{f.get('title', 'Finding')}: {f.get('detail', '')}".strip()},
                "partialFingerprints": {"primaryLocationLineHash": f.get("fingerprint", "")},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.get("location") or self.target}
                    }
                }],
                "properties": {
                    "severity": f.get("severity"),
                    "confidence": f.get("confidence", "likely"),
                    "cvss": f.get("cvss_score"),
                    "module": f.get("module"),
                    "owasp": f.get("owasp"),
                    "asvs": f.get("asvs"),
                    "cwe": f.get("cwe"),
                },
            })

        sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": "Web-Sentinel",
                    "informationUri": "https://github.com/anggalabs/web-sentinel",
                    "version": VERSION,
                    "rules": list(rules.values()),
                }},
                "results": results,
                "properties": {"target": self.target, "scanTime": self.timestamp},
            }],
        }
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(sarif, f, indent=2)
        return filepath

    def save_junit(self, output_dir: str = "reports", filename_prefix: str = None) -> str:
        """Export findings as JUnit XML for Jenkins, GitLab CI, Azure DevOps, and CircleCI."""
        filepath = self._build_filepath(output_dir, "xml", filename_prefix)
        findings = self.extract_security_findings()
        modules = list(self.report_data.get("modules", {}).keys()) or ["Web-Sentinel"]

        suite = ET.Element(
            "testsuite",
            attrib={
                "name": f"Web-Sentinel ({self.target})",
                "tests": str(max(len(findings), len(modules))),
                "failures": str(len(findings)),
                "timestamp": self.timestamp,
            },
        )
        if not findings:
            for m in modules:
                ET.SubElement(suite, "testcase", attrib={"classname": m, "name": f"{m} passed"})
        else:
            for f in findings:
                tc = ET.SubElement(
                    suite,
                    "testcase",
                    attrib={"classname": f.get("module", "Web-Sentinel"), "name": f"{f['severity']}: {f['title']}"},
                )
                fail = ET.SubElement(
                    tc,
                    "failure",
                    attrib={"type": f.get("cwe") or f["severity"], "message": f.get("detail", "")[:400]},
                )
                lines = [
                    f"Severity: {f['severity']} (CVSS {f.get('cvss_score', '-')}, confidence: {f.get('confidence', 'likely')})",
                    f"Location: {f.get('location', '-')}",
                    f"Compliance: {f.get('owasp', '-')} | ASVS {f.get('asvs', '-')} | {f.get('cwe', '-')}",
                    f"Remediation: {f.get('remediation', '-')}",
                ]
                if f.get("poc_curl"):
                    lines.append(f"PoC: {f['poc_curl']}")
                fail.text = "\n".join(lines)

        tree = ET.ElementTree(suite)
        tree.write(filepath, encoding="utf-8", xml_declaration=True)
        return filepath

    def save_csv(self, output_dir: str = "reports", filename_prefix: str = None) -> str:
        """Export findings as RFC-4180 CSV with formula-injection neutralization."""
        filepath = self._build_filepath(output_dir, "csv", filename_prefix)
        findings = self.extract_security_findings()
        cols = [
            "severity", "cvss_score", "confidence", "module", "title", "location",
            "owasp", "owasp_api", "asvs", "cwe", "detail", "poc_curl", "remediation", "fingerprint",
        ]
        with open(filepath, "w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(cols)
            for f in findings:
                writer.writerow([csv_safe(f.get(c, "")) for c in cols])
        return filepath

    def build_sbom(self) -> dict:
        """Build a CycloneDX 1.5 JSON SBOM + VEX document from detected tech, packages, APIs & findings."""
        from core.sbom import build_cyclonedx_sbom

        findings = self.extract_security_findings()
        return build_cyclonedx_sbom(self.report_data, findings=findings, org_name=self.org_name)

    def save_sbom(self, output_dir: str = "reports", filename_prefix: str = None) -> str:
        """Export CycloneDX 1.5 SBOM + VEX JSON (`*.cdx.json`) for Dependency-Track & DevSecOps pipelines."""
        filepath = self._build_filepath(output_dir, "cdx.json", filename_prefix)
        bom = self.build_sbom()
        with open(filepath, "w", encoding="utf-8") as fh:
            json.dump(bom, fh, indent=2, ensure_ascii=False)
        return filepath

    def render_ci_summary(self, delta: dict = None, risk: dict = None, baseline_name: str = None) -> str:
        """Render a compact GitHub-Flavored Markdown summary ideal for CI Step Summaries & PR comments."""
        findings = self.extract_security_findings()
        counts = self.summarize_severities(findings)
        risk_score = compute_risk_score(counts)
        tel = self.report_data.get("telemetry") or {}
        cov = self.report_data.get("coverage") or {}
        prof = self.report_data.get("profiling") or {}

        lines = [
            f"## Web-Sentinel Security Audit — `{self.target}`",
            "",
            f"- **Scan Time:** `{self.timestamp}` | **Profile:** `{self.profile}` | **Risk Score:** **{risk_score}/100**",
        ]
        if tel.get("requests"):
            wall_s = prof.get("total_wall_s")
            wall_str = f" in `{wall_s}s`" if wall_s is not None else ""
            lines.append(
                f"- **HTTP Telemetry:** `{tel['requests']}` requests{wall_str} "
                f"(avg `{tel.get('avg_latency_ms', 0)} ms`, `{tel.get('rps', 0)} req/s`, "
                f"`{tel.get('errors', 0)}` errors, `{tel.get('throttled', 0)}` 429s)"
            )
        if cov.get("status") in ("DEGRADED", "BLOCKED"):
            callout = "CAUTION" if cov.get("status") == "BLOCKED" else "WARNING"
            lines.extend([
                "",
                f"> [!{callout}]",
                f"> **Scan Coverage {cov.get('status')} ({cov.get('coverage_score', 0)}/100):** {cov.get('summary', '')}",
            ])
            for w in (cov.get("warnings") or [])[:3]:
                lines.append(f"> - {w}")
        lines.extend([
            "",
            "| CRITICAL | HIGH | MEDIUM | LOW | INFO | Total |",
            "| :---: | :---: | :---: | :---: | :---: | :---: |",
            f"| **{counts['CRITICAL']}** | **{counts['HIGH']}** | {counts['MEDIUM']} | {counts['LOW']} | {counts['INFO']} | **{len(findings)}** |",
            "",
        ])

        if delta is not None:
            ds = delta.get("summary") or {}
            lines.append(f"### Baseline Diff{f' vs `{baseline_name}`' if baseline_name else ''}")
            if risk:
                d_val = int(risk.get("risk_delta", 0))
                sign = "+" if d_val > 0 else ""
                lines.append(
                    f"- **Risk Delta:** `{risk.get('previous_risk_score', 0)}` → "
                    f"`{risk.get('current_risk_score', 0)}` (**{sign}{d_val}**)"
                )
            lines.extend([
                f"- **New:** `+{ds.get('new', 0)}` | **Regressed:** `{ds.get('regressed', 0)}` | "
                f"**Fixed:** `-{ds.get('fixed', 0)}` | **Unchanged:** `{ds.get('unchanged', 0)}`",
                "",
            ])
            actionable = (
                [("NEW", f) for f in (delta.get("new") or [])]
                + [("REGRESSED", f) for f in (delta.get("regressed") or [])]
            )
            if actionable:
                lines.append("| Delta | Severity | Module | Finding | Location |")
                lines.append("| :---: | :---: | :--- | :--- | :--- |")
                for tag, f in actionable[:20]:
                    lines.append(
                        f"| `{tag}` | **{f.get('severity', 'INFO')}** | {f.get('module', '-')} "
                        f"| {f.get('title', '-')} | `{f.get('location', '-')}` |"
                    )
                lines.append("")
        elif findings:
            lines.append("### Top Findings")
            lines.append("| Severity | Module | Finding | Ref | Location |")
            lines.append("| :---: | :--- | :--- | :--- | :--- |")
            for f in findings[:15]:
                ref = " / ".join(x for x in (f.get("owasp"), f.get("cwe")) if x) or "-"
                lines.append(
                    f"| **{f['severity']}** | {f['module']} | {f['title']} | {ref} | `{f['location']}` |"
                )
            lines.append("")
        else:
            lines.append("_No active security findings flagged across executed modules._\n")

        return "\n".join(lines) + "\n"

    def save_ci_summary(
        self,
        filepath: str,
        delta: dict = None,
        risk: dict = None,
        baseline_name: str = None,
        append: bool = False,
    ) -> str:
        """Write or append CI Markdown summary to `filepath` (e.g. $GITHUB_STEP_SUMMARY)."""
        out_path = os.path.expanduser(filepath)
        parent = os.path.dirname(os.path.abspath(out_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        mode = "a" if append else "w"
        with open(out_path, mode, encoding="utf-8") as fh:
            fh.write(self.render_ci_summary(delta=delta, risk=risk, baseline_name=baseline_name))
        return out_path


def render_workspace_report_markdown(ws: dict, org_name: str = "", report_title: str = "") -> str:
    """Render a consolidated multi-target Workspace Executive Markdown report."""
    name = ws.get("name", DEFAULT_WORKSPACE)
    counts = ws.get("counts") or {}
    heading = report_title or f"Web-Sentinel Workspace Executive Report — `{name}`"
    lines = [
        f"# {heading}",
        "",
        f"- **Workspace:** `{name}`" + (f" ({ws['description']})" if ws.get("description") else ""),
    ]
    if org_name:
        lines.append(f"- **Organization / Client:** {org_name}")
    lines.extend([
        f"- **Targets Audited:** `{ws.get('target_count', 0)}` | **Total Scans:** `{ws.get('scan_count', 0)}` | **Consolidated Risk Score:** **{ws.get('risk_score', 0)}/100**",
        "",
        "| CRITICAL | HIGH | MEDIUM | LOW | INFO | Total Active |",
        "| :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| **{counts.get('CRITICAL', 0)}** | **{counts.get('HIGH', 0)}** | {counts.get('MEDIUM', 0)} | {counts.get('LOW', 0)} | {counts.get('INFO', 0)} | **{ws.get('total_findings', 0)}** |",
        "",
    ])
    targets = ws.get("targets") or []
    if targets:
        lines.extend([
            "## Targets Breakdown",
            "",
            "| Domain / Target | Risk Score | CRIT | HIGH | MED | LOW | Total |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
        ])
        for t in targets:
            tc = t.get("counts") or {}
            lines.append(
                f"| `{t.get('domain', '-')}` | **{t.get('risk_score', 0)}** | {tc.get('CRITICAL', 0)} | "
                f"{tc.get('HIGH', 0)} | {tc.get('MEDIUM', 0)} | {tc.get('LOW', 0)} | {t.get('total_findings', 0)} |"
            )
        lines.append("")

    findings = ws.get("findings") or []
    if findings:
        lines.extend([
            f"## Consolidated Active Findings ({len(findings)})",
            "",
            "| Severity | Target | Module | Finding | Ref | Location |",
            "| :---: | :--- | :--- | :--- | :--- | :--- |",
        ])
        for f in findings:
            ref = " / ".join(x for x in (f.get("owasp"), f.get("cwe")) if x) or "-"
            lines.append(
                f"| **{f.get('severity', 'INFO')}** | `{f.get('target_domain', '-')}` | {f.get('module', '-')} "
                f"| {f.get('title', '-')} | {ref} | `{f.get('location', '-')}` |"
            )
        lines.append("")
    return "\n".join(lines)


def render_workspace_report_html(ws: dict, org_name: str = "", report_title: str = "") -> str:
    """Render a self-contained printable Workspace Executive HTML report (strictly escaped)."""
    name = ws.get("name", DEFAULT_WORKSPACE)
    counts = ws.get("counts") or {}
    risk = int(ws.get("risk_score", 0))
    risk_color = "#f87171" if risk >= 60 else "#fb923c" if risk >= 30 else "#34d399"
    heading = report_title or "Web-Sentinel Workspace Executive Report"
    org_html = f" &nbsp;|&nbsp; Organization: <strong>{esc(org_name)}</strong>" if org_name else ""

    t_rows = "".join(
        "<tr>"
        f"<td><code>{esc(t.get('domain', '-'))}</code></td>"
        f"<td><strong>{esc(t.get('risk_score', 0))}</strong></td>"
        f"<td>{esc((t.get('counts') or {}).get('CRITICAL', 0))}</td>"
        f"<td>{esc((t.get('counts') or {}).get('HIGH', 0))}</td>"
        f"<td>{esc((t.get('counts') or {}).get('MEDIUM', 0))}</td>"
        f"<td>{esc((t.get('counts') or {}).get('LOW', 0))}</td>"
        f"<td>{esc(t.get('total_findings', 0))}</td>"
        "</tr>"
        for t in (ws.get("targets") or [])
    )
    f_rows = "".join(
        "<tr>"
        f"<td><span class='badge sev-{esc(str(f.get('severity', 'info')).lower())}'>{esc(f.get('severity', 'INFO'))}</span></td>"
        f"<td><code>{esc(f.get('target_domain', '-'))}</code></td>"
        f"<td>{esc(f.get('module', '-'))}</td>"
        f"<td><strong>{esc(f.get('title', '-'))}</strong></td>"
        f"<td><code>{esc(f.get('location', '-'))}</code></td>"
        f"<td>{esc(f.get('detail', '-'))}</td>"
        "</tr>"
        for f in (ws.get("findings") or [])
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{esc(heading)} - {esc(name)}</title>
<style>
  :root {{ --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --border:#334155; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); padding:24px; line-height:1.5; }}
  .container {{ max-width:1160px; margin:0 auto; }}
  header {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:20px 24px; margin-bottom:20px; }}
  h1 {{ margin:0 0 8px 0; font-size:1.55rem; color:#38bdf8; }}
  h2 {{ margin:24px 0 12px 0; font-size:1.15rem; border-bottom:1px solid var(--border); padding-bottom:6px; }}
  .meta {{ color:var(--muted); font-size:0.9rem; }}
  .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:12px; margin-bottom:20px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:8px; padding:14px; text-align:center; }}
  .card .num {{ font-size:1.8rem; font-weight:700; }} .card .lbl {{ font-size:0.78rem; color:var(--muted); }}
  table {{ width:100%; border-collapse:collapse; background:var(--card); border-radius:8px; overflow:hidden; margin-bottom:20px; }}
  th, td {{ padding:10px 12px; border-bottom:1px solid var(--border); text-align:left; vertical-align:top; font-size:0.88rem; }}
  th {{ background:#0b1220; color:#cbd5e1; }} code {{ background:#0b1220; padding:2px 6px; border-radius:4px; color:#7dd3fc; word-break:break-all; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:4px; font-weight:700; font-size:0.74rem; }}
  .sev-critical {{ background:#7f1d1d; color:#fecaca; }} .sev-high {{ background:#7c2d12; color:#fed7aa; }}
  .sev-medium {{ background:#713f12; color:#fef08a; }} .sev-low {{ background:#1e3a8a; color:#bfdbfe; }}
  .sev-info {{ background:#334155; color:#e2e8f0; }}
  @media print {{ body {{ background:#fff; color:#0f172a; padding:0; }} header,.card,table {{ background:#fff; border-color:#cbd5e1; color:#0f172a; }} th {{ background:#f1f5f9; color:#0f172a; }} code {{ background:#f8fafc; color:#0f172a; }} }}
</style></head><body><div class="container">
<header><h1>{esc(heading)}</h1>
<div class="meta">Workspace: <strong>{esc(name)}</strong>{org_html} &nbsp;|&nbsp; Targets: {esc(ws.get('target_count', 0))} &nbsp;|&nbsp; Scans: {esc(ws.get('scan_count', 0))} &nbsp;|&nbsp; v{esc(VERSION)}</div></header>
<section class="cards">
  <div class="card"><div class="num" style="color:{risk_color}">{risk}</div><div class="lbl">RISK SCORE</div></div>
  <div class="card"><div class="num" style="color:#f87171">{esc(counts.get('CRITICAL', 0))}</div><div class="lbl">CRITICAL</div></div>
  <div class="card"><div class="num" style="color:#fb923c">{esc(counts.get('HIGH', 0))}</div><div class="lbl">HIGH</div></div>
  <div class="card"><div class="num" style="color:#facc15">{esc(counts.get('MEDIUM', 0))}</div><div class="lbl">MEDIUM</div></div>
  <div class="card"><div class="num" style="color:#60a5fa">{esc(counts.get('LOW', 0))}</div><div class="lbl">LOW</div></div>
</section>
<h2>Targets Breakdown</h2>
<table><thead><tr><th>Target</th><th>Risk</th><th>CRIT</th><th>HIGH</th><th>MED</th><th>LOW</th><th>Total</th></tr></thead><tbody>{t_rows or '<tr><td colspan="7">No targets recorded.</td></tr>'}</tbody></table>
<h2>Consolidated Active Findings ({esc(ws.get('total_findings', 0))})</h2>
<table><thead><tr><th>Severity</th><th>Target</th><th>Module</th><th>Finding</th><th>Location</th><th>Detail</th></tr></thead><tbody>{f_rows or '<tr><td colspan="6">No active findings.</td></tr>'}</tbody></table>
</div></body></html>"""


def save_workspace_reports(ws: dict, output_dir: str = "reports", org_name: str = "", report_title: str = "") -> list:
    """Save consolidated Workspace Markdown, HTML, and JSON reports to `output_dir`."""
    os.makedirs(output_dir, exist_ok=True)
    safe_ws = re.sub(r"[^A-Za-z0-9._\-]", "_", str(ws.get("name", DEFAULT_WORKSPACE)))
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = os.path.join(output_dir, f"workspace_{safe_ws}_{stamp}")
    saved = []
    md_path = base + ".md"
    with open(md_path, "w", encoding="utf-8") as fh:
        fh.write(render_workspace_report_markdown(ws, org_name=org_name, report_title=report_title))
    saved.append(md_path)
    html_path = base + ".html"
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(render_workspace_report_html(ws, org_name=org_name, report_title=report_title))
    saved.append(html_path)
    json_path = base + ".json"
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(ws, fh, indent=2)
    saved.append(json_path)
    return saved
