"""
Report generator for Web-Sentinel results.
Generates clean structured Markdown, JSON, and Executive HTML reports
with ANSI color stripping and strict HTML escaping.
"""

import os
import re
import json
import html
from datetime import datetime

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


def esc(value) -> str:
    """Safely HTML-escape any value before rendering into HTML reports."""
    return html.escape(str(value if value is not None else ""), quote=True)


class Reporter:
    def __init__(self, target: str, timestamp_filenames: bool = True):
        self.target = target
        now = datetime.now()
        self.timestamp = now.strftime("%Y-%m-%d %H:%M:%S")
        self.file_timestamp = now.strftime("%Y%m%d_%H%M%S") if timestamp_filenames else ""
        self.report_data = {
            "target": target,
            "scan_time": self.timestamp,
            "modules": {},
        }

    def add_result(self, module_name: str, data: dict):
        self.report_data["modules"][module_name] = strip_ansi(data)

    def _build_filepath(self, output_dir: str, ext: str, filename_prefix: str = None) -> str:
        os.makedirs(output_dir, exist_ok=True)
        if filename_prefix:
            base = filename_prefix
        else:
            safe_name = self.target.replace("://", "_").replace("/", "_").replace(":", "_")
            suffix = f"_{self.file_timestamp}" if self.file_timestamp else ""
            base = f"report_{safe_name}{suffix}"
        return os.path.join(output_dir, f"{base}.{ext}")

    def extract_security_findings(self) -> list:
        """Aggregate normalized security findings across all completed modules."""
        findings = []
        modules = self.report_data.get("modules", {})

        for mod_key in ("Template Vulnerability Audit", "DAST Injection Audit"):
            mod = modules.get(mod_key, {})
            for f in mod.get("findings", []) if isinstance(mod, dict) else []:
                findings.append({
                    "severity": str(f.get("severity", "INFO")).upper(),
                    "module": mod_key,
                    "title": f.get("name") or f.get("type") or "Vulnerability",
                    "location": f.get("url") or f.get("path") or "-",
                    "detail": f.get("evidence") or f.get("description") or "-",
                })

        mis = modules.get("Misconfiguration Audit", {})
        if isinstance(mis, dict):
            for check_name, item in mis.items():
                if isinstance(item, dict) and item.get("vulnerable"):
                    findings.append({
                        "severity": str(item.get("severity", "MEDIUM")).upper(),
                        "module": "Misconfiguration Audit",
                        "title": check_name.replace("_", " ").title(),
                        "location": self.target,
                        "detail": item.get("detail", "-"),
                    })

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
                })
            for ci in hdr.get("cookie_issues", []):
                findings.append({
                    "severity": "LOW",
                    "module": "Security Headers & Tech",
                    "title": f"Cookie '{ci.get('cookie')}' Missing Flags",
                    "location": hdr.get("final_url", self.target),
                    "detail": ", ".join(ci.get("missing_flags", [])),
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
                })

        intel = modules.get("Threat Intelligence & CVE Hunter", {})
        if isinstance(intel, dict):
            for cve_entry in intel.get("cve_list", []):
                findings.append({
                    "severity": "HIGH",
                    "module": "Threat Intelligence & CVE Hunter",
                    "title": "Known CVE / Advisory",
                    "location": intel.get("ip", self.target),
                    "detail": cve_entry,
                })

        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        findings.sort(key=lambda x: sev_order.get(x["severity"], 5))
        return findings

    def summarize_severities(self, findings: list = None) -> dict:
        """Count findings grouped by severity level."""
        items = findings if findings is not None else self.extract_security_findings()
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in items:
            sev = f.get("severity", "INFO")
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def save_json(self, output_dir: str = "reports", filename_prefix: str = None) -> str:
        filepath = self._build_filepath(output_dir, "json", filename_prefix)
        payload = {
            **self.report_data,
            "summary": {
                "severity_counts": self.summarize_severities(),
                "aggregated_findings": self.extract_security_findings(),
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

        md_lines = [
            "# Web-Sentinel Security Audit Report",
            f"- **Target:** `{self.target}`",
            f"- **Scan Date:** {self.timestamp}",
            "- **Generated By:** Web-Sentinel CLI",
            "",
            "## Executive Severity Summary",
            "| CRITICAL | HIGH | MEDIUM | LOW | INFO |",
            "| :---: | :---: | :---: | :---: | :---: |",
            f"| {counts['CRITICAL']} | {counts['HIGH']} | {counts['MEDIUM']} | {counts['LOW']} | {counts['INFO']} |",
            "",
        ]

        if findings:
            md_lines.append("## Aggregated Findings")
            md_lines.append("| Severity | Module | Finding | Location | Detail |")
            md_lines.append("| :--- | :--- | :--- | :--- | :--- |")
            for f in findings:
                md_lines.append(
                    f"| **{f['severity']}** | {f['module']} | {f['title']} | `{f['location']}` | {f['detail']} |"
                )
            md_lines.append("")

        md_lines.extend(["---", ""])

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
        """Render a self-contained executive HTML security report with strict XSS escaping."""
        filepath = self._build_filepath(output_dir, "html", filename_prefix)
        findings = self.extract_security_findings()
        counts = self.summarize_severities(findings)

        sev_rows = []
        for f in findings:
            sev = f["severity"]
            sev_rows.append(
                "<tr>"
                f"<td><span class='badge sev-{esc(sev.lower())}'>{esc(sev)}</span></td>"
                f"<td>{esc(f['module'])}</td>"
                f"<td><strong>{esc(f['title'])}</strong></td>"
                f"<td><code>{esc(f['location'])}</code></td>"
                f"<td>{esc(f['detail'])}</td>"
                "</tr>"
            )

        findings_html = (
            "<table><thead><tr><th>Severity</th><th>Module</th><th>Finding</th>"
            "<th>Location</th><th>Detail</th></tr></thead>"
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

        html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Web-Sentinel Report - {esc(self.target)}</title>
<style>
  :root {{ --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --border:#334155; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; padding:24px; }}
  .container {{ max-width:1120px; margin:0 auto; }}
  header {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:20px 24px; margin-bottom:20px; }}
  h1 {{ margin:0 0 8px 0; font-size:1.6rem; color:#38bdf8; }}
  h2 {{ margin:24px 0 12px 0; font-size:1.2rem; border-bottom:1px solid var(--border); padding-bottom:6px; }}
  .meta {{ color:var(--muted); font-size:0.92rem; }}
  .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:12px; margin-bottom:24px; }}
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
  .module-card {{ background:var(--card); border:1px solid var(--border); border-radius:8px; margin-bottom:10px; padding:10px 14px; }}
  .module-card summary {{ cursor:pointer; font-weight:600; color:#38bdf8; }}
  pre {{ background:#0b1220; padding:12px; border-radius:6px; overflow-x:auto; white-space:pre-wrap; word-break:break-word; font-size:0.82rem; }}
  .empty {{ color:var(--muted); font-style:italic; }}
  @media print {{
    body {{ background:#ffffff; color:#0f172a; padding:0; }}
    header, .card, table, .module-card {{ background:#ffffff; border-color:#cbd5e1; color:#0f172a; }}
    th {{ background:#f1f5f9; color:#0f172a; }}
    pre, code {{ background:#f8fafc; color:#0f172a; }}
  }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>Web-Sentinel Security Audit Report</h1>
    <div class="meta">Target: <strong>{esc(self.target)}</strong> &nbsp;|&nbsp; Scan Date: {esc(self.timestamp)}</div>
  </header>
  <section class="cards">
    <div class="card"><div class="num" style="color:#f87171">{counts['CRITICAL']}</div><div class="lbl">CRITICAL</div></div>
    <div class="card"><div class="num" style="color:#fb923c">{counts['HIGH']}</div><div class="lbl">HIGH</div></div>
    <div class="card"><div class="num" style="color:#facc15">{counts['MEDIUM']}</div><div class="lbl">MEDIUM</div></div>
    <div class="card"><div class="num" style="color:#60a5fa">{counts['LOW']}</div><div class="lbl">LOW</div></div>
    <div class="card"><div class="num" style="color:#94a3b8">{counts['INFO']}</div><div class="lbl">INFO</div></div>
  </section>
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
