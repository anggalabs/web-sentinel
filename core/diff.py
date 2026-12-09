"""
Scan-to-Scan Comparison & Executive Diff Exporters (HTML, Markdown, Delta SARIF 2.1.0).

Compares two Web-Sentinel scans and classifies findings into:
- new: introduced since baseline
- regressed: present before, now higher severity
- fixed: resolved since baseline
- unchanged: present in both at same/lower severity
"""

import html
import json
import os
from datetime import datetime

from core.config import VERSION
from core.storage import compute_risk_score

SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
_SARIF_SCORE = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0", "INFO": "1.0"}


def _esc(val) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def finding_key(f: dict) -> tuple:
    """Stable identity for a finding across scans (ignores volatile detail text)."""
    return (
        str(f.get("module", "")).strip().lower(),
        str(f.get("title", "")).strip().lower(),
        str(f.get("location", "")).strip().lower(),
    )


def _index(findings):
    idx = {}
    for f in findings or []:
        idx.setdefault(finding_key(f), f)
    return idx


def _count_severities(findings: list) -> dict:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings or []:
        sev = str(f.get("severity", "INFO")).upper()
        if sev in counts:
            counts[sev] += 1
    return counts


def diff_findings(previous: list, current: list) -> dict:
    """Return {'new', 'fixed', 'unchanged', 'regressed', 'summary'}.

    - new: in current but not previous
    - fixed: in previous but not current
    - unchanged: in both (severity unchanged or improved)
    - regressed: in both but severity got worse in current
    """
    prev_idx = _index(previous)
    curr_idx = _index(current)

    new, fixed, unchanged, regressed = [], [], [], []

    for key, f in curr_idx.items():
        if key not in prev_idx:
            new.append(f)
        else:
            old = prev_idx[key]
            old_rank = SEV_RANK.get(str(old.get("severity", "INFO")).upper(), 5)
            new_rank = SEV_RANK.get(str(f.get("severity", "INFO")).upper(), 5)
            if new_rank < old_rank:  # smaller rank = higher severity
                regressed.append({**f, "previous_severity": old.get("severity")})
            else:
                unchanged.append(f)

    for key, f in prev_idx.items():
        if key not in curr_idx:
            fixed.append(f)

    order = lambda f: SEV_RANK.get(str(f.get("severity", "INFO")).upper(), 5)
    for lst in (new, fixed, unchanged, regressed):
        lst.sort(key=order)

    return {
        "new": new,
        "fixed": fixed,
        "unchanged": unchanged,
        "regressed": regressed,
        "summary": {
            "new": len(new),
            "fixed": len(fixed),
            "unchanged": len(unchanged),
            "regressed": len(regressed),
        },
    }


def summarize_diff_risk(previous: list, current: list) -> dict:
    """Compute risk scores & severity counts before and after."""
    prev_counts = _count_severities(previous)
    curr_counts = _count_severities(current)
    prev_risk = compute_risk_score(prev_counts)
    curr_risk = compute_risk_score(curr_counts)
    return {
        "previous_risk_score": prev_risk,
        "current_risk_score": curr_risk,
        "risk_delta": curr_risk - prev_risk,
        "previous_counts": prev_counts,
        "current_counts": curr_counts,
    }


def load_report_findings(report_json_path: str) -> tuple:
    """Load metadata and active security findings from a Web-Sentinel JSON report file."""
    path = os.path.expanduser(report_json_path)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File report JSON tidak ditemukan: {report_json_path}")
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Format JSON report tidak valid: {report_json_path}")

    summary = data.get("summary") or {}
    findings = summary.get("aggregated_findings")
    if not isinstance(findings, list):
        from core.reporter import Reporter

        rep = Reporter(target=str(data.get("target", "unknown")), timestamp_filenames=False)
        rep.report_data = data
        findings = rep.extract_security_findings()

    meta = {
        "name": os.path.basename(path),
        "target": str(data.get("target") or os.path.basename(path)),
        "scan_time": str(data.get("scan_time") or "-"),
    }
    return meta, findings


def diff_fail_on_triggered(delta: dict, fail_on: str) -> bool:
    """Return True if any NEW or REGRESSED finding meets/exceeds `fail_on` severity."""
    if not fail_on or str(fail_on).lower() == "none":
        return False
    threshold = SEV_RANK.get(str(fail_on).upper(), 0)
    actionable = list(delta.get("new") or []) + list(delta.get("regressed") or [])
    for f in actionable:
        if SEV_RANK.get(str(f.get("severity", "INFO")).upper(), 9) <= threshold:
            return True
    return False


def render_diff_markdown(
    delta: dict,
    current_meta: dict,
    previous_meta: dict,
    risk: dict = None,
    org_name: str = "",
    report_title: str = "",
) -> str:
    """Render a PR-ready / Retest Markdown diff report."""
    s = delta.get("summary") or {}
    target = current_meta.get("target") or previous_meta.get("target") or "unknown"
    heading = report_title or f"Web-Sentinel Executive Diff Report — `{target}`"
    lines = [
        f"# {heading}",
        "",
    ]
    if org_name:
        lines.append(f"- **Organization / Client:** {org_name}")
    lines.extend([
        f"- **Baseline Scan:** `{previous_meta.get('scan_time', '-')}` (`{previous_meta.get('name', '-')}`)",
        f"- **Current Scan:** `{current_meta.get('scan_time', '-')}` (`{current_meta.get('name', '-')}`)",
    ])
    if risk:
        d_val = risk.get("risk_delta", 0)
        sign = "+" if d_val > 0 else ""
        lines.append(
            f"- **Risk Score Delta:** `{risk.get('previous_risk_score', 0)}` → "
            f"`{risk.get('current_risk_score', 0)}` (**{sign}{d_val}**)"
        )
    lines.extend([
        "",
        "| Delta Category | Count |",
        "| :--- | :---: |",
        f"| **New Findings** | +{s.get('new', 0)} |",
        f"| **Regressed (Worsened Severity)** | {s.get('regressed', 0)} |",
        f"| **Fixed / Resolved** | -{s.get('fixed', 0)} |",
        f"| **Unchanged** | {s.get('unchanged', 0)} |",
        "",
    ])

    def _section_md(title: str, items: list, show_prev: bool = False):
        if not items:
            return
        lines.append(f"## {title} ({len(items)})")
        lines.append("")
        if show_prev:
            lines.append("| Severity | Prev | Module | Finding | Ref | Location |")
            lines.append("| :---: | :---: | :--- | :--- | :--- | :--- |")
        else:
            lines.append("| Severity | Module | Finding | Ref | Location |")
            lines.append("| :---: | :--- | :--- | :--- | :--- |")
        for f in items:
            ref = " / ".join(x for x in (f.get("owasp"), f.get("cwe")) if x) or "-"
            if show_prev:
                lines.append(
                    f"| **{f.get('severity', 'INFO')}** | {f.get('previous_severity', '-')} "
                    f"| {f.get('module', '-')} | {f.get('title', '-')} | {ref} | `{f.get('location', '-')}` |"
                )
            else:
                lines.append(
                    f"| **{f.get('severity', 'INFO')}** | {f.get('module', '-')} "
                    f"| {f.get('title', '-')} | {ref} | `{f.get('location', '-')}` |"
                )
        lines.append("")

    _section_md("New Findings", delta.get("new") or [])
    _section_md("Regressed Findings", delta.get("regressed") or [], show_prev=True)
    _section_md("Fixed Findings", delta.get("fixed") or [])

    pocs = [f for f in (list(delta.get("new") or []) + list(delta.get("regressed") or [])) if f.get("poc_curl")]
    if pocs:
        lines.append("## New / Regressed PoC Reproducers (`curl`)")
        lines.append("")
        for f in pocs[:15]:
            lines.append(f"- **{f.get('title')}** (`{f.get('location')}`):\n  ```bash\n  {f['poc_curl']}\n  ```")
        lines.append("")

    return "\n".join(lines)


def render_diff_html(
    delta: dict,
    current_meta: dict,
    previous_meta: dict,
    risk: dict = None,
    org_name: str = "",
    report_title: str = "",
) -> str:
    """Render a self-contained, printable Executive HTML Diff / Retest Report."""
    s = delta.get("summary") or {}
    target = current_meta.get("target") or previous_meta.get("target") or "unknown"
    heading = report_title or "Web-Sentinel Executive Diff & Retest Report"
    org_html = f" &nbsp;|&nbsp; Organization: <strong>{_esc(org_name)}</strong>" if org_name else ""
    risk_card = ""
    if risk:
        d_val = int(risk.get("risk_delta", 0))
        sign = "+" if d_val > 0 else ""
        r_color = "#f87171" if d_val > 0 else "#34d399" if d_val < 0 else "#94a3b8"
        risk_card = (
            f"<div class='card'><div class='num' style='color:{r_color}'>{sign}{d_val}</div>"
            f"<div class='lbl'>RISK DELTA ({_esc(risk.get('previous_risk_score', 0))} → {_esc(risk.get('current_risk_score', 0))})</div></div>"
        )

    def _render_group(title: str, items: list, tone: str, show_prev: bool = False) -> str:
        if not items:
            return ""
        rows = []
        for f in items:
            sev = str(f.get("severity", "INFO")).upper()
            prev_td = (
                f"<td><span class='badge sev-{_esc(str(f.get('previous_severity', 'info')).lower())}'>"
                f"{_esc(f.get('previous_severity', '-'))}</span></td>"
                if show_prev
                else ""
            )
            refs = " ".join(
                f"<span class='ref'>{_esc(x)}</span>"
                for x in (f.get("owasp"), f.get("cwe"), f"CVSS {f['cvss_score']}" if f.get("cvss_score") else "")
                if x
            )
            detail_html = _esc(f.get("detail") or "")
            if f.get("poc_curl"):
                detail_html += f"<details class='remed'><summary>PoC (curl)</summary><code>{_esc(f['poc_curl'])}</code></details>"
            if f.get("remediation"):
                detail_html += f"<div class='remed'><strong>Remediation:</strong> {_esc(f['remediation'])}</div>"
            rows.append(
                "<tr>"
                f"<td><span class='badge sev-{_esc(sev.lower())}'>{_esc(sev)}</span></td>"
                f"{prev_td}"
                f"<td>{_esc(f.get('module', '-'))}</td>"
                f"<td><strong>{_esc(f.get('title', '-'))}</strong><div style='margin-top:4px'>{refs}</div></td>"
                f"<td><code>{_esc(f.get('location', '-'))}</code></td>"
                f"<td>{detail_html or '-'}</td>"
                "</tr>"
            )
        prev_th = "<th>Prev</th>" if show_prev else ""
        return (
            f"<h2 class='tone-{tone}'>{_esc(title)} ({len(items)})</h2>"
            f"<table><thead><tr><th>Severity</th>{prev_th}<th>Module</th><th>Finding</th>"
            f"<th>Location</th><th>Detail &amp; Remediation</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
        )

    sections = "".join([
        _render_group("New Findings", delta.get("new") or [], "bad"),
        _render_group("Regressed Findings", delta.get("regressed") or [], "warn", show_prev=True),
        _render_group("Fixed / Resolved Findings", delta.get("fixed") or [], "good"),
        _render_group("Unchanged Findings", delta.get("unchanged") or [], "muted"),
    ]) or "<p class='empty'>No differences recorded between baseline and current scan.</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{_esc(heading)} - {_esc(target)}</title>
<style>
  :root {{ --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --border:#334155; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; padding:24px; }}
  .container {{ max-width:1160px; margin:0 auto; }}
  header {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:20px 24px; margin-bottom:20px; }}
  h1 {{ margin:0 0 8px 0; font-size:1.55rem; color:#38bdf8; }}
  h2 {{ margin:24px 0 12px 0; font-size:1.15rem; border-bottom:1px solid var(--border); padding-bottom:6px; }}
  .tone-bad {{ color:#f87171; }} .tone-warn {{ color:#fb923c; }} .tone-good {{ color:#34d399; }} .tone-muted {{ color:#94a3b8; }}
  .meta {{ color:var(--muted); font-size:0.9rem; }}
  .cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin-bottom:20px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:8px; padding:14px; text-align:center; }}
  .card .num {{ font-size:1.8rem; font-weight:700; }}
  .card .lbl {{ font-size:0.78rem; color:var(--muted); letter-spacing:0.05em; }}
  table {{ width:100%; border-collapse:collapse; background:var(--card); border-radius:8px; overflow:hidden; margin-bottom:20px; }}
  th, td {{ padding:10px 12px; border-bottom:1px solid var(--border); text-align:left; vertical-align:top; font-size:0.88rem; }}
  th {{ background:#0b1220; color:#cbd5e1; }}
  code {{ background:#0b1220; padding:2px 6px; border-radius:4px; word-break:break-all; color:#7dd3fc; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:4px; font-weight:700; font-size:0.74rem; }}
  .sev-critical {{ background:#7f1d1d; color:#fecaca; }} .sev-high {{ background:#7c2d12; color:#fed7aa; }}
  .sev-medium {{ background:#713f12; color:#fef08a; }} .sev-low {{ background:#1e3a8a; color:#bfdbfe; }}
  .sev-info {{ background:#334155; color:#e2e8f0; }}
  .ref {{ display:inline-block; font-size:0.72rem; background:#0b1220; color:#cbd5e1; padding:2px 6px; border-radius:4px; margin:2px 2px 0 0; }}
  .remed {{ margin-top:6px; font-size:0.82rem; color:#cbd5e1; border-left:2px solid #334155; padding-left:8px; }}
  .empty {{ color:var(--muted); font-style:italic; }}
  @media print {{
    body {{ background:#ffffff; color:#0f172a; padding:0; }}
    header, .card, table {{ background:#ffffff; border-color:#cbd5e1; color:#0f172a; }}
    th {{ background:#f1f5f9; color:#0f172a; }}
    code, .ref {{ background:#f8fafc; color:#0f172a; }}
  }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>{_esc(heading)}</h1>
    <div class="meta">
      Target: <strong>{_esc(target)}</strong>{org_html} &nbsp;|&nbsp;
      Baseline: {_esc(previous_meta.get('scan_time', '-'))} ({_esc(previous_meta.get('name', '-'))}) &nbsp;|&nbsp;
      Current: {_esc(current_meta.get('scan_time', '-'))} ({_esc(current_meta.get('name', '-'))}) &nbsp;|&nbsp;
      v{_esc(VERSION)}
    </div>
  </header>
  <section class="cards">
    {risk_card}
    <div class="card"><div class="num" style="color:#f87171">+{_esc(s.get('new', 0))}</div><div class="lbl">NEW</div></div>
    <div class="card"><div class="num" style="color:#fb923c">{_esc(s.get('regressed', 0))}</div><div class="lbl">REGRESSED</div></div>
    <div class="card"><div class="num" style="color:#34d399">&minus;{_esc(s.get('fixed', 0))}</div><div class="lbl">FIXED</div></div>
    <div class="card"><div class="num" style="color:#94a3b8">{_esc(s.get('unchanged', 0))}</div><div class="lbl">UNCHANGED</div></div>
  </section>
  {sections}
</div>
</body>
</html>
"""


def render_diff_sarif(delta: dict, current_meta: dict) -> dict:
    """Build a SARIF 2.1.0 document containing ONLY new and regressed findings (for PR/CI gating)."""
    target = str(current_meta.get("target") or "target")
    actionable = [
        (f, "new") for f in (delta.get("new") or [])
    ] + [
        (f, "regressed") for f in (delta.get("regressed") or [])
    ]
    rules = {}
    results = []
    for f, status_tag in actionable:
        sev = str(f.get("severity", "INFO")).upper()
        rule_id = (f.get("cwe") or f.get("module") or "finding").replace(" ", "-")
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": str(f.get("title") or rule_id)[:120],
                "shortDescription": {"text": str(f.get("owasp") or f.get("title") or rule_id)[:200]},
                "fullDescription": {"text": str(f.get("remediation") or f.get("title") or "")[:1000]},
                "helpUri": (f.get("references") or [""])[0],
                "properties": {"security-severity": _SARIF_SCORE.get(sev, "1.0")},
            }
        msg = f"[{status_tag.upper()}] [{f.get('module', 'Audit')}] {f.get('title', '')}"
        if status_tag == "regressed" and f.get("previous_severity"):
            msg += f" (was {f['previous_severity']})"
        if f.get("detail"):
            msg += f" — {f['detail']}"
        results.append({
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(sev, "note"),
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(f.get("location") or target)},
                }
            }],
            "properties": {
                "deltaStatus": status_tag,
                "severity": sev,
                "owasp": f.get("owasp", ""),
                "cwe": f.get("cwe", ""),
                "confidence": f.get("confidence", "likely"),
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Web-Sentinel (Delta Diff)",
                    "version": VERSION,
                    "informationUri": "https://github.com/anggalabs/web-sentinel",
                    "rules": list(rules.values()),
                }
            },
            "results": results,
        }],
    }


def save_diff_reports(
    delta: dict,
    current_meta: dict,
    previous_meta: dict,
    output_dir: str = "reports",
    formats: tuple = ("html", "md", "sarif"),
    risk: dict = None,
    prefix: str = None,
    org_name: str = "",
    report_title: str = "",
) -> list:
    """Write diff reports (HTML, Markdown, Delta SARIF, JSON) to `output_dir` and return file paths."""
    os.makedirs(output_dir, exist_ok=True)
    target = str(current_meta.get("target") or previous_meta.get("target") or "scan")
    safe_target = target.replace("://", "_").replace("/", "_").replace(":", "_")
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = prefix or f"diff_{safe_target}_{stamp}"

    saved = []
    for fmt in formats:
        f_low = str(fmt).lower().strip()
        if f_low == "html":
            path = os.path.join(output_dir, f"{base}.html")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(render_diff_html(delta, current_meta, previous_meta, risk=risk, org_name=org_name, report_title=report_title))
            saved.append(path)
        elif f_low in ("md", "markdown"):
            path = os.path.join(output_dir, f"{base}.md")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(render_diff_markdown(delta, current_meta, previous_meta, risk=risk, org_name=org_name, report_title=report_title))
            saved.append(path)
        elif f_low == "sarif":
            path = os.path.join(output_dir, f"{base}.sarif")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(render_diff_sarif(delta, current_meta), fh, indent=2)
            saved.append(path)
        elif f_low == "json":
            path = os.path.join(output_dir, f"{base}.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "current": current_meta,
                        "previous": previous_meta,
                        "risk": risk or {},
                        "diff": delta,
                    },
                    fh,
                    indent=2,
                )
            saved.append(path)
    return saved
