"""
Threat Intelligence & Known CVE Hunter Module.
Integrates Shodan InternetDB (Zero-Auth) & OSV.dev Database to detect open attack surfaces and known CVEs.
"""

import json
import socket

from core.config import DEFAULT_TIMEOUT
from core.http_client import PersistentSession, managed_session
from core.ui import print_info, print_success, print_danger, print_warning, print_table, Colors

NPM_ECOSYSTEM_HINTS = {"jquery", "bootstrap", "lodash", "axios", "moment", "vue", "react", "angular", "express", "next", "dompurify", "handlebars", "underscore"}
PYPI_ECOSYSTEM_HINTS = {"django", "flask", "fastapi", "werkzeug", "requests", "starlette"}
BANNER_ECOSYSTEM_MAP = {
    "php": ("Packagist", "php/php-src"),
    "apache": ("Debian", "apache2"),
    "nginx": ("Debian", "nginx"),
    "openssl": ("OSS-Fuzz", "openssl"),
    "openssh": ("Debian", "openssh"),
    "tomcat": ("Maven", "org.apache.tomcat:tomcat"),
    "jetty": ("Maven", "org.eclipse.jetty:jetty-server"),
}


def _cvss_band(score: float) -> str:
    """Map a CVSS base score to a severity band (CVSS v3.x thresholds)."""
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "INFO"


def _parse_cvss_base(vector: str) -> float:
    """Best-effort CVSS base-score estimate from a v3 vector string, no external deps.

    OSV usually provides the vector (e.g. 'CVSS:3.1/AV:N/AC:L/...'). We approximate the
    base score from the exploitability/impact metrics so severity is grounded in real data
    instead of a hardcoded label; falls back to 0.0 when the vector is unusable."""
    try:
        parts = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}.get(parts.get("AV", "N"), 0.85)
        ac = {"L": 0.77, "H": 0.44}.get(parts.get("AC", "L"), 0.77)
        pr_u = {"N": 0.85, "L": 0.62, "H": 0.27}
        pr_c = {"N": 0.85, "L": 0.68, "H": 0.5}
        scope_changed = parts.get("S", "U") == "C"
        pr = (pr_c if scope_changed else pr_u).get(parts.get("PR", "N"), 0.85)
        ui = {"N": 0.85, "R": 0.62}.get(parts.get("UI", "N"), 0.85)
        exploit = 8.22 * av * ac * pr * ui
        imp_map = {"H": 0.56, "L": 0.22, "N": 0.0}
        c = imp_map.get(parts.get("C", "N"), 0.0)
        i = imp_map.get(parts.get("I", "N"), 0.0)
        a = imp_map.get(parts.get("A", "N"), 0.0)
        isc_base = 1 - ((1 - c) * (1 - i) * (1 - a))
        if scope_changed:
            impact = 7.52 * (isc_base - 0.029) - 3.25 * ((isc_base - 0.02) ** 15)
        else:
            impact = 6.42 * isc_base
        if impact <= 0:
            return 0.0
        raw = (impact + exploit) if not scope_changed else min(1.08 * (impact + exploit), 10)
        # round up to one decimal, cap at 10
        return min(round(raw + 0.0499, 1), 10.0)
    except Exception:
        return 0.0


def osv_vuln_severity(vuln: dict) -> str:
    """Derive a severity band for an OSV vuln from its CVSS vector or declared severity."""
    best = 0.0
    for sev in vuln.get("severity", []) or []:
        if str(sev.get("type", "")).upper().startswith("CVSS"):
            score = _parse_cvss_base(str(sev.get("score", "")))
            best = max(best, score)
    if best > 0:
        return _cvss_band(best)
    declared = str(vuln.get("database_specific", {}).get("severity", "")).upper()
    if declared in ("CRITICAL", "HIGH", "MEDIUM", "MODERATE", "LOW"):
        return "MEDIUM" if declared == "MODERATE" else declared
    return "MEDIUM"


def _infer_ecosystem(pkg_name: str, default: str = "npm") -> str:
    low = pkg_name.lower()
    if low in PYPI_ECOSYSTEM_HINTS:
        return "PyPI"
    if low in NPM_ECOSYSTEM_HINTS:
        return "npm"
    return default


def query_shodan_internetdb(ip: str, session: PersistentSession = None, timeout: float = DEFAULT_TIMEOUT):
    """Query Shodan InternetDB API (no API key required) for ports, CPEs, and known CVEs."""
    url = f"https://internetdb.shodan.io/{ip}"
    with managed_session(session, timeout=timeout) as sess:
        try:
            resp = sess.request("GET", url, headers={"Accept": "application/json"})
            if resp["status"] == 200 and resp["body"]:
                return json.loads(resp["body"])
        except Exception:
            pass
    return None


def query_osv_cve(
    package_name: str,
    version: str,
    ecosystem: str = "npm",
    session: PersistentSession = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> list:
    """Query Open Source Vulnerabilities (OSV.dev) database for known CVEs."""
    url = "https://api.osv.dev/v1/query"
    payload = json.dumps({
        "package": {"name": package_name, "ecosystem": ecosystem},
        "version": version,
    })

    cves = []
    with managed_session(session, timeout=timeout) as sess:
        try:
            resp = sess.request("POST", url, headers={"Content-Type": "application/json"}, body=payload)
            if resp["status"] == 200 and resp["body"]:
                data = json.loads(resp["body"])
                for vuln in data.get("vulns", [])[:10]:
                    cves.append({
                        "id": vuln.get("id", "Unknown"),
                        "summary": vuln.get("summary") or vuln.get("details", "No description provided")[:120],
                        "severity": osv_vuln_severity(vuln),
                    })
        except Exception:
            pass
    return cves


def run_threat_intel_hunter(
    target_host: str,
    detected_versions=None,
    banner_versions=None,
    proxy: str = None,
    session: PersistentSession = None,
    timeout: float = DEFAULT_TIMEOUT,
):
    """Main runner for Threat Intelligence and CVE hunting via Shodan InternetDB & OSV.dev."""
    print_info(f"Gathering Threat Intelligence for: {Colors.BOLD}{target_host}{Colors.RESET}")

    try:
        target_ip = socket.gethostbyname(target_host)
        print_success(f"Resolved IP Address: {Colors.CYAN}{target_ip}{Colors.RESET}")
    except socket.gaierror as e:
        print_danger(f"Failed to resolve {target_host}: {e}")
        return {"error": str(e)}

    cve_findings = []
    shodan_ports = []
    cpes = []

    with managed_session(session, timeout=timeout, proxy_url=proxy) as sess:
        print_info("Querying Shodan InternetDB (Global attack surface cache)...")
        shodan_data = query_shodan_internetdb(target_ip, session=sess, timeout=timeout)

        if shodan_data:
            shodan_ports = shodan_data.get("ports", [])
            cpes = shodan_data.get("cpes", [])
            vulns = shodan_data.get("vulns", [])

            print_success(f"Shodan Discovered Ports: {Colors.GREEN}{', '.join(map(str, shodan_ports)) or 'None'}{Colors.RESET}")
            if cpes:
                print_info(f"Identified Software CPEs: {Colors.CYAN}{', '.join(cpes)}{Colors.RESET}")

            if vulns:
                print_danger(f"Shodan Flagged {len(vulns)} Known Vulnerabilities / CVEs:")
                for v in vulns[:15]:
                    print_danger(f" - {v}")
                    cve_findings.append({"source": "Shodan InternetDB", "cve": v,
                                         "detail": "Observed on target IP", "severity": "MEDIUM"})
            else:
                print_success("No historical CVEs flagged on Shodan for this IP.")
        else:
            print_info("No existing records found in Shodan InternetDB cache for this IP.")

        if detected_versions and isinstance(detected_versions, dict):
            print_info("Cross-referencing detected software packages with OSV.dev database...")
            for pkg, ver in detected_versions.items():
                eco = _infer_ecosystem(pkg)
                found_cves = query_osv_cve(pkg, ver, ecosystem=eco, session=sess, timeout=timeout)
                if found_cves:
                    print_danger(f"Found {len(found_cves)} CVEs for {pkg} ({eco}) v{ver}:")
                    for c in found_cves[:5]:
                        print_warning(f"   [{c['severity']}] [{c['id']}] {c['summary']}")
                        cve_findings.append({"source": f"{pkg} v{ver}", "cve": c["id"],
                                             "detail": c["summary"], "severity": c["severity"]})

        if banner_versions and isinstance(banner_versions, dict):
            print_info("Cross-referencing server/runtime banner versions with OSV.dev...")
            for prod, ver in banner_versions.items():
                mapped = BANNER_ECOSYSTEM_MAP.get(prod.lower())
                if not mapped:
                    continue
                eco, pkg_name = mapped
                found_cves = query_osv_cve(pkg_name, ver, ecosystem=eco, session=sess, timeout=timeout)
                if found_cves:
                    print_danger(f"Found {len(found_cves)} CVEs for server banner {prod}/{ver}:")
                    for c in found_cves[:5]:
                        print_warning(f"   [{c['severity']}] [{c['id']}] {c['summary']}")
                        cve_findings.append({"source": f"{prod}/{ver}", "cve": c["id"],
                                             "detail": c["summary"], "severity": c["severity"]})

    if cve_findings:
        rows = [
            [f["source"], f["cve"], (f["detail"][:50] + "...") if len(f["detail"]) > 50 else f["detail"]]
            for f in cve_findings
        ]
        print("\n")
        print_table(["Source", "CVE / Advisory", "Summary"], rows)

    return {
        "ip": target_ip,
        "shodan_ports": shodan_ports,
        "cpes": cpes,
        "cve_count": len(cve_findings),
        "cve_findings": cve_findings,
        "cve_list": [f"{f['source']}: {f['cve']} - {f['detail']}" for f in cve_findings],
    }
