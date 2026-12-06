"""
Threat Intelligence & Known CVE Hunter Module.
Integrates Shodan InternetDB (Zero-Auth) & OSV.dev Database to detect open attack surfaces and known CVEs.
"""

import json
import socket

from core.config import DEFAULT_TIMEOUT
from core.http_client import PersistentSession, managed_session
from core.ui import print_info, print_success, print_danger, print_warning, print_table, Colors

NPM_ECOSYSTEM_HINTS = {"jquery", "bootstrap", "lodash", "axios", "moment", "vue", "react", "angular", "express", "next"}
PYPI_ECOSYSTEM_HINTS = {"django", "flask", "fastapi", "werkzeug", "requests"}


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
                    })
        except Exception:
            pass
    return cves


def run_threat_intel_hunter(
    target_host: str,
    detected_versions=None,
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
                    cve_findings.append({"source": "Shodan InternetDB", "cve": v, "detail": "Observed on target IP"})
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
                        print_warning(f"   [{c['id']}] {c['summary']}")
                        cve_findings.append({"source": f"{pkg} v{ver}", "cve": c["id"], "detail": c["summary"]})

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
        "cve_list": [f"{f['source']}: {f['cve']} - {f['detail']}" for f in cve_findings],
    }
