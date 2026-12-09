"""
CycloneDX 1.5 SBOM + VEX Exporter for Web-Sentinel (Pure Python Standard Library).

Converts passive/active audit intelligence (detected JS libraries, server banners,
web technologies, API/GraphQL services, OSV.dev CVEs, and high-signal findings)
into an industry-standard CycloneDX 1.5 JSON Software Bill of Materials compatible
with OWASP Dependency-Track, GitHub Dependency Graph, and DevSecOps compliance pipelines.
"""

import datetime
import re
import uuid
from urllib.parse import quote

from core.config import VERSION

_CVE_RE = re.compile(r"\b(CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b", re.IGNORECASE)
_CWE_NUM_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)

_SERVER_ECOSYSTEM_TYPES = {
    "apache": ("application", "apache"),
    "nginx": ("application", "nginx"),
    "iis": ("application", "microsoft"),
    "php": ("framework", "php"),
    "openssl": ("library", "openssl"),
    "express": ("framework", "expressjs"),
    "django": ("framework", "django"),
    "flask": ("framework", "pallets"),
    "laravel": ("framework", "laravel"),
    "spring": ("framework", "spring"),
    "tomcat": ("application", "apache"),
    "wordpress": ("application", "wordpress"),
    "node": ("platform", "nodejs"),
    "python": ("platform", "python"),
    "gunicorn": ("application", "gunicorn"),
    "uvicorn": ("application", "uvicorn"),
    "jetty": ("application", "eclipse"),
    "caddy": ("application", "caddy"),
    "cloudflare": ("platform", "cloudflare"),
}

_SEV_TO_CDX = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFO": "info",
}


def _slug_ref(prefix: str, name: str, version: str = "") -> str:
    clean_n = re.sub(r"[^a-zA-Z0-9._-]+", "-", str(name or "unknown").strip().lower()).strip("-") or "unknown"
    clean_v = re.sub(r"[^a-zA-Z0-9._+-]+", "-", str(version or "").strip()).strip("-")
    return f"{prefix}:{clean_n}@{clean_v}" if clean_v else f"{prefix}:{clean_n}"


def _npm_purl(name: str, version: str = "") -> str:
    enc_name = quote(str(name).strip().lower(), safe="@/")
    if version:
        return f"pkg:npm/{enc_name}@{quote(str(version).strip(), safe='.+_-')}"
    return f"pkg:npm/{enc_name}"


def _generic_purl(name: str, version: str = "", vendor: str = "") -> str:
    enc_name = quote(str(name).strip().lower(), safe="._-")
    prefix = f"pkg:generic/{quote(vendor, safe='._-')}/{enc_name}" if vendor else f"pkg:generic/{enc_name}"
    if version:
        return f"{prefix}@{quote(str(version).strip(), safe='.+_-')}"
    return prefix


def _parse_cwe_ints(raw_cwe) -> list:
    if not raw_cwe:
        return []
    out = []
    for m in _CWE_NUM_RE.findall(str(raw_cwe)):
        try:
            num = int(m)
            if num not in out:
                out.append(num)
        except ValueError:
            pass
    return out


def build_cyclonedx_sbom(
    report_data: dict,
    findings: list = None,
    org_name: str = "",
) -> dict:
    """Build a CycloneDX 1.5 JSON SBOM + VEX dict from a Web-Sentinel report payload."""
    target = str((report_data or {}).get("target") or "unknown-target")
    modules = (report_data or {}).get("modules") or {}
    findings = list(findings or [])

    app_ref = _slug_ref("app", target)
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    components = []
    comp_by_key = {}  # (lower_name, lower_version) -> bom-ref
    comp_by_name = {}  # lower_name -> list of bom-refs

    def _add_component(
        name: str,
        version: str = "",
        comp_type: str = "library",
        purl: str = "",
        source: str = "",
        group: str = "",
    ) -> str:
        clean_name = str(name or "").strip()
        clean_ver = str(version or "").strip()
        if not clean_name:
            return ""
        key = (clean_name.lower(), clean_ver.lower())
        if key in comp_by_key:
            return comp_by_key[key]

        bom_ref = _slug_ref(comp_type, clean_name, clean_ver)
        comp = {
            "type": comp_type,
            "bom-ref": bom_ref,
            "name": clean_name,
        }
        if group:
            comp["group"] = group
        if clean_ver:
            comp["version"] = clean_ver
        if purl:
            comp["purl"] = purl
        if source:
            comp["properties"] = [{"name": "web-sentinel:source", "value": source}]

        components.append(comp)
        comp_by_key[key] = bom_ref
        comp_by_name.setdefault(clean_name.lower(), []).append(bom_ref)
        return bom_ref

    # 1. Harvest detected packages (JS libraries) from Headers & Crawler
    hdr_mod = modules.get("Security Headers & Tech") or {}
    crawl_mod = modules.get("Web Crawler") or {}

    for src_label, mod_dict in (("headers_tech", hdr_mod), ("crawler", crawl_mod)):
        pkgs = mod_dict.get("detected_packages") or {}
        if isinstance(pkgs, dict):
            for pkg_name, pkg_ver in sorted(pkgs.items()):
                _add_component(
                    name=pkg_name,
                    version=str(pkg_ver or ""),
                    comp_type="library",
                    purl=_npm_purl(pkg_name, str(pkg_ver or "")),
                    source=src_label,
                )

    # 2. Harvest server/runtime banner versions (Apache, Nginx, PHP, OpenSSL, etc.)
    banner_vers = hdr_mod.get("banner_versions") or {}
    if isinstance(banner_vers, dict):
        for prod, ver in sorted(banner_vers.items()):
            ctype, vendor = _SERVER_ECOSYSTEM_TYPES.get(str(prod).lower(), ("application", ""))
            _add_component(
                name=prod,
                version=str(ver or ""),
                comp_type=ctype,
                purl=_generic_purl(prod, str(ver or ""), vendor=vendor),
                source="server_banner",
                group=vendor,
            )

    # 3. Harvest higher-level detected technologies / frameworks / WAFs
    for tech in hdr_mod.get("detected_technologies") or []:
        t_clean = str(tech or "").strip()
        if not t_clean:
            continue
        if t_clean.lower() in comp_by_name:
            continue
        ctype, vendor = _SERVER_ECOSYSTEM_TYPES.get(t_clean.lower(), ("framework", ""))
        _add_component(
            name=t_clean,
            version="",
            comp_type=ctype,
            purl=_generic_purl(t_clean, vendor=vendor),
            source="tech_fingerprint",
            group=vendor,
        )

    # 4. Harvest discovered API & Realtime services into CycloneDX `services[]`
    services = []
    api_mod = modules.get("API Security Audit") or {}
    seen_svc = set()
    for spec in api_mod.get("specs_found") or []:
        url = str(spec.get("url") or "").strip()
        if url and url not in seen_svc:
            seen_svc.add(url)
            services.append({
                "bom-ref": _slug_ref("svc", f"openapi-{len(services) + 1}"),
                "name": str(spec.get("title") or "OpenAPI Service"),
                "version": str(spec.get("version") or ""),
                "endpoints": [url],
                "properties": [
                    {"name": "web-sentinel:protocol", "value": "openapi"},
                    {"name": "web-sentinel:endpoint_count", "value": str(spec.get("endpoint_count", 0))},
                ],
            })
    for gql in api_mod.get("graphql_endpoints") or []:
        url = str(gql.get("url") or "").strip()
        if url and url not in seen_svc:
            seen_svc.add(url)
            services.append({
                "bom-ref": _slug_ref("svc", f"graphql-{len(services) + 1}"),
                "name": "GraphQL API",
                "endpoints": [url],
                "properties": [
                    {"name": "web-sentinel:protocol", "value": "graphql"},
                    {"name": "web-sentinel:introspection", "value": str(bool(gql.get("introspection"))).lower()},
                ],
            })
    for ws_ep in (crawl_mod.get("websocket_endpoints") or [])[:15]:
        ws_url = str(ws_ep.get("url") if isinstance(ws_ep, dict) else ws_ep).strip()
        if ws_url and ws_url not in seen_svc:
            seen_svc.add(ws_url)
            services.append({
                "bom-ref": _slug_ref("svc", f"ws-{len(services) + 1}"),
                "name": "WebSocket Endpoint",
                "endpoints": [ws_url],
                "properties": [{"name": "web-sentinel:protocol", "value": "websocket"}],
            })

    # 5. Build CycloneDX Vulnerabilities / VEX section from CVEs + security findings
    vulnerabilities = []
    seen_vuln_keys = set()

    def _match_affected_refs(title: str, location: str, detail: str) -> list:
        hay = f"{title} {location} {detail}".lower()
        refs = []
        for cname, crefs in comp_by_name.items():
            if len(cname) >= 3 and cname in hay:
                for r in crefs:
                    if r not in refs:
                        refs.append(r)
        return refs or [app_ref]

    for f in findings:
        sev = str(f.get("severity") or "INFO").upper()
        title = str(f.get("title") or "Security Finding")
        location = str(f.get("location") or target)
        detail = str(f.get("detail") or "")
        fp = str(f.get("fingerprint") or "")

        cve_match = _CVE_RE.search(f"{title} {detail}")
        if cve_match:
            vuln_id = cve_match.group(1).upper()
        else:
            if sev not in ("CRITICAL", "HIGH", "MEDIUM"):
                continue
            vuln_id = f"WS-{fp[:12].upper()}" if fp else f"WS-{len(vulnerabilities) + 1:04d}"

        vkey = (vuln_id, location)
        if vkey in seen_vuln_keys:
            continue
        seen_vuln_keys.add(vkey)

        rating = {"severity": _SEV_TO_CDX.get(sev, "unknown")}
        cvss = f.get("cvss_score")
        if cvss is not None:
            try:
                rating["score"] = float(cvss)
                rating["method"] = "CVSSv31"
            except (TypeError, ValueError):
                pass

        affected_refs = _match_affected_refs(title, location, detail)
        v_entry = {
            "id": vuln_id,
            "source": {
                "name": "OSV.dev / Web-Sentinel" if cve_match else "Web-Sentinel",
                "url": "https://github.com/anggalabs/web-sentinel",
            },
            "ratings": [rating],
            "description": f"{title} @ {location}" + (f" — {detail}" if detail else ""),
            "recommendation": str(f.get("remediation") or "Review and remediate the reported finding."),
            "analysis": {
                "state": "exploitable" if sev in ("CRITICAL", "HIGH") else "in_triage",
            },
            "affects": [{"ref": ref} for ref in affected_refs],
        }
        cwes = _parse_cwe_ints(f.get("cwe"))
        if cwes:
            v_entry["cwes"] = cwes
        vulnerabilities.append(v_entry)

    metadata = {
        "timestamp": now_iso,
        "tools": {
            "components": [
                {
                    "type": "application",
                    "name": "Web-Sentinel",
                    "version": VERSION,
                    "author": "anggalabs",
                }
            ]
        },
        "component": {
            "type": "application",
            "bom-ref": app_ref,
            "name": target,
            "version": "detected",
        },
    }
    if org_name:
        metadata["manufacture"] = {"name": str(org_name).strip()}

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": [
            {
                "ref": app_ref,
                "dependsOn": [c["bom-ref"] for c in components],
            }
        ],
    }
    if services:
        bom["services"] = services
    if vulnerabilities:
        bom["vulnerabilities"] = vulnerabilities
    return bom
