"""
DNS & Email Security Hygiene Audit Module (Module 11).
Pure Python standard library using DNS-over-HTTPS (DoH JSON) via PersistentSession.

Checks:
- SPF record presence & strictness (missing / permissive +all / ?all)
- DMARC record (_dmarc.<domain>) presence & policy enforcement (p=none vs quarantine/reject)
- CAA record presence (Certificate Authority Authorization)
- NS / MX hygiene & redundancy
- Dangling CNAME hygiene across discovered subdomains (passive cloud CNAME verification)
"""

import json
import socket
import ipaddress
import urllib.parse

from core.config import DEFAULT_TIMEOUT, VERSION
from core.http_client import PersistentSession, managed_session, build_curl_reproducer
from core.ui import print_info, print_success, print_warning, print_danger, print_table, Colors

# Known cloud hosting CNAME targets that warrant attention when dangling (NXDOMAIN / unresolvable)
CLOUD_CNAME_SIGNATURES = {
    "github.io": "GitHub Pages",
    "amazonaws.com": "AWS (S3/CloudFront/ElasticBeanstalk)",
    "herokuapp.com": "Heroku",
    "herokudns.com": "Heroku",
    "azurewebsites.net": "Azure App Service",
    "cloudapp.net": "Azure Cloud",
    "trafficmanager.net": "Azure Traffic Manager",
    "netlify.app": "Netlify",
    "netlify.com": "Netlify",
    "vercel-dns.com": "Vercel",
    "fastly.net": "Fastly",
    "pantheonsite.io": "Pantheon",
    "myshopify.com": "Shopify",
    "ghost.io": "Ghost",
    "readthedocs.io": "ReadTheDocs",
    "bitbucket.io": "Bitbucket",
    "surge.sh": "Surge.sh",
    "zendesk.com": "Zendesk",
}

TAKEOVER_FINGERPRINTS = {
    "GitHub Pages": ["There isn't a GitHub Pages site here", "For root URLs (like http://example.com/) you must provide an index.html file"],
    "AWS (S3/CloudFront/ElasticBeanstalk)": ["NoSuchBucket", "The specified bucket does not exist"],
    "Heroku": ["No such app", "herokucdn.com/error-pages/no-such-app"],
    "Azure App Service": ["404 Web Site not found", "Error 404 - Web app not found"],
    "Azure Cloud": ["404 Web Site not found"],
    "Azure Traffic Manager": ["404 Web Site not found"],
    "Netlify": ["Not Found - Request ID"],
    "Vercel": ["The deployment could not be found", "DEPLOYMENT_NOT_FOUND"],
    "Fastly": ["Fastly error: unknown domain"],
    "Pantheon": ["404 error unknown site", "do not know of the site which you seek"],
    "Shopify": ["Sorry, this shop is currently unavailable"],
    "Ghost": ["The thing you were looking for is no longer here"],
    "Bitbucket": ["Repository not found"],
    "Surge.sh": ["project not found"],
    "Zendesk": ["Help Center Closed", "Oops, this help center no longer exists"],
}


def _is_ip_or_local(host: str) -> bool:
    h = (host or "").strip().lower()
    if not h or h in ("localhost", "localhost.localdomain") or h.endswith(".local"):
        return True
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def doh_query(name: str, rtype: str = "TXT", session: PersistentSession = None, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Query DNS records over HTTPS JSON (Cloudflare DoH with Google DoH fallback)."""
    qname = urllib.parse.quote(name.strip().rstrip("."))
    qtype = urllib.parse.quote(rtype.upper())
    endpoints = [
        (f"https://cloudflare-dns.com/dns-query?name={qname}&type={qtype}", {"Accept": "application/dns-json"}),
        (f"https://dns.google/resolve?name={qname}&type={qtype}", {"Accept": "application/json"}),
    ]
    with managed_session(session, timeout=timeout, user_agent=f"WebSentinel/{VERSION}", use_cookie_jar=False) as sess:
        for url, hdrs in endpoints:
            try:
                resp = sess.request("GET", url, headers=hdrs, follow_redirects=False)
                if resp["status"] == 200 and resp["body"]:
                    data = json.loads(resp["body"])
                    answers = [
                        str(a.get("data", "")).strip().strip('"')
                        for a in (data.get("Answer") or [])
                        if a.get("data")
                    ]
                    return {"status": int(data.get("Status", 0)), "answers": answers}
            except Exception:
                continue
    return {"status": -1, "answers": []}


def analyze_dns_records(
    domain: str,
    txt_records: list,
    dmarc_records: list,
    caa_records: list,
    mx_records: list,
    ns_records: list,
    cname_checks: list = None,
) -> dict:
    """Pure analyzer for DNS & email security hygiene (100% offline testable)."""
    findings = []

    # 1. SPF analysis
    spf_recs = [r for r in (txt_records or []) if r.lower().startswith("v=spf1")]
    spf_status = "MISSING"
    if not spf_recs:
        findings.append({
            "name": "Missing SPF DNS Record",
            "severity": "LOW",
            "location": domain,
            "evidence": "No TXT record starting with 'v=spf1' found; increases email spoofing risk.",
        })
    else:
        spf_val = spf_recs[0].lower()
        if len(spf_recs) > 1:
            spf_status = "MULTIPLE"
            findings.append({
                "name": "Multiple SPF Records (PermError)",
                "severity": "MEDIUM",
                "location": domain,
                "evidence": f"Found {len(spf_recs)} SPF records; RFC 7208 permits only one SPF record per domain.",
            })
        elif "+all" in spf_val:
            spf_status = "PERMISSIVE (+all)"
            findings.append({
                "name": "Overly Permissive SPF Record (+all)",
                "severity": "HIGH",
                "location": domain,
                "evidence": f"SPF allows any host to send mail: {spf_recs[0]}",
            })
        elif "?all" in spf_val:
            spf_status = "NEUTRAL (?all)"
            findings.append({
                "name": "Weak Neutral SPF Policy (?all)",
                "severity": "LOW",
                "location": domain,
                "evidence": f"SPF uses neutral '?all' instead of '~all' or '-all': {spf_recs[0]}",
            })
        else:
            spf_status = "CONFIGURED"

    # 2. DMARC analysis
    dmarc_recs = [r for r in (dmarc_records or []) if r.lower().startswith("v=dmarc1")]
    dmarc_status = "MISSING"
    if not dmarc_recs:
        findings.append({
            "name": "Missing DMARC DNS Record",
            "severity": "LOW",
            "location": f"_dmarc.{domain}",
            "evidence": "No DMARC policy found at _dmarc.<domain>; unauthorized mail is not rejected/reported.",
        })
    else:
        dv = dmarc_recs[0].lower()
        if "p=none" in dv:
            dmarc_status = "MONITORING (p=none)"
            findings.append({
                "name": "DMARC Policy Set to Monitoring Only (p=none)",
                "severity": "LOW",
                "location": f"_dmarc.{domain}",
                "evidence": f"DMARC does not enforce quarantine/reject: {dmarc_recs[0]}",
            })
        elif "p=quarantine" in dv:
            dmarc_status = "ENFORCED (p=quarantine)"
        elif "p=reject" in dv:
            dmarc_status = "STRICT (p=reject)"
        else:
            dmarc_status = "CONFIGURED"

    # 3. CAA analysis
    caa_status = "CONFIGURED" if caa_records else "MISSING"
    if not caa_records:
        findings.append({
            "name": "Missing CAA DNS Record",
            "severity": "INFO",
            "location": domain,
            "evidence": "No Certification Authority Authorization (CAA) record restricts which CAs may issue certs.",
        })

    # 4. NS redundancy
    if ns_records and len(ns_records) < 2:
        findings.append({
            "name": "Single Authoritative Nameserver",
            "severity": "INFO",
            "location": domain,
            "evidence": f"Only 1 NS record found ({ns_records[0]}); RFC 2182 recommends at least 2 redundant NS.",
        })

    # 5. Dangling CNAME & HTTP-verified Subdomain Takeover
    dangling_cnames = []
    for item in (cname_checks or []):
        sub = item.get("subdomain", "")
        cname = str(item.get("cname", "")).lower().rstrip(".")
        target_status = item.get("target_status", 0)
        resolves = item.get("resolves", True)
        http_body = str(item.get("http_body") or "")
        http_url = str(item.get("http_url") or f"https://{sub}")
        if not cname:
            continue
        matched_provider = next(
            (provider for suffix, provider in CLOUD_CNAME_SIGNATURES.items() if cname.endswith(suffix)),
            None,
        )
        if not matched_provider:
            continue

        fp_match = next(
            (fp for fp in TAKEOVER_FINGERPRINTS.get(matched_provider, ()) if fp.lower() in http_body.lower()),
            None,
        )
        if fp_match:
            dangling_cnames.append({"subdomain": sub, "cname": cname, "provider": matched_provider, "verified": True})
            findings.append({
                "name": f"Confirmed Subdomain Takeover ({matched_provider})",
                "severity": "CRITICAL",
                "location": sub,
                "url": http_url,
                "confidence": "confirmed",
                "evidence": (
                    f"Subdomain CNAME '{cname}' ({matched_provider}) returned unclaimed fingerprint "
                    f"'{fp_match}' at {http_url}."
                ),
                "poc_curl": build_curl_reproducer("GET", http_url),
            })
        elif target_status == 3 or not resolves:  # Status 3 = NXDOMAIN
            dangling_cnames.append({"subdomain": sub, "cname": cname, "provider": matched_provider, "verified": False})
            findings.append({
                "name": f"Potential Dangling CNAME ({matched_provider})",
                "severity": "HIGH",
                "location": sub,
                "confidence": "likely",
                "evidence": f"Subdomain CNAME '{cname}' ({matched_provider}) does not resolve (NXDOMAIN); review for takeover hygiene.",
            })

    return {
        "domain": domain,
        "spf": {"status": spf_status, "records": spf_recs},
        "dmarc": {"status": dmarc_status, "records": dmarc_recs},
        "caa": {"status": caa_status, "records": list(caa_records or [])},
        "mx": list(mx_records or []),
        "ns": list(ns_records or []),
        "dangling_cnames": dangling_cnames,
        "findings": findings,
    }


def run_dns_audit(
    domain: str,
    subdomains: list = None,
    proxy: str = None,
    session: PersistentSession = None,
    timeout: float = DEFAULT_TIMEOUT,
    resolver=None,
    http_prober=None,
) -> dict:
    """Audit SPF, DMARC, CAA, MX/NS, dangling CNAMEs, and HTTP-verified subdomain takeovers."""
    print_info(f"Auditing DNS & Email Security Hygiene for: {Colors.BOLD}{domain}{Colors.RESET}")

    if _is_ip_or_local(domain) and resolver is None:
        print_warning(f"Skipping external DNS audit for IP/local target: {domain}")
        return {
            "domain": domain,
            "skipped": True,
            "note": "IP or local target",
            "findings": [],
        }

    with managed_session(session, timeout=timeout, proxy_url=proxy, use_cookie_jar=False) as sess:
        def _resolve(name: str, rtype: str) -> dict:
            if resolver is not None:
                return resolver(name, rtype)
            return doh_query(name, rtype, session=sess, timeout=timeout)

        def _probe_takeover_http(sub_host: str) -> tuple:
            if http_prober is not None:
                return http_prober(sub_host)
            for scheme in ("https", "http"):
                url = f"{scheme}://{sub_host}"
                try:
                    r = sess.request("GET", url, follow_redirects=False, max_bytes=65536)
                    if r.get("status"):
                        return r["status"], r.get("body", ""), url
                except Exception:
                    continue
            return 0, "", f"https://{sub_host}"

        txt_res = _resolve(domain, "TXT")
        dmarc_res = _resolve(f"_dmarc.{domain}", "TXT")
        caa_res = _resolve(domain, "CAA")
        mx_res = _resolve(domain, "MX")
        ns_res = _resolve(domain, "NS")

        cname_checks = []
        for sub in list(subdomains or [])[:60]:
            if not sub or sub == domain:
                continue
            cn_res = _resolve(sub, "CNAME")
            if cn_res["answers"]:
                cname_target = cn_res["answers"][0].rstrip(".")
                a_res = _resolve(cname_target, "A")
                resolves = bool(a_res["answers"])
                if not resolves and resolver is None:
                    try:
                        socket.gethostbyname(cname_target)
                        resolves = True
                    except Exception:
                        resolves = False

                is_cloud = any(cname_target.lower().endswith(sfx) for sfx in CLOUD_CNAME_SIGNATURES)
                http_status, http_body, http_url = (0, "", f"https://{sub}")
                if is_cloud:
                    http_status, http_body, http_url = _probe_takeover_http(sub)

                cname_checks.append({
                    "subdomain": sub,
                    "cname": cname_target,
                    "target_status": a_res.get("status", 0),
                    "resolves": resolves,
                    "http_status": http_status,
                    "http_body": http_body,
                    "http_url": http_url,
                })

    result = analyze_dns_records(
        domain=domain,
        txt_records=txt_res["answers"],
        dmarc_records=dmarc_res["answers"],
        caa_records=caa_res["answers"],
        mx_records=mx_res["answers"],
        ns_records=ns_res["answers"],
        cname_checks=cname_checks,
    )

    rows = [
        ["SPF", result["spf"]["status"], (result["spf"]["records"][0][:48] if result["spf"]["records"] else "-")],
        ["DMARC", result["dmarc"]["status"], (result["dmarc"]["records"][0][:48] if result["dmarc"]["records"] else "-")],
        ["CAA", result["caa"]["status"], ", ".join(result["caa"]["records"][:3]) or "-"],
        ["MX Records", str(len(result["mx"])), ", ".join(result["mx"][:3]) or "-"],
        ["NS Records", str(len(result["ns"])), ", ".join(result["ns"][:3]) or "-"],
        ["Dangling CNAMEs", str(len(result["dangling_cnames"])), ", ".join(d["subdomain"] for d in result["dangling_cnames"][:3]) or "None"],
    ]
    print("\n")
    print_table(["DNS Check", "Status", "Detail"], rows)

    if result["findings"]:
        for f in result["findings"]:
            fn = print_danger if f["severity"] in ("CRITICAL", "HIGH") else print_warning
            fn(f"[{f['severity']}] {f['name']} ({f['location']}): {f['evidence']}")
    else:
        print_success("DNS & email security posture looks strong.")

    return result
