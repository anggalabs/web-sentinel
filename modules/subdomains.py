"""
Subdomain Enumeration Module (Passive via crt.sh + Wildcard-Safe Active DNS Resolution).
"""

import ssl
import uuid
import json
import socket
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.ui import print_info, print_success, print_warning, print_table, Colors
from core.config import BUILTIN_SUBDOMAINS, load_wordlist_file, VERSION


def is_valid_subdomain(sub: str, domain: str) -> bool:
    """Ensure candidate matches exact domain or true subdomain (avoiding evilexample.com)."""
    sub = sub.strip().lower().rstrip(".")
    domain = domain.strip().lower().rstrip(".")
    if not sub or "*" in sub:
        return False
    return sub == domain or sub.endswith("." + domain)


def fetch_crtsh_subdomains(domain: str) -> set:
    """Fetch subdomains from Certificate Transparency logs via crt.sh."""
    subdomains = set()
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": f"WebSentinel/{VERSION}", "Accept": "application/json"},
    )

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                for entry in data:
                    name_value = entry.get("name_value", "")
                    for raw in name_value.split("\n"):
                        candidate = raw.strip().lower()
                        if is_valid_subdomain(candidate, domain):
                            subdomains.add(candidate)
    except Exception as e:
        print_warning(f"Passive lookup via crt.sh failed or timed out: {e}")

    return subdomains


def detect_wildcard_dns(domain: str) -> set:
    """Probe nonexistent subdomains to detect DNS wildcard IPs."""
    wildcard_ips = set()
    for _ in range(2):
        probe = f"ws-wc-{uuid.uuid4().hex[:10]}.{domain}"
        try:
            ip = socket.gethostbyname(probe)
            wildcard_ips.add(ip)
        except (socket.gaierror, socket.timeout):
            pass
    return wildcard_ips


def resolve_subdomain(subdomain: str):
    """Resolve a single subdomain to its IPv4 address."""
    try:
        ip = socket.gethostbyname(subdomain)
        return (subdomain, ip)
    except (socket.gaierror, socket.timeout):
        return None


def run_subdomain_scanner(domain: str, wordlist=None, threads: int = 15, passive_sources: bool = True):
    """
    Main runner for subdomain enumeration.
    Combines passive CT logs, extra OSINT sources (Wayback/OTX/HackerTarget/RapidDNS),
    wildcard DNS filtering, and multi-threaded DNS brute-force.
    """
    print_info(f"Starting Subdomain Discovery for: {Colors.BOLD}{domain}{Colors.RESET}")

    print_info("Checking for wildcard DNS configuration...")
    wildcard_ips = detect_wildcard_dns(domain)
    if wildcard_ips:
        print_warning(f"Wildcard DNS detected ({', '.join(wildcard_ips)}) — filtering wildcard-only hits.")

    print_info("Querying Certificate Transparency logs (crt.sh)...")
    found_passive = fetch_crtsh_subdomains(domain)
    if found_passive:
        print_success(f"Discovered {len(found_passive)} subdomains from CT logs.")
    else:
        print_info("No subdomains found in CT logs or query skipped.")

    historical_urls = []
    if passive_sources:
        try:
            from modules.osint_sources import gather_passive
            extra = gather_passive(domain)
            new_subs = extra["subdomains"] - found_passive
            if new_subs:
                print_success(f"Discovered {len(new_subs)} additional subdomains from OSINT sources.")
            found_passive |= extra["subdomains"]
            historical_urls = extra["urls"]
            if historical_urls:
                print_success(f"Collected {len(historical_urls)} historical URLs from Wayback (for DAST).")
        except Exception as e:
            print_warning(f"Passive OSINT sources skipped: {e}")

    candidate_set = set(found_passive)
    if isinstance(wordlist, str):
        brute_list = load_wordlist_file(wordlist) or BUILTIN_SUBDOMAINS
    else:
        brute_list = wordlist if wordlist else BUILTIN_SUBDOMAINS

    for sub in brute_list:
        fqdn = f"{sub.strip()}.{domain}".lower()
        if is_valid_subdomain(fqdn, domain):
            candidate_set.add(fqdn)

    candidate_list = sorted(candidate_set)
    print_info(f"Resolving {len(candidate_list)} candidate subdomains with {threads} threads...")

    active_results = []
    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(resolve_subdomain, sub): sub for sub in candidate_list}
        for future in as_completed(futures):
            res = future.result()
            if res and res[1] not in wildcard_ips:
                active_results.append(res)

    active_results.sort(key=lambda x: x[0])

    table_rows = [[sub, ip] for sub, ip in active_results]
    print_success(f"Found {len(active_results)} active subdomains:")
    print_table(["Subdomain", "Resolved IP"], table_rows)

    return {
        "wildcard_ips": sorted(wildcard_ips),
        "total_active": len(active_results),
        "subdomains": [f"{sub} ({ip})" for sub, ip in active_results],
        "active_hosts": [sub for sub, ip in active_results],
        "historical_urls": historical_urls,
    }
