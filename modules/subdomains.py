"""
Subdomain Enumeration Module (Passive via crt.sh + OSINT + Wildcard-Safe Active DNS Resolution).
Routed through PersistentSession and ScanThreadPool for proxy & cancellation support.
"""

import uuid
import json
import socket
from concurrent.futures import as_completed

from core.ui import print_info, print_success, print_warning, print_table, Colors
from core.config import BUILTIN_SUBDOMAINS, load_wordlist_file, VERSION
from core.concurrency import ScanThreadPool, check_cancelled
from core.http_client import PersistentSession


def is_valid_subdomain(sub: str, domain: str) -> bool:
    """Ensure candidate matches exact domain or true subdomain (avoiding evilexample.com)."""
    sub = sub.strip().lower().rstrip(".")
    domain = domain.strip().lower().rstrip(".")
    if not sub or "*" in sub:
        return False
    return sub == domain or sub.endswith("." + domain)


def fetch_crtsh_subdomains(domain: str, proxy: str = None, cancel_event=None) -> set:
    """Fetch subdomains from Certificate Transparency logs via crt.sh."""
    subdomains = set()
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        with PersistentSession(
            timeout=10.0,
            proxy_url=proxy,
            user_agent=f"WebSentinel/{VERSION}",
            max_retries=1,
            use_cookie_jar=False,
            cancel_event=cancel_event,
        ) as sess:
            resp = sess.request("GET", url, headers={"Accept": "application/json"}, follow_redirects=True)
            if resp["status"] == 200 and resp["body"]:
                data = json.loads(resp["body"])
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


def run_subdomain_scanner(
    domain: str,
    wordlist=None,
    threads: int = 15,
    passive_sources: bool = True,
    proxy: str = None,
    cancel_event=None,
):
    """Main runner for subdomain enumeration with passive OSINT & wildcard-safe DNS."""
    print_info(f"Starting Subdomain Discovery for: {Colors.BOLD}{domain}{Colors.RESET}")
    check_cancelled(cancel_event)

    print_info("Checking for wildcard DNS configuration...")
    wildcard_ips = detect_wildcard_dns(domain)
    if wildcard_ips:
        print_warning(f"Wildcard DNS detected ({', '.join(wildcard_ips)}) — filtering wildcard-only hits.")

    print_info("Querying Certificate Transparency logs (crt.sh)...")
    found_passive = fetch_crtsh_subdomains(domain, proxy=proxy, cancel_event=cancel_event)
    if found_passive:
        print_success(f"Discovered {len(found_passive)} subdomains from CT logs.")
    else:
        print_info("No subdomains found in CT logs or query skipped.")

    historical_urls = []
    if passive_sources:
        check_cancelled(cancel_event)
        try:
            from modules.osint_sources import gather_passive
            extra = gather_passive(domain, proxy=proxy, cancel_event=cancel_event)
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
    with ScanThreadPool(max_workers=threads, cancel_event=cancel_event) as executor:
        futures = {executor.submit(resolve_subdomain, sub): sub for sub in candidate_list}
        for future in as_completed(futures):
            if cancel_event is not None and cancel_event.is_set():
                break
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
