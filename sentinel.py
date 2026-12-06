#!/usr/bin/env python3
"""
Web-Sentinel: Industry-Grade Web Recon & Vulnerability Audit Toolkit.
Main entry point offering an interactive CLI menu or automated CLI flags.
Supports Custom Wordlists, Upstream Proxy (Burp/ZAP), Auth Headers/Cookies,
Rate-Limit Delay, Web Spidering, Active DAST Audit, and HTML/MD/JSON Reporting.
"""

import os
import sys
import fnmatch
import argparse
from dataclasses import dataclass, field
from urllib.parse import urlparse

# Add current folder to sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.config import DEFAULT_TIMEOUT, DEFAULT_THREADS, DEFAULT_DELAY
from core.http_client import PersistentSession, normalize_url, parse_cli_headers
from core.reporter import Reporter
from core.notify import Notifier
from core.ui import (
    banner,
    enable_unicode_output,
    print_header,
    print_info,
    print_success,
    print_warning,
    print_danger,
    Colors,
)
from modules.subdomains import run_subdomain_scanner
from modules.ports import run_port_scanner
from modules.headers_tech import analyze_headers_and_tech
from modules.fuzzer import run_directory_fuzzer
from modules.misconfigs import run_misconfig_auditor
from modules.templates_scanner import run_template_scanner
from modules.threat_intel import run_threat_intel_hunter
from modules.crawler import run_web_crawler
from modules.dast_scanner import run_dast_audit


def clean_target(target_input: str):
    """Extract hostname and normalized URL safely."""
    url = normalize_url(target_input)
    parsed = urlparse(url)
    domain = parsed.hostname or parsed.path.split("/")[0]
    return domain, url


@dataclass
class ScanContext:
    """Shared state and HTTP/pipeline configuration across modules."""

    domain: str
    url: str
    reporter: Reporter
    proxy: str = None
    wordlist: str = None
    default_headers: dict = field(default_factory=dict)
    threads: int = DEFAULT_THREADS
    timeout: float = DEFAULT_TIMEOUT
    delay: float = DEFAULT_DELAY
    output_dir: str = "reports"
    report_format: str = "all"
    exclude: list = field(default_factory=list)
    enable_blind: bool = True
    max_sub_scan: int = 5
    detected_tech: list = field(default_factory=list)
    detected_packages: dict = field(default_factory=dict)
    discovered_params: list = field(default_factory=list)
    discovered_endpoints: list = field(default_factory=list)
    discovered_forms: list = field(default_factory=list)
    discovered_subdomains: list = field(default_factory=list)
    historical_urls: list = field(default_factory=list)

    def build_session(self, follow_redirects: bool = False) -> PersistentSession:
        return PersistentSession(
            timeout=self.timeout,
            proxy_url=self.proxy,
            default_headers=self.default_headers,
            delay=self.delay,
            follow_redirects=follow_redirects,
        )

    def in_scope(self, url: str) -> bool:
        """False if url matches any --exclude glob (checked against path and full URL)."""
        if not self.exclude:
            return True
        parsed = urlparse(url)
        path = parsed.path or "/"
        for pat in self.exclude:
            if fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(url, pat) or pat.strip("/*") in path:
                return False
        return True


def build_context(target_raw: str, args) -> ScanContext:
    """Construct a ScanContext from target string and parsed CLI arguments."""
    domain, url = clean_target(target_raw)
    cli_headers = parse_cli_headers(args.header, args.cookie)
    return ScanContext(
        domain=domain,
        url=url,
        reporter=Reporter(target=domain),
        proxy=args.proxy,
        wordlist=args.wordlist,
        default_headers=cli_headers,
        threads=args.threads,
        timeout=args.timeout,
        delay=args.delay,
        output_dir=args.output,
        report_format=args.format,
        exclude=list(getattr(args, "exclude", []) or []),
        enable_blind=not getattr(args, "no_blind", False),
        max_sub_scan=getattr(args, "max_sub_scan", 5),
    )


def execute_module(mod_id: str, ctx: ScanContext, show_header: bool = True):
    """Execute a single module by ID (1-9) and feed correlated results into ScanContext."""
    if mod_id == "1":
        if show_header:
            print_header("MODUL 1: SUBDOMAIN ENUMERATION")
        res = run_subdomain_scanner(ctx.domain, threads=ctx.threads)
        ctx.reporter.add_result("Subdomain Enumeration", res)
        # Correlate: feed live subdomains and historical URLs into later modules.
        ctx.discovered_subdomains = res.get("active_hosts", [])
        if res.get("historical_urls"):
            ctx.historical_urls = res["historical_urls"]

    elif mod_id == "2":
        if show_header:
            print_header("MODUL 2: PORT & SERVICE SCANNER")
        res = run_port_scanner(ctx.domain, threads=ctx.threads, timeout=min(ctx.timeout, 3.0))
        ctx.reporter.add_result("Port Scanner", res)

    elif mod_id == "3":
        if show_header:
            print_header("MODUL 3: SECURITY HEADERS & TECH STACK")
        with ctx.build_session(follow_redirects=True) as sess:
            res = analyze_headers_and_tech(ctx.url, session=sess, timeout=ctx.timeout)
        if "detected_technologies" in res:
            ctx.detected_tech = res["detected_technologies"]
        if "detected_packages" in res:
            ctx.detected_packages = res["detected_packages"]
        ctx.reporter.add_result("Security Headers & Tech", res)

    elif mod_id == "4":
        if show_header:
            print_header("MODUL 4: WEB SPIDER & CRAWLER")
        with ctx.build_session(follow_redirects=True) as sess:
            c_res = run_web_crawler(ctx.url, session=sess, timeout=ctx.timeout,
                                    exclude=ctx.exclude or None, threads=ctx.threads)
        ctx.discovered_params = c_res.get("parameters", [])
        ctx.discovered_endpoints = [e for e in c_res.get("parameterized_endpoints", []) if ctx.in_scope(e)]
        ctx.discovered_forms = [f for f in c_res.get("forms", []) if ctx.in_scope(f.get("action", ""))]
        ctx.reporter.add_result("Web Crawler", c_res)

    elif mod_id == "5":
        if show_header:
            print_header("MODUL 5: SENSITIVE FILES & DIRECTORY FUZZER")
        with ctx.build_session(follow_redirects=False) as sess:
            res = run_directory_fuzzer(
                ctx.url,
                custom_wordlist_path=ctx.wordlist,
                threads=ctx.threads,
                detected_tech=ctx.detected_tech,
                session=sess,
                timeout=ctx.timeout,
            )
        ctx.reporter.add_result("Directory Fuzzer", res)

    elif mod_id == "6":
        if show_header:
            print_header("MODUL 6: WEB MISCONFIGURATION AUDIT")
        with ctx.build_session(follow_redirects=True) as sess:
            res = run_misconfig_auditor(ctx.url, session=sess, timeout=ctx.timeout)
        ctx.reporter.add_result("Misconfiguration Audit", res)

    elif mod_id == "7":
        if show_header:
            print_header("MODUL 7: TEMPLATE VULNERABILITY AUDIT (CRITICAL/HIGH)")
        with ctx.build_session(follow_redirects=False) as sess:
            res = run_template_scanner(ctx.url, threads=ctx.threads, session=sess, timeout=ctx.timeout)
        ctx.reporter.add_result("Template Vulnerability Audit", res)

    elif mod_id == "8":
        if show_header:
            print_header("MODUL 8: THREAT INTELLIGENCE & CVE HUNTER")
        with ctx.build_session(follow_redirects=False) as sess:
            res = run_threat_intel_hunter(
                ctx.domain,
                detected_versions=ctx.detected_packages,
                session=sess,
                timeout=ctx.timeout,
            )
        ctx.reporter.add_result("Threat Intelligence & CVE Hunter", res)

    elif mod_id == "9":
        if show_header:
            print_header("MODUL 9: ACTIVE DAST INJECTION AUDIT")
        extra_urls = [u for u in ctx.historical_urls if ctx.in_scope(u)]
        with ctx.build_session(follow_redirects=True) as sess:
            res = run_dast_audit(
                ctx.url,
                discovered_params=ctx.discovered_params,
                discovered_endpoints=ctx.discovered_endpoints,
                discovered_forms=ctx.discovered_forms,
                extra_urls=extra_urls,
                session=sess,
                timeout=ctx.timeout,
                enable_blind=ctx.enable_blind,
            )
        ctx.reporter.add_result("DAST Injection Audit", res)


def deep_scan_subdomains(ctx: ScanContext):
    """Run a bounded Template + Headers audit against discovered live subdomains.

    Only the first ctx.max_sub_scan hosts are scanned (0 disables) so a domain with many
    subdomains doesn't blow up runtime. Findings are aggregated under a dedicated module."""
    hosts = [h for h in ctx.discovered_subdomains if h and h != ctx.domain]
    limit = max(0, int(ctx.max_sub_scan or 0))
    if not hosts or limit == 0:
        return
    hosts = hosts[:limit]
    print_header(f"SUBDOMAIN DEEP SCAN ({len(hosts)} host, Template + Headers)")

    all_findings = []
    scanned = []
    for host in hosts:
        sub_url = normalize_url(host)
        print_info(f"Scanning subdomain: {Colors.BOLD}{host}{Colors.RESET}")
        scanned.append(host)
        try:
            with ctx.build_session(follow_redirects=False) as sess:
                tpl = run_template_scanner(sub_url, threads=ctx.threads, session=sess, timeout=ctx.timeout)
            for f in tpl.get("findings", []):
                all_findings.append({**f, "host": host, "url": f.get("url", sub_url)})
        except Exception as e:
            print_warning(f"Template scan gagal untuk {host}: {e}")
        try:
            with ctx.build_session(follow_redirects=True) as sess:
                hdr = analyze_headers_and_tech(sub_url, session=sess, timeout=ctx.timeout)
            if hdr.get("missing_headers_count", 0) > 0:
                missing = [k for k, v in hdr.get("headers_audit", {}).items() if v == "MISSING"]
                all_findings.append({
                    "name": f"Missing {len(missing)} Security Headers", "severity": "LOW",
                    "category": "Security Headers", "host": host,
                    "url": hdr.get("final_url", sub_url), "description": ", ".join(missing),
                })
        except Exception as e:
            print_warning(f"Header scan gagal untuk {host}: {e}")

    ctx.reporter.add_result("Subdomain Deep Scan", {
        "hosts_scanned": scanned,
        "total_hosts": len(scanned),
        "total_findings": len(all_findings),
        "findings": all_findings,
    })
    print_success(f"Subdomain deep scan selesai: {len(all_findings)} temuan dari {len(scanned)} host.")


def export_reports(ctx: ScanContext) -> list:
    """Save configured report formats and return created file paths."""
    fmt = (ctx.report_format or "all").lower()
    saved = []
    if fmt in ("all", "md", "markdown"):
        saved.append(ctx.reporter.save_markdown(output_dir=ctx.output_dir))
    if fmt in ("all", "json"):
        saved.append(ctx.reporter.save_json(output_dir=ctx.output_dir))
    if fmt in ("all", "html"):
        saved.append(ctx.reporter.save_html(output_dir=ctx.output_dir))
    if fmt in ("all", "sarif"):
        saved.append(ctx.reporter.save_sarif(output_dir=ctx.output_dir))
    return saved


def fail_on_triggered(ctx: ScanContext, fail_on: str) -> bool:
    """True if any finding meets/exceeds the --fail-on severity threshold."""
    if not fail_on or fail_on.lower() == "none":
        return False
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    threshold = rank.get(fail_on.lower(), 0)
    counts = ctx.reporter.summarize_severities()
    for sev, n in counts.items():
        if n > 0 and rank.get(sev.lower(), 9) <= threshold:
            return True
    return False


def interactive_menu(args):
    banner()
    target_raw = input(f"{Colors.BOLD}Masukkan Target Domain/URL (contoh: example.com): {Colors.RESET}").strip()
    if not target_raw:
        print_danger("Target tidak boleh kosong. Keluar.")
        sys.exit(1)

    ctx = build_context(target_raw, args)

    while True:
        print(f"\n{Colors.CYAN}{'━' * 68}{Colors.RESET}")
        proxy_info = f" | Proxy: {Colors.YELLOW}{ctx.proxy}{Colors.RESET}" if ctx.proxy else ""
        wl_info = f" | Wordlist: {Colors.YELLOW}{ctx.wordlist}{Colors.RESET}" if ctx.wordlist else ""
        auth_info = f" | Auth: {Colors.GREEN}Set{Colors.RESET}" if ctx.default_headers else ""
        print(f"Target: {Colors.GREEN}{Colors.BOLD}{ctx.domain}{Colors.RESET} ({ctx.url}){proxy_info}{wl_info}{auth_info}")
        print(f"{Colors.CYAN}{'━' * 68}{Colors.RESET}")
        print(f" {Colors.BOLD}[1]{Colors.RESET} Subdomain Enumeration (Passive CT Logs + Wildcard-Safe DNS)")
        print(f" {Colors.BOLD}[2]{Colors.RESET} Open Ports & Service Scanner (Banner-First Probe)")
        print(f" {Colors.BOLD}[3]{Colors.RESET} Security Headers, WAF, Cookie Flags & Tech Versions")
        print(f" {Colors.BOLD}[4]{Colors.RESET} Web Spider & Crawler (HTML, Forms, External JS & SourceMaps)")
        print(f" {Colors.BOLD}[5]{Colors.RESET} Sensitive Files & Directory Fuzzer (Soft-404 Calibrated)")
        print(f" {Colors.BOLD}[6]{Colors.RESET} Web Misconfiguration Audit (CORS, Clickjacking, HTTP Methods)")
        print(f" {Colors.BOLD}[7]{Colors.RESET} {Colors.RED}{Colors.BOLD}Critical & High Vulnerability Scanner (Template Rules){Colors.RESET}")
        print(f" {Colors.BOLD}[8]{Colors.RESET} {Colors.MAGENTA}Threat Intelligence & CVE Hunter (Shodan + OSV.dev){Colors.RESET}")
        print(f" {Colors.BOLD}[9]{Colors.RESET} {Colors.RED}Active DAST Audit (GET/POST Forms, XSS, SQLi, LFI, Open Redirect){Colors.RESET}")
        print(f" {Colors.BOLD}[10]{Colors.RESET} {Colors.YELLOW}Full Automated Pipeline (Jalankan Semua Modul 1-9){Colors.RESET}")
        print(f" {Colors.BOLD}[11]{Colors.RESET} Konfigurasi Upstream Proxy (Burp Suite / OWASP ZAP)")
        print(f" {Colors.BOLD}[12]{Colors.RESET} Simpan Laporan Hasil Scan (Markdown, JSON & Executive HTML)")
        print(f" {Colors.BOLD}[13]{Colors.RESET} Konfigurasi Custom Headers / Session Cookie (Authenticated Scan)")
        print(f" {Colors.BOLD}[0]{Colors.RESET} Keluar")
        print(f"{Colors.CYAN}{'━' * 68}{Colors.RESET}")

        choice = input(f"{Colors.BOLD}Pilih opsi [0-13]: {Colors.RESET}").strip()

        if choice in ("1", "2", "3", "4", "5", "6", "7", "8", "9"):
            execute_module(choice, ctx, show_header=True)
        elif choice == "10":
            print_header("MENJALANKAN FULL AUTOMATED PIPELINE (1-9)")
            for mid in ("1", "2", "3", "4", "5", "6", "7", "8", "9"):
                execute_module(mid, ctx, show_header=True)
            saved = export_reports(ctx)
            paths_str = "\n   - ".join(saved)
            print_success(f"Full automated pipeline selesai! Laporan tersimpan di:\n   - {paths_str}")
        elif choice == "11":
            p_in = input("Masukkan URL Proxy (contoh: http://127.0.0.1:8080, kosongkan untuk nonaktifkan): ").strip()
            ctx.proxy = p_in if p_in else None
            print_success(f"Proxy disetel ke: {ctx.proxy or 'Dinonaktifkan (Direct)'}")
        elif choice == "12":
            saved = export_reports(ctx)
            paths_str = "\n   - ".join(saved)
            print_success(f"Laporan berhasil diekspor ke:\n   - {paths_str}")
        elif choice == "13":
            hdr_in = input("Header kustom (contoh: Authorization: Bearer TOKEN, kosongkan skip): ").strip()
            ck_in = input("Session Cookie (contoh: PHPSESSID=xyz, kosongkan skip): ").strip()
            ctx.default_headers = parse_cli_headers([hdr_in] if hdr_in else [], ck_in or None)
            print_success(f"Auth headers aktif: {len(ctx.default_headers)} header.")
        elif choice == "0":
            print_info("Terima kasih telah menggunakan Web-Sentinel. Happy Hacking!")
            break
        else:
            print_warning("Pilihan tidak valid, silakan masukkan angka 0-13.")


def main():
    parser = argparse.ArgumentParser(
        description="Web-Sentinel: Industry-Grade Web Recon & Vulnerability Toolkit"
    )
    parser.add_argument("-t", "--target", help="Target domain atau URL (contoh: example.com)")
    parser.add_argument("-l", "--list", dest="target_list", help="File berisi daftar target (satu per baris) untuk scan massal")
    parser.add_argument("--all", action="store_true", help="Jalankan seluruh modul 1-9 secara otomatis")
    parser.add_argument("-m", "--modules", help="Pilih modul spesifik (contoh: 1,2 atau 4,9)")
    parser.add_argument("-w", "--wordlist", help="Path ke custom wordlist untuk directory fuzzing")
    parser.add_argument("-p", "--proxy", help="Upstream HTTP Proxy URL (contoh: http://127.0.0.1:8080)")
    parser.add_argument("-H", "--header", action="append", default=[], help="Custom HTTP header (bisa berulang, mis. -H 'Authorization: Bearer ...')")
    parser.add_argument("--cookie", help="Session cookie string untuk authenticated audit")
    parser.add_argument("--exclude", action="append", default=[], help="Glob path/URL yang tidak boleh disentuh crawler & DAST (mis. --exclude '/logout' --exclude '/admin/delete*')")
    parser.add_argument("--no-blind", action="store_true", help="Matikan uji blind time-based (SQLi/command injection) di DAST agar lebih cepat")
    parser.add_argument("--max-sub-scan", type=int, default=5, help="Maksimum subdomain hidup yang ikut di-scan Template+Headers (0 = matikan, default: 5)")
    parser.add_argument("--threads", type=int, default=DEFAULT_THREADS, help=f"Jumlah worker threads (default: {DEFAULT_THREADS})")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"HTTP timeout dalam detik (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY, help="Jeda antar request HTTP dalam detik (rate-limit control)")
    parser.add_argument("-o", "--output", default="reports", help="Direktori output laporan (default: reports)")
    parser.add_argument("--format", choices=["all", "md", "json", "html", "sarif"], default="all", help="Format export laporan (default: all)")
    parser.add_argument("--fail-on", choices=["none", "critical", "high", "medium", "low"], default="none", help="Exit code != 0 bila ada temuan >= severity ini (untuk CI/CD)")
    parser.add_argument("--notify", action="append", default=[], choices=["telegram", "discord", "all"], help="Kirim ringkasan hasil ke channel (bisa berulang)")
    parser.add_argument("--web", action="store_true", help="Jalankan Web Dashboard interaktif di browser")
    parser.add_argument("--host", default="127.0.0.1", help="Alamat bind Web Dashboard (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Port Web Dashboard (default: 8765)")
    parser.add_argument("--no-browser", action="store_true", help="Jangan buka browser otomatis saat --web")
    args = parser.parse_args()

    enable_unicode_output()

    if args.web:
        from webui.server import serve

        banner()
        serve(host=args.host, port=args.port, output_dir=args.output, open_browser=not args.no_browser)
        return

    targets = load_targets(args)
    if not targets:
        interactive_menu(args)
        return

    banner()
    selected = [m.strip() for m in args.modules.split(",") if m.strip()] if args.modules else []
    notifier = Notifier(channels=args.notify)
    worst_fail = False

    for idx, target_raw in enumerate(targets, 1):
        if len(targets) > 1:
            print_header(f"TARGET {idx}/{len(targets)}: {target_raw}")
        ctx = build_context(target_raw, args)

        for mid in ("1", "2", "3", "4", "5", "6", "7", "8", "9"):
            if args.all or mid in selected:
                execute_module(mid, ctx, show_header=True)

        if (args.all or "1" in selected) and ctx.discovered_subdomains:
            deep_scan_subdomains(ctx)

        saved = export_reports(ctx)
        print_success(f"Audit selesai untuk {ctx.domain}. Laporan: {', '.join(saved)}")

        if notifier.enabled():
            findings = ctx.reporter.extract_security_findings()
            counts = ctx.reporter.summarize_severities(findings)
            links = [os.path.abspath(p) for p in saved]
            notifier.send_scan_summary(ctx.domain, counts, findings, report_links=links)

        if fail_on_triggered(ctx, args.fail_on):
            worst_fail = True

    if worst_fail:
        print_danger(f"Ambang --fail-on '{args.fail_on}' terpenuhi. Keluar dengan kode 2.")
        sys.exit(2)


def load_targets(args) -> list:
    """Resolve the target list from -t and/or -l (file). Returns [] for interactive mode."""
    targets = []
    if args.target:
        targets.append(args.target.strip())
    if args.target_list:
        try:
            with open(os.path.expanduser(args.target_list), "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        targets.append(line)
        except OSError as e:
            print_danger(f"Gagal membaca file target '{args.target_list}': {e}")
            sys.exit(1)
    # de-duplicate while preserving order
    seen = set()
    return [t for t in targets if not (t in seen or seen.add(t))]


if __name__ == "__main__":
    main()
