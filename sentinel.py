#!/usr/bin/env python3
"""
Web-Sentinel: Industry-Grade Web Recon & Vulnerability Audit Toolkit.
Main entry point offering an interactive CLI menu or automated CLI flags.
Supports Custom Wordlists, Upstream Proxy (Burp/ZAP), Auth Headers/Cookies,
Rate-Limit Delay, Web Spidering, Active DAST Audit, and HTML/MD/JSON Reporting.
"""

import os
import sys
import argparse
from dataclasses import dataclass, field
from urllib.parse import urlparse

# Add current folder to sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.config import DEFAULT_TIMEOUT, DEFAULT_THREADS, DEFAULT_DELAY
from core.http_client import PersistentSession, normalize_url, parse_cli_headers
from core.reporter import Reporter
from core.ui import (
    banner,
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
    detected_tech: list = field(default_factory=list)
    detected_packages: dict = field(default_factory=dict)
    discovered_params: list = field(default_factory=list)
    discovered_endpoints: list = field(default_factory=list)
    discovered_forms: list = field(default_factory=list)

    def build_session(self, follow_redirects: bool = False) -> PersistentSession:
        return PersistentSession(
            timeout=self.timeout,
            proxy_url=self.proxy,
            default_headers=self.default_headers,
            delay=self.delay,
            follow_redirects=follow_redirects,
        )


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
    )


def execute_module(mod_id: str, ctx: ScanContext, show_header: bool = True):
    """Execute a single module by ID (1-9) and feed correlated results into ScanContext."""
    if mod_id == "1":
        if show_header:
            print_header("MODUL 1: SUBDOMAIN ENUMERATION")
        res = run_subdomain_scanner(ctx.domain, threads=ctx.threads)
        ctx.reporter.add_result("Subdomain Enumeration", res)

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
            c_res = run_web_crawler(ctx.url, session=sess, timeout=ctx.timeout)
        ctx.discovered_params = c_res.get("parameters", [])
        ctx.discovered_endpoints = c_res.get("parameterized_endpoints", [])
        ctx.discovered_forms = c_res.get("forms", [])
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
        with ctx.build_session(follow_redirects=True) as sess:
            res = run_dast_audit(
                ctx.url,
                discovered_params=ctx.discovered_params,
                discovered_endpoints=ctx.discovered_endpoints,
                discovered_forms=ctx.discovered_forms,
                session=sess,
                timeout=ctx.timeout,
            )
        ctx.reporter.add_result("DAST Injection Audit", res)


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
    return saved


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
    parser.add_argument("--all", action="store_true", help="Jalankan seluruh modul 1-9 secara otomatis")
    parser.add_argument("-m", "--modules", help="Pilih modul spesifik (contoh: 1,2 atau 4,9)")
    parser.add_argument("-w", "--wordlist", help="Path ke custom wordlist untuk directory fuzzing")
    parser.add_argument("-p", "--proxy", help="Upstream HTTP Proxy URL (contoh: http://127.0.0.1:8080)")
    parser.add_argument("-H", "--header", action="append", default=[], help="Custom HTTP header (bisa berulang, mis. -H 'Authorization: Bearer ...')")
    parser.add_argument("--cookie", help="Session cookie string untuk authenticated audit")
    parser.add_argument("--threads", type=int, default=DEFAULT_THREADS, help=f"Jumlah worker threads (default: {DEFAULT_THREADS})")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"HTTP timeout dalam detik (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY, help="Jeda antar request HTTP dalam detik (rate-limit control)")
    parser.add_argument("-o", "--output", default="reports", help="Direktori output laporan (default: reports)")
    parser.add_argument("--format", choices=["all", "md", "json", "html"], default="all", help="Format export laporan (default: all)")
    parser.add_argument("--web", action="store_true", help="Jalankan Web Dashboard interaktif di browser")
    parser.add_argument("--host", default="127.0.0.1", help="Alamat bind Web Dashboard (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Port Web Dashboard (default: 8765)")
    parser.add_argument("--no-browser", action="store_true", help="Jangan buka browser otomatis saat --web")
    args = parser.parse_args()

    if args.web:
        from webui.server import serve

        banner()
        serve(host=args.host, port=args.port, output_dir=args.output, open_browser=not args.no_browser)
        return

    if not args.target:
        interactive_menu(args)
        return

    banner()
    ctx = build_context(args.target, args)
    selected = [m.strip() for m in args.modules.split(",") if m.strip()] if args.modules else []

    for mid in ("1", "2", "3", "4", "5", "6", "7", "8", "9"):
        if args.all or mid in selected:
            execute_module(mid, ctx, show_header=True)

    saved = export_reports(ctx)
    print_success(f"Audit selesai. Laporan tersimpan di: {', '.join(saved)}")


if __name__ == "__main__":
    main()
