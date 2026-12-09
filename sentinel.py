#!/usr/bin/env python3
"""
Web-Sentinel v5.0: Industry-Grade Modular Web/API Security Audit & Recon Platform.
Zero-dependency Python stdlib core + optional extras ([yaml], [http2], [browser]).
"""

import os
import sys
import uuid
import time
import argparse
import threading
from urllib.parse import parse_qs, urlparse
from dataclasses import dataclass, field

# Add current folder to sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.config import DEFAULT_TIMEOUT, DEFAULT_THREADS, DEFAULT_DELAY, VERSION, list_wordlist_profiles, WORDLIST_PROFILES
from core.capabilities import detect_capabilities, format_capabilities_summary
from core.concurrency import ScanCancelled, check_cancelled
from core.http_client import PersistentSession, HttpTelemetry, normalize_url, parse_cli_headers
from core.scope import clean_target, in_scope as _scope_in, ScopePolicy, load_scope_file
from core.issues import IssueExporter, VALID_PROVIDERS as ISSUE_PROVIDERS
from core.config_profile import (
    load_config_profile,
    load_ignore_rules,
    build_ignore_entry,
    save_ignore_rules,
    export_ignore_from_triage,
    export_ignore_from_report,
)
from core.auth import load_auth_profile, authenticate_session, extract_bearer_or_jwt_tokens, refresh_session_profile
from core.oast import OastClient
from core.profiler import ScanProfiler
from core.checkpoint import save_scan_checkpoint, restore_context_state, clear_scan_checkpoint
from core.plugin_loader import discover_plugins, execute_plugin
from core.reporter import Reporter, save_workspace_reports
from core.diff import (
    diff_findings,
    diff_fail_on_triggered,
    load_report_findings,
    save_diff_reports,
    summarize_diff_risk,
)
from core.storage import SentinelStore, DEFAULT_WORKSPACE, normalize_workspace
from core.notify import Notifier
from core.monitor import evaluate_and_alert_diff, watch_loop
from core.ui import (
    banner,
    enable_unicode_output,
    print_header,
    print_info,
    print_success,
    print_warning,
    print_danger,
    print_table,
    Colors,
)
from modules.subdomains import run_subdomain_scanner
from modules.ports import run_port_scanner
from modules.headers_tech import analyze_headers_and_tech
from modules.fuzzer import run_directory_fuzzer
from modules.misconfigs import run_misconfig_auditor
from modules.templates_scanner import (
    run_template_scanner,
    load_templates,
    validate_template,
    update_templates_from_source,
    list_template_packs,
    resolve_template_packs,
)
from modules.threat_intel import run_threat_intel_hunter
from modules.crawler import run_web_crawler
from modules.dast_scanner import run_dast_audit
from modules.tls_audit import run_tls_audit
from modules.dns_audit import run_dns_audit
from modules.api_audit import run_api_discovery
from modules.auth_audit import run_auth_audit
from modules.spa_crawler import run_spa_crawler
from modules.web_prober import probe_live_web_hosts

ALL_MODULE_IDS = ("1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12")
MODULE_LABELS = {
    "1": "Subdomain Enumeration",
    "2": "Port Scanner",
    "3": "Security Headers & Tech",
    "4": "Web Crawler & API Discovery",
    "5": "Directory Fuzzer",
    "6": "Misconfiguration Audit",
    "7": "Template Vulnerability Audit",
    "8": "Threat Intelligence & CVE Hunter",
    "9": "DAST Injection Audit",
    "10": "TLS/SSL Audit",
    "11": "DNS & Email Security",
    "12": "Authentication & Access Control",
}


@dataclass
class ScanContext:
    """Shared state, HTTP telemetry, auth profiles, cancellation & pipeline correlation."""

    domain: str
    url: str
    reporter: Reporter
    proxy: str = None
    wordlist: str = None
    wordlist_profile: str = None
    default_headers: dict = field(default_factory=dict)
    threads: int = DEFAULT_THREADS
    timeout: float = DEFAULT_TIMEOUT
    delay: float = DEFAULT_DELAY
    output_dir: str = "reports"
    report_format: str = "all"
    exclude: list = field(default_factory=list)
    scope_policy: ScopePolicy = field(default_factory=ScopePolicy)
    enable_blind: bool = True
    max_sub_scan: int = 5
    max_pages: int = 30
    max_scripts: int = 40
    profile: str = "appsec"
    workspace: str = DEFAULT_WORKSPACE
    org_name: str = ""
    report_title: str = ""
    templates_dir: str = None
    template_packs: list = field(default_factory=list)
    template_tags: list = field(default_factory=list)
    template_severities: list = field(default_factory=list)
    http2: bool = False
    async_http: bool = False
    profile_scan: bool = False
    enable_spa: bool = False
    auth_profile: dict = field(default_factory=dict)
    secondary_auth_profile: dict = field(default_factory=dict)
    authz_write_probes: bool = False
    oast_client: object = None
    plugins_dir: str = None
    cancel_event: threading.Event = None
    telemetry: HttpTelemetry = field(default_factory=HttpTelemetry)
    profiler: ScanProfiler = field(default_factory=ScanProfiler)
    detected_tech: list = field(default_factory=list)
    detected_packages: dict = field(default_factory=dict)
    banner_versions: dict = field(default_factory=dict)
    discovered_params: list = field(default_factory=list)
    discovered_endpoints: list = field(default_factory=list)
    discovered_forms: list = field(default_factory=list)
    discovered_subdomains: list = field(default_factory=list)
    live_web_services: list = field(default_factory=list)
    historical_urls: list = field(default_factory=list)
    api_vectors: list = field(default_factory=list)
    api_endpoints: list = field(default_factory=list)
    api_resource_templates: list = field(default_factory=list)
    api_write_ops: list = field(default_factory=list)
    discovered_tokens: list = field(default_factory=list)
    _reauth_callback: object = None

    def build_session(self, follow_redirects: bool = False) -> PersistentSession:
        return PersistentSession(
            timeout=self.timeout,
            proxy_url=self.proxy,
            default_headers=self.default_headers,
            delay=self.delay,
            follow_redirects=follow_redirects,
            cancel_event=self.cancel_event,
            telemetry=self.telemetry,
            http2=self.http2,
            reauth_callback=self._reauth_callback,
        )

    def in_scope(self, url: str) -> bool:
        if self.scope_policy is not None and self.scope_policy.active:
            return self.scope_policy.allows_url(url, extra_exclude=self.exclude)
        return _scope_in(url, self.exclude)

    def host_in_scope(self, host: str) -> bool:
        if self.scope_policy is not None and self.scope_policy.active:
            return self.scope_policy.allows_host(host)
        return True


def _split_csv(value) -> list:
    if not value:
        return []
    if isinstance(value, list):
        out = []
        for item in value:
            out.extend(x.strip() for x in str(item).split(",") if x.strip())
        return out
    return [x.strip() for x in str(value).split(",") if x.strip()]


def prepare_auth(ctx: ScanContext):
    """Execute declarative auth login macro (if configured) and harvest session headers/cookies/JWTs."""
    if ctx.auth_profile:
        with ctx.build_session(follow_redirects=True) as sess:
            auth_res = authenticate_session(sess, ctx.auth_profile, ctx.url)
            ctx.default_headers.update(sess.default_headers)
            jar_cookies = sess.get_cookies(ctx.domain)
            if jar_cookies:
                existing = ctx.default_headers.get("Cookie", "")
                extra = "; ".join(f"{k}={v}" for k, v in jar_cookies.items())
                ctx.default_headers["Cookie"] = f"{existing}; {extra}".strip("; ") if existing else extra
            for tok in auth_res.get("tokens") or []:
                if tok not in ctx.discovered_tokens:
                    ctx.discovered_tokens.append(tok)

        if sess.reauth_callback is not None:
            def _ctx_reauth(active_sess):
                ok = refresh_session_profile(active_sess, ctx.auth_profile, ctx.url)
                if ok:
                    ctx.default_headers.update(active_sess.default_headers)
                return ok
            ctx._reauth_callback = _ctx_reauth

    for tok in extract_bearer_or_jwt_tokens(ctx.default_headers):
        if tok not in ctx.discovered_tokens:
            ctx.discovered_tokens.append(tok)


def _iter_input_lines(source, label: str, must_be_file: bool = False):
    """Yield stripped lines from a file path, multiline string, or sequence of strings."""
    if not source:
        return
    if isinstance(source, (list, tuple, set)):
        for item in source:
            yield str(item)
        return
    text = str(source).strip()
    if not text:
        return
    is_single_line = "\n" not in text and "\r" not in text
    if is_single_line:
        path = os.path.expanduser(text)
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    yield line
            return
        if must_be_file:
            raise FileNotFoundError(f"File {label} tidak ditemukan: {source}")
    for line in text.splitlines():
        yield line


def ingest_subdomains(ctx: ScanContext, source, label: str = None, must_be_file: bool = False) -> int:
    """Ingest external subdomains (file path, multiline text, or list) into ScanContext."""
    if not source:
        return 0
    seen = set(ctx.discovered_subdomains)
    added = 0
    for line in _iter_input_lines(source, "import subdomains", must_be_file=must_be_file):
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        host = (urlparse(raw).hostname if "://" in raw else raw.split("/", 1)[0].split(":", 1)[0]).strip().lower()
        if host and (host == ctx.domain or host.endswith("." + ctx.domain)) and ctx.host_in_scope(host) and host not in seen:
            seen.add(host)
            ctx.discovered_subdomains.append(host)
            added += 1
    if added:
        src_desc = label or (str(source) if must_be_file else "external input")
        print_info(f"Imported {added} in-scope subdomain(s) from {src_desc}.")
    return added


def ingest_urls(ctx: ScanContext, source, label: str = None, must_be_file: bool = False) -> int:
    """Ingest external URLs (file path, multiline text, or list) into ScanContext."""
    if not source:
        return 0
    seen_hist = set(ctx.historical_urls)
    seen_ep = set(ctx.discovered_endpoints)
    seen_params = set(ctx.discovered_params)
    added_urls = 0
    for line in _iter_input_lines(source, "import URLs", must_be_file=must_be_file):
        u = line.strip()
        if not u or u.startswith("#") or not u.startswith(("http://", "https://")):
            continue
        host = (urlparse(u).hostname or "").lower()
        if not (host == ctx.domain or host.endswith("." + ctx.domain)):
            continue
        if not ctx.in_scope(u):
            continue
        if u not in seen_hist:
            seen_hist.add(u)
            ctx.historical_urls.append(u)
            added_urls += 1
        qs = parse_qs(urlparse(u).query, keep_blank_values=True)
        if qs:
            if u not in seen_ep:
                seen_ep.add(u)
                ctx.discovered_endpoints.append(u)
            for p in qs:
                if p and p not in seen_params:
                    seen_params.add(p)
                    ctx.discovered_params.append(p)
    if added_urls:
        src_desc = label or (str(source) if must_be_file else "external input")
        print_info(f"Imported {added_urls} in-scope URL(s) from {src_desc}.")
    return added_urls


def _load_imported_inputs(ctx: ScanContext, args):
    """Ingest external subdomain/URL lists (e.g. from subfinder, katana, gau, httpx)."""
    sub_file = getattr(args, "import_subdomains", None)
    if sub_file:
        ingest_subdomains(ctx, sub_file, label=sub_file, must_be_file=True)

    urls_file = getattr(args, "import_urls", None)
    if urls_file:
        ingest_urls(ctx, urls_file, label=urls_file, must_be_file=True)


def build_context(
    target_raw: str,
    args,
    ignore_rules: list = None,
    triage_map: dict = None,
    oast_client=None,
) -> ScanContext:
    """Construct a ScanContext from target string and parsed CLI arguments."""
    domain, url = clean_target(target_raw)
    cli_headers = parse_cli_headers(args.header, args.cookie)
    auth_prof = load_auth_profile(getattr(args, "auth_profile", None)) if getattr(args, "auth_profile", None) else {}
    sec_prof = load_auth_profile(getattr(args, "auth_profile_secondary", None)) if getattr(args, "auth_profile_secondary", None) else {}
    profile = "bugbounty" if getattr(args, "bounty", False) else str(getattr(args, "profile", "appsec") or "appsec").lower()

    raw_max_sub = getattr(args, "max_sub_scan", 5)
    if profile == "bugbounty" and raw_max_sub == 5:
        raw_max_sub = 15
    raw_max_pages = getattr(args, "max_pages", 30)
    if profile == "bugbounty" and raw_max_pages == 30:
        raw_max_pages = 60

    workspace = normalize_workspace(getattr(args, "workspace", DEFAULT_WORKSPACE))
    scope_src = getattr(args, "scope_file", None)
    scope_policy = load_scope_file(scope_src) if scope_src else ScopePolicy()
    org_name = str(getattr(args, "org_name", "") or "").strip()
    report_title = str(getattr(args, "report_title", "") or "").strip()
    merged_excludes = list(getattr(args, "exclude", []) or [])
    for pe in scope_policy.path_excludes():
        if pe not in merged_excludes:
            merged_excludes.append(pe)

    ctx = ScanContext(
        domain=domain,
        url=url,
        reporter=Reporter(
            target=domain,
            ignore_rules=ignore_rules,
            triage_map=triage_map,
            profile=profile,
            workspace=workspace,
            org_name=org_name,
            report_title=report_title,
        ),
        proxy=args.proxy,
        wordlist=args.wordlist,
        wordlist_profile=getattr(args, "wordlist_profile", None),
        default_headers=cli_headers,
        threads=args.threads,
        timeout=args.timeout,
        delay=args.delay,
        output_dir=args.output,
        report_format=args.format,
        exclude=merged_excludes,
        scope_policy=scope_policy,
        enable_blind=not getattr(args, "no_blind", False),
        max_sub_scan=raw_max_sub,
        max_pages=raw_max_pages,
        max_scripts=getattr(args, "max_scripts", 40),
        profile=profile,
        workspace=workspace,
        org_name=org_name,
        report_title=report_title,
        templates_dir=getattr(args, "templates_dir", None),
        template_packs=resolve_template_packs(_split_csv(getattr(args, "template_pack", None))),
        template_tags=_split_csv(getattr(args, "tags", None)),
        template_severities=_split_csv(getattr(args, "severity", None)),
        http2=bool(getattr(args, "http2", False)),
        async_http=bool(getattr(args, "async_http", False)),
        profile_scan=bool(getattr(args, "profile_scan", False)),
        enable_spa=bool(getattr(args, "spa", False)),
        auth_profile=auth_prof,
        secondary_auth_profile=sec_prof,
        authz_write_probes=bool(getattr(args, "authz_write_probes", False)),
        oast_client=oast_client,
        plugins_dir=getattr(args, "plugins_dir", None),
    )
    _load_imported_inputs(ctx, args)
    return ctx


def _effective_transport(ctx: ScanContext, mod_id: str) -> str:
    if ctx.http2 and not ctx.async_http:
        return "httpx-h2"
    if ctx.async_http and not ctx.proxy and not ctx.http2 and mod_id in ("1", "4", "5", "7", "subscan"):
        return "async-h1"
    return "stdlib-h1"


def execute_module(mod_id: str, ctx: ScanContext, show_header: bool = True):
    """Execute a single module by ID (1-12) and feed correlated results into ScanContext."""
    check_cancelled(ctx.cancel_event)
    mod_label = MODULE_LABELS.get(str(mod_id), f"Module {mod_id}")
    transport = _effective_transport(ctx, str(mod_id))

    with ctx.profiler.measure(str(mod_id), mod_label, telemetry=ctx.telemetry, transport=transport):
        _execute_module_body(mod_id, ctx, show_header=show_header)

    ctx.reporter.set_telemetry(ctx.telemetry.snapshot())
    ctx.reporter.set_profile(ctx.profiler.summary())


def _execute_module_body(mod_id: str, ctx: ScanContext, show_header: bool = True):
    if mod_id == "1":
        if show_header:
            print_header("MODUL 1: SUBDOMAIN ENUMERATION")
        res = run_subdomain_scanner(
            ctx.domain, threads=ctx.threads, proxy=ctx.proxy, cancel_event=ctx.cancel_event
        )
        ctx.reporter.add_result("Subdomain Enumeration", res)
        existing = set(ctx.discovered_subdomains)
        for h in res.get("active_hosts", []):
            if ctx.host_in_scope(h) and h not in existing:
                ctx.discovered_subdomains.append(h)
                existing.add(h)
        if res.get("historical_urls"):
            seen_h = set(ctx.historical_urls)
            for hu in res["historical_urls"]:
                if ctx.in_scope(hu) and hu not in seen_h:
                    seen_h.add(hu)
                    ctx.historical_urls.append(hu)
        if ctx.discovered_subdomains:
            probe_res = probe_live_web_hosts(
                ctx.discovered_subdomains,
                threads=ctx.threads,
                timeout=ctx.timeout,
                proxy=ctx.proxy,
                cancel_event=ctx.cancel_event,
                use_async=ctx.async_http,
                telemetry=ctx.telemetry,
                delay=ctx.delay,
                default_headers=ctx.default_headers,
            )
            ctx.live_web_services = probe_res.get("live_services", [])
            ctx.reporter.add_result("Live Web Prober", probe_res)

    elif mod_id == "2":
        if show_header:
            print_header("MODUL 2: PORT & SERVICE SCANNER")
        res = run_port_scanner(
            ctx.domain, threads=ctx.threads, timeout=min(ctx.timeout, 3.0), cancel_event=ctx.cancel_event
        )
        ctx.reporter.add_result("Port Scanner", res)

    elif mod_id == "3":
        if show_header:
            print_header("MODUL 3: SECURITY HEADERS & TECH STACK")
        with ctx.build_session(follow_redirects=True) as sess:
            res = analyze_headers_and_tech(ctx.url, session=sess, timeout=ctx.timeout)
        if "detected_technologies" in res:
            ctx.detected_tech = res["detected_technologies"]
        if "detected_packages" in res:
            ctx.detected_packages.update(res["detected_packages"])
        if "banner_versions" in res:
            ctx.banner_versions.update(res["banner_versions"])
        ctx.reporter.add_result("Security Headers & Tech", res)

    elif mod_id == "4":
        if show_header:
            print_header("MODUL 4: WEB SPIDER, CRAWLER & API/GRAPHQL DISCOVERY")
        with ctx.build_session(follow_redirects=True) as sess:
            c_res = run_web_crawler(
                ctx.url,
                max_pages=ctx.max_pages,
                max_scripts=ctx.max_scripts,
                session=sess,
                timeout=ctx.timeout,
                exclude=ctx.exclude or None,
                threads=ctx.threads,
                cancel_event=ctx.cancel_event,
                use_async=ctx.async_http,
            )
            api_res = run_api_discovery(
                ctx.url,
                candidate_urls=c_res.get("endpoints", []),
                session=sess,
                timeout=ctx.timeout,
                cancel_event=ctx.cancel_event,
                use_async=ctx.async_http,
            )
        seen_p = set(ctx.discovered_params)
        for p in c_res.get("parameters", []):
            if p not in seen_p:
                seen_p.add(p)
                ctx.discovered_params.append(p)
        seen_ep = set(ctx.discovered_endpoints)
        for e in c_res.get("parameterized_endpoints", []):
            if ctx.in_scope(e) and e not in seen_ep:
                seen_ep.add(e)
                ctx.discovered_endpoints.append(e)
        ctx.discovered_forms = [f for f in c_res.get("forms", []) if ctx.in_scope(f.get("action", ""))]
        for h in c_res.get("discovered_hosts", []):
            if h and h not in ctx.discovered_subdomains:
                ctx.discovered_subdomains.append(h)
        if c_res.get("detected_packages"):
            ctx.detected_packages.update(c_res["detected_packages"])
        if api_res.get("api_vectors"):
            ctx.api_vectors = [v for v in api_res["api_vectors"] if ctx.in_scope(v.get("url", ""))]
        if api_res.get("endpoints"):
            ctx.api_endpoints = [
                e for e in api_res["endpoints"]
                if len(str(e).split(" ", 1)) < 2 or ctx.in_scope(str(e).split(" ", 1)[1])
            ]
        if api_res.get("resource_templates"):
            ctx.api_resource_templates = [
                t for t in api_res["resource_templates"] if ctx.in_scope(t.get("sample_url", ""))
            ]
        if api_res.get("write_operations"):
            ctx.api_write_ops = [
                op for op in api_res["write_operations"] if ctx.in_scope(op.get("url", ""))
            ]
        ctx.reporter.add_result("Web Crawler", c_res)
        if api_res.get("specs_found") or api_res.get("graphql_endpoints"):
            ctx.reporter.add_result("API Security Audit", api_res)

        if ctx.enable_spa:
            spa_res = run_spa_crawler(
                ctx.url,
                headers=ctx.default_headers,
                proxy=ctx.proxy,
                exclude=ctx.exclude or None,
                timeout=max(ctx.timeout, 12.0),
            )
            if spa_res.get("api_vectors"):
                ctx.api_vectors.extend(v for v in spa_res["api_vectors"] if ctx.in_scope(v.get("url", "")))
            if spa_res.get("endpoints"):
                for ep in spa_res["endpoints"]:
                    if ctx.in_scope(ep) and ep not in ctx.discovered_endpoints:
                        ctx.discovered_endpoints.append(ep)
            ctx.reporter.add_result("SPA Crawler", spa_res)

    elif mod_id == "5":
        if show_header:
            print_header("MODUL 5: SENSITIVE FILES & DIRECTORY FUZZER")
        with ctx.build_session(follow_redirects=False) as sess:
            res = run_directory_fuzzer(
                ctx.url,
                custom_wordlist_path=ctx.wordlist,
                wordlist_profile=ctx.wordlist_profile,
                threads=ctx.threads,
                detected_tech=ctx.detected_tech,
                session=sess,
                timeout=ctx.timeout,
                cancel_event=ctx.cancel_event,
                use_async=ctx.async_http,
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
            print_header("MODUL 7: TEMPLATE VULNERABILITY AUDIT (ENGINE V4 JSON+YAML)")
        extra_dirs = [ctx.templates_dir] if ctx.templates_dir else None
        with ctx.build_session(follow_redirects=False) as sess:
            res = run_template_scanner(
                ctx.url,
                threads=ctx.threads,
                session=sess,
                timeout=ctx.timeout,
                extra_templates_dirs=extra_dirs,
                packs=ctx.template_packs or None,
                tags=ctx.template_tags or None,
                severities=ctx.template_severities or None,
                oast_client=ctx.oast_client,
                cancel_event=ctx.cancel_event,
                use_async=ctx.async_http,
            )
        ctx.reporter.add_result("Template Vulnerability Audit", res)

    elif mod_id == "8":
        if show_header:
            print_header("MODUL 8: THREAT INTELLIGENCE & CVE HUNTER")
        with ctx.build_session(follow_redirects=False) as sess:
            res = run_threat_intel_hunter(
                ctx.domain,
                detected_versions=ctx.detected_packages,
                banner_versions=ctx.banner_versions,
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
                api_vectors=ctx.api_vectors,
                session=sess,
                timeout=ctx.timeout,
                threads=ctx.threads,
                enable_blind=ctx.enable_blind,
                oast_client=ctx.oast_client,
                cancel_event=ctx.cancel_event,
            )
        ctx.reporter.add_result("DAST Injection Audit", res)

    elif mod_id == "10":
        if show_header:
            print_header("MODUL 10: TLS/SSL & CERTIFICATE SECURITY AUDIT")
        res = run_tls_audit(ctx.url, timeout=ctx.timeout)
        for san_sub in res.get("san_subdomains", []):
            if san_sub not in ctx.discovered_subdomains:
                ctx.discovered_subdomains.append(san_sub)
        ctx.reporter.add_result("TLS/SSL Audit", res)

    elif mod_id == "11":
        if show_header:
            print_header("MODUL 11: DNS & EMAIL SECURITY HYGIENE")
        with ctx.build_session(follow_redirects=False) as sess:
            res = run_dns_audit(
                ctx.domain,
                subdomains=ctx.discovered_subdomains,
                session=sess,
                timeout=ctx.timeout,
            )
        ctx.reporter.add_result("DNS & Email Security", res)

    elif mod_id == "12":
        if show_header:
            print_header("MODUL 12: AUTHENTICATION, JWT & ACCESS-CONTROL AUDIT")
        crawl_eps = (ctx.reporter.report_data.get("modules", {}).get("Web Crawler") or {}).get("endpoints") or []
        candidates = list(dict.fromkeys(list(crawl_eps) + list(ctx.discovered_endpoints)))
        with ctx.build_session(follow_redirects=False) as sess:
            res = run_auth_audit(
                ctx.url,
                primary_session=sess,
                secondary_profile=ctx.secondary_auth_profile or None,
                candidate_urls=candidates,
                observed_tokens=ctx.discovered_tokens,
                api_endpoints=ctx.api_endpoints,
                resource_templates=ctx.api_resource_templates,
                write_operations=ctx.api_write_ops,
                test_write_methods=ctx.authz_write_probes,
                proxy=ctx.proxy,
                timeout=ctx.timeout,
                cancel_event=ctx.cancel_event,
            )
        ctx.reporter.add_result("Authentication & Access Control", res)


def deep_scan_subdomains(ctx: ScanContext):
    """Run a bounded Template (+ optional Headers) audit against priority-ranked live subdomains."""
    limit = max(0, int(ctx.max_sub_scan or 0))
    if limit == 0 or not ctx.discovered_subdomains:
        return

    transport = _effective_transport(ctx, "subscan")
    with ctx.profiler.measure("subscan", "Subdomain Deep Scan", telemetry=ctx.telemetry, transport=transport):
        if not ctx.live_web_services:
            probe_res = probe_live_web_hosts(
                [h for h in ctx.discovered_subdomains if h and h != ctx.domain],
                threads=ctx.threads,
                timeout=ctx.timeout,
                proxy=ctx.proxy,
                cancel_event=ctx.cancel_event,
                use_async=ctx.async_http,
                telemetry=ctx.telemetry,
                delay=ctx.delay,
                default_headers=ctx.default_headers,
            )
            ctx.live_web_services = probe_res.get("live_services", [])
            if probe_res.get("live_services"):
                ctx.reporter.add_result("Live Web Prober", probe_res)

        prioritized_urls = [
            svc["url"] for svc in ctx.live_web_services
            if svc.get("host") and svc.get("host") != ctx.domain
        ]
        hosts = prioritized_urls if prioritized_urls else [
            h for h in ctx.discovered_subdomains if h and h != ctx.domain
        ]
        if not hosts:
            return
        hosts = hosts[:limit]
        mode_label = "Template" if ctx.profile == "bugbounty" else "Template + Headers"
        print_header(f"SUBDOMAIN DEEP SCAN ({len(hosts)} prioritized host, {mode_label})")

        all_findings = []
        scanned = []
        for host in hosts:
            if ctx.cancel_event is not None and ctx.cancel_event.is_set():
                break
            sub_url = normalize_url(host)
            host_label = urlparse(sub_url).netloc or host
            print_info(f"Scanning subdomain: {Colors.BOLD}{host_label}{Colors.RESET}")
            scanned.append(host_label)
            try:
                with ctx.build_session(follow_redirects=False) as sess:
                    tpl = run_template_scanner(
                        sub_url, threads=ctx.threads, session=sess, timeout=ctx.timeout,
                        packs=ctx.template_packs or None,
                        oast_client=ctx.oast_client, cancel_event=ctx.cancel_event,
                        use_async=ctx.async_http,
                    )
                for f in tpl.get("findings", []):
                    all_findings.append({**f, "host": host_label, "url": f.get("url", sub_url)})
            except ScanCancelled:
                break
            except Exception as e:
                print_warning(f"Template scan gagal untuk {host_label}: {e}")
            if ctx.profile == "bugbounty":
                continue
            try:
                with ctx.build_session(follow_redirects=True) as sess:
                    hdr = analyze_headers_and_tech(sub_url, session=sess, timeout=ctx.timeout)
                if hdr.get("missing_headers_count", 0) > 0:
                    missing = [k for k, v in hdr.get("headers_audit", {}).items() if v == "MISSING"]
                    all_findings.append({
                        "name": f"Missing {len(missing)} Security Headers", "severity": "LOW",
                        "category": "Security Headers", "host": host_label,
                        "url": hdr.get("final_url", sub_url), "description": ", ".join(missing),
                    })
            except ScanCancelled:
                break
            except Exception as e:
                print_warning(f"Header scan gagal untuk {host_label}: {e}")

        ctx.reporter.add_result("Subdomain Deep Scan", {
            "hosts_scanned": scanned,
            "total_hosts": len(scanned),
            "total_findings": len(all_findings),
            "findings": all_findings,
        })
    ctx.reporter.set_telemetry(ctx.telemetry.snapshot())
    ctx.reporter.set_profile(ctx.profiler.summary())
    print_success(f"Subdomain deep scan selesai: {len(all_findings)} temuan dari {len(scanned)} host.")


def export_reports(ctx: ScanContext) -> list:
    """Save configured report formats and return created file paths."""
    ctx.reporter.set_telemetry(ctx.telemetry.snapshot())
    ctx.reporter.set_profile(ctx.profiler.summary())
    fmt = (ctx.report_format or "all").lower()
    saved = []
    if fmt in ("all", "full", "md", "markdown"):
        saved.append(ctx.reporter.save_markdown(output_dir=ctx.output_dir))
    if fmt in ("all", "full", "json"):
        saved.append(ctx.reporter.save_json(output_dir=ctx.output_dir))
    if fmt in ("all", "full", "html"):
        saved.append(ctx.reporter.save_html(output_dir=ctx.output_dir))
    if fmt in ("all", "full", "sarif"):
        saved.append(ctx.reporter.save_sarif(output_dir=ctx.output_dir))
    if fmt in ("full", "junit", "xml"):
        saved.append(ctx.reporter.save_junit(output_dir=ctx.output_dir))
    if fmt in ("full", "csv"):
        saved.append(ctx.reporter.save_csv(output_dir=ctx.output_dir))
    return saved


def fail_on_triggered(ctx: ScanContext, fail_on: str) -> bool:
    if not fail_on or fail_on.lower() == "none":
        return False
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    threshold = rank.get(fail_on.lower(), 0)
    counts = ctx.reporter.summarize_severities()
    for sev, n in counts.items():
        if n > 0 and rank.get(sev.lower(), 9) <= threshold:
            return True
    return False


def _apply_config_profile(args):
    if not getattr(args, "config", None):
        return args
    profile = load_config_profile(args.config)
    defaults = {
        "target": None, "target_list": None, "modules": None, "wordlist": None, "wordlist_profile": None,
        "scope_file": None, "org_name": "", "report_title": "", "export_issues": None, "issues_min_severity": "high",
        "proxy": None, "cookie": None, "threads": DEFAULT_THREADS, "timeout": DEFAULT_TIMEOUT,
        "delay": DEFAULT_DELAY, "output": "reports", "format": "all", "fail_on": "none",
        "max_sub_scan": 5, "max_pages": 30, "max_scripts": 40, "profile": "appsec", "workspace": DEFAULT_WORKSPACE,
        "templates_dir": None, "tags": None, "severity": None,
        "ignore": None, "diff": None, "summary_md": None, "db": None, "auth_profile": None, "auth_profile_secondary": None,
        "plugins_dir": None, "import_subdomains": None, "import_urls": None,
        "oast_url": None, "oast_poll_url": None, "oast_listen": None, "oast_public_url": None,
    }
    for key, default_val in defaults.items():
        if key in profile and getattr(args, key, default_val) == default_val:
            setattr(args, key, profile[key])
    for flag in ("all", "no_blind", "http2", "async_http", "profile_scan", "spa", "bounty", "authz_write_probes", "fail_on_new", "github_summary", "issues_dry_run"):
        if profile.get(flag) and not getattr(args, flag, False):
            setattr(args, flag, True)
    if profile.get("headers"):
        args.header = list(profile["headers"]) + list(args.header or [])
    if profile.get("exclude"):
        args.exclude = list(profile["exclude"]) + list(args.exclude or [])
    if profile.get("template_pack"):
        tp = profile["template_pack"]
        tp_list = [tp] if isinstance(tp, str) else list(tp)
        args.template_pack = tp_list + list(getattr(args, "template_pack", []) or [])
    if profile.get("notify") and not args.notify:
        args.notify = list(profile["notify"])
    return args


def _validate_all_templates(extra_dir: str = None) -> int:
    templates = load_templates(extra_dirs=[extra_dir] if extra_dir else None)
    print_info(f"Validating {len(templates)} detection templates...")
    invalid = 0
    for tmpl in templates:
        ok, errs = validate_template(tmpl)
        if not ok:
            invalid += 1
            print_danger(f"Template '{tmpl.get('id', '?')}' invalid: {'; '.join(errs)}")
    if invalid:
        print_danger(f"{invalid}/{len(templates)} template gagal validasi.")
        return 1
    print_success(f"Semua {len(templates)} template valid!")
    return 0


def interactive_menu(args, ignore_rules=None, triage_map=None):
    banner()
    print_info(f"Capabilities: {format_capabilities_summary()}")
    target_raw = input(f"{Colors.BOLD}Masukkan Target Domain/URL (contoh: example.com): {Colors.RESET}").strip()
    if not target_raw:
        print_danger("Target tidak boleh kosong. Keluar.")
        sys.exit(1)

    ctx = build_context(target_raw, args, ignore_rules=ignore_rules, triage_map=triage_map)
    prepare_auth(ctx)

    while True:
        print(f"\n{Colors.CYAN}{'━' * 68}{Colors.RESET}")
        proxy_info = f" | Proxy: {Colors.YELLOW}{ctx.proxy}{Colors.RESET}" if ctx.proxy else ""
        wl_info = f" | Wordlist: {Colors.YELLOW}{ctx.wordlist}{Colors.RESET}" if ctx.wordlist else ""
        auth_info = f" | Auth: {Colors.GREEN}Set{Colors.RESET}" if ctx.default_headers else ""
        print(f"Target: {Colors.GREEN}{Colors.BOLD}{ctx.domain}{Colors.RESET} ({ctx.url}){proxy_info}{wl_info}{auth_info}")
        print(f"{Colors.CYAN}{'━' * 68}{Colors.RESET}")
        print(f" {Colors.BOLD}[1]{Colors.RESET} Subdomain Enumeration (Passive OSINT + Wildcard-Safe DNS)")
        print(f" {Colors.BOLD}[2]{Colors.RESET} Open Ports & Service Scanner (Banner-First Probe)")
        print(f" {Colors.BOLD}[3]{Colors.RESET} Security Headers (Quality), WAF, Cookies & Tech Versions")
        print(f" {Colors.BOLD}[4]{Colors.RESET} Web Spider, Secrets, CSRF, OpenAPI/GraphQL & Param Mining")
        print(f" {Colors.BOLD}[5]{Colors.RESET} Sensitive Files & Directory Fuzzer (Soft-404 Calibrated)")
        print(f" {Colors.BOLD}[6]{Colors.RESET} Web Misconfiguration Audit (CORS, Clickjacking, HTTP Methods)")
        print(f" {Colors.BOLD}[7]{Colors.RESET} {Colors.RED}{Colors.BOLD}Template Scanner v4 (63+ JSON/YAML · Payloads Matrix & DSL){Colors.RESET}")
        print(f" {Colors.BOLD}[8]{Colors.RESET} {Colors.MAGENTA}Threat Intelligence & CVE Hunter (Shodan + OSV.dev + Banners){Colors.RESET}")
        print(f" {Colors.BOLD}[9]{Colors.RESET} {Colors.RED}Active DAST Audit (GET/POST/JSON APIs, SQLi, XSS, LFI, SSTI){Colors.RESET}")
        print(f" {Colors.BOLD}[10]{Colors.RESET} {Colors.CYAN}TLS/SSL & Certificate Security Audit{Colors.RESET}")
        print(f" {Colors.BOLD}[11]{Colors.RESET} {Colors.CYAN}DNS & Email Security Hygiene (SPF, DMARC, CAA, Dangling CNAME){Colors.RESET}")
        print(f" {Colors.BOLD}[12]{Colors.RESET} {Colors.MAGENTA}Authentication, JWT Hygiene & Access-Control Differential Audit{Colors.RESET}")
        print(f" {Colors.BOLD}[13]{Colors.RESET} {Colors.YELLOW}Full Automated Pipeline (Jalankan Semua Modul 1-12 + Subdomain Scan){Colors.RESET}")
        print(f" {Colors.BOLD}[14]{Colors.RESET} Konfigurasi Upstream Proxy (Burp Suite / OWASP ZAP)")
        print(f" {Colors.BOLD}[15]{Colors.RESET} Simpan Laporan Hasil Scan (MD, JSON, HTML, SARIF, JUnit, CSV)")
        print(f" {Colors.BOLD}[16]{Colors.RESET} Konfigurasi Custom Headers / Session Cookie")
        print(f" {Colors.BOLD}[0]{Colors.RESET} Keluar")
        print(f"{Colors.CYAN}{'━' * 68}{Colors.RESET}")

        choice = input(f"{Colors.BOLD}Pilih opsi [0-16]: {Colors.RESET}").strip()

        if choice in ALL_MODULE_IDS:
            execute_module(choice, ctx, show_header=True)
        elif choice == "13":
            print_header("MENJALANKAN FULL AUTOMATED PIPELINE (1-12)")
            for mid in ALL_MODULE_IDS:
                execute_module(mid, ctx, show_header=True)
            if ctx.discovered_subdomains:
                deep_scan_subdomains(ctx)
            saved = export_reports(ctx)
            paths_str = "\n   - ".join(saved)
            print_success(f"Full automated pipeline selesai! Laporan tersimpan di:\n   - {paths_str}")
        elif choice == "14":
            p_in = input("Masukkan URL Proxy (contoh: http://127.0.0.1:8080, kosongkan untuk nonaktifkan): ").strip()
            ctx.proxy = p_in if p_in else None
            print_success(f"Proxy disetel ke: {ctx.proxy or 'Dinonaktifkan (Direct)'}")
        elif choice == "15":
            saved = export_reports(ctx)
            paths_str = "\n   - ".join(saved)
            print_success(f"Laporan berhasil diekspor ke:\n   - {paths_str}")
        elif choice == "16":
            hdr_in = input("Header kustom (contoh: Authorization: Bearer TOKEN, kosongkan skip): ").strip()
            ck_in = input("Session Cookie (contoh: PHPSESSID=xyz, kosongkan skip): ").strip()
            ctx.default_headers = parse_cli_headers([hdr_in] if hdr_in else [], ck_in or None)
            print_success(f"Auth headers aktif: {len(ctx.default_headers)} header.")
        elif choice == "0":
            print_info("Terima kasih telah menggunakan Web-Sentinel. Happy Hacking!")
            break
        else:
            print_warning("Pilihan tidak valid, silakan masukkan angka 0-16.")


def _build_oast_client(args):
    oast_url = getattr(args, "oast_url", None)
    oast_listen = getattr(args, "oast_listen", None)
    if not oast_url and not oast_listen:
        return None
    client = OastClient(
        oast_url=oast_url,
        poll_url=getattr(args, "oast_poll_url", None),
        listen_addr=oast_listen,
        public_url=getattr(args, "oast_public_url", None),
        proxy_url=getattr(args, "proxy", None),
        timeout=getattr(args, "timeout", DEFAULT_TIMEOUT),
    )
    if client.listen_url:
        print_info(f"OAST callback listener active at {client.listen_url}")
    elif client.oast_url:
        print_info(f"OAST external callback configured: {client.oast_url}")
    return client


def _run_batch(targets, selected, args, ignore_rules, store, watch_mode: bool = False, resume_ckpt: dict = None) -> bool:
    notifier = Notifier(channels=args.notify, proxy=args.proxy)
    triage_map = store.get_triage_map() if store else {}
    plugins = discover_plugins(getattr(args, "plugins_dir", None))
    worst_fail = False
    oast_client = _build_oast_client(args)

    try:
        for idx, target_raw in enumerate(targets, 1):
            if len(targets) > 1:
                print_header(f"TARGET {idx}/{len(targets)}: {target_raw}")
            ctx = build_context(
                target_raw, args, ignore_rules=ignore_rules, triage_map=triage_map, oast_client=oast_client
            )
            started = time.time()

            if resume_ckpt and idx == 1:
                scan_id = resume_ckpt["scan_id"]
                planned_mods = list(resume_ckpt["planned_modules"])
                ran_mods = list(resume_ckpt["completed_modules"])
                restore_context_state(ctx, resume_ckpt.get("state") or {})
                print_info(f"Resuming scan '{scan_id}' — sudah selesai: {', '.join(ran_mods) or 'none'}")
            else:
                scan_id = uuid.uuid4().hex[:12]
                planned_mods = [mid for mid in ALL_MODULE_IDS if args.all or mid in selected]
                ran_mods = []

            prepare_auth(ctx)

            for mid in planned_mods:
                if mid in ran_mods:
                    continue
                execute_module(mid, ctx, show_header=True)
                ran_mods.append(mid)
                save_scan_checkpoint(store, scan_id, target_raw, ctx, planned_mods, ran_mods)

            for plugin in plugins:
                execute_plugin(plugin, ctx)

            if (args.all or "1" in planned_mods or getattr(args, "import_subdomains", None)) and ctx.discovered_subdomains:
                deep_scan_subdomains(ctx)

            clear_scan_checkpoint(store, scan_id)

            saved = export_reports(ctx)
            findings = ctx.reporter.extract_security_findings()
            counts = ctx.reporter.summarize_severities(findings)
            tel = ctx.telemetry.snapshot()
            tel["profiling"] = ctx.profiler.summary()
            if ctx.profile_scan:
                ctx.profiler.print_summary()
            print_success(
                f"Audit selesai untuk {ctx.domain} "
                f"({tel['requests']} req, avg {tel['avg_latency_ms']}ms). Laporan: {', '.join(saved)}"
            )

            if store is not None:
                store.save_scan(
                    scan_id=scan_id,
                    target=target_raw,
                    domain=ctx.domain,
                    url=ctx.url,
                    status="done",
                    modules=ran_mods,
                    options={"threads": ctx.threads, "timeout": ctx.timeout, "delay": ctx.delay, "format": ctx.report_format, "workspace": ctx.workspace},
                    counts=counts,
                    findings=findings,
                    telemetry=tel,
                    saved_files=[os.path.basename(p) for p in saved],
                    started_at=started,
                    finished_at=time.time(),
                    workspace=ctx.workspace,
                )

            links = [os.path.abspath(p) for p in saved]
            if watch_mode and store is not None:
                evaluate_and_alert_diff(
                    store, ctx.domain, scan_id, findings,
                    notify_channels=args.notify, report_links=links, proxy=ctx.proxy,
                )
            elif notifier.enabled():
                notifier.send_scan_summary(ctx.domain, counts, findings, report_links=links)

            issue_provider = getattr(args, "export_issues", None)
            if issue_provider:
                try:
                    exporter = IssueExporter(provider=issue_provider, proxy=ctx.proxy, timeout=max(ctx.timeout, 12.0))
                    exp_res = exporter.export(
                        ctx.domain,
                        findings,
                        min_severity=getattr(args, "issues_min_severity", "high"),
                        dry_run=bool(getattr(args, "issues_dry_run", False)),
                        org_name=ctx.org_name,
                    )
                    mode_tag = "dry-run" if exp_res["dry_run"] else "live"
                    print_info(
                        f"Issue Tracker ({issue_provider}, {mode_tag}): eligible={exp_res['eligible']}, "
                        f"created={exp_res['created_count']}, skipped_dup={exp_res['skipped_duplicates']}"
                    )
                except Exception as exc:
                    print_warning(f"Issue tracker export gagal ({issue_provider}): {exc}")

            diff_delta = None
            diff_risk = None
            diff_baseline_name = None
            baseline_path = getattr(args, "diff", None)
            if baseline_path:
                prev_meta, prev_findings = load_report_findings(baseline_path)
                diff_baseline_name = prev_meta["name"]
                curr_meta = {
                    "name": os.path.basename(next((p for p in saved if p.endswith(".json")), ctx.domain)),
                    "target": ctx.domain,
                    "scan_time": ctx.reporter.timestamp,
                }
                diff_delta = diff_findings(prev_findings, findings)
                diff_risk = summarize_diff_risk(prev_findings, findings)
                diff_saved = save_diff_reports(
                    diff_delta,
                    curr_meta,
                    prev_meta,
                    output_dir=ctx.output_dir,
                    formats=("html", "md", "sarif"),
                    risk=diff_risk,
                    org_name=ctx.org_name,
                    report_title=ctx.report_title,
                )
                ds = diff_delta["summary"]
                sign = "+" if diff_risk["risk_delta"] > 0 else ""
                print_info(
                    f"Diff vs {prev_meta['name']}: +{ds['new']} new, {ds['regressed']} regressed, "
                    f"-{ds['fixed']} fixed, {ds['unchanged']} unchanged "
                    f"(Risk {diff_risk['previous_risk_score']} -> {diff_risk['current_risk_score']}, {sign}{diff_risk['risk_delta']}). "
                    f"Output: {', '.join(diff_saved)}"
                )

            summary_path = getattr(args, "summary_md", None)
            if not summary_path and getattr(args, "github_summary", False):
                summary_path = os.environ.get("GITHUB_STEP_SUMMARY") or None
            if summary_path:
                ctx.reporter.save_ci_summary(
                    summary_path,
                    delta=diff_delta,
                    risk=diff_risk,
                    baseline_name=diff_baseline_name,
                    append=(idx > 1 or bool(getattr(args, "github_summary", False))),
                )
                print_info(f"CI Markdown summary ditulis ke: {summary_path}")

            if getattr(args, "fail_on_new", False) and diff_delta is not None:
                if diff_fail_on_triggered(diff_delta, args.fail_on):
                    worst_fail = True
            elif fail_on_triggered(ctx, args.fail_on):
                worst_fail = True
    finally:
        if oast_client is not None:
            oast_client.close()

    return worst_fail


def main():
    parser = argparse.ArgumentParser(
        description="Web-Sentinel v5.0: Industry-Grade Web/API Security Audit & Recon Platform"
    )
    parser.add_argument("-V", "--version", action="store_true", help="Tampilkan versi dan kapabilitas aktif lalu keluar")
    parser.add_argument("-t", "--target", help="Target domain atau URL (contoh: example.com)")
    parser.add_argument("-l", "--list", dest="target_list", help="File berisi daftar target (satu per baris) untuk scan massal")
    parser.add_argument("--config", help="File JSON profil konfigurasi scan")
    parser.add_argument("--ignore", help="File JSON baseline suppression (.websentinel-ignore.json)")
    parser.add_argument("--export-ignore", metavar="FILE", help="Ekspor .websentinel-ignore.json dari SQLite triage (atau --from-report) lalu keluar")
    parser.add_argument("--from-report", metavar="REPORT_JSON", help="File report JSON Web-Sentinel sebagai sumber baseline untuk --export-ignore")
    parser.add_argument("--ignore-add", action="append", default=[], metavar="FINGERPRINT", help="Tambahkan fingerprint finding ke file --ignore (default: .websentinel-ignore.json) lalu keluar")
    parser.add_argument("--ignore-reason", default="", help="Alasan suppression untuk --ignore-add atau --export-ignore")
    parser.add_argument("--profile", choices=["appsec", "bugbounty"], default="appsec", help="Profil pelaporan: appsec (kepatuhan lengkap) atau bugbounty (high-signal, bebas noise N/A)")
    parser.add_argument("--bounty", action="store_true", help="Shorthand untuk --profile bugbounty")
    parser.add_argument("--import-subdomains", help="Impor daftar subdomain eksternal (output subfinder/amass) satu per baris")
    parser.add_argument("--import-urls", help="Impor daftar URL eksternal (output katana/gau/waymore) untuk DAST & AuthZ")
    parser.add_argument("--resume", metavar="SCAN_ID", help="Lanjutkan scan yang terhenti dari checkpoint SQLite")
    parser.add_argument("--all", action="store_true", help="Jalankan seluruh modul 1-12 secara otomatis")
    parser.add_argument("-m", "--modules", help="Pilih modul spesifik (contoh: 1,3,4,7,10,11,12)")
    parser.add_argument("-w", "--wordlist", help="Path ke custom wordlist untuk directory fuzzing")
    parser.add_argument("--wordlist-profile", choices=sorted(WORDLIST_PROFILES.keys()), help="Profil wordlist bawaan kurasi untuk Modul 5 (quick/api/cloud/backup/full)")
    parser.add_argument("--list-wordlists", action="store_true", help="Tampilkan daftar profil wordlist bawaan beserta jumlah path lalu keluar")
    parser.add_argument("--scope-file", help="File kebijakan scope terstruktur JSON atau HackerOne-style (in_scope / !out_of_scope)")
    parser.add_argument("--org-name", default="", help="Nama organisasi/klien untuk branding Executive HTML/MD/Diff/Workspace reports")
    parser.add_argument("--report-title", default="", help="Judul kustom untuk deliverable Executive HTML/MD/Diff/Workspace reports")
    parser.add_argument("--export-issues", choices=list(ISSUE_PROVIDERS), help="Ekspor temuan ke issue tracker (github/gitlab/jira) ter-deduplikasi via fingerprint")
    parser.add_argument("--issues-min-severity", choices=["critical", "high", "medium", "low"], default="high", help="Ambang minimum severity untuk --export-issues (default: high)")
    parser.add_argument("--issues-dry-run", action="store_true", help="Pratinjau tiket --export-issues tanpa membuat issue di tracker")
    parser.add_argument("--issues-from-report", metavar="REPORT_JSON", help="Ekspor tiket dari file report JSON Web-Sentinel secara offline lalu keluar")
    parser.add_argument("--templates-dir", help="Direktori tambahan berisi template JSON/YAML kustom")
    parser.add_argument("--update-templates", metavar="URL", help="Unduh & validasi paket template JSON/YAML dari URL ke ~/.websentinel/templates")
    parser.add_argument("--plugins-dir", help="Direktori berisi plugin AuditPlugin (.py) kustom")
    parser.add_argument("--tags", help="Filter template berdasarkan tag (pisahkan koma, mis. api,cloud)")
    parser.add_argument("--template-pack", action="append", default=[], help="Gunakan paket template kurasi (mis. quick-wins,cloud-devops,api-graphql,v4-dsl)")
    parser.add_argument("--list-packs", action="store_true", help="Tampilkan daftar template pack kurasi beserta jumlah rule lalu keluar")
    parser.add_argument("--severity", help="Filter template berdasarkan severity (mis. critical,high)")
    parser.add_argument("--validate-templates", action="store_true", help="Validasi seluruh file template JSON/YAML lalu keluar")
    parser.add_argument("--diff", metavar="BASELINE_JSON", help="Bandingkan hasil scan dengan report JSON baseline & ekspor Executive HTML/MD/Delta SARIF diff")
    parser.add_argument("--diff-reports", nargs=2, metavar=("OLD_JSON", "NEW_JSON"), help="Bandingkan dua report JSON tersimpan secara offline (HTML/MD/Delta SARIF) lalu keluar")
    parser.add_argument("--fail-on-new", action="store_true", help="Saat memakai --diff / --diff-reports, gagal (exit 2) HANYA jika temuan baru/regresi memenuhi --fail-on")
    parser.add_argument("--summary-md", metavar="FILE", help="Tulis ringkasan Markdown ringkas untuk CI/PR (atau file step summary)")
    parser.add_argument("--github-summary", action="store_true", help="Tulis ringkasan Markdown ke $GITHUB_STEP_SUMMARY secara otomatis di GitHub Actions")
    parser.add_argument("--http2", action="store_true", help="Aktifkan HTTP/2 multiplexing (memerlukan extra web-sentinel[http2])")
    parser.add_argument("--async-http", action="store_true", help="Aktifkan worker async HTTP stdlib (asyncio) untuk probing & template batch berskala besar")
    parser.add_argument("--profile-scan", action="store_true", help="Tampilkan ringkasan performa & bottleneck per-modul setelah scan selesai")
    parser.add_argument("--spa", action="store_true", help="Aktifkan headless SPA crawler (memerlukan extra web-sentinel[browser])")
    parser.add_argument("--auth-profile", help="File JSON profil autentikasi utama (form_login/json_login/bearer/basic)")
    parser.add_argument("--auth-profile-secondary", help="File JSON profil autentikasi sekunder untuk differential access-control & BOLA (Modul 12)")
    parser.add_argument("--authz-write-probes", action="store_true", help="Uji otorisasi endpoint tulis OpenAPI (POST/PUT/PATCH/DELETE) dengan body kosong {} di Modul 12")
    parser.add_argument("--oast-url", help="URL server OAST eksternal untuk deteksi Blind SSRF/XXE/Template (mendukung {{token}})")
    parser.add_argument("--oast-poll-url", help="URL polling opsional untuk mengambil callback OAST eksternal")
    parser.add_argument("--oast-listen", help="Jalankan HTTP OAST callback listener bawaan (contoh: 127.0.0.1:8899)")
    parser.add_argument("--oast-public-url", help="URL publik iklan untuk listener OAST lokal di balik NAT/tunnel")
    parser.add_argument("-p", "--proxy", help="Upstream HTTP Proxy URL (contoh: http://127.0.0.1:8080)")
    parser.add_argument("-H", "--header", action="append", default=[], help="Custom HTTP header (bisa berulang)")
    parser.add_argument("--cookie", help="Session cookie string untuk authenticated audit")
    parser.add_argument("--exclude", action="append", default=[], help="Glob/prefix path yang tidak boleh disentuh crawler & DAST")
    parser.add_argument("--no-blind", action="store_true", help="Matikan uji blind time-based di DAST agar lebih cepat")
    parser.add_argument("--max-sub-scan", type=int, default=5, help="Maksimum subdomain hidup yang di-deep-scan (0 = matikan, default: 5 / 15 di bugbounty)")
    parser.add_argument("--max-pages", type=int, default=30, help="Batas maksimum halaman crawler (default: 30 / 60 di bugbounty)")
    parser.add_argument("--max-scripts", type=int, default=40, help="Batas maksimum JS bundle yang diinspeksi crawler (default: 40)")
    parser.add_argument("--threads", type=int, default=DEFAULT_THREADS, help=f"Jumlah worker threads (default: {DEFAULT_THREADS})")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"HTTP timeout dalam detik (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY, help="Jeda antar request HTTP dalam detik")
    parser.add_argument("-o", "--output", default="reports", help="Direktori output laporan (default: reports)")
    parser.add_argument("--db", help="Path database SQLite riwayat, triage & checkpoint (default: <output>/websentinel.db)")
    parser.add_argument("--workspace", default=DEFAULT_WORKSPACE, help="Nama workspace / project multi-target di SQLite (default: default)")
    parser.add_argument("--list-workspaces", action="store_true", help="Tampilkan daftar workspace multi-target beserta ringkasan risiko lalu keluar")
    parser.add_argument("--workspace-report", metavar="WORKSPACE", help="Ekspor laporan eksekutif konsolidasi (HTML/MD/JSON) untuk satu workspace lalu keluar")
    parser.add_argument("--format", choices=["all", "full", "md", "json", "html", "sarif", "junit", "csv"], default="all", help="Format export laporan")
    parser.add_argument("--fail-on", choices=["none", "critical", "high", "medium", "low"], default="none", help="Exit code != 0 bila ada temuan >= severity ini")
    parser.add_argument("--notify", action="append", default=[], choices=["telegram", "discord", "slack", "webhook", "all"], help="Kirim notifikasi hasil/diff ke channel")
    parser.add_argument("--watch", type=int, default=0, help="Mode monitoring berkelanjutan: ulangi scan tiap N menit dan alert bila ada temuan baru/regresi")
    parser.add_argument("--web", action="store_true", help="Jalankan Web Dashboard interaktif di browser")
    parser.add_argument("--host", default="127.0.0.1", help="Alamat bind Web Dashboard (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Port Web Dashboard (default: 8765)")
    parser.add_argument("--auth-token", default=None, help="Token autentikasi opsional untuk Web Dashboard (atau env WEBSENTINEL_UI_TOKEN)")
    parser.add_argument("--no-browser", action="store_true", help="Jangan buka browser otomatis saat --web")
    args = parser.parse_args()

    enable_unicode_output()

    if args.version:
        print(f"Web-Sentinel v{VERSION} ({format_capabilities_summary(detect_capabilities())})")
        return

    try:
        args = _apply_config_profile(args)
    except Exception as exc:
        print_danger(f"Gagal memuat konfigurasi: {exc}")
        sys.exit(1)

    if args.ignore_add:
        try:
            fps = _split_csv(args.ignore_add)
            reason = (args.ignore_reason or "").strip() or "accepted-risk"
            entries = [build_ignore_entry(fp, reason=reason) for fp in fps]
            out_path = args.ignore or ".websentinel-ignore.json"
            res = save_ignore_rules(out_path, entries)
            print_success(
                f"Suppression baseline diperbarui: +{res['added']} aturan (total {res['total']}) -> {res['path']}"
            )
            return
        except Exception as exc:
            print_danger(f"Gagal menambahkan suppression rule: {exc}")
            sys.exit(1)

    if args.export_ignore:
        try:
            if args.from_report:
                sevs = _split_csv(args.severity)
                reason = (args.ignore_reason or "").strip() or "baseline"
                rules = export_ignore_from_report(args.from_report, severities=sevs, reason=reason)
                source_label = args.from_report
            else:
                db_path_exp = args.db or os.path.join(args.output, "websentinel.db")
                exp_store = SentinelStore(db_path_exp)
                rules = export_ignore_from_triage(exp_store.get_triage_map())
                source_label = f"triage DB ({db_path_exp})"
            res = save_ignore_rules(args.export_ignore, rules)
            print_success(
                f"Ekspor baseline selesai dari {source_label}: +{res['added']} aturan (total {res['total']}) -> {res['path']}"
            )
            return
        except Exception as exc:
            print_danger(f"Gagal mengekspor suppression baseline: {exc}")
            sys.exit(1)

    try:
        ignore_rules = load_ignore_rules(args.ignore) if args.ignore else []
    except Exception as exc:
        print_danger(f"Gagal memuat konfigurasi: {exc}")
        sys.exit(1)

    if args.update_templates:
        try:
            res = update_templates_from_source(args.update_templates, dest_dir=args.templates_dir, proxy=args.proxy)
            print_success(
                f"Template update selesai: {res['installed']} terpasang, {res['rejected']} ditolak -> {res['dest_dir']}"
            )
            return
        except Exception as exc:
            print_danger(f"Update template gagal: {exc}")
            sys.exit(1)

    if args.list_wordlists:
        wprofs = list_wordlist_profiles()
        print_info(f"Curated Wordlist Profiles ({len(wprofs)} profiles):")
        print_table(
            ["Profile", "Paths", "Name", "Description"],
            [[w["id"], str(w["count"]), w["name"], w["description"]] for w in wprofs],
        )
        return

    if args.issues_from_report:
        if not args.export_issues:
            print_danger("--issues-from-report memerlukan --export-issues {github,gitlab,jira}.")
            sys.exit(1)
        try:
            meta, r_findings = load_report_findings(args.issues_from_report)
            exporter = IssueExporter(provider=args.export_issues, proxy=args.proxy, timeout=max(args.timeout, 12.0))
            exp_res = exporter.export(
                meta["target"],
                r_findings,
                min_severity=args.issues_min_severity,
                dry_run=bool(args.issues_dry_run),
                org_name=args.org_name,
            )
            mode_tag = "dry-run" if exp_res["dry_run"] else "live"
            print_success(
                f"Issue export ({args.export_issues}, {mode_tag}) selesai untuk {meta['target']}: "
                f"eligible={exp_res['eligible']}, created={exp_res['created_count']}, "
                f"skipped_dup={exp_res['skipped_duplicates']}, preview={len(exp_res['preview'])}"
            )
            return
        except Exception as exc:
            print_danger(f"Gagal mengekspor issues dari report: {exc}")
            sys.exit(1)

    if args.list_workspaces:
        db_path_ws = args.db or os.path.join(args.output, "websentinel.db")
        ws_store = SentinelStore(db_path_ws)
        ws_list = ws_store.list_workspaces()
        print_info(f"Workspaces ({len(ws_list)}) in {db_path_ws}:")
        rows = [
            [
                w["name"],
                str(w["target_count"]),
                str(w["scan_count"]),
                str(w["risk_score"]),
                str(w["total_findings"]),
                w.get("description") or "-",
            ]
            for w in ws_list
        ]
        print_table(["Workspace", "Targets", "Scans", "Risk", "Findings", "Description"], rows)
        return

    if args.workspace_report:
        try:
            db_path_ws = args.db or os.path.join(args.output, "websentinel.db")
            ws_store = SentinelStore(db_path_ws)
            ws_summary = ws_store.get_workspace_summary(args.workspace_report)
            if not ws_summary:
                print_danger(f"Workspace '{args.workspace_report}' tidak ditemukan di {db_path_ws}.")
                sys.exit(1)
            saved = save_workspace_reports(
                ws_summary,
                output_dir=args.output,
                org_name=args.org_name,
                report_title=args.report_title,
            )
            print_success(
                f"Laporan workspace '{ws_summary['name']}' selesai "
                f"({ws_summary['target_count']} target, Risk {ws_summary['risk_score']}/100, {ws_summary['total_findings']} temuan). "
                f"Output: {', '.join(saved)}"
            )
            return
        except Exception as exc:
            print_danger(f"Gagal mengekspor laporan workspace: {exc}")
            sys.exit(1)

    if args.list_packs:
        packs = list_template_packs(extra_dirs=[args.templates_dir] if args.templates_dir else None)
        print_info(f"Curated Template Packs ({len(packs)} packs):")
        rows = [[p["id"], str(p["count"]), p["name"], p["description"]] for p in packs]
        print_table(["Pack ID", "Rules", "Name", "Description"], rows)
        return

    if args.diff_reports:
        try:
            old_path, new_path = args.diff_reports
            prev_meta, prev_findings = load_report_findings(old_path)
            curr_meta, curr_findings = load_report_findings(new_path)
            delta = diff_findings(prev_findings, curr_findings)
            risk = summarize_diff_risk(prev_findings, curr_findings)
            saved = save_diff_reports(
                delta,
                curr_meta,
                prev_meta,
                output_dir=args.output,
                formats=("html", "md", "sarif", "json"),
                risk=risk,
                org_name=args.org_name,
                report_title=args.report_title,
            )
            ds = delta["summary"]
            sign = "+" if risk["risk_delta"] > 0 else ""
            print_success(
                f"Diff selesai ({prev_meta['name']} -> {curr_meta['name']}): "
                f"+{ds['new']} new, {ds['regressed']} regressed, -{ds['fixed']} fixed, {ds['unchanged']} unchanged "
                f"(Risk {risk['previous_risk_score']} -> {risk['current_risk_score']}, {sign}{risk['risk_delta']})"
            )
            print_info(f"Laporan diff tersimpan: {', '.join(saved)}")
            if args.fail_on and args.fail_on.lower() != "none" and diff_fail_on_triggered(delta, args.fail_on):
                print_danger(f"Ambang diff --fail-on '{args.fail_on}' terpenuhi. Keluar dengan kode 2.")
                sys.exit(2)
            return
        except Exception as exc:
            print_danger(f"Gagal membandingkan laporan: {exc}")
            sys.exit(1)

    if args.validate_templates:
        sys.exit(_validate_all_templates(args.templates_dir))

    if args.web:
        from webui.server import serve

        banner()
        serve(
            host=args.host,
            port=args.port,
            output_dir=args.output,
            open_browser=not args.no_browser,
            auth_token=args.auth_token,
            db_path=args.db,
            plugins_dir=args.plugins_dir,
        )
        return

    db_path = args.db or os.path.join(args.output, "websentinel.db")
    store = SentinelStore(db_path)

    if args.resume:
        ckpt = store.load_checkpoint(args.resume)
        if not ckpt:
            print_danger(f"Checkpoint '{args.resume}' tidak ditemukan di {db_path}.")
            sys.exit(1)
        banner()
        worst_fail = _run_batch(
            [ckpt["target"]], ckpt["planned_modules"], args, ignore_rules, store, resume_ckpt=ckpt
        )
        if worst_fail:
            sys.exit(2)
        return

    targets = load_targets(args)
    if not targets:
        interactive_menu(args, ignore_rules=ignore_rules, triage_map=store.get_triage_map())
        return

    banner()
    selected = _split_csv(args.modules)

    if args.watch and args.watch > 0:
        watch_loop(
            args.watch,
            lambda _iter: _run_batch(targets, selected, args, ignore_rules, store, watch_mode=True),
        )
        return

    worst_fail = _run_batch(targets, selected, args, ignore_rules, store, watch_mode=False)
    if worst_fail:
        print_danger(f"Ambang --fail-on '{args.fail_on}' terpenuhi. Keluar dengan kode 2.")
        sys.exit(2)


def load_targets(args) -> list:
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
    seen = set()
    return [t for t in targets if not (t in seen or seen.add(t))]


if __name__ == "__main__":
    main()
