#!/usr/bin/env python3
"""
Web-Sentinel: Industry-Grade Modular Web/API Security Audit & Recon Platform.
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
from core.oast import OastClient, build_external_oast_client
from core.discovery import run_authenticated_crawl, merge_discovery_results
from core.nuclei_import import import_nuclei_templates
from core.profiler import ScanProfiler
from core.coverage import assess_scan_coverage
from core.critical import (
    build_critical_chains,
    build_critical_summary,
    critical_hunt_profile,
    prioritize_dast_vectors,
    prioritize_hosts,
    render_critical_summary_markdown,
)
from core.checkpoint import save_scan_checkpoint, restore_context_state, clear_scan_checkpoint
from core.plugin_loader import discover_plugins, execute_plugin, scaffold_plugin, validate_plugins
from core.traffic_import import (
    load_burp_xml_file,
    load_har_file,
    parse_burp_xml_data,
    parse_har_data,
    summarize_traffic_bundle,
)
from core.reporter import Reporter, save_workspace_reports
from core.diff import (
    diff_findings,
    diff_fail_on_triggered,
    load_report_findings,
    save_diff_reports,
    summarize_diff_risk,
)
from core.storage import SentinelStore, DEFAULT_WORKSPACE, normalize_workspace, compute_risk_score
from core.notify import Notifier
from core.monitor import evaluate_and_alert_diff, watch_loop, dispatch_workspace_digest
from core.ui import (
    banner,
    configure_ui,
    enable_unicode_output,
    get_terminal_width,
    print_audit_summary,
    print_header,
    print_info,
    print_kv_panel,
    print_success,
    print_warning,
    print_danger,
    print_table,
    style,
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
    scaffold_template,
)
from modules.threat_intel import run_threat_intel_hunter
from modules.crawler import run_web_crawler
from modules.dast_scanner import run_dast_audit, _build_audit_vectors
from modules.critical_checks import run_critical_checks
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

MODULE_CATALOG = (
    ("1", "Subdomain Enumeration", "Recon", "Passive OSINT (crt.sh/Wayback/OTX), wildcard-safe DNS & live HTTP prober"),
    ("2", "Port & Service Scanner", "Recon", "Multi-threaded banner-first TCP port & service detection"),
    ("3", "Security Headers & Tech", "Audit", "Header policy quality (PASS/WEAK/MISSING), WAF, cookies & versions"),
    ("4", "Web Crawler & API Audit", "Discovery", "BFS spider, JS/SourceMap secrets, OpenAPI 3.1, GraphQL, WS/gRPC & params"),
    ("5", "Directory Fuzzer", "Discovery", "Soft-404 & SPA-calibrated path fuzzing with curated tech profiles"),
    ("6", "Misconfiguration Audit", "Audit", "CORS reflection/credentials, clickjacking headers & risky HTTP methods"),
    ("7", "Template Scanner v4", "Audit", "63+ JSON/YAML rules with payloads matrix, AST DSL & multi-step chains"),
    ("8", "Threat Intel & CVEs", "Intel", "Shodan InternetDB & OSV.dev CVSS lookup for JS libs and server banners"),
    ("9", "Active DAST Audit", "Active", "XSS, SQLi, SSTI, LFI, Open Redirect, SSRF/XXE (GET/POST/REST/JSON/OAST)"),
    ("10", "TLS/SSL Audit", "Infra", "Certificate expiry, chain trust, SAN hostnames & weak ciphers/protocols"),
    ("11", "DNS & Email Security", "Infra", "DoH SPF/DMARC/CAA checks, NS redundancy & HTTP-verified takeover"),
    ("12", "Auth & Access Control", "Active", "JWT hygiene & active probes, cross-account BOLA/IDOR & BFLA replay"),
)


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
    packs_dir: str = None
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
    csrf_active_probes: bool = False
    session_replay_probes: bool = False
    oast_client: object = None
    plugins_dir: str = None
    enabled_plugins: list = field(default_factory=list)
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
    graphql_endpoints: list = field(default_factory=list)
    discovered_tokens: list = field(default_factory=list)
    auth_crawl: bool = False
    critical_checks: bool = True
    extra_templates: list = field(default_factory=list)
    nuclei_import_summary: dict = field(default_factory=dict)
    websocket_urls: list = field(default_factory=list)
    discovery_stats: dict = field(default_factory=dict)
    auth_only_endpoints: list = field(default_factory=list)
    primary_object_urls: list = field(default_factory=list)
    discovery_coverage_notes: list = field(default_factory=list)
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


def ingest_traffic_bundle(ctx: ScanContext, bundle: dict, label: str = None) -> dict:
    """Ingest an in-scope HAR / Burp traffic bundle into ScanContext for DAST, API & AuthZ."""
    b = bundle or {}
    seen_subs = set(ctx.discovered_subdomains)
    seen_hist = set(ctx.historical_urls)
    seen_ep = set(ctx.discovered_endpoints)
    seen_params = set(ctx.discovered_params)
    seen_api_ep = set(ctx.api_endpoints)
    seen_tokens = {
        (t.get("token") if isinstance(t, dict) else str(t))
        for t in ctx.discovered_tokens
    }
    seen_vec = {(v.get("method"), v.get("url"), v.get("param"), v.get("kind")) for v in ctx.api_vectors}
    seen_form = {(f.get("method"), f.get("action"), tuple(sorted(i.get("name", "") for i in (f.get("inputs") or [])))) for f in ctx.discovered_forms}

    added = {"urls": 0, "forms": 0, "api_vectors": 0, "params": 0, "hosts": 0, "tokens": 0}

    def _host_ok(h: str) -> bool:
        hl = str(h or "").strip().lower()
        return bool(hl and (hl == ctx.domain or hl.endswith("." + ctx.domain)) and ctx.host_in_scope(hl))

    def _url_ok(u: str) -> bool:
        h = (urlparse(u).hostname or "").lower()
        return _host_ok(h) and ctx.in_scope(u)

    for h in b.get("hosts") or []:
        if _host_ok(h) and h not in seen_subs:
            seen_subs.add(h)
            ctx.discovered_subdomains.append(h)
            added["hosts"] += 1

    for u in b.get("urls") or []:
        if _url_ok(u) and u not in seen_hist:
            seen_hist.add(u)
            ctx.historical_urls.append(u)
            added["urls"] += 1

    for u in b.get("parameterized_endpoints") or []:
        if _url_ok(u):
            if u not in seen_ep:
                seen_ep.add(u)
                ctx.discovered_endpoints.append(u)
            for p in parse_qs(urlparse(u).query, keep_blank_values=True):
                if p and p not in seen_params:
                    seen_params.add(p)
                    ctx.discovered_params.append(p)
                    added["params"] += 1

    for f in b.get("forms") or []:
        action = str(f.get("action") or "")
        if not _url_ok(action):
            continue
        fk = (f.get("method"), action, tuple(sorted(i.get("name", "") for i in (f.get("inputs") or []))))
        if fk not in seen_form:
            seen_form.add(fk)
            ctx.discovered_forms.append(f)
            added["forms"] += 1
        for inp in f.get("inputs") or []:
            pname = str(inp.get("name") or "")
            if pname and pname not in seen_params:
                seen_params.add(pname)
                ctx.discovered_params.append(pname)
                added["params"] += 1

    for vec in b.get("api_vectors") or []:
        v_url = str(vec.get("url") or "")
        if not _url_ok(v_url):
            continue
        vk = (vec.get("method"), v_url, vec.get("param"), vec.get("kind"))
        if vk not in seen_vec:
            seen_vec.add(vk)
            ctx.api_vectors.append(vec)
            added["api_vectors"] += 1
        pname = str(vec.get("param") or "")
        if pname and pname not in seen_params:
            seen_params.add(pname)
            ctx.discovered_params.append(pname)
            added["params"] += 1

    for ep in b.get("api_endpoints") or []:
        parts = str(ep).split(" ", 1)
        ep_url = parts[1] if len(parts) == 2 else ep
        if _url_ok(ep_url) and ep not in seen_api_ep:
            seen_api_ep.add(ep)
            ctx.api_endpoints.append(ep)

    for tok in b.get("tokens") or []:
        tok_val = tok.get("token") if isinstance(tok, dict) else str(tok)
        if tok_val and tok_val not in seen_tokens:
            seen_tokens.add(tok_val)
            ctx.discovered_tokens.append(tok)
            added["tokens"] += 1

    if b.get("discovery_stats"):
        ctx.discovery_stats = b["discovery_stats"]
    if any(added.values()):
        src_desc = label or b.get("source_type", "traffic")
        print_info(
            f"Imported {src_desc}: {added['urls']} URL(s), {added['forms']} form(s), "
            f"{added['api_vectors']} JSON API vector(s), {added['params']} param(s), {added['tokens']} JWT(s)."
        )
    return added


def ingest_har(ctx: ScanContext, source, label: str = None, must_be_file: bool = False) -> dict:
    """Ingest HAR 1.2 traffic from file path or raw JSON text into ScanContext."""
    if not source:
        return {}
    text = str(source).strip()
    if not text:
        return {}
    is_path = "\n" not in text and "\r" not in text and not text.startswith("{")
    if is_path and os.path.isfile(os.path.expanduser(text)):
        bundle = load_har_file(text)
        return ingest_traffic_bundle(ctx, bundle, label=label or text)
    if must_be_file:
        bundle = load_har_file(text)
        return ingest_traffic_bundle(ctx, bundle, label=label or text)
    bundle = parse_har_data(text)
    return ingest_traffic_bundle(ctx, bundle, label=label or "HAR input")


def ingest_burp(ctx: ScanContext, source, label: str = None, must_be_file: bool = False) -> dict:
    """Ingest Burp Suite XML traffic from file path or raw XML text into ScanContext."""
    if not source:
        return {}
    text = str(source).strip()
    if not text:
        return {}
    is_path = "\n" not in text and "\r" not in text and not text.startswith("<")
    if is_path and os.path.isfile(os.path.expanduser(text)):
        bundle = load_burp_xml_file(text)
        return ingest_traffic_bundle(ctx, bundle, label=label or text)
    if must_be_file:
        bundle = load_burp_xml_file(text)
        return ingest_traffic_bundle(ctx, bundle, label=label or text)
    bundle = parse_burp_xml_data(text)
    return ingest_traffic_bundle(ctx, bundle, label=label or "Burp XML input")


def _load_imported_inputs(ctx: ScanContext, args):
    """Ingest external subdomain/URL/HAR/Burp lists into ScanContext."""
    sub_file = getattr(args, "import_subdomains", None)
    if sub_file:
        ingest_subdomains(ctx, sub_file, label=sub_file, must_be_file=True)

    urls_file = getattr(args, "import_urls", None)
    if urls_file:
        ingest_urls(ctx, urls_file, label=urls_file, must_be_file=True)

    har_file = getattr(args, "import_har", None)
    if har_file:
        ingest_har(ctx, har_file, label=har_file, must_be_file=True)

    burp_file = getattr(args, "import_burp", None)
    if burp_file:
        ingest_burp(ctx, burp_file, label=burp_file, must_be_file=True)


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
    if getattr(args, "critical_hunt", False):
        profile = "critical"
    elif getattr(args, "bounty", False):
        profile = "bugbounty"
    else:
        profile = str(getattr(args, "profile", "appsec") or "appsec").lower()
    if profile not in ("appsec", "bugbounty", "critical"):
        profile = "appsec"

    raw_max_sub = getattr(args, "max_sub_scan", 5)
    if profile in ("bugbounty", "critical") and raw_max_sub == 5:
        raw_max_sub = 15
    raw_max_pages = getattr(args, "max_pages", 30)
    if profile in ("bugbounty", "critical") and raw_max_pages == 30:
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

    _crit = critical_hunt_profile() if profile == "critical" else {}
    _crit_flags = _crit.get("flags") or {}
    _tpl_severities = _split_csv(getattr(args, "severity", None))
    if profile == "critical" and not _tpl_severities:
        _tpl_severities = list(_crit_flags.get("severity") or ["critical", "high"])
    _tpl_packs = _split_csv(getattr(args, "template_pack", None))
    if profile == "critical" and not _tpl_packs:
        _tpl_packs = list(_crit_flags.get("template_pack") or [])
    _wordlist_profile = getattr(args, "wordlist_profile", None)
    if profile == "critical" and not _wordlist_profile and not getattr(args, "wordlist", None):
        _wordlist_profile = _crit_flags.get("wordlist_profile")

    _extra_templates = []
    _nuclei_summary = {}
    _nuclei_paths = getattr(args, "nuclei_templates", None) or []
    if _nuclei_paths:
        _imp = import_nuclei_templates(list(_nuclei_paths))
        _extra_templates = _imp.get("templates") or []
        _nuclei_summary = _imp.get("summary") or {}
        print_info(
            "Nuclei import: {imported} imported, {rejected} rejected, "
            "{duplicates} duplicate(s), {skipped} skipped.".format(**{
                k: _nuclei_summary.get(k, 0)
                for k in ("imported", "rejected", "duplicates", "skipped")}))
        for _rej in (_imp.get("rejected") or [])[:10]:
            print_warning(f"Nuclei template rejected ({_rej.get('source')}): {'; '.join(_rej.get('errors') or [])}")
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
        wordlist_profile=_wordlist_profile,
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
        packs_dir=getattr(args, "packs_dir", None),
        template_packs=resolve_template_packs(
            _tpl_packs,
            packs_dirs=[getattr(args, "packs_dir", None)] if getattr(args, "packs_dir", None) else None,
        ),
        template_tags=_split_csv(getattr(args, "tags", None)),
        template_severities=_tpl_severities,
        http2=bool(getattr(args, "http2", False)),
        async_http=bool(getattr(args, "async_http", False)),
        profile_scan=bool(getattr(args, "profile_scan", False)),
        enable_spa=bool(getattr(args, "spa", False)),
        auth_profile=auth_prof,
        secondary_auth_profile=sec_prof,
        authz_write_probes=bool(getattr(args, "authz_write_probes", False)),
        csrf_active_probes=bool(getattr(args, "csrf_verify", False)),
        session_replay_probes=bool(getattr(args, "session_replay", False)),
        oast_client=oast_client,
        auth_crawl=bool(getattr(args, "auth_crawl", False))
        or (profile == "critical" and bool(auth_prof or sec_prof)),
        critical_checks=not bool(getattr(args, "no_critical_checks", False)),
        extra_templates=_extra_templates,
        nuclei_import_summary=_nuclei_summary,
        plugins_dir=getattr(args, "plugins_dir", None),
        enabled_plugins=_split_csv(getattr(args, "plugin", None)),
    )
    _load_imported_inputs(ctx, args)
    return ctx


def _effective_transport(ctx: ScanContext, mod_id: str) -> str:
    if ctx.http2 and not ctx.async_http:
        return "httpx-h2"
    if ctx.async_http and not ctx.proxy and not ctx.http2 and mod_id in ("1", "4", "5", "7", "subscan"):
        return "async-h1"
    return "stdlib-h1"


def execute_module(mod_id: str, ctx: ScanContext, show_header: bool = True, step: int = None, total: int = None):
    """Execute a single module by ID (1-12) and feed correlated results into ScanContext."""
    check_cancelled(ctx.cancel_event)
    mod_label = MODULE_LABELS.get(str(mod_id), f"Module {mod_id}")
    transport = _effective_transport(ctx, str(mod_id))

    with ctx.profiler.measure(str(mod_id), mod_label, telemetry=ctx.telemetry, transport=transport):
        _execute_module_body(mod_id, ctx, show_header=show_header, step=step, total=total)

    ctx.reporter.set_telemetry(ctx.telemetry.snapshot())
    ctx.reporter.set_profile(ctx.profiler.summary())


def _execute_module_body(mod_id: str, ctx: ScanContext, show_header: bool = True, step: int = None, total: int = None):
    if mod_id == "1":
        if show_header:
            print_header("MODUL 1 · Subdomain Enumeration & Live Prober", step=step, total=total)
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
            print_header("MODUL 2 · Port & Service Scanner", step=step, total=total)
        res = run_port_scanner(
            ctx.domain, threads=ctx.threads, timeout=min(ctx.timeout, 3.0), cancel_event=ctx.cancel_event
        )
        ctx.reporter.add_result("Port Scanner", res)

    elif mod_id == "3":
        if show_header:
            print_header("MODUL 3 · Security Headers & Tech Stack", step=step, total=total)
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
            print_header("MODUL 4 · Web Crawler & API/GraphQL Discovery", step=step, total=total)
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
                websocket_urls=c_res.get("websocket_endpoints", []),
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
        if api_res.get("graphql_endpoints"):
            ctx.graphql_endpoints = [
                g for g in api_res["graphql_endpoints"] if ctx.in_scope(g.get("url", ""))
            ]
        ctx.websocket_urls = list(c_res.get("websocket_endpoints") or [])
        # Merge aggressive discovery (crawl/JS/sourcemap/OpenAPI/GraphQL/SPA)
        # and, when enabled, the authenticated deep crawl of both accounts.
        _disc_parts = [c_res.get("discovery"), api_res.get("discovery")]
        _auth_res = None
        if ctx.auth_crawl:
            _auth_res = run_authenticated_crawl(
                ctx.url,
                primary_profile=ctx.auth_profile or None,
                secondary_profile=ctx.secondary_auth_profile or None,
                known_endpoints=list(ctx.discovered_endpoints) + list(ctx.api_endpoints),
                exclude=ctx.exclude or None,
                scope_policy=ctx.scope_policy,
                timeout=ctx.timeout,
                proxy=ctx.proxy,
                cancel_event=ctx.cancel_event,
                session_factory=lambda: ctx.build_session(),
            )
            _disc_parts.append(_auth_res)
            ctx.auth_only_endpoints = list(_auth_res.get("auth_only_endpoints") or [])
            ctx.primary_object_urls = list(_auth_res.get("primary_object_urls") or [])
            ctx.discovery_coverage_notes = list(_auth_res.get("coverage_notes") or [])
            for _note in ctx.discovery_coverage_notes:
                print_warning(f"Auth crawl coverage: {_note}")
        _merged = merge_discovery_results(
            [d for d in _disc_parts if d],
            base_url=ctx.url, target_domain=ctx.domain,
            exclude=ctx.exclude or None, scope_policy=ctx.scope_policy,
        )
        ctx.discovery_stats = _merged.get("discovery_stats") or {}
        _seen_vec = {(v.get("method"), v.get("url"), v.get("param"), v.get("kind")) for v in ctx.api_vectors}
        for _v in _merged.get("api_vectors") or []:
            _k = (_v.get("method"), _v.get("url"), _v.get("param"), _v.get("kind"))
            if _k not in _seen_vec and ctx.in_scope(_v.get("url", "")):
                _seen_vec.add(_k)
                ctx.api_vectors.append(_v)
        for _e in _merged.get("parameterized_endpoints") or []:
            if ctx.in_scope(_e) and _e not in ctx.discovered_endpoints:
                ctx.discovered_endpoints.append(_e)
        for _pn in _merged.get("parameters") or []:
            if _pn not in ctx.discovered_params:
                ctx.discovered_params.append(_pn)
        _seen_form = {(f.get("method"), f.get("action")) for f in ctx.discovered_forms}
        for _f in _merged.get("forms") or []:
            _fk = (_f.get("method"), _f.get("action"))
            if _fk not in _seen_form and ctx.in_scope(_f.get("action", "")):
                _seen_form.add(_fk)
                ctx.discovered_forms.append(_f)
        ctx.reporter.add_result("Attack Surface Discovery", {
            "discovery_stats": ctx.discovery_stats,
            "auth_only_endpoints": ctx.auth_only_endpoints,
            "primary_object_urls": ctx.primary_object_urls,
            "coverage_notes": ctx.discovery_coverage_notes,
            "auth_crawl_enabled": bool(ctx.auth_crawl),
        })
        ctx.reporter.add_result("Web Crawler", c_res)
        if api_res.get("specs_found") or api_res.get("graphql_endpoints") or api_res.get("websockets_audited"):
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
            print_header("MODUL 5 · Sensitive Files & Directory Fuzzer", step=step, total=total)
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
            print_header("MODUL 6 · Web Misconfiguration Audit", step=step, total=total)
        with ctx.build_session(follow_redirects=True) as sess:
            res = run_misconfig_auditor(ctx.url, session=sess, timeout=ctx.timeout)
        ctx.reporter.add_result("Misconfiguration Audit", res)

    elif mod_id == "7":
        if show_header:
            print_header("MODUL 7 · Template Vulnerability Audit (Engine v4)", step=step, total=total)
        extra_dirs = [ctx.templates_dir] if ctx.templates_dir else None
        p_dirs = [ctx.packs_dir] if ctx.packs_dir else None
        with ctx.build_session(follow_redirects=False) as sess:
            res = run_template_scanner(
                ctx.url,
                threads=ctx.threads,
                session=sess,
                timeout=ctx.timeout,
                extra_templates_dirs=extra_dirs,
                packs=ctx.template_packs or None,
                packs_dirs=p_dirs,
                tags=ctx.template_tags or None,
                severities=ctx.template_severities or None,
                oast_client=ctx.oast_client,
                cancel_event=ctx.cancel_event,
                use_async=ctx.async_http,
                extra_templates=ctx.extra_templates or None,
            )
        ctx.reporter.add_result("Template Vulnerability Audit", res)

    elif mod_id == "8":
        if show_header:
            print_header("MODUL 8 · Threat Intelligence & CVE Hunter", step=step, total=total)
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
            print_header("MODUL 9 · Active DAST Injection Audit", step=step, total=total)
        extra_urls = [u for u in ctx.historical_urls if ctx.in_scope(u)]
        api_vectors = ctx.api_vectors
        discovered_endpoints = ctx.discovered_endpoints
        if ctx.profile == "critical":
            # High-value vectors (id/url/file/cmd/upload/JSON-write) must not
            # lose their bounded DAST budget to generic parameters.
            api_vectors = prioritize_dast_vectors(list(api_vectors or []))
            discovered_endpoints = [
                v["url"] for v in prioritize_dast_vectors(
                    [{"method": "GET", "url": u, "param": ""} for u in discovered_endpoints]
                )
            ]
        with ctx.build_session(follow_redirects=True) as sess:
            res = run_dast_audit(
                ctx.url,
                discovered_params=ctx.discovered_params,
                discovered_endpoints=discovered_endpoints,
                discovered_forms=ctx.discovered_forms,
                extra_urls=extra_urls,
                api_vectors=api_vectors,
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
            print_header("MODUL 10 · TLS/SSL & Certificate Audit", step=step, total=total)
        res = run_tls_audit(ctx.url, timeout=ctx.timeout)
        for san_sub in res.get("san_subdomains", []):
            if san_sub not in ctx.discovered_subdomains:
                ctx.discovered_subdomains.append(san_sub)
        ctx.reporter.add_result("TLS/SSL Audit", res)

    elif mod_id == "11":
        if show_header:
            print_header("MODUL 11 · DNS & Email Security Hygiene", step=step, total=total)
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
            print_header("MODUL 12 · Auth, JWT & Access-Control Audit", step=step, total=total)
        crawl_eps = (ctx.reporter.report_data.get("modules", {}).get("Web Crawler") or {}).get("endpoints") or []
        candidates = list(dict.fromkeys(
            list(crawl_eps) + list(ctx.discovered_endpoints)
            + [e.get("url") for e in ctx.auth_only_endpoints if isinstance(e, dict) and e.get("url")]
            + list(ctx.primary_object_urls)))
        with ctx.build_session(follow_redirects=False) as sess:
            res = run_auth_audit(
                ctx.url,
                primary_session=sess,
                primary_profile=ctx.auth_profile or None,
                secondary_profile=ctx.secondary_auth_profile or None,
                candidate_urls=candidates,
                observed_tokens=ctx.discovered_tokens,
                api_endpoints=ctx.api_endpoints,
                resource_templates=ctx.api_resource_templates,
                write_operations=ctx.api_write_ops,
                test_write_methods=ctx.authz_write_probes,
                graphql_endpoints=ctx.graphql_endpoints,
                csrf_active=ctx.csrf_active_probes,
                session_replay=ctx.session_replay_probes,
                proxy=ctx.proxy,
                timeout=ctx.timeout,
                cancel_event=ctx.cancel_event,
            )
        ctx.reporter.add_result("Authentication & Access Control", res)
        if ctx.critical_checks:
            _vectors = _build_audit_vectors(
                ctx.url, ctx.discovered_params, ctx.discovered_endpoints,
                ctx.discovered_forms, api_vectors=ctx.api_vectors)
            with ctx.build_session(follow_redirects=False) as sess:
                _cc = run_critical_checks(
                    ctx.url, session=sess, vectors=_vectors,
                    candidate_urls=candidates,
                    graphql_endpoints=ctx.graphql_endpoints,
                    websocket_urls=ctx.websocket_urls,
                    observed_tokens=ctx.discovered_tokens,
                    proxy=ctx.proxy, timeout=ctx.timeout,
                    cancel_event=ctx.cancel_event)
            ctx.reporter.add_result("Critical Checks", {
                "findings": _cc, "total_findings": len(_cc)})
            if _cc:
                print_warning(f"Critical Checks: {len(_cc)} finding(s) from race/cache/reset/OAuth/GraphQL-mutation/WebSocket/JWT/second-order checks.")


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
        if ctx.profile == "critical":
            hosts = prioritize_hosts(hosts)
        hosts = hosts[:limit]
        mode_label = "Template" if ctx.profile in ("bugbounty", "critical") else "Template + Headers"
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
                        severities=ctx.template_severities or None,
                        packs_dirs=[ctx.packs_dir] if ctx.packs_dir else None,
                        oast_client=ctx.oast_client, cancel_event=ctx.cancel_event,
                        use_async=ctx.async_http,
                        extra_templates=ctx.extra_templates or None,
                    )
                for f in tpl.get("findings", []):
                    all_findings.append({**f, "host": host_label, "url": f.get("url", sub_url)})
            except ScanCancelled:
                break
            except Exception as e:
                print_warning(f"Template scan gagal untuk {host_label}: {e}")
            if ctx.profile in ("bugbounty", "critical"):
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


def _compute_scan_coverage(ctx: ScanContext, telemetry: dict = None) -> dict:
    """Assess WAF / rate-limit / error coverage health for a ScanContext."""
    tel = telemetry if telemetry is not None else ctx.telemetry.snapshot()
    hdr_mod = ctx.reporter.report_data.get("modules", {}).get("Security Headers & Tech") or {}
    waf_det = hdr_mod.get("waf_detected") if isinstance(hdr_mod, dict) else None
    return assess_scan_coverage(tel, profiler=ctx.profiler.summary(), waf_detected=waf_det)


def finalize_critical_hunt(ctx: ScanContext) -> dict:
    """Build explicit exploit chains + Critical Hunt summary (no new probing).

    Runs over already-extracted findings (including profile-suppressed chain
    ingredients such as cookie-scope evidence), stores the result as the
    "Critical Hunt" module so chains flow into reports/topology, and returns
    the summary dict. Idempotent: re-running replaces the previous result.
    """
    if ctx.profile != "critical":
        return {}
    modules = ctx.reporter.report_data.get("modules", {})
    modules.pop("Critical Hunt", None)
    findings = ctx.reporter.extract_security_findings(include_suppressed=True)
    chains = build_critical_chains(findings)
    auth_contexts = (1 if ctx.auth_profile else 0) + (1 if ctx.secondary_auth_profile else 0)
    summary = build_critical_summary(
        findings=findings,
        modules=modules,
        auth_contexts=auth_contexts,
        coverage=_compute_scan_coverage(ctx),
    )
    # Summary counts must reflect the chains actually emitted.
    summary["chains"] = chains
    counts = summary.get("counts") or {}
    counts["chains"] = len(chains)
    counts["chains_critical"] = sum(1 for c in chains if str(c.get("severity", "")).upper() == "CRITICAL")
    counts["chains_high"] = sum(1 for c in chains if str(c.get("severity", "")).upper() == "HIGH")
    summary["counts"] = counts
    ctx.reporter.add_result("Critical Hunt", {
        "profile": "critical",
        "findings": chains,
        "total_chains": len(chains),
        "summary": summary,
        "summary_markdown": render_critical_summary_markdown(summary),
        "coverage_notes": summary.get("coverage_notes") or [],
    })
    for note in summary.get("coverage_notes") or []:
        print_warning(f"Critical Hunt coverage: {note}")
    if chains:
        print_warning(f"Critical Hunt: {len(chains)} exploit chain(s) correlated from existing findings.")
    return summary


def export_reports(ctx: ScanContext) -> list:
    """Save configured report formats and return created file paths."""
    finalize_critical_hunt(ctx)
    tel = ctx.telemetry.snapshot()
    ctx.reporter.set_telemetry(tel)
    ctx.reporter.set_profile(ctx.profiler.summary())
    ctx.reporter.set_coverage(_compute_scan_coverage(ctx, telemetry=tel))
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
    if fmt in ("full", "sbom", "cyclonedx"):
        saved.append(ctx.reporter.save_sbom(output_dir=ctx.output_dir))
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
        "templates_dir": None, "packs_dir": None, "tags": None, "severity": None,
        "ignore": None, "diff": None, "summary_md": None, "db": None, "auth_profile": None, "auth_profile_secondary": None,
        "plugins_dir": None, "import_subdomains": None, "import_urls": None, "import_har": None, "import_burp": None,
        "oast_url": None, "oast_poll_url": None, "oast_listen": None, "oast_public_url": None,
        "oast_server": None, "oast_token_env": None, "nuclei_templates": None,
    }
    for key, default_val in defaults.items():
        if key in profile and getattr(args, key, default_val) == default_val:
            setattr(args, key, profile[key])
    for flag in ("all", "auth_crawl", "no_critical_checks", "no_blind", "http2", "async_http", "profile_scan", "spa", "bounty", "critical_hunt", "authz_write_probes", "csrf_verify", "session_replay", "fail_on_new", "github_summary", "issues_dry_run", "quiet", "no_color"):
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


def _print_scan_plan(ctx: ScanContext, planned_mods: list, target_idx: int = 1, target_total: int = 1):
    """Display an aligned Scan Configuration card before executing modules."""
    transport = "httpx-h2" if (ctx.http2 and not ctx.async_http) else ("async-h1" if (ctx.async_http and not ctx.proxy and not ctx.http2) else "stdlib-h1")
    mod_desc = "ALL (1-12)" if len(planned_mods) == len(ALL_MODULE_IDS) else (", ".join(planned_mods) if planned_mods else "none")
    items = [
        ("Target", f"{style(ctx.domain, Colors.GREEN, Colors.BOLD)} ({ctx.url})"),
        ("Profile", f"{ctx.profile} · workspace={ctx.workspace}"),
        ("Modules", f"{mod_desc} ({len(planned_mods)} selected)"),
        ("Engine", f"{transport} · {ctx.threads} threads · {ctx.timeout}s timeout" + (f" · {ctx.delay}s delay" if ctx.delay else "")),
    ]
    if ctx.scope_policy is not None and ctx.scope_policy.active:
        items.append(("Scope Policy", f"{len(ctx.scope_policy.in_scope)} in-scope, {len(ctx.scope_policy.out_of_scope)} out-of-scope rules"))
    if ctx.template_packs:
        items.append(("Template Packs", ", ".join(ctx.template_packs)))
    if ctx.wordlist_profile or ctx.wordlist:
        items.append(("Wordlist", ctx.wordlist or f"profile:{ctx.wordlist_profile}"))
    if ctx.proxy:
        items.append(("Proxy", ctx.proxy))
    if ctx.auth_profile or ctx.default_headers:
        auth_kind = ctx.auth_profile.get("type", "headers") if ctx.auth_profile else "headers"
        items.append(("Auth", f"{auth_kind} ({len(ctx.default_headers)} header(s))"))
    if ctx.oast_client is not None:
        items.append(("OAST", (ctx.oast_client.safe_summary().get("listen_url") or ctx.oast_client.safe_summary().get("server_origin") or "active") if hasattr(ctx.oast_client, "safe_summary") else "active"))
    title = f"Scan Configuration ({target_idx}/{target_total})" if target_total > 1 else "Scan Configuration"
    print_kv_panel(title, items, accent=Colors.CYAN)


def _print_interactive_menu(ctx: ScanContext):
    """Render a clean, grouped, terminal-width-adaptive interactive menu."""
    session_items = [
        ("Target", f"{style(ctx.domain, Colors.GREEN, Colors.BOLD)} ({ctx.url})"),
        ("Mode", f"profile={ctx.profile} · workspace={ctx.workspace}"),
    ]
    if ctx.proxy:
        session_items.append(("Proxy", style(ctx.proxy, Colors.YELLOW)))
    if ctx.wordlist or ctx.wordlist_profile:
        session_items.append(("Wordlist", style(ctx.wordlist or f"profile:{ctx.wordlist_profile}", Colors.YELLOW)))
    if ctx.default_headers:
        session_items.append(("Auth", style(f"Active ({len(ctx.default_headers)} header(s))", Colors.GREEN)))
    print_kv_panel("Interactive Audit Session", session_items, accent=Colors.CYAN)

    groups = (
        ("Recon & Discovery", ("1", "2", "4", "5")),
        ("Security & Vulnerability Audit", ("3", "6", "7", "8", "9")),
        ("Infrastructure & Access Control", ("10", "11", "12")),
    )
    by_id = {m[0]: m for m in MODULE_CATALOG}
    width = get_terminal_width()
    desc_budget = max(24, width - 34)

    for g_title, ids in groups:
        print(f"\n  {style(g_title, Colors.CYAN, Colors.BOLD)}")
        for mid in ids:
            _, name, _, summary = by_id[mid]
            num = style(f"[{mid:>2}]", Colors.WHITE, Colors.BOLD)
            if width >= 78:
                short_sum = summary if len(summary) <= desc_budget else summary[: desc_budget - 1] + "…"
                print(f"    {num} {name:<26} {style(short_sum, Colors.GRAY)}")
            else:
                print(f"    {num} {name}")

    print(f"\n  {style('Pipeline & Session Controls', Colors.YELLOW, Colors.BOLD)}")
    print(f"    {style('[13]', Colors.YELLOW, Colors.BOLD)} Run Full Automated Pipeline (Modules 1-12 + Subdomain Scan)")
    print(f"    {style('[14]', Colors.WHITE, Colors.BOLD)} Configure Upstream Proxy (Burp / ZAP)")
    print(f"    {style('[15]', Colors.WHITE, Colors.BOLD)} Export Reports (MD, JSON, HTML, SARIF, JUnit, CSV)")
    print(f"    {style('[16]', Colors.WHITE, Colors.BOLD)} Configure Custom Headers / Session Cookie")
    print(f"    {style('[ 0]', Colors.GRAY)} Exit")


def interactive_menu(args, ignore_rules=None, triage_map=None):
    banner(capabilities=format_capabilities_summary())
    target_raw = input(f"\n  {style('Target Domain / URL', Colors.WHITE, Colors.BOLD)} {style('(e.g. example.com):', Colors.GRAY)} ").strip()
    if not target_raw:
        print_danger("Target cannot be empty. Exiting.")
        sys.exit(1)

    ctx = build_context(target_raw, args, ignore_rules=ignore_rules, triage_map=triage_map)
    prepare_auth(ctx)

    while True:
        _print_interactive_menu(ctx)
        choice = input(f"\n  {style('Select option [0-16]:', Colors.WHITE, Colors.BOLD)} ").strip()

        if choice in ALL_MODULE_IDS:
            execute_module(choice, ctx, show_header=True)
        elif choice == "13":
            print_header("Full Automated Pipeline (Modules 1-12)")
            started = time.time()
            for idx, mid in enumerate(ALL_MODULE_IDS, 1):
                execute_module(mid, ctx, show_header=True, step=idx, total=len(ALL_MODULE_IDS))
            if ctx.discovered_subdomains:
                deep_scan_subdomains(ctx)
            saved = export_reports(ctx)
            findings = ctx.reporter.extract_security_findings()
            counts = ctx.reporter.summarize_severities(findings)
            tel_interactive = ctx.telemetry.snapshot()
            cov_interactive = _compute_scan_coverage(ctx, telemetry=tel_interactive)
            print_audit_summary(
                domain=ctx.domain,
                counts=counts,
                risk_score=compute_risk_score(counts),
                duration_s=max(0.0, time.time() - started),
                telemetry=tel_interactive,
                saved_files=saved,
                profile=ctx.profile,
                workspace=ctx.workspace,
                transport=_effective_transport(ctx, "7"),
                coverage=cov_interactive,
            )
        elif choice == "14":
            p_in = input(f"  {style('Proxy URL (e.g. http://127.0.0.1:8080, blank to disable):', Colors.GRAY)} ").strip()
            ctx.proxy = p_in if p_in else None
            print_success(f"Proxy set to: {ctx.proxy or 'Disabled (Direct)'}")
        elif choice == "15":
            saved = export_reports(ctx)
            print_success(f"Exported {len(saved)} report file(s):")
            for p in saved:
                print_info(p)
        elif choice == "16":
            hdr_in = input(f"  {style('Custom Header (e.g. Authorization: Bearer TOKEN, blank to skip):', Colors.GRAY)} ").strip()
            ck_in = input(f"  {style('Session Cookie (e.g. PHPSESSID=xyz, blank to skip):', Colors.GRAY)} ").strip()
            ctx.default_headers = parse_cli_headers([hdr_in] if hdr_in else [], ck_in or None)
            print_success(f"Active auth headers: {len(ctx.default_headers)}")
        elif choice == "0":
            print_info("Exiting Web-Sentinel. Stay sharp!")
            break
        else:
            print_warning("Invalid selection — enter a number between 0 and 16.")


def _build_oast_client(args):
    """Build the OAST client; external servers are operator-configured only."""
    oast_server = getattr(args, "oast_server", None) or getattr(args, "oast_url", None)
    oast_listen = getattr(args, "oast_listen", None)
    if not oast_server and not oast_listen:
        return None
    if oast_server and not oast_listen:
        client = build_external_oast_client(
            server_url=oast_server,
            poll_url=getattr(args, "oast_poll_url", None),
            auth_token_env=getattr(args, "oast_token_env", None),
            poll_interval=getattr(args, "oast_poll_interval", None) or 0.25,
            proxy_url=getattr(args, "proxy", None),
            timeout=getattr(args, "timeout", DEFAULT_TIMEOUT),
        )
    else:
        client = OastClient(
            oast_url=oast_server,
            poll_url=getattr(args, "oast_poll_url", None),
            listen_addr=oast_listen,
            public_url=getattr(args, "oast_public_url", None),
            proxy_url=getattr(args, "proxy", None),
            timeout=getattr(args, "timeout", DEFAULT_TIMEOUT),
        )
    _summary = client.safe_summary() if hasattr(client, "safe_summary") else {}
    if _summary.get("listen_url"):
        print_info(f"OAST callback listener active at {_summary['listen_url']}")
    elif _summary.get("server_origin"):
        print_info(f"OAST external callback configured: {_summary['server_origin']}")
    return client


def _run_batch(targets, selected, args, ignore_rules, store, watch_mode: bool = False, resume_ckpt: dict = None) -> bool:
    notifier = Notifier(channels=args.notify, proxy=args.proxy)
    triage_map = store.get_triage_map() if store else {}
    plugins = discover_plugins(
        getattr(args, "plugins_dir", None),
        enabled_ids=_split_csv(getattr(args, "plugin", None)) or None,
    )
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
                print_info(f"Resuming scan '{scan_id}' (completed: {', '.join(ran_mods) or 'none'})")
            else:
                scan_id = uuid.uuid4().hex[:12]
                if args.all:
                    planned_mods = list(ALL_MODULE_IDS)
                elif selected:
                    planned_mods = [mid for mid in ALL_MODULE_IDS if mid in selected]
                elif getattr(args, "critical_hunt", False) or str(getattr(args, "profile", "")).lower() == "critical":
                    planned_mods = list(critical_hunt_profile().get("modules") or [])
                else:
                    planned_mods = []
                ran_mods = []

            _print_scan_plan(ctx, planned_mods, target_idx=idx, target_total=len(targets))
            if not planned_mods and not plugins:
                print_warning("No modules selected — pass --all or -m 1,3,7 (run --list-modules to view all 12 modules).")

            prepare_auth(ctx)

            total_steps = len(planned_mods)
            for step_i, mid in enumerate(planned_mods, 1):
                if mid in ran_mods:
                    continue
                execute_module(mid, ctx, show_header=True, step=step_i, total=total_steps)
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
            cov = _compute_scan_coverage(ctx, telemetry=tel)
            tel["coverage"] = cov
            ctx.reporter.set_coverage(cov)
            if ctx.profile_scan:
                ctx.profiler.print_summary()
            duration_s = max(0.0, time.time() - started)
            summary_transport = (
                "httpx-h2"
                if (ctx.http2 and not ctx.async_http)
                else ("async-h1" if (ctx.async_http and not ctx.proxy and not ctx.http2) else "stdlib-h1")
            )
            print_audit_summary(
                domain=ctx.domain,
                counts=counts,
                risk_score=compute_risk_score(counts),
                duration_s=duration_s,
                telemetry=tel,
                saved_files=saved,
                profile=ctx.profile,
                workspace=ctx.workspace,
                transport=summary_transport,
                coverage=cov,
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


class _SentinelHelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Clean, terminal-width-aware help formatter with concise option layout."""

    def __init__(self, prog):
        width = min(max(get_terminal_width(min_width=64, max_width=102), 68), 102)
        super().__init__(prog, max_help_position=30, width=width)

    def _format_action_invocation(self, action):
        if not action.option_strings:
            return super()._format_action_invocation(action)
        parts = []
        if action.nargs == 0:
            parts.extend(action.option_strings)
        else:
            default = self._get_default_metavar_for_optional(action)
            args_str = self._format_args(action, default)
            opts = ", ".join(action.option_strings)
            parts.append(f"{opts} {args_str}")
        return ", ".join(parts) if action.nargs == 0 else parts[0]


def build_arg_parser() -> argparse.ArgumentParser:
    """Build Web-Sentinel's logically grouped CLI argument parser."""
    usage = (
        "%(prog)s -t TARGET [OPTIONS]\n"
        "       %(prog)s -l FILE --all [OPTIONS]\n"
        "       %(prog)s --web [--host 127.0.0.1 --port 8765]"
    )
    epilog = (
        "Examples:\n"
        "  web-sentinel -t example.com --all\n"
        "  web-sentinel -t example.com -m 3,4,7 --async-http --profile-scan\n"
        "  web-sentinel -t example.com --bounty --scope-file scope.txt --wordlist-profile api\n"
        "  web-sentinel -t example.com --critical-hunt --auth-profile primary.json --auth-profile-secondary secondary.json\n"
        "  web-sentinel -t https://api.site.com -m 7 --diff base.json --fail-on high --fail-on-new\n"
        "  web-sentinel --workspace acme --workspace-report acme --org-name 'Acme Corp'\n"
        "  web-sentinel --web --port 8765\n"
        "  web-sentinel --web --lan   # open the printed Phone URL on Android/iPhone (same Wi-Fi)\n"
        "  web-sentinel --list-modules"
    )
    parser = argparse.ArgumentParser(
        prog="web-sentinel",
        usage=usage,
        description=f"Web-Sentinel v{VERSION} — Modular Web/API Security Audit & Recon Platform (Zero-Dep Stdlib)",
        epilog=epilog,
        formatter_class=_SentinelHelpFormatter,
    )

    g_target = parser.add_argument_group("Target & Scope")
    g_target.add_argument("-t", "--target", metavar="TARGET", help="Target domain or URL (e.g. example.com)")
    g_target.add_argument("-l", "--list", dest="target_list", metavar="FILE", help="File with target list (one per line)")
    g_target.add_argument("--scope-file", metavar="FILE", help="Program scope policy (JSON or HackerOne in/!out rules)")
    g_target.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="Path glob/prefix excluded from crawl & DAST (repeatable)")
    g_target.add_argument("--import-subdomains", metavar="FILE", help="Import external subdomains (subfinder/amass output)")
    g_target.add_argument("--import-urls", metavar="FILE", help="Import external URLs (katana/gau/waymore) for DAST/AuthZ")
    g_target.add_argument("--import-har", metavar="FILE", help="Import Chrome/Firefox HAR 1.2 traffic for authenticated DAST/API/JWT")
    g_target.add_argument("--import-burp", metavar="FILE", help="Import Burp Suite XML items export for authenticated DAST/API/JWT")
    g_target.add_argument("--config", metavar="FILE", help="Load JSON scan configuration profile")
    g_target.add_argument("--resume", metavar="SCAN_ID", help="Resume an interrupted scan from SQLite checkpoint")

    g_mod = parser.add_argument_group("Modules & Scan Profile")
    g_mod.add_argument("--all", action="store_true", help="Run all 12 audit modules end-to-end")
    g_mod.add_argument("-m", "--modules", metavar="IDS", help="Comma-separated module IDs (e.g. 1,3,4,7,10,11,12)")
    g_mod.add_argument("--list-modules", action="store_true", help="List all 12 audit modules with descriptions and exit")
    g_mod.add_argument("--profile", choices=["appsec", "bugbounty", "critical"], default="appsec", metavar="MODE", help="Scan profile: appsec (full), bugbounty (high-signal), or critical (Critical Hunt: critical/high pathways + chaining)")
    g_mod.add_argument("--bounty", action="store_true", help="Shorthand for --profile bugbounty")
    g_mod.add_argument("--critical-hunt", action="store_true", help="Critical Hunt Mode: template exposures (critical/high), prioritized DAST injection (incl. upload/mass-assignment/prototype-pollution), auth/BOLA audit, takeover, and exploit chaining; defaults to modules 1,3,4,5,6,7,9,11,12")
    g_mod.add_argument("--spa", action="store_true", help="Enable Playwright headless SPA crawler ([browser] extra)")
    g_mod.add_argument("--no-blind", action="store_true", help="Disable time-based blind DAST checks for faster runs")
    g_mod.add_argument("--max-sub-scan", type=int, default=5, metavar="N", help="Max live subdomains to deep-scan (0=off, default: 5 / 15 bounty+critical)")
    g_mod.add_argument("--max-pages", type=int, default=30, metavar="N", help="Crawler page cap (default: 30 / 60 bounty+critical)")
    g_mod.add_argument("--max-scripts", type=int, default=40, metavar="N", help="Crawler JS bundle inspection cap (default: 40)")

    g_tpl = parser.add_argument_group("Templates, Fuzzing & Plugins")
    g_tpl.add_argument("--template-pack", action="append", default=[], metavar="PACK", help="Curated or custom template pack (name or manifest YAML/JSON)")
    g_tpl.add_argument("--packs-dir", metavar="DIR", help="Directory containing custom template pack manifests (YAML/JSON)")
    g_tpl.add_argument("--list-packs", action="store_true", help="List built-in and custom template packs with rule counts and exit")
    g_tpl.add_argument("--new-template", metavar="ID", help="Scaffold a validated Engine v4 YAML template starter and exit")
    g_tpl.add_argument("--tags", metavar="TAGS", help="Filter templates by comma-separated tags (e.g. api,cloud)")
    g_tpl.add_argument("--severity", metavar="SEVS", help="Filter templates/baseline by severity (e.g. critical,high)")
    g_tpl.add_argument("--templates-dir", metavar="DIR", help="Extra directory of custom JSON/YAML templates")
    g_tpl.add_argument("--nuclei-templates", action="append", default=[], metavar="PATH", help="Import Nuclei community templates (file/dir, repeatable); only the safe read-only subset is converted, unsafe/unsupported templates are rejected with reasons")
    g_tpl.add_argument("--update-templates", metavar="URL", help="Download & validate template pack from URL")
    g_tpl.add_argument("--validate-templates", action="store_true", help="Validate all JSON/YAML templates and exit")
    g_tpl.add_argument("-w", "--wordlist", metavar="FILE", help="Custom wordlist file for Module 5 directory fuzzing")
    g_tpl.add_argument("--wordlist-profile", choices=sorted(WORDLIST_PROFILES.keys()), metavar="NAME", help="Built-in tech-adaptive wordlist: quick|api|cloud|backup|full")
    g_tpl.add_argument("--list-wordlists", action="store_true", help="List built-in wordlist profiles and exit")
    g_tpl.add_argument("--plugins-dir", metavar="DIR", help="Directory containing custom AuditPlugin (.py) modules")
    g_tpl.add_argument("--plugin", action="append", default=[], metavar="ID", help="Run only specific plugin ID(s) from discovered plugins (repeatable)")
    g_tpl.add_argument("--list-plugins", action="store_true", help="List discovered plugins with validation health status and exit")
    g_tpl.add_argument("--validate-plugins", action="store_true", help="Validate all plugins in --plugins-dir/entry points and exit")
    g_tpl.add_argument("--new-plugin", metavar="ID", help="Scaffold a runnable AuditPlugin (.py) starter file and exit")

    g_auth = parser.add_argument_group("Authentication & OAST")
    g_auth.add_argument("--auth-profile", metavar="FILE", help="Primary JSON auth profile (multi_step, form/json_login, bearer, basic)")
    g_auth.add_argument("--auth-profile-secondary", metavar="FILE", help="Secondary JSON auth profile for BOLA/IDOR diff (Module 12)")
    g_auth.add_argument("--auth-crawl", action="store_true", help="Authenticated deep crawl with primary/secondary profiles (auto-enabled in Critical Hunt when a profile is set); harvests auth-only endpoints and primary object IDs for DAST/BOLA")
    g_auth.add_argument("--no-critical-checks", action="store_true", help="Skip the Critical Checks phase in Module 12 (race/cache/reset/OAuth/GraphQL-mutation/WebSocket/JWT-weak-secret/second-order)")
    g_auth.add_argument("--authz-write-probes", action="store_true", help="Probe OpenAPI write endpoints (POST/PUT/PATCH/DELETE) in Module 12")
    g_auth.add_argument("--csrf-verify", action="store_true", help="Active CSRF token-enforcement probe on state-changing endpoints (Module 12, opt-in)")
    g_auth.add_argument("--session-replay", action="store_true", help="Verify session fixation & post-logout token replay via isolated sessions (Module 12, opt-in)")
    g_auth.add_argument("-H", "--header", action="append", default=[], metavar="HDR", help="Custom HTTP header (repeatable)")
    g_auth.add_argument("--cookie", metavar="STR", help="Session cookie string for authenticated scans")
    g_auth.add_argument("--oast-url", metavar="URL", help="External OAST callback URL for Blind SSRF/XXE/Templates")
    g_auth.add_argument("--oast-poll-url", metavar="URL", help="Optional polling endpoint for external OAST callbacks")
    g_auth.add_argument("--oast-listen", metavar="HOST:PORT", help="Start built-in local OAST HTTP listener (e.g. 127.0.0.1:8899)")
    g_auth.add_argument("--oast-public-url", metavar="URL", help="Public advertised URL for local OAST listener behind NAT")
    g_auth.add_argument("--oast-server", metavar="URL", help="Operator-owned external OAST server URL (modern alias of --oast-url; supports {{token}} placeholder); nothing is sent to any third party unless you configure this")
    g_auth.add_argument("--oast-token-env", metavar="NAME", help="Name of the environment variable holding the OAST poll auth token (never pass the token itself on the command line)")
    g_auth.add_argument("--oast-poll-interval", type=float, default=0.25, metavar="SEC", help="External OAST poll interval seconds (default: 0.25)")

    g_net = parser.add_argument_group("Performance & Network")
    g_net.add_argument("--threads", type=int, default=DEFAULT_THREADS, metavar="N", help=f"Concurrent worker threads (default: {DEFAULT_THREADS})")
    g_net.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, metavar="SEC", help=f"HTTP timeout in seconds (default: {DEFAULT_TIMEOUT})")
    g_net.add_argument("--delay", type=float, default=DEFAULT_DELAY, metavar="SEC", help="Delay between HTTP requests in seconds")
    g_net.add_argument("-p", "--proxy", metavar="URL", help="Upstream HTTP proxy (e.g. http://127.0.0.1:8080)")
    g_net.add_argument("--async-http", action="store_true", help="Use pure-stdlib asyncio batch worker for high-throughput scans")
    g_net.add_argument("--http2", action="store_true", help="Enable HTTP/2 multiplexing ([http2] extra)")
    g_net.add_argument("--profile-scan", action="store_true", help="Print per-module performance & bottleneck table after scan")

    g_rep = parser.add_argument_group("Reporting & Branding")
    g_rep.add_argument("-o", "--output", default="reports", metavar="DIR", help="Output directory for reports (default: reports)")
    g_rep.add_argument("--format", choices=["all", "full", "md", "json", "html", "sarif", "junit", "csv", "sbom"], default="all", metavar="FMT", help="Export format: all|full|md|json|html|sarif|junit|csv|sbom")
    g_rep.add_argument("--org-name", default="", metavar="NAME", help="Client/organization name for HTML/MD/Diff/Workspace branding")
    g_rep.add_argument("--report-title", default="", metavar="TITLE", help="Custom report title for executive deliverables")
    g_rep.add_argument("--summary-md", metavar="FILE", help="Write concise GFM CI/PR summary Markdown to file")
    g_rep.add_argument("--github-summary", action="store_true", help="Append GFM audit summary to $GITHUB_STEP_SUMMARY")

    g_ci = parser.add_argument_group("CI/CD Diff, Baseline & Issue Tracking")
    g_ci.add_argument("--diff", metavar="BASE_JSON", help="Compare scan against baseline JSON & export HTML/MD/Delta SARIF")
    g_ci.add_argument("--diff-reports", nargs=2, metavar=("OLD", "NEW"), help="Compare two saved JSON reports offline and exit")
    g_ci.add_argument("--fail-on", choices=["none", "critical", "high", "medium", "low"], default="none", metavar="SEV", help="Exit code 2 if findings >= SEV (none|critical|high|medium|low)")
    g_ci.add_argument("--fail-on-new", action="store_true", help="With --diff, fail only on new/regressed findings >= --fail-on")
    g_ci.add_argument("--ignore", metavar="FILE", help="Baseline suppression JSON (.websentinel-ignore.json)")
    g_ci.add_argument("--export-ignore", metavar="FILE", help="Export .websentinel-ignore.json from triage DB or --from-report")
    g_ci.add_argument("--from-report", metavar="JSON", help="Source JSON report for --export-ignore")
    g_ci.add_argument("--ignore-add", action="append", default=[], metavar="FP", help="Add finding fingerprint to --ignore file and exit")
    g_ci.add_argument("--ignore-reason", default="", metavar="TEXT", help="Reason note for --ignore-add or --export-ignore")
    g_ci.add_argument("--export-issues", choices=list(ISSUE_PROVIDERS), metavar="PROVIDER", help="Export deduped tickets to tracker: github|gitlab|jira")
    g_ci.add_argument("--issues-min-severity", choices=["critical", "high", "medium", "low"], default="high", metavar="SEV", help="Min severity for --export-issues: critical|high|medium|low")
    g_ci.add_argument("--issues-dry-run", action="store_true", help="Preview --export-issues tickets without creating them")
    g_ci.add_argument("--issues-from-report", metavar="JSON", help="Export tickets offline from a saved JSON report and exit")

    g_ws = parser.add_argument_group("Workspaces, Monitoring & Notifications")
    g_ws.add_argument("--workspace", default=DEFAULT_WORKSPACE, metavar="NAME", help="Multi-target workspace name in SQLite (default: default)")
    g_ws.add_argument("--list-workspaces", action="store_true", help="List SQLite workspaces with risk rollups and exit")
    g_ws.add_argument("--workspace-report", metavar="NAME", help="Export consolidated HTML/MD/JSON workspace report and exit")
    g_ws.add_argument("--workspace-trends", metavar="NAME", help="Show multi-target remediation deltas & risk trends for workspace")
    g_ws.add_argument("--workspace-digest", metavar="NAME", help="Preview or send consolidated workspace digest via --notify")
    g_ws.add_argument("--db", metavar="FILE", help="SQLite history/triage/checkpoint DB path (default: <output>/websentinel.db)")
    g_ws.add_argument("--watch", type=int, default=0, metavar="MIN", help="Continuous watch mode: re-scan every N minutes & alert on delta")
    g_ws.add_argument("--notify", action="append", default=[], choices=["telegram", "discord", "slack", "webhook", "all"], metavar="CHAN", help="Send scan/diff alert to: telegram|discord|slack|webhook|all")

    g_ui = parser.add_argument_group("Web Dashboard & Output")
    g_ui.add_argument("--web", action="store_true", help="Launch interactive browser Web Dashboard")
    g_ui.add_argument("--host", default="127.0.0.1", metavar="ADDR", help="Web Dashboard bind address (default: 127.0.0.1)")
    g_ui.add_argument("--lan", action="store_true", help="LAN mode for phone access: bind 0.0.0.0, print the phone URL, auto-generate an auth token if none is set (same Wi-Fi required)")
    g_ui.add_argument("--port", type=int, default=8765, metavar="PORT", help="Web Dashboard port (default: 8765)")
    g_ui.add_argument("--auth-token", default=None, metavar="TOKEN", help="Optional Bearer token for Web Dashboard (or WEBSENTINEL_UI_TOKEN)")
    g_ui.add_argument("--no-browser", action="store_true", help="Do not auto-open browser when starting --web")
    g_ui.add_argument("-q", "--quiet", action="store_true", help="Minimal output: suppress banner and verbose headers")
    g_ui.add_argument("--no-color", action="store_true", help="Disable ANSI colors (also honors NO_COLOR env)")
    g_ui.add_argument("-V", "--version", action="store_true", help="Show version and active capabilities and exit")
    return parser


def main():
    enable_unicode_output()
    parser = build_arg_parser()
    args = parser.parse_args()
    configure_ui(no_color=True if args.no_color else None, quiet=args.quiet)

    if args.version:
        print(f"Web-Sentinel v{VERSION} ({format_capabilities_summary(detect_capabilities())})")
        return

    if args.list_modules:
        print_table(
            ["ID", "Module", "Category", "Description"],
            [[m[0], m[1], m[2], m[3]] for m in MODULE_CATALOG],
            title=f"Web-Sentinel Audit Modules ({len(MODULE_CATALOG)})",
        )
        return

    try:
        args = _apply_config_profile(args)
    except Exception as exc:
        print_danger(f"Failed to load configuration: {exc}")
        sys.exit(1)

    configure_ui(no_color=True if args.no_color else None, quiet=args.quiet)

    if args.ignore_add:
        try:
            fps = _split_csv(args.ignore_add)
            reason = (args.ignore_reason or "").strip() or "accepted-risk"
            entries = [build_ignore_entry(fp, reason=reason) for fp in fps]
            out_path = args.ignore or ".websentinel-ignore.json"
            res = save_ignore_rules(out_path, entries)
            print_success(
                f"Suppression baseline updated: +{res['added']} rule(s) (total {res['total']}) -> {res['path']}"
            )
            return
        except Exception as exc:
            print_danger(f"Failed to add suppression rule: {exc}")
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
                f"Baseline exported from {source_label}: +{res['added']} rule(s) (total {res['total']}) -> {res['path']}"
            )
            return
        except Exception as exc:
            print_danger(f"Failed to export suppression baseline: {exc}")
            sys.exit(1)

    try:
        ignore_rules = load_ignore_rules(args.ignore) if args.ignore else []
    except Exception as exc:
        print_danger(f"Failed to load ignore rules: {exc}")
        sys.exit(1)

    if args.update_templates:
        try:
            res = update_templates_from_source(args.update_templates, dest_dir=args.templates_dir, proxy=args.proxy)
            print_success(
                f"Templates updated: {res['installed']} installed, {res['rejected']} rejected -> {res['dest_dir']}"
            )
            return
        except Exception as exc:
            print_danger(f"Template update failed: {exc}")
            sys.exit(1)

    if args.list_wordlists:
        wprofs = list_wordlist_profiles()
        print_table(
            ["Profile", "Paths", "Name", "Description"],
            [[w["id"], str(w["count"]), w["name"], w["description"]] for w in wprofs],
            title=f"Curated Wordlist Profiles ({len(wprofs)})",
        )
        return

    if args.issues_from_report:
        if not args.export_issues:
            print_danger("--issues-from-report requires --export-issues {github,gitlab,jira}.")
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
                f"Issue export ({args.export_issues}, {mode_tag}) completed for {meta['target']}: "
                f"eligible={exp_res['eligible']}, created={exp_res['created_count']}, "
                f"skipped_dup={exp_res['skipped_duplicates']}, preview={len(exp_res['preview'])}"
            )
            return
        except Exception as exc:
            print_danger(f"Failed to export issues from report: {exc}")
            sys.exit(1)

    if args.list_workspaces:
        db_path_ws = args.db or os.path.join(args.output, "websentinel.db")
        ws_store = SentinelStore(db_path_ws)
        ws_list = ws_store.list_workspaces()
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
        print_table(
            ["Workspace", "Targets", "Scans", "Risk", "Findings", "Description"],
            rows,
            title=f"Workspaces ({len(ws_list)}) · {db_path_ws}",
        )
        return

    if args.workspace_report:
        try:
            db_path_ws = args.db or os.path.join(args.output, "websentinel.db")
            ws_store = SentinelStore(db_path_ws)
            ws_summary = ws_store.get_workspace_summary(args.workspace_report)
            if not ws_summary:
                print_danger(f"Workspace '{args.workspace_report}' not found in {db_path_ws}.")
                sys.exit(1)
            saved = save_workspace_reports(
                ws_summary,
                output_dir=args.output,
                org_name=args.org_name,
                report_title=args.report_title,
            )
            print_success(
                f"Workspace report '{ws_summary['name']}' exported "
                f"({ws_summary['target_count']} target(s), Risk {ws_summary['risk_score']}/100, {ws_summary['total_findings']} finding(s)):"
            )
            for p in saved:
                print_info(p)
            return
        except Exception as exc:
            print_danger(f"Failed to export workspace report: {exc}")
            sys.exit(1)

    if args.new_template:
        try:
            res = scaffold_template(args.new_template, dest_dir=args.templates_dir)
            print_success(f"Scaffolded validated Engine v4 template '{res['id']}' -> {res['path']}")
            return
        except Exception as exc:
            print_danger(f"Failed to scaffold template: {exc}")
            sys.exit(1)

    if args.new_plugin:
        try:
            res = scaffold_plugin(args.new_plugin, dest_dir=args.plugins_dir)
            print_success(f"Scaffolded AuditPlugin '{res['id']}' ({res['class_name']}) -> {res['path']}")
            return
        except Exception as exc:
            print_danger(f"Failed to scaffold plugin: {exc}")
            sys.exit(1)

    if args.list_plugins or args.validate_plugins:
        report = validate_plugins(args.plugins_dir)
        rows = [
            [p["id"], p["name"], p["kind"], "OK", p["source"]]
            for p in report["valid"]
        ]
        for err in report["errors"]:
            rows.append([err["id"], "-", "-", "FAIL", f"{err['source']}: {'; '.join(err['errors'])}"])
        if rows:
            print_table(
                ["Plugin ID", "Name", "Kind", "Status", "Source / Error"],
                rows,
                title=f"Web-Sentinel Plugins ({len(report['valid'])} valid, {len(report['errors'])} error)",
            )
        else:
            print_info("No plugins discovered (use --plugins-dir <dir> or --new-plugin <id>).")
        if args.validate_plugins and not report["ok"]:
            sys.exit(1)
        return

    if args.workspace_trends:
        db_path_ws = args.db or os.path.join(args.output, "websentinel.db")
        ws_store = SentinelStore(db_path_ws)
        trends = ws_store.get_workspace_trends(args.workspace_trends)
        if not trends:
            print_danger(f"Workspace '{args.workspace_trends}' not found in {db_path_ws}.")
            sys.exit(1)
        rem = trends["remediation_summary"]
        sign = "+" if rem["net_risk_delta"] > 0 else ""
        print_kv_panel(
            f"Workspace Trends · {trends['workspace']}",
            [
                ("Workspace Risk", f"{trends['risk_score']}/100 ({trends['target_count']} target(s), {trends['total_findings']} findings)"),
                ("Remediation Delta", f"+{rem['total_new']} new · {rem['total_regressed']} regressed · -{rem['total_fixed']} fixed (net risk {sign}{rem['net_risk_delta']})"),
                ("Target Posture", f"{rem['improving_targets']} improving · {rem['regressing_targets']} regressing · {rem['stable_targets']} stable"),
            ],
        )
        rows = [
            [
                t["domain"],
                str(t["previous_risk_score"]),
                str(t["current_risk_score"]),
                (f"+{t['risk_delta']}" if t["risk_delta"] > 0 else str(t["risk_delta"])),
                f"+{t['new']}",
                f"-{t['fixed']}",
                str(t["regressed"]),
            ]
            for t in trends["targets_delta"]
        ]
        if rows:
            print_table(["Domain", "Prev Risk", "Curr Risk", "Delta", "New", "Fixed", "Regressed"], rows)
        return

    if args.workspace_digest:
        try:
            db_path_ws = args.db or os.path.join(args.output, "websentinel.db")
            ws_store = SentinelStore(db_path_ws)
            channels = list(args.notify or [])
            res = dispatch_workspace_digest(
                ws_store,
                args.workspace_digest,
                notify_channels=channels,
                proxy=args.proxy,
                dry_run=(not channels),
            )
            mode = "live" if channels else "preview"
            rem = res.get("remediation_summary") or {}
            print_success(
                f"Workspace digest ({res['workspace']}, {mode}): Risk {res['risk_score']}/100, "
                f"{res['target_count']} target(s), {res['total_findings']} finding(s), "
                f"+{rem.get('total_new', 0)} new / -{rem.get('total_fixed', 0)} fixed"
            )
            return
        except Exception as exc:
            print_danger(f"Failed to generate workspace digest: {exc}")
            sys.exit(1)

    if args.list_packs:
        packs = list_template_packs(
            extra_dirs=[args.templates_dir] if args.templates_dir else None,
            packs_dirs=[args.packs_dir] if args.packs_dir else None,
        )
        rows = [
            [p["id"], str(p["count"]), ("Custom" if p.get("custom") else "Built-in"), p["name"], p["description"]]
            for p in packs
        ]
        print_table(
            ["Pack ID", "Rules", "Source", "Name", "Description"],
            rows,
            title=f"Template Packs ({len(packs)})",
        )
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
                f"Diff completed ({prev_meta['name']} -> {curr_meta['name']}): "
                f"+{ds['new']} new, {ds['regressed']} regressed, -{ds['fixed']} fixed, {ds['unchanged']} unchanged "
                f"(Risk {risk['previous_risk_score']} -> {risk['current_risk_score']}, {sign}{risk['risk_delta']})"
            )
            for p in saved:
                print_info(p)
            if args.fail_on and args.fail_on.lower() != "none" and diff_fail_on_triggered(delta, args.fail_on):
                print_danger(f"Diff threshold --fail-on '{args.fail_on}' triggered. Exiting with code 2.")
                sys.exit(2)
            return
        except Exception as exc:
            print_danger(f"Failed to compare reports: {exc}")
            sys.exit(1)

    if args.validate_templates:
        sys.exit(_validate_all_templates(args.templates_dir))

    caps_summary = format_capabilities_summary()

    if args.web:
        from webui.server import serve

        banner(capabilities=caps_summary)
        serve(
            host=args.host,
            port=args.port,
            output_dir=args.output,
            open_browser=not args.no_browser,
            auth_token=args.auth_token,
            db_path=args.db,
            plugins_dir=args.plugins_dir,
            lan=args.lan,
        )
        return

    db_path = args.db or os.path.join(args.output, "websentinel.db")
    store = SentinelStore(db_path)

    if args.resume:
        ckpt = store.load_checkpoint(args.resume)
        if not ckpt:
            print_danger(f"Checkpoint '{args.resume}' not found in {db_path}.")
            sys.exit(1)
        banner(capabilities=caps_summary)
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

    banner(capabilities=caps_summary)
    selected = _split_csv(args.modules)

    if args.watch and args.watch > 0:
        watch_loop(
            args.watch,
            lambda _iter: _run_batch(targets, selected, args, ignore_rules, store, watch_mode=True),
        )
        return

    worst_fail = _run_batch(targets, selected, args, ignore_rules, store, watch_mode=False)
    if worst_fail:
        print_danger(f"Threshold --fail-on '{args.fail_on}' triggered. Exiting with code 2.")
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
