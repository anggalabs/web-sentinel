"""
Web-Sentinel Web Dashboard v2 (Pure Python Standard Library).

Upgrades in v4.0:
- Concurrent multi-scan worker pool with thread-scoped StdoutRouter (no interleaved logs)
- Cooperative mid-module scan cancellation via ScanContext.cancel_event
- Real-time Server-Sent Events (SSE) endpoint (/api/jobs/<id>/stream) + polling fallback
- SQLite persistence (scan history, risk trends, finding triage, monitoring schedules)
- Background ScheduleRunner for continuous diff-alert monitoring
- Custom template validator & saver (/api/templates/validate, POST /api/templates)
- Optional Bearer / query token authentication (--auth-token / WEBSENTINEL_UI_TOKEN)
"""

import os
import re
import ipaddress
import secrets
import socket
import sys
import hmac
import json
import time
import uuid
import queue
import threading
import traceback
import webbrowser
from datetime import datetime
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote, quote

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from core.config import DEFAULT_TIMEOUT, DEFAULT_THREADS, DEFAULT_DELAY, VERSION, WORDLIST_PROFILES, list_wordlist_profiles  # noqa: E402
from core.capabilities import detect_capabilities  # noqa: E402
from core.concurrency import ScanCancelled, set_thread_sink, get_thread_sink  # noqa: E402
from core.checkpoint import save_scan_checkpoint, restore_context_state, clear_scan_checkpoint  # noqa: E402
from core.plugin_loader import discover_plugins, execute_plugin, scaffold_plugin, validate_plugins  # noqa: E402
from core.traffic_import import parse_har_data, parse_burp_xml_data, summarize_traffic_bundle  # noqa: E402
from core.http_client import parse_cli_headers  # noqa: E402
from core.coverage import assess_scan_coverage  # noqa: E402
from core.scope import ScopePolicy, load_scope_file  # noqa: E402
from core.issues import IssueExporter  # noqa: E402
from core.auth import load_auth_profile  # noqa: E402
from core.oast import OastClient, build_external_oast_client
from core.nuclei_import import import_nuclei_templates  # noqa: E402
from core.config_profile import export_ignore_from_triage  # noqa: E402
from core.reporter import Reporter, render_workspace_report_html, render_workspace_report_markdown  # noqa: E402
from core.diff import (  # noqa: E402
    diff_findings,
    render_diff_html,
    render_diff_markdown,
    render_diff_sarif,
    summarize_diff_risk,
)
from core.storage import SentinelStore, compute_risk_score, DEFAULT_WORKSPACE, normalize_workspace  # noqa: E402
from core.topology import build_topology  # noqa: E402
from core.monitor import ScheduleRunner, evaluate_and_alert_diff, dispatch_workspace_digest  # noqa: E402
from core.ui import print_info, print_kv_panel, print_success, print_warning, style, Colors  # noqa: E402
from modules.templates_scanner import (  # noqa: E402
    validate_template,
    parse_template_text,
    list_template_packs,
    resolve_template_packs,
    template_matches_pack,
    TEMPLATE_PACKS,
    TEMPLATE_EXTENSIONS,
)

UI_VERSION = VERSION
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
TEMPLATES_DIR = os.path.join(ROOT_DIR, "templates")

SAFE_REPORT_NAME = re.compile(r"^[A-Za-z0-9._\-]+\.(json|md|html|sarif|xml|csv)$")
SAFE_STATIC_NAME = re.compile(r"^[A-Za-z0-9._\-]+\.(html|css|js|svg|webmanifest)$")
SAFE_TEMPLATE_ID = re.compile(r"^[A-Za-z0-9_\-]{2,64}$")
TARGET_REGEX = re.compile(r"^(https?://)?[A-Za-z0-9.\-_\[\]:]+(/\S*)?$")

STATIC_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".webmanifest": "application/manifest+json; charset=utf-8",
}
REPORT_TYPES = {
    ".json": "application/json; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".sarif": "application/json; charset=utf-8",
    ".xml": "application/xml; charset=utf-8",
    ".csv": "text/csv; charset=utf-8",
}

APP_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "manifest-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)
REPORT_CSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'"

MODULES = [
    {"id": "1", "key": "Subdomain Enumeration", "name": "Subdomain Enumeration", "short": "Subdomain",
     "kind": "passive", "desc": "OSINT (crt.sh, Wayback, OTX, HackerTarget, RapidDNS), DNS wildcard-safe & Live Web Prober."},
    {"id": "2", "key": "Port Scanner", "name": "Port & Service Scanner", "short": "Ports",
     "kind": "active", "desc": "Probe banner-first pada port web & infrastruktur populer."},
    {"id": "3", "key": "Security Headers & Tech", "name": "Security Headers & Tech Stack", "short": "Headers",
     "kind": "passive", "desc": "Audit kualitas security headers, WAF, cookie flags & versi teknologi."},
    {"id": "4", "key": "Web Crawler", "name": "Spider, Secrets & API Discovery", "short": "Crawler",
     "kind": "active", "desc": "Crawler paralel, Next.js/SourceMap secret mining, CSRF, OpenAPI (JSON/YAML), GraphQL & param mining."},
    {"id": "5", "key": "Directory Fuzzer", "name": "Sensitive Files & Dir Fuzzer", "short": "Fuzzer",
     "kind": "active", "desc": "File sensitif & direktori dengan kalibrasi soft-404 & deteksi SPA fallback."},
    {"id": "6", "key": "Misconfiguration Audit", "name": "Misconfiguration Audit", "short": "Misconfig",
     "kind": "active", "desc": "CORS, clickjacking & HTTP methods berisiko (OPTIONS/TRACE)."},
    {"id": "7", "key": "Template Vulnerability Audit", "name": "Template Scanner v4 (63 Rules)", "short": "Templates",
     "kind": "active", "desc": "Engine v4 (JSON+YAML): payloads matrix, safe DSL matcher, multi-step, extractor, size/duration/OAST & custom rules."},
    {"id": "8", "key": "Threat Intelligence & CVE Hunter", "name": "Threat Intel & CVE Hunter", "short": "Threat Intel",
     "kind": "passive", "desc": "Shodan InternetDB + OSV.dev (JS library & server banner CVSS).", "depends": ["3"]},
    {"id": "9", "key": "DAST Injection Audit", "name": "Active DAST Injection", "short": "DAST",
     "kind": "intrusive", "desc": "Context-aware XSS, SQLi/ORM/NoSQL, LFI, Open Redirect, SSTI, Cloud IMDS & OAST Blind SSRF/XXE.",
     "depends": ["4"]},
    {"id": "10", "key": "TLS/SSL Audit", "name": "TLS/SSL & Certificate Audit", "short": "TLS/SSL",
     "kind": "passive", "desc": "Audit sertifikat, masa berlaku, SAN subdomain, protokol & cipher TLS."},
    {"id": "11", "key": "DNS & Email Security", "name": "DNS & Email Hygiene", "short": "DNS/Email",
     "kind": "passive", "desc": "Audit SPF, DMARC, CAA, redundansi NS, dangling CNAME & verifikasi HTTP Subdomain Takeover."},
    {"id": "12", "key": "Authentication & Access Control", "name": "Auth, JWT & Access Control", "short": "Auth/JWT",
     "kind": "active", "desc": "Audit JWT pasif & aktif (alg:none/tamper), BOLA/IDOR, differential AuthZ & optional BFLA write probes.", "depends": ["4"]},
]
MODULE_IDS = [m["id"] for m in MODULES]
MODULE_BY_ID = {m["id"]: m for m in MODULES}

PRESETS = [
    {"id": "recon", "name": "Recon Pasif", "modules": ["1", "3", "8", "10", "11"], "profile": "appsec",
     "desc": "Pengintaian minim-noise: subdomain, headers, CVE, TLS & DNS hygiene."},
    {"id": "web", "name": "Audit Web", "modules": ["3", "4", "5", "6", "7", "10"], "profile": "appsec",
     "desc": "Audit aplikasi web lengkap tanpa injeksi payload aktif."},
    {"id": "api", "name": "API & Auth", "modules": ["3", "4", "7", "9", "12"], "profile": "appsec",
     "desc": "OpenAPI/GraphQL, template v4, DAST JSON & Access-Control / JWT audit."},
    {"id": "bounty", "name": "Bug Bounty", "modules": ["1", "4", "5", "6", "7", "9", "11", "12"], "profile": "bugbounty",
     "desc": "High-signal Bug Bounty: recon prioritas, takeover, JS secrets, DAST, BOLA/JWT tanpa noise N/A."},
    {"id": "critical", "name": "Critical Hunt", "modules": ["1", "3", "4", "5", "6", "7", "9", "11", "12"], "profile": "critical",
     "desc": "Berburu critical: template exposure critical/high, DAST prioritas (upload/mass assignment/prototype pollution), auth/BOLA, takeover & exploit chaining."},
    {"id": "full", "name": "Full Pipeline", "modules": list(MODULE_IDS), "profile": "appsec",
     "desc": "Seluruh modul 1-12 dengan korelasi hasil antar modul."},
]

PROFILES = ("appsec", "bugbounty", "critical")
REPORT_FORMATS = ("all", "full", "json", "html", "md", "sarif", "junit", "csv", "sbom", "none")
FINAL_STATES = ("done", "cancelled", "error")


# ---------------------------------------------------------------------------
# Thread-scoped Stdout capture (enables concurrent scans cleanly)
# ---------------------------------------------------------------------------
class StdoutRouter:
    """Tee for sys.stdout that routes prints per thread via core.concurrency thread sinks."""

    def __init__(self, original):
        self.original = original
        self.sink = None  # optional fallback sink

    def write(self, text):
        if not isinstance(text, str):
            text = str(text)
        try:
            self.original.write(text)
        except Exception:
            pass
        sink = get_thread_sink() or self.sink
        if sink is not None:
            sink.append_log(text)
        return len(text)

    def flush(self):
        try:
            self.original.flush()
        except Exception:
            pass

    def isatty(self):
        return False

    def __getattr__(self, name):
        return getattr(self.original, name)


def install_stdout_router() -> StdoutRouter:
    if isinstance(sys.stdout, StdoutRouter):
        return sys.stdout
    original = sys.stdout
    try:
        original.reconfigure(errors="replace")
    except Exception:
        pass
    router = StdoutRouter(original)
    sys.stdout = router
    return router


# ---------------------------------------------------------------------------
# Scan jobs & concurrent JobManager
# ---------------------------------------------------------------------------
class ScanJob:
    MAX_LOG_LINES = 5000

    def __init__(self, target: str, modules: list, options: dict, schedule_id: str = None,
                 notify_channels: list = None, resume_checkpoint: dict = None):
        self.id = (resume_checkpoint["scan_id"] if resume_checkpoint else uuid.uuid4().hex[:12])
        self.target = target
        self.modules = modules
        self.options = options
        self.schedule_id = schedule_id
        self.notify_channels = list(notify_channels or [])
        self.resume_checkpoint = resume_checkpoint
        self.domain = None
        self.url = None
        self.status = "queued"
        self.current = None
        self.completed = []
        self.failed = {}
        self.error = None
        self.saved_files = []
        self.telemetry = {}
        self.created = time.time()
        self.started = None
        self.finished = None
        self.cancel_event = threading.Event()
        self.results_version = 0
        self.results = {"modules": {}, "findings": [], "counts": _empty_counts()}
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)  # wakes SSE listeners immediately
        self._lines = []
        self._partial = ""
        self._dropped = 0

    def _notify(self):
        self._cond.notify_all()

    def append_log(self, text: str):
        with self._cond:
            data = (self._partial + text).replace("\r\n", "\n").replace("\r", "\n")
            parts = data.split("\n")
            self._partial = parts.pop()
            self._lines.extend(parts)
            overflow = len(self._lines) - self.MAX_LOG_LINES
            if overflow > 0:
                del self._lines[:overflow]
                self._dropped += overflow
            if parts:
                self._notify()

    def flush_log(self):
        with self._cond:
            if self._partial:
                self._lines.append(self._partial)
                self._partial = ""
            self._notify()

    def log_since(self, since: int):
        with self._lock:
            start = max(since, self._dropped) - self._dropped
            lines = self._lines[start:]
            return lines, self._dropped + len(self._lines), self._dropped

    def wait_update(self, since: int, rv: int, last_state_key: tuple, timeout: float = 2.0):
        """Block until new log lines, results, or status change occur (used by SSE)."""
        with self._cond:
            def _changed():
                nxt = self._dropped + len(self._lines)
                st = (self.status, self.current, len(self.completed), self.cancel_event.is_set())
                return nxt > since or self.results_version != rv or st != last_state_key or self.status in FINAL_STATES

            if not _changed():
                self._cond.wait(timeout=timeout)

    def snapshot_results(self, reporter: Reporter, telemetry: dict = None):
        modules = json.loads(json.dumps(reporter.report_data.get("modules", {}), default=str))
        profiling = json.loads(json.dumps(reporter.report_data.get("profiling", {}), default=str))
        coverage = json.loads(json.dumps(reporter.report_data.get("coverage", {}), default=str))
        findings = reporter.extract_security_findings()
        counts = reporter.summarize_severities(findings)
        compliance = reporter.compliance_summary(findings)
        with self._cond:
            self.results = {
                "modules": modules,
                "findings": findings,
                "counts": counts,
                "compliance": compliance,
                "profiling": profiling,
                "coverage": coverage,
            }
            if telemetry is not None:
                self.telemetry = dict(telemetry)
            self.results_version += 1
            self._notify()

    def summary(self) -> dict:
        with self._lock:
            counts = dict(self.results["counts"])
            tel = dict(self.telemetry)
        return {
            "id": self.id,
            "target": self.target,
            "domain": self.domain,
            "url": self.url,
            "modules": self.modules,
            "status": self.status,
            "current": self.current,
            "completed": list(self.completed),
            "failed": dict(self.failed),
            "error": self.error,
            "created": self.created,
            "started": self.started,
            "finished": self.finished,
            "counts": counts,
            "risk_score": compute_risk_score(counts),
            "telemetry": tel,
            "saved_files": [os.path.basename(p) for p in self.saved_files],
            "cancel_requested": self.cancel_event.is_set(),
            "options": {
                "profile": self.options.get("profile", "appsec"),
                "workspace": self.options.get("workspace", DEFAULT_WORKSPACE),
                "threads": self.options.get("threads"),
                "timeout": self.options.get("timeout"),
                "delay": self.options.get("delay"),
                "format": self.options.get("format"),
                "proxy": self.options.get("proxy"),
                "wordlist": self.options.get("wordlist"),
                "wordlist_profile": self.options.get("wordlist_profile"),
                "has_scope_policy": bool(self.options.get("scope_rules")),
                "org_name": self.options.get("org_name") or "",
                "report_title": self.options.get("report_title") or "",
                "exclude": list(self.options.get("exclude") or []),
                "blind": not self.options.get("no_blind"),
                "max_sub_scan": self.options.get("max_sub_scan", 5),
                "max_pages": self.options.get("max_pages", 30),
                "max_scripts": self.options.get("max_scripts", 40),
                "http2": bool(self.options.get("http2")),
                "async_http": bool(self.options.get("async_http")),
                "spa": bool(self.options.get("spa")),
                "authz_write_probes": bool(self.options.get("authz_write_probes")),
                "csrf_verify": bool(self.options.get("csrf_verify")),
                "session_replay": bool(self.options.get("session_replay")),
                "oast_enabled": bool(self.options.get("oast_url") or self.options.get("oast_listen")),
                "has_auth_profile": bool(self.options.get("auth_profile")),
                "has_secondary_auth": bool(self.options.get("auth_profile_secondary")),
                "has_imported_subdomains": bool(self.options.get("import_subdomains")),
                "has_imported_urls": bool(self.options.get("import_urls")),
                "has_imported_har": bool(self.options.get("import_har")),
                "has_imported_burp": bool(self.options.get("import_burp")),
                "enabled_plugins": list(self.options.get("enabled_plugins") or []),
                "tags": list(self.options.get("tags") or []),
                "template_packs": list(self.options.get("template_packs") or []),
                "severity": list(self.options.get("severity") or []),
                "auth_headers": len(self.options.get("headers") or []) + (1 if self.options.get("cookie") else 0),
            },
        }

    def detail(self, since: int = 0, results_version: int = -1) -> dict:
        data = self.summary()
        lines, nxt, dropped = self.log_since(since)
        data["log"] = {"lines": lines, "next": nxt, "dropped": dropped}
        with self._lock:
            data["results_version"] = self.results_version
            if results_version != self.results_version:
                data["results"] = self.results
        return data


def _empty_counts() -> dict:
    return {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}


class JobManager:
    """Runs multiple scan jobs concurrently using thread-scoped stdout routing."""

    MAX_JOBS = 100

    def __init__(
        self,
        output_dir: str,
        router: StdoutRouter,
        store: SentinelStore = None,
        custom_templates_dir: str = None,
        plugins_dir: str = None,
        max_concurrent: int = 2,
    ):
        self.output_dir = output_dir
        self.router = router
        self.store = store
        self.custom_templates_dir = custom_templates_dir
        self.plugins_dir = plugins_dir
        self.max_concurrent = max(1, int(max_concurrent or 2))
        self.jobs = OrderedDict()
        self._queue = queue.Queue()
        self._lock = threading.Lock()
        self._workers = []
        for idx in range(self.max_concurrent):
            t = threading.Thread(target=self._work, name=f"ws-scan-worker-{idx + 1}", daemon=True)
            t.start()
            self._workers.append(t)

    def submit(self, job: ScanJob) -> ScanJob:
        with self._lock:
            self.jobs[job.id] = job
            while len(self.jobs) > self.MAX_JOBS:
                oldest = next((j for j in self.jobs.values() if j.status in FINAL_STATES), None)
                if oldest is None:
                    break
                del self.jobs[oldest.id]
        self._queue.put(job)
        return job

    def get(self, job_id: str):
        with self._lock:
            return self.jobs.get(job_id)

    def list(self) -> list:
        with self._lock:
            jobs = list(self.jobs.values())
        return [j.summary() for j in reversed(jobs)]

    def cancel(self, job: ScanJob):
        job.cancel_event.set()
        if job.status == "queued":
            job.status = "cancelled"
            job.finished = time.time()
        with job._cond:
            job._notify()

    def status(self) -> dict:
        with self._lock:
            jobs = list(self.jobs.values())
        running_list = [j.summary() for j in jobs if j.status == "running"]
        return {
            "running": running_list[0] if running_list else None,
            "running_jobs": running_list,
            "running_count": len(running_list),
            "max_concurrent": self.max_concurrent,
            "queued": sum(1 for j in jobs if j.status == "queued"),
            "total": len(jobs),
        }

    def _work(self):
        while True:
            job = self._queue.get()
            try:
                if job.cancel_event.is_set():
                    if job.status != "cancelled":
                        job.status = "cancelled"
                        job.finished = time.time()
                    with job._cond:
                        job._notify()
                    continue
                self._run(job)
            except Exception:  # pragma: no cover - defensive
                job.status = "error"
                job.error = traceback.format_exc(limit=3)
                job.finished = time.time()
                with job._cond:
                    job._notify()

    def _run(self, job: ScanJob):
        import sentinel

        job.status = "running"
        job.started = time.time()
        with job._cond:
            job._notify()

        set_thread_sink(job)
        ctx = None
        oast_client = None
        final_status = "error"
        try:
            opts = job.options
            profile = str(opts.get("profile") or "appsec").lower()
            workspace = normalize_workspace(opts.get("workspace") or DEFAULT_WORKSPACE)
            domain, url = sentinel.clean_target(job.target)
            job.domain, job.url = domain, url
            triage_map = self.store.get_triage_map() if self.store else {}

            _oast_server = opts.get("oast_server") or opts.get("oast_url")
            if _oast_server or opts.get("oast_listen"):
                if _oast_server and not opts.get("oast_listen"):
                    oast_client = build_external_oast_client(
                        server_url=_oast_server,
                        poll_url=opts.get("oast_poll_url"),
                        auth_token_env=opts.get("oast_token_env"),
                        proxy_url=opts.get("proxy"),
                        timeout=opts["timeout"],
                    )
                else:
                    oast_client = OastClient(
                        oast_url=_oast_server,
                        poll_url=opts.get("oast_poll_url"),
                        listen_addr=opts.get("oast_listen"),
                        public_url=opts.get("oast_public_url"),
                        proxy_url=opts.get("proxy"),
                        timeout=opts["timeout"],
                    )
                _osum = oast_client.safe_summary()
                if _osum.get("listen_url"):
                    print_info(f"OAST callback listener active at {_osum['listen_url']}")
                elif _osum.get("server_origin"):
                    print_info(f"OAST external callback configured: {_osum['server_origin']}")
            _extra_templates = []
            _nuclei_summary = {}
            if opts.get("nuclei_templates"):
                _imp = import_nuclei_templates([opts["nuclei_templates"]])
                _extra_templates = _imp.get("templates") or []
                _nuclei_summary = _imp.get("summary") or {}
                print_info(f"Nuclei import: {_nuclei_summary.get('imported',0)} imported, {_nuclei_summary.get('rejected',0)} rejected, {_nuclei_summary.get('duplicates',0)} duplicate(s).")

            scope_policy = load_scope_file(opts["scope_rules"]) if opts.get("scope_rules") else ScopePolicy()
            merged_exclude = list(opts.get("exclude") or [])
            for pe in scope_policy.path_excludes():
                if pe not in merged_exclude:
                    merged_exclude.append(pe)
            org_name = str(opts.get("org_name") or "").strip()
            report_title = str(opts.get("report_title") or "").strip()

            ctx = sentinel.ScanContext(
                domain=domain,
                url=url,
                reporter=Reporter(
                    target=domain,
                    triage_map=triage_map,
                    profile=profile,
                    workspace=workspace,
                    org_name=org_name,
                    report_title=report_title,
                ),
                proxy=opts.get("proxy"),
                wordlist=opts.get("wordlist"),
                wordlist_profile=opts.get("wordlist_profile"),
                default_headers=parse_cli_headers(opts.get("headers") or [], opts.get("cookie")),
                threads=opts["threads"],
                timeout=opts["timeout"],
                delay=opts["delay"],
                output_dir=self.output_dir,
                report_format=opts["format"],
                exclude=merged_exclude,
                scope_policy=scope_policy,
                enable_blind=not opts.get("no_blind"),
                max_sub_scan=opts.get("max_sub_scan", 15 if profile in ("bugbounty", "critical") else 5),
                max_pages=opts.get("max_pages", 60 if profile in ("bugbounty", "critical") else 30),
                max_scripts=opts.get("max_scripts", 40),
                profile=profile,
                workspace=workspace,
                org_name=org_name,
                report_title=report_title,
                templates_dir=self.custom_templates_dir,
                template_packs=list(opts.get("template_packs") or []),
                template_tags=list(opts.get("tags") or []),
                template_severities=list(opts.get("severity") or []),
                http2=bool(opts.get("http2")),
                async_http=bool(opts.get("async_http")),
                enable_spa=bool(opts.get("spa")),
                auth_profile=dict(opts.get("auth_profile") or {}),
                secondary_auth_profile=dict(opts.get("auth_profile_secondary") or {}),
                authz_write_probes=bool(opts.get("authz_write_probes")),
                csrf_active_probes=bool(opts.get("csrf_verify")),
                session_replay_probes=bool(opts.get("session_replay")),
                oast_client=oast_client,
                auth_crawl=bool(opts.get("auth_crawl")) or (profile == "critical" and bool(opts.get("auth_profile") or opts.get("auth_profile_secondary"))),
                critical_checks=not bool(opts.get("no_critical_checks")),
                extra_templates=_extra_templates,
                nuclei_import_summary=_nuclei_summary,
                plugins_dir=self.plugins_dir,
                cancel_event=job.cancel_event,
            )
            if job.resume_checkpoint:
                restore_context_state(ctx, job.resume_checkpoint.get("state") or {})
                job.completed = list(job.resume_checkpoint.get("completed_modules") or [])
                print_info(f"Melanjutkan scan dari checkpoint '{job.id}' (selesai: {', '.join(job.completed) or '-'})")
            if opts.get("import_subdomains"):
                sentinel.ingest_subdomains(ctx, opts["import_subdomains"], label="Web UI import")
            if opts.get("import_urls"):
                sentinel.ingest_urls(ctx, opts["import_urls"], label="Web UI import")
            if opts.get("import_har"):
                sentinel.ingest_har(ctx, opts["import_har"], label="Web UI HAR import")
            if opts.get("import_burp"):
                sentinel.ingest_burp(ctx, opts["import_burp"], label="Web UI Burp XML import")
            sentinel.prepare_auth(ctx)

            print_info(f"Web-Sentinel UI: scan dimulai untuk {Colors.BOLD}{url}{Colors.RESET} "
                       f"(profile={profile}, modul {', '.join(job.modules)})")

            for mid in job.modules:
                if mid in job.completed:
                    continue
                if job.cancel_event.is_set():
                    print_warning("Scan dihentikan oleh pengguna.")
                    break
                job.current = mid
                with job._cond:
                    job._notify()
                try:
                    sentinel.execute_module(mid, ctx, show_header=True)
                except ScanCancelled:
                    print_warning(f"Modul {mid} dihentikan oleh pengguna.")
                    break
                except Exception as exc:
                    job.failed[mid] = f"{type(exc).__name__}: {exc}"
                    print_warning(f"Modul {mid} gagal: {type(exc).__name__}: {exc}")
                    print(traceback.format_exc(limit=4))
                job.completed.append(mid)
                job.snapshot_results(ctx.reporter, ctx.telemetry.snapshot())
                save_scan_checkpoint(self.store, job.id, job.target, ctx, job.modules, job.completed)

            if not job.cancel_event.is_set():
                for plugin in discover_plugins(self.plugins_dir, enabled_ids=opts.get("enabled_plugins") or None):
                    if job.cancel_event.is_set():
                        break
                    execute_plugin(plugin, ctx)
                    job.snapshot_results(ctx.reporter, ctx.telemetry.snapshot())

            if (
                not job.cancel_event.is_set()
                and ("1" in job.completed or opts.get("import_subdomains"))
                and ctx.discovered_subdomains
            ):
                job.current = "subscan"
                with job._cond:
                    job._notify()
                try:
                    sentinel.deep_scan_subdomains(ctx)
                except ScanCancelled:
                    print_warning("Subdomain deep scan dihentikan.")
                except Exception as exc:
                    print_warning(f"Subdomain deep scan gagal: {type(exc).__name__}: {exc}")
                job.snapshot_results(ctx.reporter, ctx.telemetry.snapshot())

            job.current = None
            sentinel.finalize_critical_hunt(ctx)
            job.snapshot_results(ctx.reporter, ctx.telemetry.snapshot())
            if opts["format"] != "none" and ctx.reporter.report_data["modules"]:
                job.saved_files = sentinel.export_reports(ctx)
                for path in job.saved_files:
                    print_success(f"Laporan tersimpan: {path}")

            final_status = "cancelled" if job.cancel_event.is_set() else "done"
            if final_status == "done":
                clear_scan_checkpoint(self.store, job.id)
            print_success("Scan selesai." if final_status == "done" else "Scan dibatalkan; checkpoint & hasil parsial disimpan.")
        except Exception as exc:
            final_status = "error"
            job.error = f"{type(exc).__name__}: {exc}"
            print(traceback.format_exc(limit=4))
        finally:
            if oast_client is not None:
                try:
                    oast_client.close()
                except Exception:
                    pass
            job.current = None
            job.finished = time.time()
            if ctx is not None:
                tel = ctx.telemetry.snapshot()
                tel["profiling"] = ctx.profiler.summary()
                hdr_mod = ctx.reporter.report_data.get("modules", {}).get("Security Headers & Tech") or {}
                waf_det = hdr_mod.get("waf_detected") if isinstance(hdr_mod, dict) else None
                cov = assess_scan_coverage(tel, profiler=tel["profiling"], waf_detected=waf_det)
                tel["coverage"] = cov
                ctx.reporter.set_profile(tel["profiling"])
                ctx.reporter.set_coverage(cov)
                job.snapshot_results(ctx.reporter, tel)
                if self.store is not None:
                    try:
                        findings = job.results.get("findings", [])
                        counts = job.results.get("counts", _empty_counts())
                        self.store.save_scan(
                            scan_id=job.id,
                            target=job.target,
                            domain=job.domain or job.target,
                            url=job.url or job.target,
                            status=final_status,
                            modules=job.modules,
                            options=job.summary().get("options", {}),
                            counts=counts,
                            findings=findings,
                            telemetry=tel,
                            saved_files=[os.path.basename(p) for p in job.saved_files],
                            error=job.error,
                            created_at=job.created,
                            started_at=job.started,
                            finished_at=job.finished,
                            workspace=ctx.workspace,
                        )
                        if job.schedule_id and final_status == "done":
                            delta = evaluate_and_alert_diff(
                                self.store,
                                job.domain or job.target,
                                job.id,
                                findings,
                                notify_channels=job.notify_channels,
                                report_links=[os.path.abspath(p) for p in job.saved_files],
                                proxy=job.options.get("proxy"),
                            )
                            self.store.update_schedule_run(job.schedule_id, job.id, diff_summary=delta.get("summary"))
                    except Exception as exc:
                        print_warning(f"Gagal menyimpan riwayat SQLite: {exc}")
            job.flush_log()
            with job._cond:
                job.status = final_status
                job._notify()
            set_thread_sink(None)


def _parse_auth_profile_field(raw, label: str) -> dict:
    """Parse an optional auth profile from a JSON object, JSON string, or file path."""
    if raw in (None, "", {}):
        return {}
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}
        if text.startswith("{"):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{label} bukan JSON valid: {exc.msg}")
            if not isinstance(parsed, dict):
                raise ValueError(f"{label} harus berupa JSON object.")
            return parsed
        try:
            return load_auth_profile(text)
        except (FileNotFoundError, ValueError, OSError) as exc:
            raise ValueError(f"{label} tidak valid: {exc}")
    raise ValueError(f"{label} harus berupa path file JSON atau objek JSON.")


def _parse_import_field(raw, label: str):
    """Accept an external list (subdomains/URLs) as file path, multiline text, or list of lines."""
    if raw in (None, "", []):
        return None
    if isinstance(raw, list):
        lines = [str(x).strip() for x in raw if str(x).strip()]
        if len(lines) > 10000:
            raise ValueError(f"{label} melebihi batas 10.000 baris.")
        return lines or None
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        if "\n" not in text and "\r" not in text and os.path.isfile(os.path.expanduser(text)):
            return os.path.expanduser(text)
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if len(lines) > 10000:
            raise ValueError(f"{label} melebihi batas 10.000 baris.")
        return lines or None
    raise ValueError(f"{label} harus berupa teks baris atau daftar string.")


def parse_scan_request(payload: dict):
    """Validate a POST /api/jobs body. Returns (target, modules, options)."""
    if not isinstance(payload, dict):
        raise ValueError("Body request harus berupa objek JSON.")

    target = str(payload.get("target") or "").strip()
    if not target:
        raise ValueError("Target wajib diisi.")
    if len(target) > 300 or not TARGET_REGEX.match(target):
        raise ValueError("Format target tidak valid. Contoh: example.com atau https://app.example.com/path")

    raw_modules = payload.get("modules") or []
    if not isinstance(raw_modules, list):
        raise ValueError("Daftar modul tidak valid.")
    wanted = {str(m).strip() for m in raw_modules}
    unknown = wanted - set(MODULE_IDS)
    if unknown:
        raise ValueError(f"Modul tidak dikenal: {', '.join(sorted(unknown))}")
    modules = [m for m in MODULE_IDS if m in wanted]
    if not modules:
        raise ValueError("Pilih minimal satu modul.")

    def _num(name, cast, default, lo, hi):
        val = payload.get(name, default)
        if val in (None, ""):
            val = default
        try:
            val = cast(val)
        except (TypeError, ValueError):
            raise ValueError(f"Nilai '{name}' harus berupa angka.")
        if not lo <= val <= hi:
            raise ValueError(f"Nilai '{name}' harus di antara {lo} dan {hi}.")
        return val

    profile = str(payload.get("profile") or "appsec").strip().lower()
    if profile not in PROFILES:
        raise ValueError(f"Profil tidak valid: {profile}. Pilihan: {', '.join(PROFILES)}")
    workspace = normalize_workspace(payload.get("workspace"))

    threads = _num("threads", int, DEFAULT_THREADS, 1, 100)
    timeout = _num("timeout", float, DEFAULT_TIMEOUT, 0.5, 120)
    delay = _num("delay", float, DEFAULT_DELAY, 0, 30)

    default_max_pages = 60 if profile in ("bugbounty", "critical") else 30
    default_max_sub = 15 if profile in ("bugbounty", "critical") else 5
    max_pages = _num("max_pages", int, default_max_pages, 1, 500)
    max_scripts = _num("max_scripts", int, 40, 1, 200)

    fmt = str(payload.get("format") or "all").lower()
    if fmt not in REPORT_FORMATS:
        raise ValueError("Format laporan tidak valid.")

    proxy = str(payload.get("proxy") or "").strip() or None
    if proxy and not re.match(r"^https?://[^\s/]+", proxy):
        raise ValueError("Proxy harus berupa URL http(s)://host:port")

    headers = payload.get("headers") or []
    if isinstance(headers, str):
        headers = headers.splitlines()
    clean_headers = []
    for h in headers:
        h = str(h).strip()
        if not h:
            continue
        if ":" not in h or "\n" in h or "\r" in h or not h.split(":", 1)[0].strip():
            raise ValueError(f"Header tidak valid (format 'Nama: Nilai'): {h[:60]}")
        clean_headers.append(h)

    cookie = str(payload.get("cookie") or "").strip() or None
    if cookie and ("\n" in cookie or "\r" in cookie):
        raise ValueError("Cookie tidak boleh mengandung baris baru.")

    wordlist = str(payload.get("wordlist") or "").strip() or None
    if wordlist and not os.path.isfile(os.path.expanduser(wordlist)):
        raise ValueError(f"File wordlist tidak ditemukan: {wordlist}")
    if wordlist:
        wordlist = os.path.expanduser(wordlist)

    wordlist_profile = str(payload.get("wordlist_profile") or "").strip().lower() or None
    if wordlist_profile and wordlist_profile not in WORDLIST_PROFILES:
        raise ValueError(f"Profil wordlist tidak dikenal: {wordlist_profile}. Pilihan: {', '.join(WORDLIST_PROFILES.keys())}")

    scope_rules = str(payload.get("scope_rules") or "").strip() or None
    if scope_rules:
        try:
            load_scope_file(scope_rules)
        except Exception as exc:
            raise ValueError(f"Aturan scope tidak valid: {exc}")

    org_name = str(payload.get("org_name") or "").strip()[:120]
    report_title = str(payload.get("report_title") or "").strip()[:160]

    exclude_raw = payload.get("exclude") or []
    if isinstance(exclude_raw, str):
        exclude_raw = exclude_raw.splitlines()
    exclude = [str(p).strip() for p in exclude_raw if str(p).strip() and "\n" not in str(p) and "\r" not in str(p)]

    def _csv_list(val):
        if isinstance(val, list):
            return [str(x).strip() for x in val if str(x).strip()]
        return [x.strip() for x in str(val or "").split(",") if x.strip()]

    tags = _csv_list(payload.get("tags"))
    _pack_names = _csv_list(payload.get("template_packs"))
    severity = _csv_list(payload.get("severity"))
    if profile == "critical":
        if not severity:
            severity = ["critical", "high"]
        if not _pack_names:
            _pack_names = ["quick-wins", "secrets-vcs", "cloud-devops", "api-graphql"]
        if not wordlist_profile and not wordlist:
            wordlist_profile = "quick"
    template_packs = resolve_template_packs(_pack_names)

    no_blind = bool(payload.get("no_blind"))
    raw_sub = payload.get("max_sub_scan")
    if raw_sub in (None, ""):
        max_sub_scan = default_max_sub
    else:
        try:
            max_sub_scan = int(raw_sub)
        except (TypeError, ValueError):
            max_sub_scan = default_max_sub
    max_sub_scan = max(0, min(max_sub_scan, 50))

    auth_profile = _parse_auth_profile_field(payload.get("auth_profile"), "Auth profile utama")
    auth_profile_secondary = _parse_auth_profile_field(payload.get("auth_profile_secondary"), "Auth profile sekunder")
    authz_write_probes = bool(payload.get("authz_write_probes"))
    csrf_verify = bool(payload.get("csrf_verify"))
    session_replay = bool(payload.get("session_replay"))

    def _opt_url(key, label):
        val = str(payload.get(key) or "").strip() or None
        if val and not re.match(r"^https?://[^\s]+$", val):
            raise ValueError(f"{label} harus berupa URL http(s):// valid.")
        return val

    oast_url = _opt_url("oast_url", "OAST URL")
    oast_poll_url = _opt_url("oast_poll_url", "OAST Poll URL")
    oast_public_url = _opt_url("oast_public_url", "OAST Public URL")
    oast_server = _opt_url("oast_server", "OAST Server") or oast_url
    oast_token_env = str(payload.get("oast_token_env") or "").strip() or None
    if oast_token_env and not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", oast_token_env):
        raise ValueError("OAST Token Env harus berupa nama variabel lingkungan yang valid.")
    nuclei_templates = str(payload.get("nuclei_templates") or "").strip() or None
    oast_listen = str(payload.get("oast_listen") or "").strip() or None
    if oast_listen and not re.match(r"^[A-Za-z0-9.\-_\[\]]+:\d{1,5}$", oast_listen):
        raise ValueError("OAST Listen harus berformat host:port (contoh: 127.0.0.1:8899).")

    import_subdomains = _parse_import_field(payload.get("import_subdomains"), "Import subdomains")
    import_urls = _parse_import_field(payload.get("import_urls"), "Import URLs")
    import_har = str(payload.get("import_har") or "").strip() or None
    if import_har:
        if "\n" not in import_har and not import_har.startswith("{") and os.path.isfile(os.path.expanduser(import_har)):
            import_har = os.path.expanduser(import_har)
        else:
            parse_har_data(import_har)
    import_burp = str(payload.get("import_burp") or "").strip() or None
    if import_burp:
        if "\n" not in import_burp and not import_burp.startswith("<") and os.path.isfile(os.path.expanduser(import_burp)):
            import_burp = os.path.expanduser(import_burp)
        else:
            parse_burp_xml_data(import_burp)
    enabled_plugins = _csv_list(payload.get("enabled_plugins"))

    if not payload.get("authorized"):
        raise ValueError("Konfirmasi bahwa kamu memiliki izin untuk menguji target ini.")

    options = {
        "profile": profile,
        "workspace": workspace,
        "threads": threads,
        "timeout": timeout,
        "delay": delay,
        "format": fmt,
        "proxy": proxy,
        "headers": clean_headers,
        "cookie": cookie,
        "wordlist": wordlist,
        "wordlist_profile": wordlist_profile,
        "scope_rules": scope_rules,
        "org_name": org_name,
        "report_title": report_title,
        "exclude": exclude,
        "no_blind": no_blind,
        "max_sub_scan": max_sub_scan,
        "max_pages": max_pages,
        "max_scripts": max_scripts,
        "tags": tags,
        "template_packs": template_packs,
        "severity": severity,
        "http2": bool(payload.get("http2")),
        "async_http": bool(payload.get("async_http")),
        "spa": bool(payload.get("spa")),
        "auth_profile": auth_profile,
        "auth_profile_secondary": auth_profile_secondary,
        "authz_write_probes": authz_write_probes,
        "csrf_verify": csrf_verify,
        "session_replay": session_replay,
        "oast_url": oast_url,
        "oast_poll_url": oast_poll_url,
        "oast_listen": oast_listen,
        "oast_public_url": oast_public_url,
        "oast_server": oast_server,
        "oast_token_env": oast_token_env,
        "nuclei_templates": nuclei_templates,
        "auth_crawl": bool(payload.get("auth_crawl")),
        "no_critical_checks": bool(payload.get("no_critical_checks")),
        "import_subdomains": import_subdomains,
        "import_urls": import_urls,
        "import_har": import_har,
        "import_burp": import_burp,
        "enabled_plugins": enabled_plugins,
    }
    return target, modules, options


# ---------------------------------------------------------------------------
# Saved reports & templates
# ---------------------------------------------------------------------------
class ReportStore:
    MAX_JSON_BYTES = 25 * 1024 * 1024

    def __init__(self, output_dir: str, store: SentinelStore = None):
        self.output_dir = output_dir
        self.store = store
        self._cache = {}

    def safe_path(self, name: str):
        if not SAFE_REPORT_NAME.match(name or ""):
            return None
        base = os.path.realpath(self.output_dir)
        path = os.path.realpath(os.path.join(base, name))
        if os.path.dirname(path) != base or not os.path.isfile(path):
            return None
        return path

    def _load(self, path: str):
        mtime = os.path.getmtime(path)
        cached = self._cache.get(path)
        if cached and cached[0] == mtime:
            return cached[1]
        if os.path.getsize(path) > self.MAX_JSON_BYTES:
            raise ValueError("Report terlalu besar")
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        self._cache[path] = (mtime, data)
        return data

    def list(self) -> list:
        if not os.path.isdir(self.output_dir):
            return []
        groups = {}
        for name in os.listdir(self.output_dir):
            if not SAFE_REPORT_NAME.match(name):
                continue
            if name.endswith(".cdx.json"):
                base, ext_key = name[:-9], "sbom"
            else:
                base, ext = os.path.splitext(name)
                ext_key = ext.lstrip(".")
            path = os.path.join(self.output_dir, name)
            entry = groups.setdefault(base, {"base": base, "files": {}, "mtime": 0})
            entry["files"][ext_key] = name
            entry["mtime"] = max(entry["mtime"], os.path.getmtime(path))

        items = []
        for entry in groups.values():
            item = {
                "base": entry["base"],
                "files": entry["files"],
                "mtime": entry["mtime"],
                "target": None,
                "scan_time": None,
                "counts": None,
                "risk_score": None,
                "modules": [],
            }
            json_name = entry["files"].get("json")
            if json_name:
                try:
                    data = self._load(os.path.join(self.output_dir, json_name))
                    item["target"] = data.get("target")
                    item["scan_time"] = data.get("scan_time")
                    item["modules"] = list((data.get("modules") or {}).keys())
                    summary = data.get("summary") or {}
                    item["counts"] = summary.get("severity_counts")
                    item["risk_score"] = summary.get("risk_score", compute_risk_score(item["counts"]))
                except Exception:
                    item["broken"] = True
            items.append(item)
        items.sort(key=lambda x: x["mtime"], reverse=True)
        return items

    def _findings_for(self, name: str, include_suppressed: bool = True):
        path = self.safe_path(name)
        if not path or not name.endswith(".json"):
            return None, None
        data = self._load(path)
        triage_map = self.store.get_triage_map() if self.store else {}
        reporter = Reporter(target=data.get("target", "-"), triage_map=triage_map)
        reporter.report_data = {
            "target": data.get("target"),
            "scan_time": data.get("scan_time"),
            "modules": data.get("modules") or {},
        }
        return data, reporter.extract_security_findings(include_suppressed=include_suppressed)

    def detail(self, name: str):
        data, findings = self._findings_for(name, include_suppressed=True)
        if data is None:
            return None
        reporter = Reporter(target=data.get("target", "-"))
        base = name[:-5]
        files = {}
        for ext in ("json", "md", "html", "sarif", "xml", "csv"):
            if self.safe_path(f"{base}.{ext}"):
                files[ext] = f"{base}.{ext}"
        counts = reporter.summarize_severities(findings)
        return {
            "name": name,
            "target": data.get("target"),
            "scan_time": data.get("scan_time"),
            "telemetry": data.get("telemetry") or {},
            "risk_score": compute_risk_score(counts),
            "files": files,
            "results": {
                "modules": data.get("modules") or {},
                "findings": findings,
                "counts": counts,
                "compliance": reporter.compliance_summary(findings),
                "profiling": data.get("profiling") or {},
                "coverage": data.get("coverage") or (data.get("summary") or {}).get("coverage") or {},
            },
        }

    def topology(self, name: str):
        detail = self.detail(name)
        if detail is None:
            return None
        graph = build_topology(detail.get("target") or name,
                               detail["results"].get("modules") or {},
                               detail["results"].get("findings") or [])
        graph["source"] = {"kind": "report", "name": name, "scan_time": detail.get("scan_time")}
        return graph

    def diff(self, name: str, other: str):
        base_data, base_findings = self._findings_for(name, include_suppressed=False)
        other_data, other_findings = self._findings_for(other, include_suppressed=False)
        if base_data is None or other_data is None:
            return None
        delta = diff_findings(other_findings, base_findings)
        risk = summarize_diff_risk(other_findings, base_findings)
        return {
            "current": {"name": name, "target": base_data.get("target"), "scan_time": base_data.get("scan_time")},
            "previous": {"name": other, "target": other_data.get("target"), "scan_time": other_data.get("scan_time")},
            "risk": risk,
            "diff": delta,
        }


def _format_scan_ts(ts) -> str:
    if not ts:
        return "-"
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return str(ts)


def _diff_history_scans(store: SentinelStore, current_id: str, previous_id: str):
    """Compare two scans stored in SQLite (filtering false_positive/accepted_risk triage)."""
    curr = store.get_scan(current_id)
    prev = store.get_scan(previous_id)
    if not curr or not prev:
        return None
    triage = store.get_triage_map()
    suppressed_states = {"false_positive", "accepted_risk"}

    def _active(items):
        out = []
        for f in items or []:
            fp = f.get("fingerprint") or ""
            st = (triage.get(fp) or {}).get("status", "open")
            if st not in suppressed_states:
                out.append(f)
        return out

    prev_f = _active(prev.get("findings"))
    curr_f = _active(curr.get("findings"))
    delta = diff_findings(prev_f, curr_f)
    risk = summarize_diff_risk(prev_f, curr_f)
    return {
        "current": {
            "id": curr["id"],
            "name": f"scan_{curr['id']}",
            "target": curr.get("domain") or curr.get("target"),
            "scan_time": _format_scan_ts(curr.get("created")),
        },
        "previous": {
            "id": prev["id"],
            "name": f"scan_{prev['id']}",
            "target": prev.get("domain") or prev.get("target"),
            "scan_time": _format_scan_ts(prev.get("created")),
        },
        "risk": risk,
        "diff": delta,
    }


def _render_diff_export_bytes(result: dict, fmt: str) -> tuple:
    """Render diff export payload as (bytes, content_type, extension, safe_slug)."""
    base_slug = re.sub(r"[^A-Za-z0-9._\-]", "_", os.path.splitext(str(result["current"]["name"]))[0])
    if fmt == "html":
        body = render_diff_html(
            result["diff"], result["current"], result["previous"], risk=result.get("risk")
        ).encode("utf-8")
        return body, "text/html; charset=utf-8", "html", base_slug
    if fmt == "md":
        body = render_diff_markdown(
            result["diff"], result["current"], result["previous"], risk=result.get("risk")
        ).encode("utf-8")
        return body, "text/markdown; charset=utf-8", "md", base_slug
    body = json.dumps(render_diff_sarif(result["diff"], result["current"]), indent=2).encode("utf-8")
    return body, "application/json; charset=utf-8", "sarif", base_slug


def load_template_catalog(custom_dir: str = None) -> list:
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    items = []
    dirs = [(TEMPLATES_DIR, False)]
    if custom_dir and os.path.isdir(custom_dir):
        dirs.append((custom_dir, True))

    for dpath, is_custom in dirs:
        if not os.path.isdir(dpath):
            continue
        for fname in sorted(os.listdir(dpath)):
            if not fname.endswith(TEMPLATE_EXTENSIONS):
                continue
            try:
                with open(os.path.join(dpath, fname), "r", encoding="utf-8") as fh:
                    tmpl = parse_template_text(fh.read(), filename=fname)
                if not isinstance(tmpl, dict):
                    continue
            except Exception:
                continue
            tmpl["file"] = fname
            tmpl["format"] = "yaml" if fname.endswith((".yaml", ".yml")) else "json"
            tmpl["custom"] = is_custom
            tmpl["packs"] = [pid for pid in TEMPLATE_PACKS if template_matches_pack(tmpl, pid)]
            items.append(tmpl)
    items.sort(key=lambda t: (order.get(str(t.get("severity", "")).upper(), 5), str(t.get("name", ""))))
    return items



# ---------------------------------------------------------------------------
# Dashboard bind / Host-header safety (localhost default, explicit LAN mode)
# ---------------------------------------------------------------------------
_LAN_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
    "100.64.0.0/10", "fc00::/7", "fe80::/10",
))
_LOCAL_HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+local$")


def _ip_literal(value):
    try:
        return ipaddress.ip_address(str(value).strip().strip("[]"))
    except ValueError:
        return None


def _is_loopback_bind(host) -> bool:
    h = str(host or "").strip().lower()
    if h in ("localhost",):
        return True
    ip = _ip_literal(h)
    return bool(ip and ip.is_loopback)


def _is_wildcard_bind(host) -> bool:
    return str(host or "").strip().lower() in ("0.0.0.0", "::", "")


def _is_lan_bind(host) -> bool:
    """True when the bind address can be reached from another device."""
    return _is_wildcard_bind(host) or not _is_loopback_bind(host)


def _parse_host_header(host_header):
    """Return (hostname, port|None) for a Host header, or (None, None)."""
    raw = str(host_header or "").strip().lower()
    if not raw or any(c in raw for c in " /\\@"):
        return None, None
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            return None, None
        hostname, rest = raw[1:end], raw[end + 1:]
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                return None, None
            return hostname, int(rest[1:])
        return hostname, None
    if raw.count(":") == 1:
        hostname, _, port = raw.partition(":")
        if not port.isdigit():
            return None, None
        return hostname.rstrip("."), int(port)
    if ":" in raw:  # bare IPv6 literal without brackets/port
        return raw, None
    return raw.rstrip("."), None


def host_header_allowed(host_header, server_port, bind_host="127.0.0.1") -> bool:
    """Validate Host against the bind mode (DNS-rebinding guard).

    Localhost-only binds accept loopback names only. LAN binds additionally
    accept private/link-local IP literals (wildcard bind), the exact bound
    address (specific bind), and ``*.local`` mDNS names -- always with the
    dashboard port. Public domain names are never accepted, so a rebinding
    site (``evil.example.com``) cannot reach the dashboard through a browser.
    """
    hostname, port = _parse_host_header(host_header)
    if not hostname or port != int(server_port):
        return False
    bind = str(bind_host or "").strip().lower().strip("[]")
    if hostname in ("localhost", "127.0.0.1", "::1"):
        return True
    if hostname == bind:
        return True
    if not _is_lan_bind(bind_host):
        return False
    if _LOCAL_HOST_RE.match(hostname):
        return True
    ip = _ip_literal(hostname)
    if ip is None:
        return False
    if ip.is_loopback:
        return True
    # A specific bind only serves that address; other private Host values
    # cannot legitimately arrive, so do not widen the allowlist for them.
    if not _is_wildcard_bind(bind_host):
        return False
    return any(ip in net for net in _LAN_NETWORKS if ip.version == net.version)


def _pick_lan_ip(candidates):
    """Pick the first private IPv4 candidate (pure helper, unit-tested)."""
    fallback = None
    for cand in candidates or []:
        ip = _ip_literal(cand)
        if ip is None or ip.is_loopback or ip.is_unspecified:
            continue
        if ip.version == 4 and any(ip in net for net in _LAN_NETWORKS if net.version == 4):
            return str(ip)
        if fallback is None and ip.version == 4:
            fallback = str(ip)
    return fallback


def detect_lan_ip():
    """Best-effort primary LAN IPv4 via stdlib only; None when unknown."""
    candidates = []
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("8.8.8.8", 80))  # no packet is sent for UDP connect
            candidates.append(sock.getsockname()[0])
        finally:
            sock.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            candidates.append(info[4][0])
    except OSError:
        pass
    return _pick_lan_ip(candidates)


def dashboard_urls(bind_host, port, auth_token=None, lan_ip=None):
    """Return (local_url, lan_url|None); token only embedded in the LAN URL."""
    port = int(port)
    local_url = f"http://127.0.0.1:{port}/"
    lan_url = None
    if _is_lan_bind(bind_host):
        host_for_url = None
        bind_ip = _ip_literal(bind_host)
        if bind_ip is not None and not bind_ip.is_unspecified and not bind_ip.is_loopback:
            host_for_url = f"[{bind_ip}]" if bind_ip.version == 6 else str(bind_ip)
        elif lan_ip:
            host_for_url = str(lan_ip)
        if host_for_url:
            lan_url = f"http://{host_for_url}:{port}/"
            if auth_token:
                lan_url += "?token=" + quote(str(auth_token), safe="")
    return local_url, lan_url


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------
class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(
        self,
        address,
        manager: JobManager,
        reports: ReportStore,
        store: SentinelStore,
        custom_templates_dir: str,
        auth_token: str = None,
        scheduler: ScheduleRunner = None,
        auth_token_generated: bool = False,
        lan_ip: str = None,
    ):
        super().__init__(address, DashboardHandler)
        self.manager = manager
        self.reports = reports
        self.store = store
        self.custom_templates_dir = custom_templates_dir
        self.auth_token = auth_token or None
        self.scheduler = scheduler
        host, port = self.server_address[0], self.server_address[1]
        self.bind_host = str(address[0])
        self.lan_mode = _is_lan_bind(address[0])
        self.auth_token_generated = bool(auth_token_generated)
        self.allowed_hosts = {
            f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}", f"{address[0]}:{port}".lower(),
        }
        detected = lan_ip if lan_ip is not None else (detect_lan_ip() if self.lan_mode else None)
        self.local_url, self.lan_url = dashboard_urls(address[0], port, self.auth_token, lan_ip=detected)
        # The URL a phone should open in LAN mode; localhost URL otherwise.
        self.public_url = self.lan_url or self.local_url

    def server_close(self):
        if self.scheduler:
            self.scheduler.stop()
        super().server_close()


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "WebSentinelUI/" + UI_VERSION
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _base_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")

    def _send_bytes(self, status: int, body: bytes, ctype: str, extra: dict = None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self._base_headers()
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload):
        body = json.dumps(payload, default=str).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _error(self, status: int, message: str):
        self._json(status, {"error": message})

    def _host_ok(self) -> bool:
        return host_header_allowed(
            self.headers.get("Host"), self.server.server_address[1], self.server.bind_host)

    def _auth_ok(self, qs: dict = None) -> bool:
        expected = self.server.auth_token
        if not expected:
            return True
        auth_hdr = self.headers.get("Authorization") or ""
        candidate = ""
        if auth_hdr.lower().startswith("bearer "):
            candidate = auth_hdr[7:].strip()
        elif self.headers.get("X-API-Token"):
            candidate = self.headers.get("X-API-Token").strip()
        elif qs and qs.get("token"):
            candidate = str(qs["token"][0]).strip()
        if not candidate:
            for part in (self.headers.get("Cookie") or "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == "ws_ui_token":
                    candidate = unquote(value).strip()
                    break
        if not candidate:
            return False
        return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))

    def _same_origin(self, require_json: bool = True) -> bool:
        origin = self.headers.get("Origin")
        if origin and origin.lower() != f"http://{(self.headers.get('Host') or '').lower()}":
            return False
        if require_json:
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            return ctype == "application/json"
        return True

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 1024 * 1024:
            raise ValueError("Body terlalu besar.")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            return json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Body bukan JSON yang valid.")

    def _stream_job_sse(self, job: ScanJob, since: int = 0):
        """Stream live console lines, status transitions, and result snapshots via SSE."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self._base_headers()
        self.end_headers()
        self.close_connection = True

        rv = -1
        last_state = None
        try:
            while True:
                payload = job.detail(since=since, results_version=rv)
                since = payload["log"]["next"]
                rv = payload["results_version"]
                cur_state = (payload["status"], payload["current"], len(payload["completed"]), payload["cancel_requested"])
                data_str = json.dumps(payload, default=str)
                chunk = f"event: update\ndata: {data_str}\n\n".encode("utf-8")
                self.wfile.write(chunk)
                self.wfile.flush()

                if payload["status"] in FINAL_STATES:
                    self.wfile.write(b"event: done\ndata: {}\n\n")
                    self.wfile.flush()
                    break

                last_state = cur_state
                job.wait_update(since, rv, last_state, timeout=2.0)
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    # -- routing -----------------------------------------------------------
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self._host_ok():
            return self._error(421, "Host tidak diizinkan.")
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        try:
            if path in ("/", "/index.html"):
                if qs.get("token") and self.server.auth_token and self._auth_ok(qs):
                    # Exchange the one-time URL token for an HttpOnly cookie and
                    # redirect to a clean URL so the token leaves the address
                    # bar / browser history on the phone.
                    return self._send_bytes(302, b"", "text/plain; charset=utf-8", extra={
                        "Location": "/",
                        "Set-Cookie": (
                            "ws_ui_token=" + quote(self.server.auth_token, safe="")
                            + "; Path=/; HttpOnly; SameSite=Strict"
                        ),
                    })
                return self._static("index.html")
            if path.startswith("/static/"):
                return self._static(unquote(path[len("/static/"):]))

            if not self._auth_ok(qs):
                return self._error(401, "Autentikasi diperlukan (setel Bearer token).")

            if path == "/api/meta":
                return self._json(200, {
                    "version": UI_VERSION,
                    "auth_required": bool(self.server.auth_token),
                    "capabilities": detect_capabilities(),
                    "plugins": [p.meta() for p in discover_plugins(self.server.manager.plugins_dir)],
                    "modules": MODULES,
                    "presets": PRESETS,
                    "template_packs": list_template_packs(
                        extra_dirs=[self.server.custom_templates_dir] if self.server.custom_templates_dir else None
                    ),
                    "wordlist_profiles": list_wordlist_profiles(),
                    "workspaces": self.server.store.list_workspaces(),
                    "profiles": list(PROFILES),
                    "formats": list(REPORT_FORMATS),
                    "defaults": {
                        "profile": "appsec",
                        "workspace": DEFAULT_WORKSPACE,
                        "threads": DEFAULT_THREADS, "timeout": DEFAULT_TIMEOUT,
                        "delay": DEFAULT_DELAY, "format": "all", "max_sub_scan": 5,
                        "max_pages": 30, "max_scripts": 40, "blind": True,
                    },
                    "reports_dir": self.server.reports.output_dir,
                })
            if path == "/api/checkpoints":
                return self._json(200, {"checkpoints": self.server.store.list_checkpoints()})
            if path == "/api/status":
                return self._json(200, self.server.manager.status())
            if path == "/api/jobs":
                return self._json(200, {"jobs": self.server.manager.list()})

            m = re.match(r"^/api/jobs/([a-f0-9]{12})/stream$", path)
            if m:
                job = self.server.manager.get(m.group(1))
                if not job:
                    return self._error(404, "Scan tidak ditemukan.")
                since = _int(qs.get("since", ["0"])[0], 0)
                return self._stream_job_sse(job, since=since)

            m = re.match(r"^/api/jobs/([a-f0-9]{12})/topology$", path)
            if m:
                job = self.server.manager.get(m.group(1))
                if not job:
                    return self._error(404, "Scan tidak ditemukan (server mungkin sudah di-restart).")
                with job._lock:
                    results = job.results
                graph = build_topology(job.url or job.target,
                                       results.get("modules") or {},
                                       results.get("findings") or [])
                graph["source"] = {"kind": "job", "id": job.id, "status": job.status}
                return self._json(200, graph)

            m = re.match(r"^/api/jobs/([a-f0-9]{12})$", path)
            if m:
                job = self.server.manager.get(m.group(1))
                if not job:
                    return self._error(404, "Scan tidak ditemukan (server mungkin sudah di-restart).")
                since = _int(qs.get("since", ["0"])[0], 0)
                rv = _int(qs.get("rv", ["-1"])[0], -1)
                return self._json(200, job.detail(since=since, results_version=rv))

            if path == "/api/history/diff/export":
                curr_id = (qs.get("current", [""])[0] or "").strip()
                prev_id = (qs.get("previous", [""])[0] or "").strip()
                fmt = (qs.get("format", ["html"])[0] or "html").strip().lower()
                if not curr_id or not prev_id:
                    return self._error(400, "Parameter 'current' dan 'previous' wajib diisi.")
                if fmt not in ("html", "md", "sarif"):
                    return self._error(400, "Format diff tidak didukung (pilih: html, md, sarif).")
                result = _diff_history_scans(self.server.store, curr_id, prev_id)
                if not result:
                    return self._error(404, "Salah satu scan SQLite tidak ditemukan.")
                body, ctype, ext, base_slug = _render_diff_export_bytes(result, fmt)
                extra = {
                    "Content-Security-Policy": REPORT_CSP,
                    "Content-Disposition": f'attachment; filename="diff_{base_slug}.{ext}"',
                }
                return self._send_bytes(200, body, ctype, extra)

            if path == "/api/history/diff":
                curr_id = (qs.get("current", [""])[0] or "").strip()
                prev_id = (qs.get("previous", [""])[0] or "").strip()
                if not curr_id or not prev_id:
                    return self._error(400, "Parameter 'current' dan 'previous' wajib diisi.")
                result = _diff_history_scans(self.server.store, curr_id, prev_id)
                if not result:
                    return self._error(404, "Salah satu scan SQLite tidak ditemukan.")
                return self._json(200, result)

            m = re.match(r"^/api/history/([A-Za-z0-9_\-]{4,64})$", path)
            if m:
                scan_rec = self.server.store.get_scan(m.group(1))
                if not scan_rec:
                    return self._error(404, "Riwayat scan tidak ditemukan.")
                return self._json(200, scan_rec)

            if path == "/api/plugins":
                report = validate_plugins(self.server.manager.plugins_dir)
                return self._json(200, report)

            if path == "/api/digests":
                workspace = qs.get("workspace", [None])[0] or None
                return self._json(200, {"digests": self.server.store.list_workspace_digests(workspace=workspace)})

            if path == "/api/wordlists/profiles":
                return self._json(200, {"profiles": list_wordlist_profiles()})

            if path == "/api/workspaces":
                return self._json(200, {"workspaces": self.server.store.list_workspaces()})

            m = re.match(r"^/api/workspaces/([A-Za-z0-9._\-]{1,64})/trends$", path)
            if m:
                ws_name = normalize_workspace(m.group(1))
                limit = min(100, max(1, _int(qs.get("limit", ["30"])[0], 30)))
                tr = self.server.store.get_workspace_trends(ws_name, limit=limit)
                if not tr:
                    return self._error(404, "Workspace tidak ditemukan.")
                return self._json(200, tr)

            m = re.match(r"^/api/workspaces/([A-Za-z0-9._\-]{1,64})/export$", path)
            if m:
                ws_name = normalize_workspace(m.group(1))
                fmt = (qs.get("format", ["html"])[0] or "html").strip().lower()
                if fmt not in ("html", "md", "json"):
                    return self._error(400, "Format ekspor workspace tidak didukung (pilih: html, md, json).")
                ws_sum = self.server.store.get_workspace_summary(ws_name)
                if not ws_sum:
                    return self._error(404, "Workspace tidak ditemukan.")
                org_q = (qs.get("org_name", [""])[0] or "").strip()[:120]
                title_q = (qs.get("report_title", [""])[0] or "").strip()[:160]
                if fmt == "html":
                    body = render_workspace_report_html(ws_sum, org_name=org_q, report_title=title_q).encode("utf-8")
                    ctype = "text/html; charset=utf-8"
                elif fmt == "md":
                    body = render_workspace_report_markdown(ws_sum, org_name=org_q, report_title=title_q).encode("utf-8")
                    ctype = "text/markdown; charset=utf-8"
                else:
                    body = json.dumps(ws_sum, indent=2).encode("utf-8")
                    ctype = "application/json; charset=utf-8"
                extra = {
                    "Content-Security-Policy": REPORT_CSP,
                    "Content-Disposition": f'attachment; filename="workspace_{ws_name}.{fmt}"',
                }
                return self._send_bytes(200, body, ctype, extra)

            m = re.match(r"^/api/workspaces/([A-Za-z0-9._\-]{1,64})$", path)
            if m:
                ws_sum = self.server.store.get_workspace_summary(m.group(1))
                if not ws_sum:
                    return self._error(404, "Workspace tidak ditemukan.")
                return self._json(200, ws_sum)

            if path == "/api/history":
                domain = qs.get("domain", [None])[0]
                workspace = qs.get("workspace", [None])[0] or None
                limit = min(200, max(1, _int(qs.get("limit", ["50"])[0], 50)))
                return self._json(200, {"scans": self.server.store.list_scans(limit=limit, domain=domain, workspace=workspace)})

            if path == "/api/trends":
                domain = qs.get("domain", [None])[0]
                workspace = qs.get("workspace", [None])[0] or None
                limit = min(100, max(1, _int(qs.get("limit", ["30"])[0], 30)))
                return self._json(200, {"points": self.server.store.get_trends(domain=domain, limit=limit, workspace=workspace)})

            if path == "/api/triage":
                return self._json(200, {"triage": self.server.store.get_triage_map()})

            if path == "/api/triage/export-ignore":
                rules = export_ignore_from_triage(self.server.store.get_triage_map())
                body = json.dumps({"ignore": rules}, indent=2).encode("utf-8")
                extra = {}
                if "dl" in qs:
                    extra["Content-Disposition"] = 'attachment; filename=".websentinel-ignore.json"'
                return self._send_bytes(200, body, "application/json; charset=utf-8", extra)

            if path == "/api/schedules":
                workspace = qs.get("workspace", [None])[0] or None
                return self._json(200, {"schedules": self.server.store.list_schedules(workspace=workspace)})

            if path == "/api/reports":
                return self._json(200, {
                    "reports": self.server.reports.list(),
                    "dir": self.server.reports.output_dir,
                })
            m = re.match(r"^/api/reports/([^/]+)/topology$", path)
            if m:
                graph = self.server.reports.topology(unquote(m.group(1)))
                if not graph:
                    return self._error(404, "Laporan tidak ditemukan atau bukan .json.")
                return self._json(200, graph)
            m = re.match(r"^/api/reports/([^/]+)/diff/export$", path)
            if m:
                other = qs.get("other", [""])[0]
                fmt = (qs.get("format", ["html"])[0] or "html").strip().lower()
                if not other:
                    return self._error(400, "Parameter 'other' (laporan pembanding) wajib diisi.")
                if fmt not in ("html", "md", "sarif"):
                    return self._error(400, "Format diff tidak didukung (pilih: html, md, sarif).")
                result = self.server.reports.diff(unquote(m.group(1)), unquote(other))
                if not result:
                    return self._error(404, "Salah satu laporan tidak ditemukan atau bukan .json.")
                body, ctype, ext, base_slug = _render_diff_export_bytes(result, fmt)
                extra = {
                    "Content-Security-Policy": REPORT_CSP,
                    "Content-Disposition": f'attachment; filename="diff_{base_slug}.{ext}"',
                }
                return self._send_bytes(200, body, ctype, extra)
            m = re.match(r"^/api/reports/([^/]+)/diff$", path)
            if m:
                other = qs.get("other", [""])[0]
                if not other:
                    return self._error(400, "Parameter 'other' (laporan pembanding) wajib diisi.")
                result = self.server.reports.diff(unquote(m.group(1)), unquote(other))
                if not result:
                    return self._error(404, "Salah satu laporan tidak ditemukan atau bukan .json.")
                return self._json(200, result)
            m = re.match(r"^/api/reports/([^/]+)$", path)
            if m:
                detail = self.server.reports.detail(unquote(m.group(1)))
                if not detail:
                    return self._error(404, "Laporan tidak ditemukan.")
                return self._json(200, detail)
            m = re.match(r"^/reports/([^/]+)$", path)
            if m:
                return self._report_file(unquote(m.group(1)), download="dl" in qs)
            if path == "/api/templates/packs":
                return self._json(200, {
                    "packs": list_template_packs(
                        extra_dirs=[self.server.custom_templates_dir] if self.server.custom_templates_dir else None
                    )
                })
            if path == "/api/templates":
                return self._json(200, {"templates": load_template_catalog(self.server.custom_templates_dir)})
            return self._error(404, "Tidak ditemukan.")
        except BrokenPipeError:
            return
        except Exception as exc:
            return self._error(500, f"{type(exc).__name__}: {exc}")

    def do_POST(self):
        if not self._host_ok():
            return self._error(421, "Host tidak diizinkan.")
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        if not self._auth_ok(qs):
            return self._error(401, "Autentikasi diperlukan.")
        if not self._same_origin():
            return self._error(403, "Request ditolak (cross-origin atau bukan JSON).")
        path = parsed.path
        try:
            if path == "/api/jobs":
                payload = self._read_json()
                target, modules, options = parse_scan_request(payload)
                job = self.server.manager.submit(ScanJob(target, modules, options))
                return self._json(201, job.summary())

            m = re.match(r"^/api/jobs/([a-f0-9]{12})/cancel$", path)
            if m:
                job = self.server.manager.get(m.group(1))
                if not job:
                    return self._error(404, "Scan tidak ditemukan.")
                self.server.manager.cancel(job)
                return self._json(200, job.summary())

            if path == "/api/triage":
                payload = self._read_json()
                res = self.server.store.set_triage(
                    fingerprint=payload.get("fingerprint", ""),
                    status=payload.get("status", "open"),
                    note=payload.get("note", ""),
                    target=payload.get("target", ""),
                )
                return self._json(200, res)

            if path == "/api/issues/export":
                payload = self._read_json()
                provider = str(payload.get("provider") or "").strip().lower()
                min_sev = str(payload.get("min_severity") or "high").strip().lower()
                dry_run = bool(payload.get("dry_run", True))
                org_name = str(payload.get("org_name") or "").strip()[:120]
                findings_src = []
                target_label = str(payload.get("target") or "").strip()

                if payload.get("scan_id"):
                    rec = self.server.store.get_scan(str(payload["scan_id"]).strip())
                    if not rec:
                        return self._error(404, "Scan SQLite tidak ditemukan.")
                    findings_src = rec.get("findings") or []
                    target_label = target_label or rec.get("domain") or rec.get("target") or "target"
                elif payload.get("report"):
                    data, findings_src = self.server.reports._findings_for(str(payload["report"]), include_suppressed=False)
                    if data is None:
                        return self._error(404, "Report JSON tidak ditemukan.")
                    target_label = target_label or str(data.get("target") or "target")
                else:
                    return self._error(400, "Sertakan 'scan_id' atau 'report' untuk mengekspor issues.")

                exporter = IssueExporter(provider=provider)
                res = exporter.export(
                    target_label,
                    findings_src,
                    min_severity=min_sev,
                    dry_run=dry_run,
                    org_name=org_name,
                )
                return self._json(200, res)

            if path == "/api/workspaces":
                payload = self._read_json()
                ws = self.server.store.create_workspace(
                    name=payload.get("name", ""),
                    description=payload.get("description", ""),
                )
                return self._json(201, ws)

            m = re.match(r"^/api/workspaces/([A-Za-z0-9._\-]{1,64})/digest$", path)
            if m:
                payload = self._read_json()
                channels = payload.get("notify_channels") or []
                if isinstance(channels, str):
                    channels = [x.strip() for x in channels.split(",") if x.strip()]
                dry_run = bool(payload.get("dry_run", not bool(channels)))
                res = dispatch_workspace_digest(
                    self.server.store,
                    m.group(1),
                    notify_channels=channels,
                    dry_run=dry_run,
                )
                return self._json(200, res)

            if path == "/api/digests":
                payload = self._read_json()
                ws_name = normalize_workspace(payload.get("workspace") or DEFAULT_WORKSPACE)
                interval = _int(payload.get("interval_minutes", 1440), 1440)
                channels = payload.get("notify_channels") or []
                if isinstance(channels, str):
                    channels = [x.strip() for x in channels.split(",") if x.strip()]
                dig = self.server.store.create_workspace_digest(
                    workspace=ws_name,
                    interval_minutes=interval,
                    notify_channels=channels,
                    enabled=bool(payload.get("enabled", True)),
                )
                return self._json(201, dig)

            if path == "/api/plugins/scaffold":
                payload = self._read_json()
                pid = str(payload.get("id") or "").strip()
                kind = str(payload.get("kind") or "passive").strip().lower()
                name = str(payload.get("name") or "").strip()
                dest_dir = self.server.manager.plugins_dir or os.path.join(self.server.reports.output_dir, "plugins")
                res = scaffold_plugin(pid, dest_dir=dest_dir, name=name, kind=kind)
                return self._json(201, res)

            if path == "/api/import/preview":
                payload = self._read_json()
                kind = str(payload.get("type") or "har").strip().lower()
                content = str(payload.get("content") or "")
                if kind == "har":
                    bundle = parse_har_data(content)
                elif kind == "burp":
                    bundle = parse_burp_xml_data(content)
                else:
                    return self._error(400, "Tipe import tidak didukung (pilih: har atau burp).")
                return self._json(200, summarize_traffic_bundle(bundle))

            if path == "/api/schedules":
                payload = self._read_json()
                target, modules, options = parse_scan_request({**payload, "authorized": payload.get("authorized", True)})
                interval = _int(payload.get("interval_minutes", 60), 60)
                notify = payload.get("notify_channels") or []
                if isinstance(notify, str):
                    notify = [x.strip() for x in notify.split(",") if x.strip()]
                sched = self.server.store.create_schedule(
                    target=target, modules=modules, interval_minutes=interval,
                    options=options, notify_channels=notify, enabled=bool(payload.get("enabled", True)),
                    workspace=options.get("workspace", DEFAULT_WORKSPACE),
                )
                return self._json(201, sched)

            m = re.match(r"^/api/schedules/([a-f0-9]{12})/run$", path)
            if m:
                sched = self.server.store.get_schedule(m.group(1))
                if not sched:
                    return self._error(404, "Jadwal tidak ditemukan.")
                job = _submit_schedule_job(self.server.manager, sched)
                self.server.store.update_schedule_run(sched["id"], job.id, diff_summary=None)
                return self._json(201, job.summary())

            m = re.match(r"^/api/checkpoints/([a-f0-9]{12})/resume$", path)
            if m:
                ckpt = self.server.store.load_checkpoint(m.group(1))
                if not ckpt:
                    return self._error(404, "Checkpoint tidak ditemukan.")
                opts = {
                    "threads": DEFAULT_THREADS, "timeout": DEFAULT_TIMEOUT,
                    "delay": DEFAULT_DELAY, "format": "all", "max_sub_scan": 5,
                }
                job = self.server.manager.submit(
                    ScanJob(ckpt["target"], ckpt["planned_modules"], opts, resume_checkpoint=ckpt)
                )
                return self._json(201, job.summary())

            if path == "/api/templates/validate":
                payload = self._read_json()
                raw_in = payload.get("raw")
                if isinstance(raw_in, str):
                    try:
                        tmpl_obj = parse_template_text(raw_in, filename="custom.yaml")
                    except Exception as exc:
                        return self._json(200, {"valid": False, "errors": [f"Template parse error: {exc}"], "normalized": None})
                else:
                    tmpl_obj = payload
                ok, errs = validate_template(tmpl_obj)
                return self._json(200, {"valid": ok, "errors": errs, "normalized": tmpl_obj if ok else None})

            if path == "/api/templates":
                payload = self._read_json()
                raw_text = payload.get("raw") if isinstance(payload.get("raw"), str) else None
                if raw_text is not None:
                    try:
                        tmpl_obj = parse_template_text(raw_text, filename="custom.yaml")
                    except Exception as exc:
                        return self._error(400, f"Template parse error: {exc}")
                else:
                    tmpl_obj = payload
                ok, errs = validate_template(tmpl_obj)
                if not ok:
                    return self._error(400, "; ".join(errs))
                tid = str(tmpl_obj.get("id", "")).strip()
                if not SAFE_TEMPLATE_ID.match(tid):
                    return self._error(400, "ID template hanya boleh huruf, angka, _ atau - (2-64 karakter).")
                os.makedirs(self.server.custom_templates_dir, exist_ok=True)
                if raw_text and not raw_text.lstrip().startswith("{"):
                    fname = f"{tid}.yaml"
                    with open(os.path.join(self.server.custom_templates_dir, fname), "w", encoding="utf-8") as fh:
                        fh.write(raw_text)
                else:
                    fname = f"{tid}.json"
                    with open(os.path.join(self.server.custom_templates_dir, fname), "w", encoding="utf-8") as fh:
                        json.dump(tmpl_obj, fh, indent=2)
                return self._json(201, {"saved": fname, "template": tmpl_obj})

            return self._error(404, "Tidak ditemukan.")
        except ValueError as exc:
            return self._error(400, str(exc))
        except Exception as exc:
            return self._error(500, f"{type(exc).__name__}: {exc}")

    def do_DELETE(self):
        if not self._host_ok():
            return self._error(421, "Host tidak diizinkan.")
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        if not self._auth_ok(qs):
            return self._error(401, "Autentikasi diperlukan.")
        if not self._same_origin(require_json=False):
            return self._error(403, "Request ditolak (cross-origin).")
        path = parsed.path
        try:
            m = re.match(r"^/api/workspaces/([A-Za-z0-9._\-]{1,64})$", path)
            if m:
                try:
                    deleted = self.server.store.delete_workspace(m.group(1))
                except ValueError as exc:
                    return self._error(400, str(exc))
                if not deleted:
                    return self._error(404, "Workspace tidak ditemukan.")
                return self._json(200, {"deleted": True, "name": m.group(1)})
            m = re.match(r"^/api/schedules/([a-f0-9]{12})$", path)
            if m:
                deleted = self.server.store.delete_schedule(m.group(1))
                if not deleted:
                    return self._error(404, "Jadwal tidak ditemukan.")
                return self._json(200, {"deleted": True, "id": m.group(1)})
            m = re.match(r"^/api/digests/([a-f0-9]{10})$", path)
            if m:
                deleted = self.server.store.delete_workspace_digest(m.group(1))
                if not deleted:
                    return self._error(404, "Jadwal digest tidak ditemukan.")
                return self._json(200, {"deleted": True, "id": m.group(1)})
            return self._error(404, "Tidak ditemukan.")
        except Exception as exc:
            return self._error(500, f"{type(exc).__name__}: {exc}")

    def _static(self, name: str):
        if not SAFE_STATIC_NAME.match(name):
            return self._error(404, "Tidak ditemukan.")
        path = os.path.join(STATIC_DIR, name)
        if not os.path.isfile(path):
            return self._error(404, "Tidak ditemukan.")
        with open(path, "rb") as fh:
            body = fh.read()
        ext = os.path.splitext(name)[1]
        extra = {"Content-Security-Policy": APP_CSP} if ext == ".html" else {}
        self._send_bytes(200, body, STATIC_TYPES[ext], extra)

    def _report_file(self, name: str, download: bool):
        path = self.server.reports.safe_path(name)
        if not path:
            return self._error(404, "File laporan tidak ditemukan.")
        with open(path, "rb") as fh:
            body = fh.read()
        ext = os.path.splitext(name)[1]
        extra = {"Content-Security-Policy": REPORT_CSP}
        if download or ext == ".md":
            extra["Content-Disposition"] = f'attachment; filename="{name}"'
        self._send_bytes(200, body, REPORT_TYPES[ext], extra)


def _submit_schedule_job(manager: JobManager, sched: dict) -> ScanJob:
    opts = dict(sched.get("options") or {})
    opts.setdefault("profile", "appsec")
    opts.setdefault("workspace", sched.get("workspace") or DEFAULT_WORKSPACE)
    opts.setdefault("threads", DEFAULT_THREADS)
    opts.setdefault("timeout", DEFAULT_TIMEOUT)
    opts.setdefault("delay", DEFAULT_DELAY)
    opts.setdefault("format", "all")
    opts.setdefault("max_pages", 60 if opts["profile"] in ("bugbounty", "critical") else 30)
    opts.setdefault("max_scripts", 40)
    job = ScanJob(
        target=sched["target"],
        modules=list(sched.get("modules") or ["3", "7", "10"]),
        options=opts,
        schedule_id=sched["id"],
        notify_channels=list(sched.get("notify_channels") or []),
    )
    return manager.submit(job)


def _int(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------
def create_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    output_dir: str = "reports",
    port_attempts: int = 10,
    auth_token: str = None,
    db_path: str = None,
    plugins_dir: str = None,
    max_concurrent: int = 2,
    start_scheduler: bool = True,
    lan: bool = False,
) -> DashboardServer:
    """Build (but don't start) the dashboard server. Tries successive ports if busy.

    ``lan=True`` is the easy phone-access mode: a loopback/default host is
    upgraded to ``0.0.0.0`` so other devices on the same Wi-Fi can connect.
    Any LAN-reachable bind without a configured token gets a freshly
    generated one -- the dashboard is never silently open on the LAN.
    """
    if lan and _is_loopback_bind(host):
        host = "0.0.0.0"
    output_dir = os.path.abspath(output_dir)
    os.makedirs(output_dir, exist_ok=True)
    custom_tpl_dir = os.path.join(output_dir, "custom_templates")
    store = SentinelStore(db_path or os.path.join(output_dir, "websentinel.db"))
    router = install_stdout_router()
    manager = JobManager(
        output_dir, router, store=store, custom_templates_dir=custom_tpl_dir,
        plugins_dir=plugins_dir, max_concurrent=max_concurrent,
    )
    reports = ReportStore(output_dir, store=store)
    effective_token = auth_token or os.environ.get("WEBSENTINEL_UI_TOKEN") or None
    token_generated = False
    if _is_lan_bind(host) and not effective_token:
        effective_token = secrets.token_urlsafe(18)
        token_generated = True

    scheduler = ScheduleRunner(store, lambda sched: _submit_schedule_job(manager, sched), poll_interval=15.0)
    if start_scheduler:
        scheduler.start()

    last_err = None
    for offset in range(max(1, port_attempts)):
        try:
            return DashboardServer(
                (host, port + offset if port else 0),
                manager,
                reports,
                store=store,
                custom_templates_dir=custom_tpl_dir,
                auth_token=effective_token,
                scheduler=scheduler,
                auth_token_generated=token_generated,
            )
        except OSError as exc:
            last_err = exc
            if not port:
                break
    raise OSError(f"Tidak bisa membuka port {port}-{port + port_attempts - 1}: {last_err}")


def serve(
    host: str = "127.0.0.1",
    port: int = 8765,
    output_dir: str = "reports",
    open_browser: bool = True,
    auth_token: str = None,
    db_path: str = None,
    plugins_dir: str = None,
    lan: bool = False,
):
    httpd = create_server(host, port, output_dir, auth_token=auth_token, db_path=db_path,
                          plugins_dir=plugins_dir, lan=lan)
    url = httpd.local_url
    if httpd.auth_token:
        url += "?token=" + quote(httpd.auth_token, safe="")
    if httpd.lan_mode:
        auth_status = style(
            "ACTIVE (auto-generated token, see Phone URL below)" if httpd.auth_token_generated
            else "ACTIVE (Authorization: Bearer <token>)", Colors.GREEN)
    elif httpd.auth_token:
        auth_status = style("ACTIVE (Authorization: Bearer <token>)", Colors.GREEN)
    else:
        auth_status = style("Localhost only", Colors.GRAY)
    rows = [("Local URL", style(httpd.local_url, Colors.CYAN, Colors.BOLD))]
    if httpd.lan_mode:
        phone = httpd.lan_url or (
            f"http://<IP-LAN-laptop>:{httpd.server_address[1]}/"
            + ("?token=" + quote(httpd.auth_token, safe="") if httpd.auth_token else ""))
        rows.append(("Phone URL", style(phone, Colors.CYAN, Colors.BOLD)))
        rows.append(("Phone access", "Open Phone URL on Android/iPhone (same Wi-Fi as this computer); "
                                     "allow the firewall prompt if Windows/macOS asks"))
        if not httpd.lan_url:
            rows.append(("LAN IP", "Could not auto-detect; replace <IP-LAN-laptop> with this computer's Wi-Fi IP"))
    rows += [
        ("Reports Dir", httpd.reports.output_dir),
        ("SQLite DB", httpd.store.db_path),
        ("API Auth", auth_status),
        ("Control", "Press Ctrl+C to stop server"),
    ]
    print_kv_panel(f"Web-Sentinel Dashboard v{UI_VERSION}", rows, accent=Colors.CYAN)
    if httpd.lan_mode:
        print_warning("LAN mode: anyone on this Wi-Fi who has the Phone URL/token can use the dashboard. "
                      "Keep the token private; stop the server when done.")
    if open_browser:
        threading.Timer(0.6, lambda: _open_browser(url)).start()
    try:
        httpd.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        print_info("Stopping Web-Sentinel Dashboard...")
    finally:
        httpd.server_close()


def _open_browser(url: str):
    try:
        webbrowser.open(url)
    except Exception:
        pass


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Web-Sentinel Web Dashboard v2")
    parser.add_argument("--host", default="127.0.0.1", help="Alamat bind (default: 127.0.0.1)")
    parser.add_argument("--lan", action="store_true", help="Mode LAN: bind 0.0.0.0 agar bisa dibuka dari HP satu Wi-Fi (token otomatis dibuat bila belum ada)")
    parser.add_argument("--port", type=int, default=8765, help="Port dashboard (default: 8765)")
    parser.add_argument("-o", "--output", default="reports", help="Direktori laporan (default: reports)")
    parser.add_argument("--db", default=None, help="Path SQLite database")
    parser.add_argument("--auth-token", default=None, help="Token autentikasi opsional")
    parser.add_argument("--no-browser", action="store_true", help="Jangan buka browser otomatis")
    args = parser.parse_args()
    serve(args.host, args.port, args.output, open_browser=not args.no_browser, auth_token=args.auth_token, db_path=args.db, lan=args.lan)


if __name__ == "__main__":
    main()
