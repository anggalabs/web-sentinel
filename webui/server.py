"""
Web-Sentinel Web Dashboard (pure Python standard library).

Serves an interactive single-page dashboard on localhost and exposes a small
JSON API that drives the exact same scan pipeline used by the CLI (sentinel.py).

Launch:
    python sentinel.py --web                 # http://127.0.0.1:8765
    python sentinel.py --web --port 9000 --no-browser
    python -m webui.server

Security notes:
  * Binds to 127.0.0.1 by default. The Host header is validated to block DNS rebinding.
  * State-changing requests must be JSON and same-origin (blocks CSRF from other sites).
  * Scan output is attacker-controlled data: the frontend renders everything as text.
"""

import os
import re
import sys
import json
import time
import uuid
import queue
import threading
import traceback
import webbrowser
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from core.config import DEFAULT_TIMEOUT, DEFAULT_THREADS, DEFAULT_DELAY  # noqa: E402
from core.http_client import parse_cli_headers  # noqa: E402
from core.reporter import Reporter  # noqa: E402
from core.ui import print_info, print_success, print_warning, Colors  # noqa: E402

UI_VERSION = "1.0.0"
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
TEMPLATES_DIR = os.path.join(ROOT_DIR, "templates")

SAFE_REPORT_NAME = re.compile(r"^[A-Za-z0-9._\-]+\.(json|md|html|sarif)$")
SAFE_STATIC_NAME = re.compile(r"^[A-Za-z0-9._\-]+\.(html|css|js|svg)$")
TARGET_REGEX = re.compile(r"^(https?://)?[A-Za-z0-9.\-_\[\]:]+(/\S*)?$")

STATIC_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
}
REPORT_TYPES = {
    ".json": "application/json; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".sarif": "application/json; charset=utf-8",
}

APP_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)
# Generated reports embed scanned data: sandbox them (no scripts, opaque origin).
REPORT_CSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'"

# Module catalogue shown in the UI. `key` must match Reporter.add_result() names in sentinel.py.
MODULES = [
    {"id": "1", "key": "Subdomain Enumeration", "name": "Subdomain Enumeration", "short": "Subdomain",
     "kind": "passive", "desc": "Certificate Transparency (crt.sh) + resolusi DNS yang aman dari wildcard."},
    {"id": "2", "key": "Port Scanner", "name": "Port & Service Scanner", "short": "Ports",
     "kind": "active", "desc": "Probe banner-first pada port web & infrastruktur populer."},
    {"id": "3", "key": "Security Headers & Tech", "name": "Security Headers & Tech Stack", "short": "Headers",
     "kind": "passive", "desc": "Audit security headers, WAF, cookie flags & versi teknologi."},
    {"id": "4", "key": "Web Crawler", "name": "Web Spider & Crawler", "short": "Crawler",
     "kind": "active", "desc": "Link, form, JS eksternal, endpoint API tersembunyi & SourceMap."},
    {"id": "5", "key": "Directory Fuzzer", "name": "Sensitive Files & Dir Fuzzer", "short": "Fuzzer",
     "kind": "active", "desc": "File sensitif & direktori dengan kalibrasi soft-404."},
    {"id": "6", "key": "Misconfiguration Audit", "name": "Misconfiguration Audit", "short": "Misconfig",
     "kind": "active", "desc": "CORS, clickjacking & HTTP methods berisiko (OPTIONS/TRACE)."},
    {"id": "7", "key": "Template Vulnerability Audit", "name": "Critical/High Template Scanner", "short": "Templates",
     "kind": "active", "desc": "Rule JSON: .env, .git, actuator, GraphQL, Firebase, dll."},
    {"id": "8", "key": "Threat Intelligence & CVE Hunter", "name": "Threat Intel & CVE Hunter", "short": "Threat Intel",
     "kind": "passive", "desc": "Shodan InternetDB + OSV.dev (severity dari skor CVSS asli).", "depends": ["3"]},
    {"id": "9", "key": "DAST Injection Audit", "name": "Active DAST Injection", "short": "DAST",
     "kind": "intrusive", "desc": "SQLi (error/boolean/time), XSS, LFI, open redirect, SSTI & command injection.",
     "depends": ["4"]},
]
MODULE_IDS = [m["id"] for m in MODULES]
MODULE_BY_ID = {m["id"]: m for m in MODULES}

PRESETS = [
    {"id": "recon", "name": "Recon Pasif", "modules": ["1", "3", "8"],
     "desc": "Pengintaian minim-noise: subdomain, headers & intel CVE."},
    {"id": "web", "name": "Audit Web", "modules": ["3", "4", "5", "6", "7"],
     "desc": "Audit aplikasi web tanpa injeksi payload aktif."},
    {"id": "full", "name": "Full Pipeline", "modules": list(MODULE_IDS),
     "desc": "Seluruh modul 1-9 dengan korelasi hasil antar modul."},
]

REPORT_FORMATS = ("all", "json", "html", "md", "sarif", "none")
FINAL_STATES = ("done", "cancelled", "error")


# ---------------------------------------------------------------------------
# Stdout capture: route module prints into the running job's live console.
# ---------------------------------------------------------------------------
class StdoutRouter:
    """Tee for sys.stdout. Scan modules print from many worker threads, so the
    active sink is global (only one scan runs at a time)."""

    def __init__(self, original):
        self.original = original
        self.sink = None

    def write(self, text):
        if not isinstance(text, str):
            text = str(text)
        try:
            self.original.write(text)
        except Exception:
            pass
        sink = self.sink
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
        # Windows consoles (cp1252) choke on box-drawing chars used by core.ui.
        original.reconfigure(errors="replace")
    except Exception:
        pass
    router = StdoutRouter(original)
    sys.stdout = router
    return router


# ---------------------------------------------------------------------------
# Scan jobs
# ---------------------------------------------------------------------------
class ScanJob:
    MAX_LOG_LINES = 5000

    def __init__(self, target: str, modules: list, options: dict):
        self.id = uuid.uuid4().hex[:12]
        self.target = target
        self.modules = modules
        self.options = options
        self.domain = None
        self.url = None
        self.status = "queued"
        self.current = None
        self.completed = []
        self.failed = {}
        self.error = None
        self.saved_files = []
        self.created = time.time()
        self.started = None
        self.finished = None
        self.cancel_event = threading.Event()
        self.results_version = 0
        self.results = {"modules": {}, "findings": [], "counts": _empty_counts()}
        self._lock = threading.Lock()
        self._lines = []
        self._partial = ""
        self._dropped = 0

    # -- console ---------------------------------------------------------
    def append_log(self, text: str):
        with self._lock:
            data = (self._partial + text).replace("\r\n", "\n").replace("\r", "\n")
            parts = data.split("\n")
            self._partial = parts.pop()
            self._lines.extend(parts)
            overflow = len(self._lines) - self.MAX_LOG_LINES
            if overflow > 0:
                del self._lines[:overflow]
                self._dropped += overflow

    def flush_log(self):
        with self._lock:
            if self._partial:
                self._lines.append(self._partial)
                self._partial = ""

    def log_since(self, since: int):
        with self._lock:
            start = max(since, self._dropped) - self._dropped
            lines = self._lines[start:]
            return lines, self._dropped + len(self._lines), self._dropped

    # -- results ---------------------------------------------------------
    def snapshot_results(self, reporter: Reporter):
        modules = json.loads(json.dumps(reporter.report_data.get("modules", {}), default=str))
        findings = reporter.extract_security_findings()
        counts = reporter.summarize_severities(findings)
        with self._lock:
            self.results = {"modules": modules, "findings": findings, "counts": counts}
            self.results_version += 1

    # -- serialisation ---------------------------------------------------
    def summary(self) -> dict:
        with self._lock:
            counts = dict(self.results["counts"])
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
            "saved_files": [os.path.basename(p) for p in self.saved_files],
            "cancel_requested": self.cancel_event.is_set(),
            "options": {
                "threads": self.options.get("threads"),
                "timeout": self.options.get("timeout"),
                "delay": self.options.get("delay"),
                "format": self.options.get("format"),
                "proxy": self.options.get("proxy"),
                "wordlist": self.options.get("wordlist"),
                "exclude": list(self.options.get("exclude") or []),
                "blind": not self.options.get("no_blind"),
                "max_sub_scan": self.options.get("max_sub_scan", 5),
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
    """Runs scans one at a time (module output capture is process-wide)."""

    MAX_JOBS = 50

    def __init__(self, output_dir: str, router: StdoutRouter):
        self.output_dir = output_dir
        self.router = router
        self.jobs = OrderedDict()
        self._queue = queue.Queue()
        self._lock = threading.Lock()
        self._worker = threading.Thread(target=self._work, name="ws-scan-worker", daemon=True)
        self._worker.start()

    def submit(self, job: ScanJob) -> ScanJob:
        with self._lock:
            self.jobs[job.id] = job
            # Forget the oldest finished jobs to keep memory bounded.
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

    def status(self) -> dict:
        with self._lock:
            jobs = list(self.jobs.values())
        running = next((j for j in jobs if j.status == "running"), None)
        return {
            "running": running.summary() if running else None,
            "queued": sum(1 for j in jobs if j.status == "queued"),
            "total": len(jobs),
        }

    def _work(self):
        while True:
            job = self._queue.get()
            try:
                if job.cancel_event.is_set():
                    continue
                self._run(job)
            except Exception:  # pragma: no cover - defensive
                job.status = "error"
                job.error = traceback.format_exc(limit=3)
                job.finished = time.time()

    def _run(self, job: ScanJob):
        import sentinel  # reuse the CLI pipeline (execute_module / ScanContext / export_reports)

        job.status = "running"
        job.started = time.time()
        self.router.sink = job
        ctx = None
        try:
            opts = job.options
            domain, url = sentinel.clean_target(job.target)
            job.domain, job.url = domain, url
            ctx = sentinel.ScanContext(
                domain=domain,
                url=url,
                reporter=Reporter(target=domain),
                proxy=opts.get("proxy"),
                wordlist=opts.get("wordlist"),
                default_headers=parse_cli_headers(opts.get("headers") or [], opts.get("cookie")),
                threads=opts["threads"],
                timeout=opts["timeout"],
                delay=opts["delay"],
                output_dir=self.output_dir,
                report_format=opts["format"],
                exclude=list(opts.get("exclude") or []),
                enable_blind=not opts.get("no_blind"),
                max_sub_scan=opts.get("max_sub_scan", 5),
            )
            print_info(f"Web-Sentinel UI: scan dimulai untuk {Colors.BOLD}{url}{Colors.RESET} "
                       f"(modul {', '.join(job.modules)})")

            for mid in job.modules:
                if job.cancel_event.is_set():
                    print_warning("Scan dihentikan oleh pengguna.")
                    break
                job.current = mid
                try:
                    sentinel.execute_module(mid, ctx, show_header=True)
                except Exception as exc:
                    job.failed[mid] = f"{type(exc).__name__}: {exc}"
                    print_warning(f"Modul {mid} gagal: {type(exc).__name__}: {exc}")
                    print(traceback.format_exc(limit=4))
                job.completed.append(mid)
                job.snapshot_results(ctx.reporter)

            # Deep-scan live subdomains if module 1 ran and found any.
            if not job.cancel_event.is_set() and "1" in job.completed and ctx.discovered_subdomains:
                job.current = "subscan"
                try:
                    sentinel.deep_scan_subdomains(ctx)
                except Exception as exc:
                    print_warning(f"Subdomain deep scan gagal: {type(exc).__name__}: {exc}")
                job.snapshot_results(ctx.reporter)

            job.current = None
            if opts["format"] != "none" and ctx.reporter.report_data["modules"]:
                job.saved_files = sentinel.export_reports(ctx)
                for path in job.saved_files:
                    print_success(f"Laporan tersimpan: {path}")

            job.status = "cancelled" if job.cancel_event.is_set() else "done"
            print_success("Scan selesai." if job.status == "done" else "Scan dibatalkan; hasil parsial disimpan.")
        except Exception as exc:
            job.status = "error"
            job.error = f"{type(exc).__name__}: {exc}"
            print(traceback.format_exc(limit=4))
        finally:
            job.current = None
            job.finished = time.time()
            if ctx is not None:
                job.snapshot_results(ctx.reporter)
            job.flush_log()
            self.router.sink = None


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
    modules = [m for m in MODULE_IDS if m in wanted]  # pipeline order matters for correlation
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

    threads = _num("threads", int, DEFAULT_THREADS, 1, 100)
    timeout = _num("timeout", float, DEFAULT_TIMEOUT, 0.5, 120)
    delay = _num("delay", float, DEFAULT_DELAY, 0, 30)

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

    exclude_raw = payload.get("exclude") or []
    if isinstance(exclude_raw, str):
        exclude_raw = exclude_raw.splitlines()
    exclude = []
    for pat in exclude_raw:
        pat = str(pat).strip()
        if pat and "\n" not in pat and "\r" not in pat:
            exclude.append(pat)

    no_blind = bool(payload.get("no_blind"))
    try:
        max_sub_scan = int(payload.get("max_sub_scan", 5))
    except (TypeError, ValueError):
        max_sub_scan = 5
    max_sub_scan = max(0, min(max_sub_scan, 25))

    if not payload.get("authorized"):
        raise ValueError("Konfirmasi bahwa kamu memiliki izin untuk menguji target ini.")

    options = {
        "threads": threads,
        "timeout": timeout,
        "delay": delay,
        "format": fmt,
        "proxy": proxy,
        "headers": clean_headers,
        "cookie": cookie,
        "wordlist": wordlist,
        "exclude": exclude,
        "no_blind": no_blind,
        "max_sub_scan": max_sub_scan,
    }
    return target, modules, options


# ---------------------------------------------------------------------------
# Saved reports & templates
# ---------------------------------------------------------------------------
class ReportStore:
    MAX_JSON_BYTES = 25 * 1024 * 1024

    def __init__(self, output_dir: str):
        self.output_dir = output_dir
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
            base, ext = os.path.splitext(name)
            path = os.path.join(self.output_dir, name)
            entry = groups.setdefault(base, {"base": base, "files": {}, "mtime": 0})
            entry["files"][ext.lstrip(".")] = name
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
                "modules": [],
            }
            json_name = entry["files"].get("json")
            if json_name:
                try:
                    data = self._load(os.path.join(self.output_dir, json_name))
                    item["target"] = data.get("target")
                    item["scan_time"] = data.get("scan_time")
                    item["modules"] = list((data.get("modules") or {}).keys())
                    item["counts"] = (data.get("summary") or {}).get("severity_counts")
                except Exception:
                    item["broken"] = True
            items.append(item)
        items.sort(key=lambda x: x["mtime"], reverse=True)
        return items

    def _findings_for(self, name: str):
        """Return (data, findings) for a .json report, or (None, None)."""
        path = self.safe_path(name)
        if not path or not name.endswith(".json"):
            return None, None
        data = self._load(path)
        reporter = Reporter(target=data.get("target", "-"))
        reporter.report_data = {
            "target": data.get("target"),
            "scan_time": data.get("scan_time"),
            "modules": data.get("modules") or {},
        }
        return data, reporter.extract_security_findings()

    def detail(self, name: str):
        data, findings = self._findings_for(name)
        if data is None:
            return None
        reporter = Reporter(target=data.get("target", "-"))
        base = name[:-5]
        files = {}
        for ext in ("json", "md", "html", "sarif"):
            if self.safe_path(f"{base}.{ext}"):
                files[ext] = f"{base}.{ext}"
        return {
            "name": name,
            "target": data.get("target"),
            "scan_time": data.get("scan_time"),
            "files": files,
            "results": {
                "modules": data.get("modules") or {},
                "findings": findings,
                "counts": reporter.summarize_severities(findings),
            },
        }

    def diff(self, name: str, other: str):
        """Compare two .json reports and return their findings delta."""
        from core.diff import diff_findings
        base_data, base_findings = self._findings_for(name)
        other_data, other_findings = self._findings_for(other)
        if base_data is None or other_data is None:
            return None
        # `name` is the newer/current report, `other` is the baseline being compared against.
        delta = diff_findings(other_findings, base_findings)
        return {
            "current": {"name": name, "target": base_data.get("target"), "scan_time": base_data.get("scan_time")},
            "previous": {"name": other, "target": other_data.get("target"), "scan_time": other_data.get("scan_time")},
            "diff": delta,
        }


def load_template_catalog() -> list:
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    items = []
    if not os.path.isdir(TEMPLATES_DIR):
        return items
    for fname in sorted(os.listdir(TEMPLATES_DIR)):
        if not fname.endswith(".json"):
            continue
        try:
            with open(os.path.join(TEMPLATES_DIR, fname), "r", encoding="utf-8") as fh:
                tmpl = json.load(fh)
        except Exception:
            continue
        tmpl["file"] = fname
        items.append(tmpl)
    items.sort(key=lambda t: (order.get(str(t.get("severity", "")).upper(), 5), str(t.get("name", ""))))
    return items


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------
class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, manager: JobManager, reports: ReportStore):
        super().__init__(address, DashboardHandler)
        self.manager = manager
        self.reports = reports
        host, port = self.server_address[0], self.server_address[1]
        self.lan_mode = address[0] in ("0.0.0.0", "::", "")
        self.allowed_hosts = {
            f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}", f"{address[0]}:{port}".lower(),
        }
        self.public_url = f"http://{'127.0.0.1' if self.lan_mode else address[0]}:{port}/"


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "WebSentinelUI/" + UI_VERSION
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep the terminal for scan output
        return

    # -- helpers -----------------------------------------------------------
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
        if self.server.lan_mode:
            return True
        return (self.headers.get("Host") or "").lower() in self.server.allowed_hosts

    def _same_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if origin and origin.lower() != f"http://{(self.headers.get('Host') or '').lower()}":
            return False
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        return ctype == "application/json"

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 1024 * 1024:
            raise ValueError("Body terlalu besar.")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            return json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("Body bukan JSON yang valid.")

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
                return self._static("index.html")
            if path.startswith("/static/"):
                return self._static(unquote(path[len("/static/"):]))
            if path == "/api/meta":
                return self._json(200, {
                    "version": UI_VERSION,
                    "modules": MODULES,
                    "presets": PRESETS,
                    "formats": list(REPORT_FORMATS),
                    "defaults": {"threads": DEFAULT_THREADS, "timeout": DEFAULT_TIMEOUT,
                                 "delay": DEFAULT_DELAY, "format": "all", "max_sub_scan": 5,
                                 "blind": True},
                    "reports_dir": self.server.reports.output_dir,
                })
            if path == "/api/status":
                return self._json(200, self.server.manager.status())
            if path == "/api/jobs":
                return self._json(200, {"jobs": self.server.manager.list()})
            m = re.match(r"^/api/jobs/([a-f0-9]{12})$", path)
            if m:
                job = self.server.manager.get(m.group(1))
                if not job:
                    return self._error(404, "Scan tidak ditemukan (server mungkin sudah di-restart).")
                since = _int(qs.get("since", ["0"])[0], 0)
                rv = _int(qs.get("rv", ["-1"])[0], -1)
                return self._json(200, job.detail(since=since, results_version=rv))
            if path == "/api/reports":
                return self._json(200, {"reports": self.server.reports.list(),
                                        "dir": self.server.reports.output_dir})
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
            if path == "/api/templates":
                return self._json(200, {"templates": load_template_catalog()})
            return self._error(404, "Tidak ditemukan.")
        except BrokenPipeError:
            return
        except Exception as exc:
            return self._error(500, f"{type(exc).__name__}: {exc}")

    def do_POST(self):
        if not self._host_ok():
            return self._error(421, "Host tidak diizinkan.")
        if not self._same_origin():
            return self._error(403, "Request ditolak (cross-origin atau bukan JSON).")
        path = urlparse(self.path).path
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
            return self._error(404, "Tidak ditemukan.")
        except ValueError as exc:
            return self._error(400, str(exc))
        except Exception as exc:
            return self._error(500, f"{type(exc).__name__}: {exc}")

    # -- file serving --------------------------------------------------------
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


def _int(value, default):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------
def create_server(host: str = "127.0.0.1", port: int = 8765, output_dir: str = "reports",
                  port_attempts: int = 10) -> DashboardServer:
    """Build (but don't start) the dashboard server. Tries successive ports if busy."""
    output_dir = os.path.abspath(output_dir)
    os.makedirs(output_dir, exist_ok=True)
    router = install_stdout_router()
    manager = JobManager(output_dir, router)
    reports = ReportStore(output_dir)
    last_err = None
    for offset in range(max(1, port_attempts)):
        try:
            return DashboardServer((host, port + offset if port else 0), manager, reports)
        except OSError as exc:
            last_err = exc
            if not port:
                break
    raise OSError(f"Tidak bisa membuka port {port}-{port + port_attempts - 1}: {last_err}")


def serve(host: str = "127.0.0.1", port: int = 8765, output_dir: str = "reports", open_browser: bool = True):
    httpd = create_server(host, port, output_dir)
    url = httpd.public_url
    print_success(f"Web-Sentinel Dashboard berjalan di {Colors.BOLD}{Colors.CYAN}{url}{Colors.RESET}")
    print_info(f"Laporan disimpan di: {httpd.reports.output_dir}")
    if httpd.lan_mode:
        print_warning("Dashboard terbuka untuk jaringan (LAN) tanpa autentikasi. Gunakan hanya di jaringan tepercaya.")
    print_info("Tekan Ctrl+C untuk menghentikan server.")
    if open_browser:
        threading.Timer(0.6, lambda: _open_browser(url)).start()
    try:
        httpd.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        print_info("Menghentikan dashboard...")
    finally:
        httpd.server_close()


def _open_browser(url: str):
    try:
        webbrowser.open(url)
    except Exception:
        pass


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Web-Sentinel Web Dashboard")
    parser.add_argument("--host", default="127.0.0.1", help="Alamat bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Port dashboard (default: 8765)")
    parser.add_argument("-o", "--output", default="reports", help="Direktori laporan (default: reports)")
    parser.add_argument("--no-browser", action="store_true", help="Jangan buka browser otomatis")
    args = parser.parse_args()
    serve(args.host, args.port, args.output, open_browser=not args.no_browser)


if __name__ == "__main__":
    main()
