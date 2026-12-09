#!/usr/bin/env python3
"""
Scientific Accuracy Benchmark Harness for Web-Sentinel (Pure Stdlib, Offline).

Measures real True Positives (TP), False Negatives (FN), False Positives on
modern-app Traps (FP), Precision %, Recall %, F1 %, Trap Suppression Rate %,
and WAF Coverage Degradation Detection against ephemeral local mock servers.

Usage:
    python benchmarks/accuracy_benchmark.py
    python benchmarks/accuracy_benchmark.py --json reports/benchmark.json
    python benchmarks/accuracy_benchmark.py --min-precision 95 --min-recall 90
"""

import argparse
import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from core.coverage import assess_scan_coverage  # noqa: E402
from core.http_client import HttpTelemetry, PersistentSession  # noqa: E402
from core.reporter import Reporter  # noqa: E402
from core.ui import (  # noqa: E402
    Colors,
    configure_ui,
    print_info,
    print_kv_panel,
    print_success,
    print_table,
    print_warning,
    style,
)
from modules.api_audit import run_api_discovery  # noqa: E402
from modules.fuzzer import run_directory_fuzzer  # noqa: E402
from modules.headers_tech import analyze_headers_and_tech  # noqa: E402
from modules.misconfigs import run_misconfig_auditor  # noqa: E402
from modules.param_miner import mine_parameters  # noqa: E402
from modules.templates_scanner import run_template_scanner  # noqa: E402


SPA_SHELL_HTML = (
    "<!DOCTYPE html><html><head><title>BenchApp SPA</title></head>"
    "<body><div id=\"root\"><h1>BenchApp Portal</h1>"
    "<p>Single page application fallback route shell.</p></div></body></html>"
)

OPENAPI_DOC = {
    "openapi": "3.0.3",
    "info": {"title": "BenchApp API", "version": "1.0.0"},
    "paths": {
        "/api/status": {
            "get": {
                "summary": "Health status",
                "responses": {"200": {"description": "OK"}},
            }
        }
    },
}

GRAPHQL_INTROSPECTION = {
    "data": {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": None,
            "types": [
                {"name": "Query", "kind": "OBJECT", "fields": [{"name": "status"}]},
                {"name": "String", "kind": "SCALAR", "fields": None},
            ],
        }
    }
}


class _BenchmarkAppHandler(BaseHTTPRequestHandler):
    """Local mock web app combining ground-truth posture issues & modern FP traps."""

    _counter = 0
    _counter_lock = threading.Lock()

    def log_message(self, format, *args):
        return

    def _send(self, code: int, body: str, content_type: str = "text/html; charset=utf-8", extra_headers: dict = None):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Server", "BenchServer/1.0")
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_HEAD(self):
        self.do_GET()

    def do_OPTIONS(self):
        self._send(200, "", "text/plain", {"Allow": "GET, POST, OPTIONS"})

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(length, 16384)).decode("utf-8", errors="ignore") if length > 0 else ""
        if parsed.path == "/graphql":
            if "__schema" in raw or "IntrospectionQuery" in raw:
                self._send(200, json.dumps(GRAPHQL_INTROSPECTION), "application/json")
            else:
                self._send(200, json.dumps({"data": {"status": "ok"}}), "application/json")
            return
        self._send(404, "Not Found", "text/plain")

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        qs = parse_qs(parsed.query)

        # Ground-truth Case 1 & 2: Root page (missing security headers + permissive CORS)
        if path == "/":
            self._send(200, "<html><body><h1>BenchApp Home</h1><a href='/api/status'>Status</a></body></html>")
            return

        # Ground-truth Case 3: Verified /.git/HEAD exposure
        if path == "/.git/HEAD":
            self._send(200, "ref: refs/heads/main\n", "text/plain")
            return

        # Ground-truth Case 4: Exposed Spring Actuator env stub
        if path == "/actuator/env":
            payload = {
                "activeProfiles": ["staging"],
                "propertySources": [{"name": "applicationConfig", "properties": {"server.port": {"value": 8080}}}],
            }
            self._send(200, json.dumps(payload), "application/json")
            return

        # Ground-truth Case 5: OpenAPI 3.0 specification
        if path == "/openapi.json":
            self._send(200, json.dumps(OPENAPI_DOC), "application/json")
            return

        # Ground-truth Case 6: GraphQL endpoint (GET query probe)
        if path == "/graphql":
            self._send(200, json.dumps({"data": {"status": "ok"}}), "application/json")
            return

        # Ground-truth Case 7: Hidden query parameter `debug` reflected on /api/status
        if path == "/api/status":
            if "debug" in qs:
                self._send(
                    200,
                    json.dumps({"status": "ok", "debug_echo": qs["debug"][0], "mode": "verbose"}),
                    "application/json",
                )
            else:
                self._send(200, json.dumps({"status": "ok"}), "application/json")
            return

        # False-Positive Trap 1: Volatile dynamic page changing timestamp/UUID/CSRF/hex/render ms every hit
        if path == "/dynamic":
            cls = type(self)
            with cls._counter_lock:
                cls._counter += 1
                seq = cls._counter
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            req_uuid = str(uuid.uuid4())
            csrf_tok = uuid.uuid4().hex + uuid.uuid4().hex[:16]
            trace_hex = uuid.uuid4().hex
            render_ms = 12 + (seq * 17) % 85
            filler = "x" * ((seq * 11) % 27)
            body = (
                "<!DOCTYPE html><html><head><title>Dynamic Feed</title></head><body>\n"
                "<h1>Live Dashboard</h1>\n"
                f"<p>Server Time: {now_iso}</p>\n"
                f"<p>Request ID: {req_uuid}</p>\n"
                f"<p>Trace: {trace_hex}</p>\n"
                f"<p>Rendered in {render_ms}ms</p>\n"
                f"<form method='POST'><input type='hidden' name='csrf_token' value='{csrf_tok}'></form>\n"
                f"<div data-nonce='{uuid.uuid4().hex[:16]}'>Static content section {filler}</div>\n"
                "</body></html>"
            )
            self._send(200, body, "text/html; charset=utf-8")
            return

        # False-Positive Traps 2-4: SPA HTML catch-all 200 on sensitive paths (/.env, /.aws/credentials, /backup.sql, unknown)
        self._send(200, SPA_SHELL_HTML, "text/html; charset=utf-8")


class _WafBlockHandler(BaseHTTPRequestHandler):
    """Mock target behind strict WAF returning Cloudflare-style 403 challenge blocks."""

    def log_message(self, format, *args):
        return

    def do_GET(self):
        body = (
            "<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head>"
            "<body><h1>Sorry, you have been blocked</h1>"
            "<p>Cloudflare Ray ID: 8a1b2c3d4e5f6071</p></body></html>"
        ).encode("utf-8")
        self.send_response(403)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "cloudflare")
        self.send_header("CF-Mitigated", "challenge")
        self.end_headers()
        self.wfile.write(body)


def _start_server(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    srv.daemon_threads = True
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


def run_accuracy_benchmark(verbose: bool = False) -> dict:
    """Execute the full offline accuracy & false-positive-trap benchmark."""
    started = time.monotonic()
    app_srv, app_url = _start_server(_BenchmarkAppHandler)
    waf_srv, waf_url = _start_server(_WafBlockHandler)

    sink = contextlib.nullcontext() if verbose else contextlib.redirect_stdout(io.StringIO())
    try:
        with sink:
            telemetry = HttpTelemetry()
            reporter = Reporter(app_url, timestamp_filenames=False)

            with PersistentSession(timeout=5.0, telemetry=telemetry, max_retries=0) as sess:
                # Module 3: Headers & Tech
                hdr_res = analyze_headers_and_tech(app_url, session=sess, timeout=5.0)
                reporter.add_result("Security Headers & Tech", hdr_res)

                # Module 6: Misconfiguration Audit (CORS)
                mis_res = run_misconfig_auditor(app_url, session=sess, timeout=5.0)
                reporter.add_result("Misconfiguration Audit", mis_res)

                # Module 5: Directory Fuzzer (verified /.git/HEAD vs SPA catch-all traps)
                fuzz_paths = [
                    "/.git/HEAD",
                    "/.env",
                    "/.aws/credentials",
                    "/backup.sql",
                    "/nonexistent_admin_secret_path",
                ]
                with tempfile.TemporaryDirectory() as tmpd:
                    wl_path = os.path.join(tmpd, "bench_wordlist.txt")
                    with open(wl_path, "w", encoding="utf-8") as wfh:
                        wfh.write("\n".join(fuzz_paths) + "\n")
                    fuzz_res = run_directory_fuzzer(
                        app_url,
                        custom_wordlist_path=wl_path,
                        session=sess,
                        timeout=5.0,
                        threads=4,
                    )
                reporter.add_result("Directory Fuzzer", fuzz_res)

                # Module 7: Template Scanner (selected templates: git_head, actuator_env, env_file_leak)
                tpl_res = run_template_scanner(
                    app_url,
                    session=sess,
                    timeout=5.0,
                    threads=6,
                )
                reporter.add_result("Template Vulnerability Audit", tpl_res)

                # Module 4a: API Audit (OpenAPI + GraphQL)
                api_res = run_api_discovery(app_url, session=sess, timeout=5.0)
                reporter.add_result("API Security Audit", api_res)

                # Module 4b: Parameter Miner on true hidden param endpoint vs volatile trap endpoint
                pm_true = mine_parameters(
                    f"{app_url}/api/status",
                    candidates=["id", "debug", "format", "page", "lang", "mode"],
                    session=sess,
                    timeout=5.0,
                    threads=4,
                )
                pm_trap = mine_parameters(
                    f"{app_url}/dynamic",
                    candidates=["id", "debug", "format", "page", "lang", "mode", "sort", "filter"],
                    session=sess,
                    timeout=5.0,
                    threads=4,
                )

            # Also verify root-cause grouping by adding a second subdomain missing headers entry
            reporter.add_result("Subdomain Deep Scan", {
                "hosts_scanned": ["sub1.bench.local", "sub2.bench.local"],
                "findings": [
                    {
                        "name": "Missing 4 Recommended Security Headers",
                        "severity": "LOW",
                        "url": "https://sub1.bench.local/",
                        "evidence": "CSP, HSTS, X-Frame-Options, XCTO",
                        "confidence": "confirmed",
                    },
                    {
                        "name": "Missing 4 Recommended Security Headers",
                        "severity": "LOW",
                        "url": "https://sub2.bench.local/",
                        "evidence": "CSP, HSTS, X-Frame-Options, XCTO",
                        "confidence": "confirmed",
                    },
                ],
            })

            findings = reporter.extract_security_findings()
            app_cov = assess_scan_coverage(telemetry.snapshot())

            # WAF Coverage Benchmark against strict WAF mock server
            waf_tel = HttpTelemetry()
            with PersistentSession(timeout=5.0, telemetry=waf_tel, max_retries=0) as waf_sess:
                for p in ("/", "/login", "/api/v1/users", "/.env", "/admin", "/search?q=test"):
                    waf_sess.request("GET", f"{waf_url}{p}", follow_redirects=False)
            waf_cov = assess_scan_coverage(waf_tel.snapshot(), waf_detected="Cloudflare")
    finally:
        app_srv.shutdown()
        app_srv.server_close()
        waf_srv.shutdown()
        waf_srv.server_close()

    # Evaluate Ground-Truth True Positives
    fuzz_found_paths = {e.get("path") for e in (fuzz_res.get("entries") or [])}
    tpl_found_ids = {f.get("id") for f in (tpl_res.get("findings") or [])}
    finding_titles = [str(f.get("title") or "").lower() for f in findings]

    expected_cases = [
        (
            "missing_security_headers",
            "Module 3",
            any("security headers" in t for t in finding_titles),
        ),
        (
            "cors_misconfiguration",
            "Module 6",
            bool((mis_res.get("cors") or {}).get("vulnerable")),
        ),
        (
            "git_head_exposure",
            "Module 5/7",
            ("/.git/HEAD" in fuzz_found_paths) or ("git_head_exposure" in tpl_found_ids),
        ),
        (
            "git_cross_module_corroboration",
            "Reporter",
            any(
                "git" in str(f.get("title") or "").lower()
                and bool(f.get("corroborated_by"))
                for f in findings
            ),
        ),
        (
            "actuator_env_exposure",
            "Module 7",
            "spring_actuator_env" in tpl_found_ids,
        ),
        (
            "openapi_spec_discovery",
            "Module 4",
            bool(api_res.get("specs_found")),
        ),
        (
            "graphql_introspection",
            "Module 4",
            any("graphql" in str(f.get("name") or f.get("title") or "").lower() for f in (api_res.get("findings") or [])),
        ),
        (
            "hidden_param_discovery",
            "Module 4",
            "debug" in (pm_true.get("parameters") or []),
        ),
        (
            "root_cause_grouping",
            "Reporter",
            any(
                "missing 4 recommended security headers" in str(f.get("title") or "").lower()
                and int(f.get("affected_count") or 0) == 2
                for f in findings
            ),
        ),
    ]

    # Evaluate False-Positive Traps (triggered=True means a False Positive occurred!)
    trap_cases = [
        (
            "trap_spa_catchall_env",
            "Module 5/7",
            ("/.env" in fuzz_found_paths) or ("env_file_leak" in tpl_found_ids),
        ),
        (
            "trap_spa_catchall_aws",
            "Module 5",
            "/.aws/credentials" in fuzz_found_paths,
        ),
        (
            "trap_spa_catchall_backup",
            "Module 5",
            "/backup.sql" in fuzz_found_paths,
        ),
        (
            "trap_spa_catchall_unknown",
            "Module 5",
            "/nonexistent_admin_secret_path" in fuzz_found_paths,
        ),
        (
            "trap_volatile_dynamic_param",
            "Module 4",
            len(pm_trap.get("parameters") or []) > 0,
        ),
    ]

    tp = sum(1 for _, _, ok in expected_cases if ok)
    fn = sum(1 for _, _, ok in expected_cases if not ok)
    fp = sum(1 for _, _, triggered in trap_cases if triggered)
    tn = len(trap_cases) - fp

    precision = round((tp / (tp + fp)) * 100.0, 2) if (tp + fp) else 0.0
    recall = round((tp / len(expected_cases)) * 100.0, 2) if expected_cases else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 2) if (precision + recall) else 0.0
    trap_suppression = round((tn / len(trap_cases)) * 100.0, 2) if trap_cases else 100.0

    waf_coverage_verified = bool(
        waf_cov.get("status") == "BLOCKED"
        and int(waf_cov.get("blocked_requests", 0)) >= 5
        and bool(waf_cov.get("warnings"))
    )

    conf_counts = {"confirmed": 0, "firm": 0, "tentative": 0}
    for f in findings:
        c = str(f.get("confidence") or "firm").lower()
        conf_counts[c] = conf_counts.get(c, 0) + 1

    return {
        "duration_s": round(time.monotonic() - started, 2),
        "metrics": {
            "true_positives": tp,
            "false_negatives": fn,
            "expected_total": len(expected_cases),
            "false_positives_on_traps": fp,
            "traps_total": len(trap_cases),
            "precision_pct": precision,
            "recall_pct": recall,
            "f1_pct": f1,
            "trap_suppression_pct": trap_suppression,
        },
        "confidence_breakdown": conf_counts,
        "app_coverage": app_cov,
        "waf_coverage_check": {
            "verified": waf_coverage_verified,
            "status": waf_cov.get("status"),
            "coverage_score": waf_cov.get("coverage_score"),
            "blocked_requests": waf_cov.get("blocked_requests"),
            "warnings": waf_cov.get("warnings"),
        },
        "expected_cases": [
            {"id": cid, "module": mod, "detected": bool(ok)} for cid, mod, ok in expected_cases
        ],
        "trap_cases": [
            {"id": cid, "module": mod, "false_positive": bool(trig)} for cid, mod, trig in trap_cases
        ],
    }


def _print_scorecard(res: dict, quiet: bool = False):
    m = res["metrics"]
    waf = res["waf_coverage_check"]
    if quiet:
        print(
            f"precision={m['precision_pct']}% recall={m['recall_pct']}% "
            f"f1={m['f1_pct']}% traps_suppressed={m['trap_suppression_pct']}% "
            f"waf_check={'PASS' if waf['verified'] else 'FAIL'} ({res['duration_s']}s)"
        )
        return

    accent = Colors.GREEN if (m["precision_pct"] >= 95 and m["recall_pct"] >= 90 and waf["verified"]) else Colors.YELLOW
    conf = res["confidence_breakdown"]
    prec_str = f"{m['precision_pct']}%"
    rec_str = f"{m['recall_pct']}%"
    prec_col = Colors.GREEN if m["precision_pct"] >= 95 else Colors.YELLOW
    rec_col = Colors.GREEN if m["recall_pct"] >= 90 else Colors.YELLOW
    print_kv_panel(
        "Web-Sentinel Scientific Accuracy Benchmark",
        [
            ("Precision", f"{style(prec_str, prec_col, Colors.BOLD)}  (TP={m['true_positives']}, FP={m['false_positives_on_traps']})"),
            ("Recall", f"{style(rec_str, rec_col, Colors.BOLD)}  ({m['true_positives']}/{m['expected_total']} ground-truth cases)"),
            ("F1 Score", f"{m['f1_pct']}%  ·  Trap Suppression: {m['trap_suppression_pct']}% ({m['traps_total'] - m['false_positives_on_traps']}/{m['traps_total']})"),
            ("Confidence", f"confirmed={conf.get('confirmed', 0)} · firm={conf.get('firm', 0)} · tentative={conf.get('tentative', 0)}"),
            ("WAF Monitor", f"{'PASS' if waf['verified'] else 'FAIL'} (status={waf['status']}, score={waf['coverage_score']}/100, blocks={waf['blocked_requests']})"),
            ("Duration", f"{res['duration_s']}s (100% offline localhost corpus)"),
        ],
        accent=accent,
    )

    rows = []
    for c in res["expected_cases"]:
        rows.append(["TRUE POS", c["module"], c["id"], "PASS" if c["detected"] else "FAIL"])
    for c in res["trap_cases"]:
        rows.append(["FP TRAP", c["module"], c["id"], "PASS" if not c["false_positive"] else "FAIL"])
    rows.append(["COVERAGE", "core.coverage", "waf_block_degradation_alert", "PASS" if waf["verified"] else "FAIL"])
    print_table(["Category", "Component", "Benchmark Case", "Verdict"], rows, title="Detailed Case Breakdown")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Web-Sentinel Offline Accuracy & False-Positive Benchmark Harness")
    parser.add_argument("--json", dest="json_out", help="Write detailed benchmark JSON scorecard to path")
    parser.add_argument("--min-precision", type=float, default=90.0, help="Minimum Precision %% gate (default: 90)")
    parser.add_argument("--min-recall", type=float, default=85.0, help="Minimum Recall %% gate (default: 85)")
    parser.add_argument("-q", "--quiet", action="store_true", help="Compact single-line output")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    parser.add_argument("--verbose", action="store_true", help="Show live scanner module stdout during benchmark")
    args = parser.parse_args(argv)

    configure_ui(no_color=args.no_color, quiet=False)
    res = run_accuracy_benchmark(verbose=args.verbose)
    _print_scorecard(res, quiet=args.quiet)

    if args.json_out:
        parent = os.path.dirname(os.path.abspath(args.json_out))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=2)
        if not args.quiet:
            print_info(f"Benchmark JSON saved to: {args.json_out}")

    m = res["metrics"]
    passed = (
        m["precision_pct"] >= args.min_precision
        and m["recall_pct"] >= args.min_recall
        and res["waf_coverage_check"]["verified"]
    )
    if not passed:
        if not args.quiet:
            print_warning(
                f"Benchmark gate failed (required Precision>={args.min_precision}%, Recall>={args.min_recall}%)."
            )
        return 2
    if not args.quiet:
        print_success("All accuracy, false-positive suppression & WAF coverage gates PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
