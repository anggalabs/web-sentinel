"""Stage 2 tests: Template Engine v4 (DSL + Payloads Matrix), Stdlib Async HTTP Worker, and Scan Profiler."""

import gzip
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen

from core.async_http import run_async_batch
from core.dsl import eval_dsl_expression, validate_dsl_expression
from core.http_client import HttpTelemetry, PersistentSession
from core.profiler import ScanProfiler
from core.reporter import Reporter
from modules.templates_scanner import (
    evaluate_template,
    evaluate_template_all,
    expand_payload_matrix,
    load_templates,
    parse_template_text,
    run_template_scanner,
    validate_template,
)
from modules.web_prober import probe_live_web_hosts
from webui.server import create_server


class _Stage2MockHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        if self.path == "/actuator/metrics":
            body = json.dumps({"names": ["jvm.memory.used", "http.server.requests"]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.spring-boot.actuator.v3+json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/debug/pprof/":
            body = (
                b"<html><head><title>/debug/pprof/</title></head><body>"
                b"<a href='/debug/pprof/goroutine?debug=1'>goroutine</a> count=12</body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/appsettings.json":
            body = json.dumps({"ConnectionStrings": {"Default": "Server=db.internal;Database=app;"}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path in ("/combo/alpha/v1", "/combo/beta/v2"):
            body = f'{{"hit": "{self.path}", "ok": true}}'.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Combo-Header", "matched")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/gzip":
            raw = gzip.compress(b'{"compressed": true, "engine": "async-h1"}')
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if self.path == "/chunked":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (b"hello ", b"chunked ", b"world"):
                self.wfile.write(f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            return

        if self.path == "/big":
            body = b"X" * 8192
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "/gzip")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if self.path == "/.env":
            body = b"APP_ENV=production\nDB_HOST=127.0.0.1\nAPP_KEY=base64:demo123456\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/":
            body = b"<html><head><title>Admin Staging Portal</title></head><body>Welcome</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Server", "nginx/1.25")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        # SPA-like HTML fallback on unknown config paths (must NOT trigger DSL config exposure rules)
        if self.path in ("/application.yml", "/application.properties"):
            body = b"<html><body>SPA fallback mentions spring: and spring.datasource in docs</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        body = b"Not Found"
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Stage2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Stage2MockHandler)
        cls.port = cls.httpd.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=3)

    # ------------------------------------------------------------------ DSL Engine
    def test_dsl_valid_expressions_and_helpers(self):
        resp = {
            "status": 200,
            "headers": {"Content-Type": "application/json; charset=utf-8", "X-App": "Sentinel && Pro"},
            "headers_lower": {"content-type": "application/json; charset=utf-8", "x-app": "Sentinel && Pro"},
            "body": json.dumps({"status": "UP", "items": [{"name": "core"}], "note": "a || b"}),
            "bytes": b'{"status":"UP","items":[{"name":"core"}],"note":"a || b"}',
            "elapsed": 0.042,
            "url": "http://example.local/health",
        }
        self.assertTrue(eval_dsl_expression('status_code == 200 && icontains(header_value("content-type"), "json")', resp=resp))
        self.assertTrue(eval_dsl_expression('200 <= status_code < 300 && status_code in [200, 201]', resp=resp))
        self.assertTrue(eval_dsl_expression('json_field(body, "status") == "UP" && json_field(body, "items.0.name") == "core"', resp=resp))
        self.assertTrue(eval_dsl_expression('has_header("x-app") && contains(header_value("x-app"), "&&")', resp=resp))
        self.assertTrue(eval_dsl_expression('contains(body, "||") && !contains(body, "Access Denied")', resp=resp))
        self.assertTrue(eval_dsl_expression('regex("status\\\":\\s*\\\"UP", body) && content_length > 20', resp=resp))
        self.assertTrue(eval_dsl_expression('contains_all(body, "UP", "core") && contains_any(body, "nope", "core")', resp=resp))
        self.assertTrue(eval_dsl_expression('base64_decode(base64_encode("ws4")) == "ws4"', resp=resp))
        self.assertTrue(eval_dsl_expression('url_decode(url_encode("a b/c")) == "a b/c"', resp=resp))
        self.assertTrue(eval_dsl_expression('len(sha256("abc")) == 64 && len(md5("abc")) == 32', resp=resp))
        self.assertFalse(eval_dsl_expression('status_code != 200 || contains(body, "missing")', resp=resp))

    def test_dsl_security_sandbox_blocks_unsafe_constructs(self):
        unsafe_exprs = [
            "__import__('os')",
            "(1).__class__.__mro__",
            "body.split(',')",
            "[c for c in body]",
            "(lambda x: x)(1)",
            "open('/etc/passwd')",
            "contains(body)",  # wrong arity
            "regex('[unclosed', body)",
            "__builtins__",
            "contains(body, 'a', extra=1)",
            "1 " + "+ 1 " * 200,
        ]
        for expr in unsafe_exprs:
            ok, err = validate_dsl_expression(expr)
            self.assertFalse(ok, f"Unsafe DSL unexpectedly allowed: {expr}")
            self.assertTrue(err)

        # Runtime DoS guard on huge string multiplication
        self.assertFalse(eval_dsl_expression('len("A" * 1000000) > 10', variables={"body": ""}))

    # ------------------------------------------------------------------ Template Engine v4
    def test_payload_matrix_expansion_modes(self):
        br = expand_payload_matrix({"ep": ["/a", "/b", "/c"]}, attack="batteringram")
        self.assertEqual(br, [{"ep": "/a"}, {"ep": "/b"}, {"ep": "/c"}])

        pf = expand_payload_matrix({"p": ["/a", "/b", "/c"], "m": ["x", "y"]}, attack="pitchfork")
        self.assertEqual(pf, [{"p": "/a", "m": "x"}, {"p": "/b", "m": "y"}])

        cb = expand_payload_matrix({"a": ["1", "2"], "b": ["x", "y"]}, attack="clusterbomb")
        self.assertEqual(len(cb), 4)
        self.assertIn({"a": "2", "b": "y"}, cb)

        capped = expand_payload_matrix({"a": list(range(20)), "b": list(range(20))}, attack="clusterbomb", max_combinations=10)
        self.assertEqual(len(capped), 10)

    def test_template_v4_validation_dsl_and_payloads(self):
        good_yaml = """
id: v4_valid_rule
info:
  name: Valid v4 Rule
  severity: medium
  tags: test,dsl
http:
  - method: GET
    attack: pitchfork
    payloads:
      p: ["/a", "/b"]
      m: ["ok", "up"]
    path:
      - "{{BaseURL}}{{p}}"
    matchers:
      - type: dsl
        dsl:
          - 'status_code == 200 && contains(body, m)'
"""
        tmpl = parse_template_text(good_yaml, filename="v4_valid_rule.yaml")
        ok, errs = validate_template(tmpl)
        self.assertTrue(ok, errs)
        self.assertEqual(tmpl["attack"], "pitchfork")

        bad_attack = {**tmpl, "attack": "nuclear"}
        ok, errs = validate_template(bad_attack)
        self.assertFalse(ok)
        self.assertTrue(any("attack" in e.lower() for e in errs))

        bad_dsl = {
            **tmpl,
            "matchers": [{"type": "dsl", "dsl": ["__import__('os')"]}],
        }
        ok, errs = validate_template(bad_dsl)
        self.assertFalse(ok)
        self.assertTrue(any("dsl" in e.lower() for e in errs))

        huge_cb = {
            **tmpl,
            "attack": "clusterbomb",
            "payloads": {"a": [str(i) for i in range(20)], "b": [str(i) for i in range(20)]},
        }
        ok, errs = validate_template(huge_cb)
        self.assertFalse(ok)
        self.assertTrue(any("matrix" in e.lower() for e in errs))

    def test_template_v4_execution_matrix_and_dsl_against_mock_server(self):
        bundled = load_templates()
        self.assertGreaterEqual(len(bundled), 63)
        by_id = {t["id"]: t for t in bundled}

        with PersistentSession(timeout=5) as sess:
            # 1. Bundled batteringram + DSL: Spring Actuator sensitive matrix
            hit_spring = evaluate_template(sess, self.base_url + "/", by_id["spring_actuator_sensitive_matrix"])
            self.assertIsNotNone(hit_spring)
            self.assertEqual(hit_spring["matched_payloads"]["endpoint"], "/actuator/metrics")

            # 2. Bundled batteringram + DSL: Go pprof exposure
            hit_pprof = evaluate_template(sess, self.base_url + "/", by_id["debug_pprof_exposure"])
            self.assertIsNotNone(hit_pprof)
            self.assertEqual(hit_pprof["path"], "/debug/pprof/")

            # 3. Bundled pitchfork + DSL referencing payload var `marker`
            #    Also proves /application.yml SPA HTML fallback does NOT trigger false positive
            hits_cfg = evaluate_template_all(
                sess,
                self.base_url + "/",
                by_id["exposed_config_matrix_dsl"],
                stop_at_first_match=False,
            )
            self.assertEqual(len(hits_cfg), 1)
            self.assertEqual(hits_cfg[0]["path"], "/appsettings.json")
            self.assertEqual(hits_cfg[0]["matched_payloads"]["marker"], "ConnectionStrings")

            # 4. Clusterbomb with stop_at_first_match=False vs True
            cb_tmpl = {
                "id": "cb_multi_test",
                "name": "Clusterbomb Combo Check",
                "severity": "MEDIUM",
                "attack": "clusterbomb",
                "stop_at_first_match": False,
                "payloads": {"env": ["alpha", "beta"], "ver": ["v1", "v2"]},
                "request": {"method": "GET", "path": "/combo/{{env}}/{{ver}}"},
                "matchers": [
                    {
                        "type": "dsl",
                        "dsl": [
                            'status_code == 200 && json_field(body, "ok") == true && header_value("x-combo-header") == "matched"'
                        ],
                    }
                ],
            }
            all_hits = evaluate_template_all(sess, self.base_url + "/", cb_tmpl)
            self.assertEqual(len(all_hits), 2)
            first_hit = evaluate_template(sess, self.base_url + "/", cb_tmpl)
            self.assertIsNotNone(first_hit)
            self.assertEqual(first_hit["path"], "/combo/alpha/v1")

    # ------------------------------------------------------------------ Async HTTP Worker
    def test_async_batch_chunked_gzip_truncation_redirects_and_telemetry(self):
        tel = HttpTelemetry()
        specs = [
            {"method": "GET", "url": f"{self.base_url}/gzip"},
            {"method": "GET", "url": f"{self.base_url}/chunked"},
            {"method": "GET", "url": f"{self.base_url}/big", "max_bytes": 1024},
            {"method": "GET", "url": f"{self.base_url}/redir", "follow_redirects": True},
        ]
        res = run_async_batch(specs, concurrency=8, timeout=5.0, telemetry=tel)
        self.assertEqual(len(res), 4)
        self.assertEqual(res[0]["status"], 200)
        self.assertIn("async-h1", res[0]["body"])
        self.assertEqual(res[0]["protocol"], "HTTP/1.1-async")

        self.assertEqual(res[1]["status"], 200)
        self.assertEqual(res[1]["body"], "hello chunked world")

        self.assertEqual(res[2]["status"], 200)
        self.assertTrue(res[2]["truncated"])
        self.assertEqual(len(res[2]["bytes"]), 1024)

        self.assertEqual(res[3]["status"], 200)
        self.assertIn("compressed", res[3]["body"])

        snap = tel.snapshot()
        self.assertEqual(snap["requests"], 5)  # 4 specs + 1 redirect hop

        # Cooperative cancellation short-circuits batch immediately
        ev = threading.Event()
        ev.set()
        cancelled_res = run_async_batch(specs, concurrency=4, timeout=2.0, cancel_event=ev)
        self.assertEqual(cancelled_res, [None, None, None, None])

    def test_web_prober_and_template_scanner_async_mode(self):
        tel = HttpTelemetry()
        probe = probe_live_web_hosts(
            [f"{self.base_url}/", f"{self.base_url}/actuator/metrics"],
            threads=8,
            timeout=5.0,
            use_async=True,
            telemetry=tel,
        )
        self.assertEqual(probe["mode"], "async-h1")
        self.assertEqual(probe["live_count"], 2)
        self.assertGreaterEqual(tel.snapshot()["requests"], 2)

        tel2 = HttpTelemetry()
        with PersistentSession(timeout=5.0, telemetry=tel2) as sess:
            tpl_res = run_template_scanner(
                self.base_url,
                threads=10,
                session=sess,
                tags=["dsl", "env_file_leak"],
                use_async=True,
            )
        self.assertTrue(tpl_res["async_used"])
        self.assertEqual(tpl_res["engine_version"], "v4")
        ids = {f["id"] for f in tpl_res["findings"]}
        self.assertIn("env_file_leak", ids)
        self.assertIn("spring_actuator_sensitive_matrix", ids)
        self.assertIn("exposed_config_matrix_dsl", ids)
        self.assertGreater(tel2.snapshot()["requests"], 0)

    # ------------------------------------------------------------------ Scan Profiler & Reports
    def test_scan_profiler_deltas_recommendations_and_reports(self):
        tel = HttpTelemetry()
        profiler = ScanProfiler()

        with profiler.measure("1", "Subdomain Enumeration", telemetry=tel, transport="async-h1"):
            tel.record(status=200, latency_s=0.02, nbytes=512)
            tel.record(status=429, latency_s=0.05, nbytes=64, throttled=True)
            time.sleep(0.01)

        with profiler.measure("7", "Template Vulnerability Audit", telemetry=tel, transport="stdlib-h1"):
            for _ in range(5):
                tel.record(status=200, latency_s=0.01, nbytes=256)
            tel.record(error=True)

        summary = profiler.summary()
        self.assertEqual(summary["total_requests"], 7)
        self.assertEqual(summary["total_throttled"], 1)
        self.assertEqual(summary["total_errors"], 1)
        self.assertEqual(len(summary["stages"]), 2)
        self.assertIsNotNone(summary["slowest_stage"])
        self.assertEqual(summary["heaviest_http_stage"]["id"], "7")
        self.assertTrue(any("429" in r for r in summary["recommendations"]))

        with tempfile.TemporaryDirectory() as tmpdir:
            rep = Reporter(target="example.test", timestamp_filenames=False)
            rep.set_telemetry(tel.snapshot())
            rep.set_profile(summary)
            rep.add_result("Template Vulnerability Audit", {"findings": []})

            json_p = rep.save_json(output_dir=tmpdir)
            md_p = rep.save_markdown(output_dir=tmpdir)
            html_p = rep.save_html(output_dir=tmpdir)

            with open(json_p, "r", encoding="utf-8") as fh:
                jdata = json.load(fh)
            self.assertEqual(jdata["profiling"]["total_requests"], 7)

            with open(md_p, "r", encoding="utf-8") as fh:
                md_text = fh.read()
            self.assertIn("## Scan Performance Profile", md_text)
            self.assertIn("async-h1", md_text)

            with open(html_p, "r", encoding="utf-8") as fh:
                html_text = fh.read()
            self.assertIn("Scan Performance Profile", html_text)
            self.assertIn("Template Vulnerability Audit", html_text)

    # ------------------------------------------------------------------ Web Dashboard Stage 2 Sync
    def test_webui_stage2_async_http_profiling_and_dsl_validation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            srv = create_server(
                host="127.0.0.1",
                port=0,
                output_dir=tmpdir,
                db_path=os.path.join(tmpdir, "ws.db"),
                start_scheduler=False,
            )
            ui_port = srv.server_address[1]
            ui_base = f"http://127.0.0.1:{ui_port}"
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                def _post(path, body):
                    req = Request(
                        ui_base + path,
                        data=json.dumps(body).encode("utf-8"),
                        headers={
                            "Content-Type": "application/json",
                            "Origin": ui_base,
                        },
                        method="POST",
                    )
                    with urlopen(req, timeout=10) as r:
                        return r.status, json.loads(r.read().decode("utf-8"))

                def _get(path):
                    with urlopen(ui_base + path, timeout=10) as r:
                        return r.status, json.loads(r.read().decode("utf-8"))

                # 1. Validate Engine v4 YAML (payloads + DSL) via API
                v4_yaml = (
                    "id: ui_dsl_test\n"
                    "info:\n"
                    "  name: UI DSL Matrix Test\n"
                    "  severity: low\n"
                    "http:\n"
                    "  - method: GET\n"
                    "    attack: batteringram\n"
                    "    payloads:\n"
                    "      ep: ['/healthz', '/metrics']\n"
                    "    path: ['{{BaseURL}}{{ep}}']\n"
                    "    matchers:\n"
                    "      - type: dsl\n"
                    "        dsl:\n"
                    "          - 'status_code == 200 && len(body) > 5'\n"
                )
                code, res = _post("/api/templates/validate", {"raw": v4_yaml})
                self.assertEqual(code, 200)
                self.assertTrue(res["valid"], res)

                # Reject unsafe DSL via API
                bad_yaml = v4_yaml.replace("status_code == 200 && len(body) > 5", "__import__('os')")
                code, res_bad = _post("/api/templates/validate", {"raw": bad_yaml})
                self.assertEqual(code, 200)
                self.assertFalse(res_bad["valid"])

                # 2. Submit async_http scan job and verify profiling output
                code, job = _post(
                    "/api/jobs",
                    {
                        "target": self.base_url,
                        "modules": ["7"],
                        "tags": "dsl,env_file_leak",
                        "async_http": True,
                        "format": "json",
                        "authorized": True,
                    },
                )
                self.assertEqual(code, 201)
                self.assertTrue(job["options"]["async_http"])

                deadline = time.time() + 30
                detail = None
                while time.time() < deadline:
                    _, detail = _get(f"/api/jobs/{job['id']}")
                    if detail["status"] in ("done", "error", "cancelled"):
                        break
                    time.sleep(0.15)
                self.assertEqual(detail["status"], "done", detail)
                prof = detail["results"].get("profiling") or {}
                self.assertGreaterEqual(len(prof.get("stages") or []), 1)
                self.assertEqual(prof["stages"][0]["transport"], "async-h1")
                self.assertGreater(prof["total_requests"], 0)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=3)

    def test_cli_async_http_and_profile_scan_end_to_end(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as tmpdir:
            cmd = [
                sys.executable,
                os.path.join(repo_root, "sentinel.py"),
                "-t",
                self.base_url,
                "-m",
                "7",
                "--tags",
                "dsl,env_file_leak",
                "--async-http",
                "--profile-scan",
                "--format",
                "json",
                "-o",
                tmpdir,
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=45)
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            self.assertIn("Scan Performance Profile", proc.stdout)
            self.assertIn("async-h1", proc.stdout)

            json_files = [f for f in os.listdir(tmpdir) if f.endswith(".json")]
            self.assertEqual(len(json_files), 1)
            with open(os.path.join(tmpdir, json_files[0]), "r", encoding="utf-8") as fh:
                rep = json.load(fh)
            self.assertIn("profiling", rep)
            self.assertEqual(rep["profiling"]["stages"][0]["transport"], "async-h1")
            self.assertGreater(rep["profiling"]["total_requests"], 0)


if __name__ == "__main__":
    unittest.main()
