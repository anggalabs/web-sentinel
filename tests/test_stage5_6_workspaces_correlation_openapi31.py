"""Stages 5 & 6 tests: Multi-Target Workspaces, Cross-Module Correlation, OpenAPI 3.1 + Async API Discovery, and WebSocket/gRPC-Web Discovery."""

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from core.http_client import HttpTelemetry, PersistentSession
from core.reporter import (
    Reporter,
    correlate_cross_module_findings,
    render_workspace_report_html,
    render_workspace_report_markdown,
    save_workspace_reports,
)
from core.storage import SentinelStore
from modules.api_audit import parse_openapi_spec, run_api_discovery
from modules.crawler import extract_realtime_endpoints, run_web_crawler
from webui.server import create_server


_OPENAPI_31_SPEC = {
    "openapi": "3.1.0",
    "info": {"title": "Payments v3.1 API", "version": "3.1.0"},
    "components": {
        "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}},
        "schemas": {
            "BaseEntity": {
                "type": "object",
                "properties": {
                    "trace_id": {"type": "string", "format": "uuid"},
                    "self_ref": {"$ref": "#/components/schemas/BaseEntity"},  # intentional cycle guard check
                },
            },
            "InvoicePayload": {
                "allOf": [
                    {"$ref": "#/components/schemas/BaseEntity"},
                    {
                        "type": "object",
                        "properties": {
                            "customer_email": {"type": ["string", "null"], "format": "email"},
                            "amount": {"type": "number", "example": 42.5},
                            "currency": {"type": "string", "enum": ["USD", "IDR"]},
                        },
                    },
                ]
            },
            "FlexibleNote": {
                "oneOf": [
                    {"type": "null"},
                    {
                        "type": "object",
                        "properties": {"memo": {"type": "string", "default": "ok"}},
                    },
                ]
            },
        },
    },
    "paths": {
        "/api/v3/invoices/{invoice_id}": {
            "parameters": [{"name": "expand", "in": "query", "schema": {"type": "string"}}],
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {"schema": {"$ref": "#/components/schemas/InvoicePayload"}}
                    }
                }
            },
        },
        "/api/v3/notes": {
            "patch": {
                "security": [{"bearerAuth": []}],
                "requestBody": {
                    "content": {
                        "application/merge-patch+json": {"schema": {"$ref": "#/components/schemas/FlexibleNote"}}
                    }
                },
            }
        },
    },
    "webhooks": {
        "invoicePaid": {
            "post": {
                "summary": "Unsigned webhook callback",
            }
        },
        "invoiceRefunded": {
            "post": {
                "security": [{"bearerAuth": []}],
                "summary": "Signed webhook callback",
            }
        },
    },
}


class _Stage56MockHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        if self.path == "/":
            body = (
                b"<html><head><title>Realtime App</title></head><body>"
                b"<script>const s = new WebSocket('/ws/events');</script>"
                b"<script src='/static/rpc.js'></script>"
                b"</body></html>"
            )
            self._send(200, body, "text/html; charset=utf-8")
            return

        if self.path == "/static/rpc.js":
            body = (
                b'const method = "/acme.billing.v1.BillingService/CreateInvoice";\n'
                b'const live = "wss://127.0.0.1/ws/live";\n'
            )
            self._send(200, body, "application/javascript")
            return

        if self.path == "/openapi.json":
            self._send(200, json.dumps(_OPENAPI_31_SPEC).encode("utf-8"), "application/json")
            return

        if self.path == "/.env":
            self._send(200, b"APP_ENV=prod\nDB_HOST=127.0.0.1\n", "text/plain")
            return

        self._send(404, b"Not Found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length).decode("utf-8", errors="ignore")
        if self.path == "/graphql":
            if "__schema" in raw:
                payload = {
                    "data": {
                        "__schema": {
                            "queryType": {"name": "Query", "fields": [{"name": "viewer"}, {"name": "invoices"}]},
                            "mutationType": {"name": "Mutation", "fields": [{"name": "createInvoice"}, {"name": "refund"}]},
                            "types": [{"name": "Query"}, {"name": "Mutation"}, {"name": "Invoice"}],
                        }
                    }
                }
                self._send(200, json.dumps(payload).encode("utf-8"), "application/json")
                return
            self._send(200, json.dumps({"errors": [{"message": "Unknown field"}]}).encode("utf-8"), "application/json")
            return
        self._send(404, b"Not Found", "text/plain")

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Stage56Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Stage56MockHandler)
        cls.base_url = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=3)

    # ------------------------------------------------------------------ Stage 5: Workspaces
    def test_sqlite_workspaces_migration_crud_and_rollup(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "legacy.db")
            # Simulate a pre-v5.4 SQLite DB lacking `workspaces` table & `workspace` columns
            conn = sqlite3.connect(db_path)
            try:
                conn.executescript("""
                    CREATE TABLE scans (
                        id TEXT PRIMARY KEY, target TEXT NOT NULL, domain TEXT, url TEXT, status TEXT NOT NULL,
                        modules_json TEXT, options_json TEXT, counts_json TEXT, telemetry_json TEXT,
                        risk_score INTEGER DEFAULT 0, saved_files_json TEXT, error TEXT,
                        created_at REAL NOT NULL, started_at REAL, finished_at REAL
                    );
                    CREATE TABLE schedules (
                        id TEXT PRIMARY KEY, target TEXT NOT NULL, modules_json TEXT NOT NULL, options_json TEXT,
                        interval_minutes INTEGER NOT NULL DEFAULT 60, notify_channels_json TEXT,
                        enabled INTEGER NOT NULL DEFAULT 1, created_at REAL NOT NULL,
                        last_run_at REAL, next_run_at REAL, last_scan_id TEXT, last_diff_json TEXT
                    );
                    INSERT INTO scans (id, target, domain, url, status, created_at)
                    VALUES ('legacy000001', 'legacy.test', 'legacy.test', 'https://legacy.test', 'done', 1700000000.0);
                """)
                conn.commit()
            finally:
                conn.close()

            store = SentinelStore(db_path)
            legacy_scans = store.list_scans(workspace="default")
            self.assertEqual(len(legacy_scans), 1)
            self.assertEqual(legacy_scans[0]["workspace"], "default")

            ws = store.create_workspace("acme-bounty", "Acme Q4 Bug Bounty Program")
            self.assertEqual(ws["name"], "acme-bounty")

            # Older scan on api.acme.test had CRITICAL; newer scan fixed it -> rollup must use LATEST scan!
            store.save_scan(
                scan_id="acme_old_001", target="https://api.acme.test", domain="api.acme.test",
                url="https://api.acme.test", status="done", modules=["7"], options={},
                counts={"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                findings=[{"fingerprint": "fp_old_crit", "severity": "CRITICAL", "module": "Templates", "title": "Old Crit", "location": "https://api.acme.test/.env"}],
                created_at=1700001000.0, workspace="acme-bounty",
            )
            store.save_scan(
                scan_id="acme_new_002", target="https://api.acme.test", domain="api.acme.test",
                url="https://api.acme.test", status="done", modules=["7"], options={},
                counts={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                findings=[
                    {"fingerprint": "fp_high_1", "severity": "HIGH", "module": "Templates", "title": "Actuator Metrics", "location": "https://api.acme.test/actuator/metrics"},
                    {"fingerprint": "fp_fp_1", "severity": "MEDIUM", "module": "Headers", "title": "Ignored FP", "location": "https://api.acme.test/"},
                ],
                created_at=1700002000.0, workspace="acme-bounty",
            )
            store.save_scan(
                scan_id="acme_app_003", target="https://app.acme.test", domain="app.acme.test",
                url="https://app.acme.test", status="done", modules=["3"], options={},
                counts={"CRITICAL": 0, "HIGH": 0, "MEDIUM": 1, "LOW": 0, "INFO": 0},
                findings=[{"fingerprint": "fp_med_2", "severity": "MEDIUM", "module": "Misconfig", "title": "CORS", "location": "https://app.acme.test/"}],
                created_at=1700003000.0, workspace="acme-bounty",
            )
            store.set_triage("fp_fp_1", status="false_positive", note="Benign", target="api.acme.test")

            ws_list = {w["name"]: w for w in store.list_workspaces()}
            self.assertIn("acme-bounty", ws_list)
            self.assertEqual(ws_list["acme-bounty"]["target_count"], 2)
            self.assertEqual(ws_list["acme-bounty"]["counts"]["CRITICAL"], 0)
            self.assertEqual(ws_list["acme-bounty"]["counts"]["HIGH"], 1)

            summary = store.get_workspace_summary("acme-bounty")
            self.assertEqual(summary["target_count"], 2)
            self.assertEqual(summary["total_findings"], 2)  # fp_fp_1 suppressed by triage
            self.assertEqual(summary["risk_score"], 21)     # 15 (HIGH) + 6 (MEDIUM)

            trends = store.get_trends(workspace="acme-bounty")
            self.assertEqual(len(trends), 3)

            with self.assertRaises(ValueError):
                store.delete_workspace("default")
            self.assertTrue(store.delete_workspace("acme-bounty"))
            # Scans safely reassigned back to default rather than deleted
            self.assertEqual(len(store.list_scans(workspace="default")), 4)

    # ------------------------------------------------------------------ Stage 5: Cross-Module Correlation
    def test_cross_module_finding_correlation_and_workspace_reports(self):
        rep = Reporter(target="app.test", timestamp_filenames=False, workspace="acme-bounty")
        rep.add_result("Template Vulnerability Audit", {
            "findings": [{
                "id": "env_file_leak",
                "name": "Environment Variables (.env) Exposure",
                "severity": "CRITICAL",
                "url": "https://app.test/.env",
                "path": "/.env",
                "description": ".env file publicly exposed",
            }]
        })
        rep.add_result("Directory Fuzzer", {
            "entries": [
                {"path": "/.env", "status": 200, "size": "40 B (Verified KEY=VAL)", "url": "https://app.test/.env"},
                {"path": "/admin", "status": 403, "size": "Restricted", "url": "https://app.test/admin"},
            ]
        })
        rep.add_result("Subdomain Deep Scan", {
            "findings": [{
                "name": "Environment Variables (.env) Exposure",
                "severity": "CRITICAL",
                "host": "app.test",
                "url": "https://app.test/.env",
                "description": "duplicate from subscan",
            }]
        })
        rep.add_result("Web Crawler", {
            "insecure_websockets": ["ws://app.test/ws/chat"],
        })

        findings = rep.extract_security_findings()
        env_hits = [f for f in findings if "/.env" in f.get("location", "")]
        self.assertEqual(len(env_hits), 1)
        self.assertEqual(env_hits[0]["severity"], "CRITICAL")
        self.assertIn("Directory Fuzzer", env_hits[0].get("corroborated_by", []))
        self.assertIn("Subdomain Deep Scan", env_hits[0].get("corroborated_by", []))
        self.assertIn("[Corroborated by Directory Fuzzer]", env_hits[0]["detail"])

        # Standalone /admin Fuzzer hit & cleartext WebSocket finding must be preserved
        self.assertTrue(any("/admin" in f["location"] for f in findings))
        ws_hits = [f for f in findings if "WebSocket" in f["title"]]
        self.assertEqual(len(ws_hits), 1)
        self.assertEqual(ws_hits[0]["cwe"], "CWE-319")

        # Workspace HTML report escaping safety
        ws_summary = {
            "name": "acme-bounty",
            "description": "Demo <script>alert(1)</script>",
            "scan_count": 2,
            "target_count": 1,
            "targets": [{"domain": "app.test", "risk_score": 30, "counts": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0}, "total_findings": 1}],
            "counts": {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "risk_score": 30,
            "total_findings": 1,
            "findings": [{"severity": "CRITICAL", "target_domain": "app.test", "module": "Templates", "title": "Test", "location": "https://app.test/<script>", "detail": "<b>x</b>"}],
        }
        html_doc = render_workspace_report_html(ws_summary)
        self.assertNotIn("<script>alert(1)</script>", html_doc)
        self.assertIn("&lt;script&gt;", html_doc)
        md_doc = render_workspace_report_markdown(ws_summary)
        self.assertIn("# Web-Sentinel Workspace Executive Report — `acme-bounty`", md_doc)

        with tempfile.TemporaryDirectory() as tmpdir:
            saved = save_workspace_reports(ws_summary, output_dir=tmpdir)
            self.assertEqual(len(saved), 3)

    # ------------------------------------------------------------------ Stage 6: OpenAPI 3.1 + Async Discovery + GraphQL Mutations
    def test_openapi31_ref_allof_oneof_webhooks_and_graphql_mutations(self):
        parsed = parse_openapi_spec(_OPENAPI_31_SPEC, "https://pay.test")
        self.assertEqual(parsed["version"], "3.1.0")
        vec_params = {v["param"]: v for v in parsed["vectors"]}
        # Resolved across allOf + $ref + cycle-safe BaseEntity + path-level query parameter + oneOf!
        self.assertIn("expand", vec_params)
        self.assertIn("trace_id", vec_params)
        self.assertIn("customer_email", vec_params)
        self.assertIn("amount", vec_params)
        self.assertIn("memo", vec_params)

        sample = vec_params["customer_email"]["sibling_fields"]
        self.assertEqual(sample["customer_email"], "audit@example.com")
        self.assertEqual(sample["amount"], 42.5)
        self.assertEqual(sample["currency"], "USD")
        self.assertEqual(sample["trace_id"], "00000000-0000-0000-0000-000000000001")

        # OpenAPI 3.1 webhooks detected & unsigned webhook flagged
        self.assertEqual(len(parsed["webhooks"]), 2)
        self.assertTrue(any("WEBHOOK POST invoicePaid" in u for u in parsed["unauthenticated_ops"]))
        self.assertFalse(any("invoiceRefunded" in u for u in parsed["unauthenticated_ops"]))

        # Live async OpenAPI discovery + GraphQL Query/Mutation discovery
        tel = HttpTelemetry()
        with PersistentSession(timeout=5.0, telemetry=tel) as sess:
            res = run_api_discovery(self.base_url, session=sess, use_async=True)
        self.assertEqual(res["mode"], "async-h1")
        self.assertEqual(len(res["specs_found"]), 1)
        self.assertEqual(len(res["webhooks"]), 2)
        self.assertEqual(len(res["graphql_endpoints"]), 1)
        gql = res["graphql_endpoints"][0]
        self.assertIn("viewer", gql["queries"])
        self.assertIn("createInvoice", gql["mutations"])
        self.assertGreater(tel.snapshot()["requests"], 5)

    # ------------------------------------------------------------------ Stage 6: WebSocket & gRPC-Web Discovery
    def test_crawler_passive_websocket_and_grpc_web_discovery(self):
        ws_u, grpc_u = extract_realtime_endpoints(
            'const w = new WebSocket("/ws/feed"); const c = "ws://app.example/socket"; const g = "/com.acme.AuthService/Login";',
            "https://app.example/home",
            "app.example",
        )
        self.assertIn("wss://app.example/ws/feed", ws_u)
        self.assertIn("ws://app.example/socket", ws_u)
        self.assertTrue(any("com.acme.AuthService/Login" in g for g in grpc_u))

        with PersistentSession(timeout=5.0) as sess:
            crawl = run_web_crawler(
                self.base_url,
                max_pages=5,
                max_depth=1,
                max_scripts=5,
                session=sess,
                mine_params=False,
                use_async=True,
            )
        self.assertTrue(any("/ws/events" in w for w in crawl["websocket_endpoints"]))
        self.assertTrue(any("/ws/live" in w for w in crawl["websocket_endpoints"]))
        self.assertTrue(any("acme.billing.v1.BillingService/CreateInvoice" in g for g in crawl["grpc_endpoints"]))

    # ------------------------------------------------------------------ Stage 5: CLI & WebUI Workspace APIs
    def test_cli_workspace_flags_and_webui_workspace_apis(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sentinel_py = os.path.join(repo_root, "sentinel.py")

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "ws.db")
            # 1. Run CLI scan assigned to workspace `prog-alpha`
            proc = subprocess.run(
                [
                    sys.executable, sentinel_py,
                    "-t", self.base_url,
                    "-m", "7",
                    "--tags", "env_file_leak",
                    "--workspace", "prog-alpha",
                    "--db", db_path,
                    "--format", "json",
                    "-o", tmpdir,
                ],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=45,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

            proc_ls = subprocess.run(
                [sys.executable, sentinel_py, "--list-workspaces", "--db", db_path],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
            )
            self.assertEqual(proc_ls.returncode, 0, proc_ls.stderr)
            self.assertIn("prog-alpha", proc_ls.stdout)

            proc_rep = subprocess.run(
                [sys.executable, sentinel_py, "--workspace-report", "prog-alpha", "--db", db_path, "-o", tmpdir],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
            )
            self.assertEqual(proc_rep.returncode, 0, proc_rep.stdout + proc_rep.stderr)
            self.assertTrue(any(f.startswith("workspace_prog-alpha_") and f.endswith(".html") for f in os.listdir(tmpdir)))

            # 2. Boot Web Dashboard on the same SQLite DB & verify Workspace REST APIs
            srv = create_server(
                host="127.0.0.1", port=0, output_dir=tmpdir, db_path=db_path, start_scheduler=False
            )
            ui_base = f"http://127.0.0.1:{srv.server_address[1]}"
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urlopen(f"{ui_base}/api/workspaces", timeout=10) as r:
                    ws_data = json.loads(r.read().decode("utf-8"))
                names = {w["name"] for w in ws_data["workspaces"]}
                self.assertIn("prog-alpha", names)

                with urlopen(f"{ui_base}/api/workspaces/prog-alpha", timeout=10) as r:
                    wsum = json.loads(r.read().decode("utf-8"))
                self.assertEqual(wsum["name"], "prog-alpha")
                self.assertGreaterEqual(wsum["target_count"], 1)

                for fmt, needle in (("html", "Workspace Executive Report"), ("md", "prog-alpha"), ("json", '"prog-alpha"')):
                    with urlopen(f"{ui_base}/api/workspaces/prog-alpha/export?format={fmt}", timeout=10) as r:
                        self.assertEqual(r.status, 200)
                        self.assertIn("attachment;", r.headers.get("Content-Disposition", ""))
                        self.assertIn("sandbox;", r.headers.get("Content-Security-Policy", ""))
                        self.assertIn(needle, r.read().decode("utf-8"))

                with urlopen(f"{ui_base}/api/history?workspace=prog-alpha", timeout=10) as r:
                    hdata = json.loads(r.read().decode("utf-8"))
                self.assertEqual(len(hdata["scans"]), 1)

                # Create & delete a workspace via POST / DELETE
                req_post = Request(
                    f"{ui_base}/api/workspaces",
                    data=json.dumps({"name": "temp-ws", "description": "Temp"}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Origin": ui_base},
                    method="POST",
                )
                with urlopen(req_post, timeout=10) as r:
                    self.assertEqual(r.status, 201)

                req_del = Request(f"{ui_base}/api/workspaces/temp-ws", headers={"Origin": ui_base}, method="DELETE")
                with urlopen(req_del, timeout=10) as r:
                    self.assertEqual(r.status, 200)

                # Deleting 'default' must return 400
                req_del_def = Request(f"{ui_base}/api/workspaces/default", headers={"Origin": ui_base}, method="DELETE")
                with self.assertRaises(HTTPError) as e400:
                    urlopen(req_del_def, timeout=10)
                try:
                    self.assertEqual(e400.exception.code, 400)
                finally:
                    e400.exception.close()
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
