"""Stages 9-12 unit tests: CycloneDX 1.5 SBOM+VEX, Workspace Digests/Trends, Custom Packs/Plugin Hub & HAR/Burp Import."""

import base64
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

import sentinel
from core.monitor import ScheduleRunner, dispatch_workspace_digest
from core.plugin_loader import discover_plugins, scaffold_plugin, validate_plugins
from core.reporter import Reporter
from core.storage import SentinelStore
from core.traffic_import import (
    parse_burp_xml_data,
    parse_har_data,
    summarize_traffic_bundle,
)
from core.ui import LiveProgress, configure_ui, reset_ui_config
from modules.templates_scanner import (
    list_template_packs,
    load_templates,
    scaffold_template,
    validate_template,
)
from webui.server import ReportStore, create_server, parse_scan_request


def _make_synthetic_jwt() -> str:
    """Dynamically construct a benign synthetic JWT fixture without committing literal token strings."""
    h = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    p = base64.urlsafe_b64encode(json.dumps({"sub": "tester", "role": "user"}).encode()).decode().rstrip("=")
    return f"{h}.{p}.sigplaceholder"


class _WebhookCaptureHandler(BaseHTTPRequestHandler):
    received = []

    def log_message(self, fmt, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8", errors="replace"))
        except Exception:
            body = {"raw": raw.decode("utf-8", errors="replace")}
        self.__class__.received.append({"path": self.path, "body": body})
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "11")
        self.end_headers()
        self.wfile.write(b'{"ok":true}')


class Stage9To12Tests(unittest.TestCase):
    def tearDown(self):
        reset_ui_config()

    # ------------------------------------------------------------------ Stage 9: CycloneDX 1.5 SBOM + VEX
    def test_cyclonedx_15_sbom_vex_export_and_report_store_grouping(self):
        rep = Reporter(target="shop.example.test", timestamp_filenames=False, org_name="Acme Corp")
        rep.add_result(
            "Security Headers & Tech",
            {
                "detected_technologies": ["Cloudflare", "Apache", "PHP"],
                "detected_packages": {"jquery": "3.4.1"},
                "banner_versions": {"Apache": "2.4.49", "PHP": "8.1.2"},
                "headers_audit": {"Strict-Transport-Security": "MISSING"},
            },
        )
        rep.add_result(
            "Web Crawler",
            {
                "detected_packages": {"lodash": "4.17.15"},
                "websocket_endpoints": [{"url": "wss://shop.example.test/ws/live"}],
            },
        )
        rep.add_result(
            "API Security Audit",
            {
                "specs_found": [{"url": "https://shop.example.test/openapi.json", "title": "Shop API", "version": "1.2.0", "endpoint_count": 12}],
                "graphql_endpoints": [{"url": "https://shop.example.test/graphql", "introspection": True}],
            },
        )
        rep.add_result(
            "Threat Intelligence & CVE Hunter",
            {
                "cve_findings": [
                    {
                        "source": "OSV.dev (jquery@3.4.1)",
                        "cve": "CVE-2020-11022",
                        "severity": "MEDIUM",
                        "detail": "XSS in jQuery htmlPrefilter (CVSS 6.1)",
                    }
                ]
            },
        )
        rep.add_result(
            "Template Vulnerability Audit",
            {
                "findings": [
                    {
                        "id": "env_file_leak",
                        "name": "Exposed .env File",
                        "severity": "CRITICAL",
                        "url": "https://shop.example.test/.env",
                        "path": "/.env",
                        "description": "Environment secrets leaked",
                    }
                ]
            },
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            json_path = rep.save_json(output_dir=tmpdir, filename_prefix="report_shop_20261210")
            sbom_path = rep.save_sbom(output_dir=tmpdir, filename_prefix="report_shop_20261210")
            self.assertTrue(sbom_path.endswith(".cdx.json"))
            self.assertTrue(os.path.isfile(sbom_path))

            with open(sbom_path, "r", encoding="utf-8") as fh:
                bom = json.load(fh)

            self.assertEqual(bom["bomFormat"], "CycloneDX")
            self.assertEqual(bom["specVersion"], "1.5")
            self.assertEqual(bom["metadata"]["manufacture"]["name"], "Acme Corp")

            purls = {c.get("purl") for c in bom["components"]}
            self.assertIn("pkg:npm/jquery@3.4.1", purls)
            self.assertIn("pkg:npm/lodash@4.17.15", purls)
            self.assertTrue(any("apache" in (p or "") and "2.4.49" in (p or "") for p in purls))

            svc_urls = [ep for s in bom.get("services", []) for ep in s.get("endpoints", [])]
            self.assertIn("https://shop.example.test/openapi.json", svc_urls)
            self.assertIn("https://shop.example.test/graphql", svc_urls)
            self.assertIn("wss://shop.example.test/ws/live", svc_urls)

            vulns = bom.get("vulnerabilities") or []
            cve_entry = next((v for v in vulns if v["id"] == "CVE-2020-11022"), None)
            self.assertIsNotNone(cve_entry)
            self.assertTrue(any("jquery" in a["ref"] for a in cve_entry["affects"]))
            self.assertTrue(any(v["ratings"][0]["severity"] == "critical" for v in vulns))

            # ReportStore groups .cdx.json right alongside .json under key "sbom"
            rstore = ReportStore(tmpdir)
            listed = rstore.list()
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["files"]["json"], os.path.basename(json_path))
            self.assertEqual(listed[0]["files"]["sbom"], os.path.basename(sbom_path))

    # ------------------------------------------------------------------ Stage 10: Workspace Trends & Digests
    def test_workspace_trends_remediation_delta_and_scheduled_digest_webhook(self):
        _WebhookCaptureHandler.received = []
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _WebhookCaptureHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        webhook_url = f"http://127.0.0.1:{srv.server_address[1]}/digest"

        old_env = os.environ.get("WEBSENTINEL_WEBHOOK_URL")
        os.environ["WEBSENTINEL_WEBHOOK_URL"] = webhook_url
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                store = SentinelStore(os.path.join(tmpdir, "ws.db"))
                store.create_workspace("acme-prod", "Production assets")

                f_high = {"severity": "HIGH", "module": "Templates", "title": "Actuator Metrics", "location": "https://api.acme.test/actuator/metrics"}
                f_crit = {"severity": "CRITICAL", "module": "Templates", "title": "Exposed .env", "location": "https://admin.acme.test/.env"}
                f_low = {"severity": "LOW", "module": "Headers", "title": "Missing HSTS", "location": "https://api.acme.test/"}

                now = time.time()
                # api.acme.test: improves (HIGH fixed, only LOW remains)
                store.save_scan("s1", "https://api.acme.test", "api.acme.test", "https://api.acme.test", "done", ["7"], {}, {"HIGH": 1, "LOW": 1}, [f_high, f_low], {}, [], now - 300, now - 290, workspace="acme-prod")
                store.save_scan("s2", "https://api.acme.test", "api.acme.test", "https://api.acme.test", "done", ["7"], {}, {"LOW": 1}, [f_low], {}, [], now - 100, now - 90, workspace="acme-prod")
                # admin.acme.test: regresses (new CRITICAL)
                store.save_scan("s3", "https://admin.acme.test", "admin.acme.test", "https://admin.acme.test", "done", ["7"], {}, {}, [], {}, [], now - 250, now - 240, workspace="acme-prod")
                store.save_scan("s4", "https://admin.acme.test", "admin.acme.test", "https://admin.acme.test", "done", ["7"], {}, {"CRITICAL": 1}, [f_crit], {}, [], now - 50, now - 40, workspace="acme-prod")

                trends = store.get_workspace_trends("acme-prod")
                self.assertEqual(trends["workspace"], "acme-prod")
                rem = trends["remediation_summary"]
                self.assertEqual(rem["total_fixed"], 1)
                self.assertEqual(rem["total_new"], 1)
                self.assertEqual(rem["improving_targets"], 1)
                self.assertEqual(rem["regressing_targets"], 1)

                # Create a scheduled digest and force it due immediately
                dig = store.create_workspace_digest("acme-prod", interval_minutes=60, notify_channels=["webhook"])
                with store._connect() as conn:
                    conn.execute("UPDATE workspace_digests SET next_run_at = ? WHERE id = ?", (now - 10, dig["id"]))

                runner = ScheduleRunner(store, submit_callback=lambda s: None)
                processed = runner.tick()
                self.assertEqual(processed, 1)
                self.assertEqual(len(_WebhookCaptureHandler.received), 1)
                payload = _WebhookCaptureHandler.received[0]["body"]
                self.assertEqual(payload["event"], "workspace_digest")
                self.assertEqual(payload["workspace"], "acme-prod")
                self.assertEqual(payload["target_count"], 2)
                self.assertEqual(payload["remediation_summary"]["total_fixed"], 1)

                # Dry-run digest does not post
                dry = dispatch_workspace_digest(store, "acme-prod", notify_channels=["webhook"], dry_run=True)
                self.assertTrue(dry["dry_run"])
                self.assertEqual(len(_WebhookCaptureHandler.received), 1)
        finally:
            if old_env is None:
                os.environ.pop("WEBSENTINEL_WEBHOOK_URL", None)
            else:
                os.environ["WEBSENTINEL_WEBHOOK_URL"] = old_env
            srv.shutdown()
            srv.server_close()
            t.join(timeout=3)

    # ------------------------------------------------------------------ Stage 11: Custom Packs & Plugin Hub
    def test_custom_template_packs_scaffolding_and_plugin_validation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            # 1. Custom YAML pack manifest
            packs_dir = os.path.join(tmpdir, "packs")
            os.makedirs(packs_dir)
            pack_file = os.path.join(packs_dir, "bounty_custom.yaml")
            with open(pack_file, "w", encoding="utf-8") as fh:
                fh.write(
                    "id: my-bounty-pack\n"
                    "name: Custom Bounty Pack\n"
                    "description: Focuses on env and actuator exposures\n"
                    "id_tokens:\n"
                    "  - env_file\n"
                    "  - spring_actuator\n"
                )

            packs = list_template_packs(packs_dirs=[packs_dir])
            custom_p = next((p for p in packs if p["id"] == "my-bounty-pack"), None)
            self.assertIsNotNone(custom_p)
            self.assertTrue(custom_p["custom"])
            self.assertGreaterEqual(custom_p["count"], 2)

            # Direct pack file path works in load_templates(packs=[pack_file])
            matched = load_templates(packs=[pack_file])
            self.assertGreaterEqual(len(matched), 2)

            # 2. Scaffold template & validate
            tpl_dir = os.path.join(tmpdir, "templates")
            res_t = scaffold_template("custom_debug_route", dest_dir=tpl_dir, fmt="yaml")
            self.assertTrue(os.path.isfile(res_t["path"]))
            loaded_custom = load_templates(templates_dir=tpl_dir)
            self.assertEqual(len(loaded_custom), 1)
            ok, errs = validate_template(loaded_custom[0])
            self.assertTrue(ok, errs)

            # 3. Scaffold plugin, validate_plugins, broken plugin isolation & selective filtering
            plug_dir = os.path.join(tmpdir, "plugins")
            p1 = scaffold_plugin("header_token_check", dest_dir=plug_dir, kind="passive")
            p2 = scaffold_plugin("cors_custom_check", dest_dir=plug_dir, kind="active")
            self.assertTrue(os.path.isfile(p1["path"]))
            self.assertTrue(os.path.isfile(p2["path"]))

            v_ok = validate_plugins(plug_dir)
            self.assertTrue(v_ok["ok"], v_ok["errors"])
            self.assertEqual(len(v_ok["valid"]), 2)

            only_one = discover_plugins(plug_dir, enabled_ids=["header_token_check"])
            self.assertEqual([p.id for p in only_one], ["header_token_check"])

            # Write broken plugin file and verify validate_plugins reports it cleanly
            with open(os.path.join(plug_dir, "broken.py"), "w", encoding="utf-8") as fh:
                fh.write("class NotAPlugin:\n    pass\n")
            v_err = validate_plugins(plug_dir)
            self.assertFalse(v_err["ok"])
            self.assertEqual(len(v_err["errors"]), 1)

    # ------------------------------------------------------------------ Stage 12: HAR/Burp Import & LiveProgress
    def test_har_and_burp_xml_importers_scope_and_live_progress(self):
        jwt_tok = _make_synthetic_jwt()

        har_doc = {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://app.example.test/search?q=hello&page=2",
                            "headers": [{"name": "Authorization", "value": f"Bearer {jwt_tok}"}],
                        }
                    },
                    {
                        "request": {
                            "method": "POST",
                            "url": "https://api.example.test/v1/orders",
                            "headers": [{"name": "Content-Type", "value": "application/json"}],
                            "postData": {
                                "mimeType": "application/json",
                                "text": json.dumps({"order_id": 42, "note": "rush"}),
                            },
                        }
                    },
                    {
                        "request": {
                            "method": "POST",
                            "url": "https://app.example.test/profile/update",
                            "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
                            "postData": {
                                "mimeType": "application/x-www-form-urlencoded",
                                "params": [{"name": "display_name", "value": "alice"}],
                            },
                        }
                    },
                    # Out-of-scope domain + static asset should be filtered
                    {"request": {"method": "GET", "url": "https://cdn.example.test/logo.png", "headers": []}},
                    {"request": {"method": "GET", "url": "https://thirdparty.other/track?id=9", "headers": []}},
                ],
            }
        }
        har_bundle = parse_har_data(json.dumps(har_doc))
        har_sum = summarize_traffic_bundle(har_bundle)
        self.assertEqual(har_sum["requests_parsed"], 4)  # logo.png skipped
        self.assertEqual(har_sum["forms"], 1)
        self.assertEqual(har_sum["api_vectors"], 2)  # order_id, note
        self.assertEqual(har_sum["tokens_detected"], 1)
        self.assertNotIn(jwt_tok, json.dumps(har_sum))  # raw JWT never exposed in summary

        # Burp Suite XML (base64 request)
        raw_req = (
            "POST /v2/users/invite HTTP/1.1\r\n"
            "Host: api.example.test\r\n"
            "Content-Type: application/json\r\n"
            f"Authorization: Bearer {jwt_tok}\r\n"
            "\r\n"
            '{"email":"dev@example.test","role":"member"}'
        )
        b64_req = base64.b64encode(raw_req.encode("utf-8")).decode("ascii")
        burp_xml = (
            '<?xml version="1.0"?>'
            "<items><item>"
            "<url>https://api.example.test/v2/users/invite</url>"
            "<host>api.example.test</host><port>443</port><protocol>https</protocol>"
            f'<request base64="true">{b64_req}</request>'
            "</item></items>"
        )
        burp_bundle = parse_burp_xml_data(burp_xml)
        self.assertEqual(len(burp_bundle["api_vectors"]), 2)
        self.assertEqual(len(burp_bundle["tokens"]), 1)

        # Reject XML with <!ENTITY> declarations
        with self.assertRaises(ValueError):
            parse_burp_xml_data('<!DOCTYPE x [<!ENTITY a "b">]><items></items>')

        # Ingest into ScanContext respecting domain scope (thirdparty.other ignored)
        ctx = sentinel.ScanContext(domain="example.test", url="https://app.example.test", reporter=Reporter("example.test"))
        added = sentinel.ingest_har(ctx, json.dumps(har_doc))
        self.assertEqual(added["forms"], 1)
        self.assertEqual(added["api_vectors"], 2)
        self.assertIn("api.example.test", ctx.discovered_subdomains)
        self.assertNotIn("thirdparty.other", ctx.discovered_subdomains)
        self.assertIn("q", ctx.discovered_params)
        self.assertIn("order_id", ctx.discovered_params)

        added_burp = sentinel.ingest_burp(ctx, burp_xml)
        self.assertEqual(added_burp["api_vectors"], 2)
        self.assertIn("email", ctx.discovered_params)

        # LiveProgress formatting & clean no-op under non-TTY
        configure_ui(no_color=True, quiet=False, width=80)
        with LiveProgress("Fuzzing paths", 10, unit="req") as prog:
            prog.update(5)
            line = prog.format_line()
            self.assertIn("5/10", line)
            self.assertIn("50%", line)

    # ------------------------------------------------------------------ CLI & Web Dashboard APIs
    def test_cli_and_webui_stage9_12_endpoints(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sentinel_py = os.path.join(repo_root, "sentinel.py")

        with tempfile.TemporaryDirectory() as tmpdir:
            tpl_dir = os.path.join(tmpdir, "tpls")
            plug_dir = os.path.join(tmpdir, "plugs")
            db_path = os.path.join(tmpdir, "ws.db")

            # CLI --new-template, --new-plugin, --validate-plugins
            p_tpl = subprocess.run(
                [sys.executable, sentinel_py, "--new-template", "demo_rule", "--templates-dir", tpl_dir],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25,
            )
            self.assertEqual(p_tpl.returncode, 0, p_tpl.stdout + p_tpl.stderr)
            self.assertTrue(os.path.isfile(os.path.join(tpl_dir, "demo_rule.yaml")))

            p_plg = subprocess.run(
                [sys.executable, sentinel_py, "--new-plugin", "demo_check", "--plugins-dir", plug_dir],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25,
            )
            self.assertEqual(p_plg.returncode, 0, p_plg.stdout + p_plg.stderr)

            p_val = subprocess.run(
                [sys.executable, sentinel_py, "--validate-plugins", "--plugins-dir", plug_dir, "--no-color"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25,
            )
            self.assertEqual(p_val.returncode, 0, p_val.stdout + p_val.stderr)
            self.assertIn("demo_check", p_val.stdout)

            # Seed SQLite workspace & test --workspace-trends / --workspace-digest
            store = SentinelStore(db_path)
            store.create_workspace("ops", "Ops team")
            store.save_scan("s10", "https://ops.test", "ops.test", "https://ops.test", "done", ["3"], {}, {"MEDIUM": 1}, [{"severity": "MEDIUM", "module": "Headers", "title": "Weak CSP", "location": "https://ops.test"}], {}, [], time.time() - 60, time.time() - 50, workspace="ops")

            p_tr = subprocess.run(
                [sys.executable, sentinel_py, "--workspace-trends", "ops", "--db", db_path, "--no-color"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25,
            )
            self.assertEqual(p_tr.returncode, 0, p_tr.stdout + p_tr.stderr)
            self.assertIn("Workspace Trends", p_tr.stdout)
            self.assertIn("ops.test", p_tr.stdout)

            p_dg = subprocess.run(
                [sys.executable, sentinel_py, "--workspace-digest", "ops", "--db", db_path, "--no-color"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25,
            )
            self.assertEqual(p_dg.returncode, 0, p_dg.stdout + p_dg.stderr)
            self.assertIn("Workspace digest (ops, preview)", p_dg.stdout)

            # parse_scan_request accepts format="sbom", import_har, enabled_plugins
            sample_har = json.dumps({"log": {"entries": [{"request": {"method": "GET", "url": "https://ops.test/a?x=1", "headers": []}}]}})
            _, _, opts = parse_scan_request({
                "target": "ops.test",
                "modules": ["3"],
                "format": "sbom",
                "import_har": sample_har,
                "enabled_plugins": "demo_check",
                "authorized": True,
            })
            self.assertEqual(opts["format"], "sbom")
            self.assertEqual(opts["enabled_plugins"], ["demo_check"])

            # Web Dashboard REST APIs
            srv = create_server(host="127.0.0.1", port=0, output_dir=tmpdir, db_path=db_path, plugins_dir=plug_dir, start_scheduler=False)
            ui_base = f"http://127.0.0.1:{srv.server_address[1]}"
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urlopen(f"{ui_base}/api/plugins", timeout=10) as r:
                    p_data = json.loads(r.read().decode("utf-8"))
                self.assertTrue(p_data["ok"])
                self.assertEqual(p_data["valid"][0]["id"], "demo_check")

                with urlopen(f"{ui_base}/api/workspaces/ops/trends", timeout=10) as r:
                    tr_data = json.loads(r.read().decode("utf-8"))
                self.assertEqual(tr_data["workspace"], "ops")
                self.assertEqual(tr_data["target_count"], 1)

                req_dig = Request(
                    f"{ui_base}/api/workspaces/ops/digest",
                    data=json.dumps({"dry_run": True}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Origin": ui_base},
                    method="POST",
                )
                with urlopen(req_dig, timeout=10) as r:
                    dg_data = json.loads(r.read().decode("utf-8"))
                self.assertEqual(dg_data["workspace"], "ops")
                self.assertTrue(dg_data["dry_run"])

                # Create, list & delete scheduled digest
                req_cdig = Request(
                    f"{ui_base}/api/digests",
                    data=json.dumps({"workspace": "ops", "interval_minutes": 720, "notify_channels": ["slack"]}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Origin": ui_base},
                    method="POST",
                )
                with urlopen(req_cdig, timeout=10) as r:
                    created_d = json.loads(r.read().decode("utf-8"))
                self.assertEqual(created_d["workspace"], "ops")

                with urlopen(f"{ui_base}/api/digests?workspace=ops", timeout=10) as r:
                    listed_d = json.loads(r.read().decode("utf-8"))
                self.assertEqual(len(listed_d["digests"]), 1)

                req_del = Request(f"{ui_base}/api/digests/{created_d['id']}", headers={"Origin": ui_base}, method="DELETE")
                with urlopen(req_del, timeout=10) as r:
                    self.assertTrue(json.loads(r.read().decode("utf-8"))["deleted"])

                # Preview HAR import
                req_prev = Request(
                    f"{ui_base}/api/import/preview",
                    data=json.dumps({"type": "har", "content": sample_har}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Origin": ui_base},
                    method="POST",
                )
                with urlopen(req_prev, timeout=10) as r:
                    prev_data = json.loads(r.read().decode("utf-8"))
                self.assertEqual(prev_data["requests_parsed"], 1)
                self.assertEqual(prev_data["params"], 1)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
