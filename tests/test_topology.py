"""Offline tests for the attack-surface topology graph (core/topology.py + Web UI)."""

import os
import sys
import json
import tempfile
import threading
import unittest
import http.client

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from core.topology import build_topology  # noqa: E402
from webui.server import create_server  # noqa: E402

MODULES = {
    "Subdomain Enumeration": {
        "subdomains": ["api.example.com (93.184.216.34)", "dev.example.com (93.184.216.35)"],
    },
    "Live Web Prober": {
        "live_services": [{"url": "https://api.example.com", "status": 200,
                           "title": "API", "priority_score": 55, "tags": ["api"]}],
    },
    "Port Scanner": {
        "target_ip": "93.184.216.34",
        "open_ports": ["443/https (nginx)", "3306/mysql (MySQL)"],
    },
    "Web Crawler": {
        "endpoints": ["https://example.com/login", "https://api.example.com/v1/users?id=1"],
        "websocket_endpoints": ["wss://example.com/ws"],
    },
    "API Security Audit": {
        "graphql_endpoints": [{"url": "https://example.com/graphql"}],
        "specs_found": [{"url": "https://example.com/openapi.json", "title": "API"}],
    },
}
FINDINGS = [
    {"severity": "CRITICAL", "title": "SQL Injection", "module": "DAST Injection Audit",
     "location": "https://api.example.com/v1/users?id=1"},
    {"severity": "LOW", "title": "Missing Security Headers", "module": "Security Headers & Tech",
     "location": "https://example.com/"},
]


class TopologyBuilderTests(unittest.TestCase):
    def test_graph_shape_rollup_and_edges(self):
        graph = build_topology("https://example.com", MODULES, FINDINGS)
        by_id = {n["id"]: n for n in graph["nodes"]}
        types = {n["type"] for n in graph["nodes"]}
        self.assertTrue({"target", "host", "ip", "service", "endpoint", "finding"} <= types)
        # Severity + counts roll up endpoint -> host -> target.
        self.assertEqual(by_id["endpoint:api.example.com/v1/users"]["severity"], "CRITICAL")
        self.assertEqual(by_id["host:api.example.com"]["severity"], "CRITICAL")
        self.assertEqual(by_id["host:api.example.com"]["finding_count"], 1)
        self.assertEqual(by_id["target:example.com"]["severity"], "CRITICAL")
        self.assertEqual(by_id["target:example.com"]["finding_count"], 2)
        # Risky exposed service is highlighted, plain HTTPS is not.
        self.assertEqual(by_id["service:3306/mysql"]["severity"], "MEDIUM")
        self.assertEqual(by_id["service:443/https"]["severity"], "SECURE")
        # Every edge references real nodes, and relations are meaningful.
        for edge in graph["edges"]:
            self.assertIn(edge["source"], by_id)
            self.assertIn(edge["target"], by_id)
        relations = {(e["source"], e["target"], e["relation"]) for e in graph["edges"]}
        self.assertIn(("target:example.com", "host:api.example.com", "subdomain"), relations)
        self.assertIn(("endpoint:api.example.com/v1/users", "finding:sql injection", "has_finding"), relations)
        self.assertTrue(graph["summary"]["has_data"])
        self.assertEqual(graph["summary"]["finding_total"], 2)

    def test_dedupe_and_empty_and_malformed(self):
        graph = build_topology("example.com", {
            "Web Crawler": {"endpoints": ["https://example.com/a", "https://example.com/a", "", None, 42]},
            "Broken Module": "not-a-dict",
        }, [{"severity": "bogus", "title": "Odd", "location": "not a url at all"}])
        endpoints = [n for n in graph["nodes"] if n["type"] == "endpoint"]
        self.assertEqual(len(endpoints), 1)
        odd = next(n for n in graph["nodes"] if n["label"] == "Odd")
        self.assertEqual(odd["severity"], "INFO")

        empty = build_topology("example.com", {}, [])
        self.assertEqual(len(empty["nodes"]), 1)
        self.assertFalse(empty["summary"]["has_data"])
        self.assertEqual(empty["edges"], [])

        bare = build_topology("", None, None)
        self.assertEqual(bare["nodes"][0]["type"], "target")

    def test_node_cap_groups_overflow_and_keeps_critical(self):
        modules = {"Web Crawler": {"endpoints": [
            "https://example.com/p%d" % i for i in range(500)]}}
        findings = [{"severity": "CRITICAL", "title": "RCE", "module": "DAST",
                     "location": "https://example.com/p499"}]
        graph = build_topology("example.com", modules, findings, max_nodes=60)
        self.assertLessEqual(len(graph["nodes"]), 60)
        self.assertEqual(graph["summary"]["total_before_cap"], 502)
        self.assertGreater(graph["summary"]["truncated"]["endpoint"], 400)
        labels = [n["label"] for n in graph["nodes"]]
        self.assertTrue(any(label.startswith("+") and "lainnya" in label for label in labels))
        self.assertIn("RCE", labels)  # critical finding survives pruning
        by_id = {n["id"] for n in graph["nodes"]}
        for edge in graph["edges"]:
            self.assertIn(edge["source"], by_id)
            self.assertIn(edge["target"], by_id)


class TopologyWebUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory()
        report = {
            "target": "https://example.com",
            "scan_time": "2026-12-25 02:00:00",
            "modules": MODULES,
            "summary": {"aggregated_findings": FINDINGS},
        }
        with open(os.path.join(cls.tmpdir.name, "report_topo.json"), "w", encoding="utf-8") as fh:
            json.dump(report, fh)
        cls.httpd = create_server("127.0.0.1", 0, cls.tmpdir.name)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.tmpdir.cleanup()

    def request(self, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = {"Host": "127.0.0.1:%d" % self.port}
        hdrs.update(headers or {})
        conn.request("GET", path, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp, raw

    def test_report_topology_endpoint(self):
        resp, raw = self.request("/api/reports/report_topo.json/topology")
        self.assertEqual(resp.status, 200)
        graph = json.loads(raw)
        self.assertEqual(graph["source"]["kind"], "report")
        self.assertTrue(graph["summary"]["has_data"])
        self.assertIn("nodes", graph)
        self.assertIn("edges", graph)

        resp, _ = self.request("/api/reports/..%2fsentinel.json/topology")
        self.assertEqual(resp.status, 404)
        resp, _ = self.request("/api/reports/missing.json/topology")
        self.assertEqual(resp.status, 404)
        resp, _ = self.request("/api/jobs/abcdef012345/topology")
        self.assertEqual(resp.status, 404)
        resp, _ = self.request("/api/reports/report_topo.json/topology",
                               headers={"Host": "evil.example:80"})
        self.assertEqual(resp.status, 421)

    def test_dashboard_assets_topology_and_csp(self):
        resp, raw = self.request("/")
        self.assertEqual(resp.status, 200)
        self.assertIn(b"#/topology", raw)
        csp = resp.getheader("Content-Security-Policy")
        self.assertIn("script-src 'self'", csp)
        self.assertIn("style-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)

        resp, raw = self.request("/static/app.js")
        self.assertEqual(resp.status, 200)
        js = raw.decode("utf-8")
        self.assertIn("TopologyPanel", js)
        self.assertIn("viewTopology", js)
        start = js.index("Topology graph")
        end = js.index("Results viewer")
        topology_js = js[start:end]
        self.assertIn("createElementNS", topology_js)
        self.assertIn("textContent", topology_js)
        self.assertNotIn("innerHTML", topology_js)  # scan data never via innerHTML

        resp, raw = self.request("/static/style.css")
        self.assertEqual(resp.status, 200)
        self.assertIn(b".topology-svg", raw)
        self.assertIn(b".topology-node.sev-CRITICAL", raw)


if __name__ == "__main__":
    unittest.main()
