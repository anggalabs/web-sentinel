"""Offline tests for the DAST critical-surface expansion.

Covers inert-marker file-upload extension acceptance, JSON mass assignment
(benign marker field only; privilege fields never set), and JSON prototype
pollution (fresh-object differential), including negative/trap endpoints,
dedupe, and bounded budgets. All traffic stays on a local ThreadingHTTPServer;
no token-shaped literals are used.
"""

import json
import os
import re
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from core.http_client import PersistentSession
from modules.crawler import LinkExtractor
from modules.dast_scanner import (
    JSON_WRITE_VECTOR_LIMIT,
    _build_audit_vectors,
    _build_json_write_vectors,
    _build_upload_vectors,
    run_dast_audit,
    test_vector_file_upload,
    test_vector_mass_assignment,
    test_vector_prototype_pollution,
)

_FILENAME_RE = re.compile(r'filename="([^"]+)"')
_DANGEROUS = (".php", ".phtml", ".php.txt")


class CriticalMockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    lock = threading.Lock()
    uploads = {}          # filename -> body text
    profile = {}          # mass-assignment-vulnerable stored object
    polluted = {}         # simulated shared prototype state
    hits = {}             # path -> request count
    json_bodies = []      # (path, parsed body) for write endpoints

    @classmethod
    def reset(cls):
        with cls.lock:
            cls.uploads = {}
            cls.profile = {}
            cls.polluted = {}
            cls.hits = {}
            cls.json_bodies = []

    def log_message(self, fmt, *args):
        return

    def _send(self, status, body="", headers=None):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if raw and self.command != "HEAD":
            self.wfile.write(raw)

    def _send_json(self, status, obj, headers=None):
        hdrs = {"Content-Type": "application/json"}
        hdrs.update(headers or {})
        self._send(status, json.dumps(obj), hdrs)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(length).decode("utf-8", "replace") if length else ""

    def _count(self, path):
        with self.lock:
            self.hits[path] = self.hits.get(path, 0) + 1

    def do_GET(self):
        path = urlparse(self.path).path or "/"
        self._count(path)
        if path.startswith("/files/"):
            name = path[len("/files/"):]
            with self.lock:
                content = self.uploads.get(name)
            if content is None:
                self._send(404, "missing")
            else:
                self._send(200, content, {"Content-Type": "text/plain"})
            return
        if path == "/api/profile-vuln/1":
            with self.lock:
                stored = dict(self.profile)
            self._send_json(200, stored)
            return
        self._send(404, "nope")

    def _handle_upload(self, path, body):
        match = _FILENAME_RE.search(body)
        if not match:
            self._send_json(400, {"error": "no file part"})
            return
        filename = match.group(1)
        if path == "/upload-safe" and filename.lower().endswith(_DANGEROUS):
            self._send_json(400, {"error": "file type not allowed"})
            return
        if path == "/upload-status-only":
            # Accepts everything with a bare 200: no echo, no stored URL.
            self._send_json(200, {"ok": True})
            return
        with self.lock:
            self.uploads[filename] = body
        self._send_json(201, {"filename": filename, "url": f"/files/{filename}"})

    def do_POST(self):
        path = urlparse(self.path).path or "/"
        self._count(path)
        body = self._read_body()

        if path in ("/upload-vuln", "/upload-safe", "/upload-status-only"):
            self._handle_upload(path, body)
            return

        try:
            obj = json.loads(body) if body.strip().startswith("{") else {}
        except Exception:
            obj = {}
        if not isinstance(obj, dict):
            obj = {}
        with self.lock:
            self.json_bodies.append((path, dict(obj)))

        if path == "/api/profile-vuln":
            # Mass-assignment vulnerable: every submitted field is bound+stored.
            with self.lock:
                self.profile.update(obj)
                stored = dict(self.profile)
            stored.setdefault("id", 1)
            self._send_json(201, stored, {"Location": "/api/profile-vuln/1"})
            return
        if path == "/api/profile-safe":
            # Whitelist binding: unknown fields are dropped.
            self._send_json(201, {"id": 2, "name": obj.get("name", "test")})
            return
        if path == "/api/echo":
            # Trap: verbatim reflection proves nothing about binding/storage.
            self._send_json(200, obj)
            return
        if path == "/api/pp-vuln":
            with self.lock:
                proto = obj.get("__proto__")
                if isinstance(proto, dict):
                    self.polluted.update(proto)
                ctor = obj.get("constructor")
                if isinstance(ctor, dict) and isinstance(ctor.get("prototype"), dict):
                    self.polluted.update(ctor["prototype"])
                merged = dict(self.polluted)
            merged.update({k: v for k, v in obj.items()
                           if k not in ("__proto__", "constructor")})
            merged.setdefault("id", 3)
            self._send_json(201, merged)
            return
        if path == "/api/pp-safe":
            self._send_json(201, {"id": 4, "name": obj.get("name", "test")})
            return
        if path.startswith("/api/item"):
            self._send_json(200, obj)  # echo; used only for budget counting
            return
        self._send(404, "nope")

    do_PUT = do_POST
    do_PATCH = do_POST


class DastCriticalExpansionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), CriticalMockHandler)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        CriticalMockHandler.reset()

    def _sess(self):
        return PersistentSession(timeout=5.0)

    def _upload_vector(self, path):
        return {"method": "POST", "url": f"{self.base_url}{path}", "param": "avatar",
                "sibling_fields": {"caption": "test"}, "content_type": "multipart"}

    def _json_vector(self, path, known_fields, base_body=None):
        return {"method": "POST", "url": f"{self.base_url}{path}", "param": "json_body",
                "base_body": base_body or {"name": "test"},
                "known_fields": known_fields, "content_type": "json"}

    # ---------- Vector derivation ----------
    def test_crawler_preserves_multipart_enctype(self):
        extractor = LinkExtractor(f"{self.base_url}/")
        extractor.feed(
            '<form action="/upload-vuln" method="post" enctype="multipart/form-data">'
            '<input type="file" name="avatar"><input type="text" name="caption"></form>'
        )
        self.assertEqual(len(extractor.forms), 1)
        self.assertEqual(extractor.forms[0]["enctype"], "multipart/form-data")
        self.assertIn({"name": "avatar", "type": "file"}, extractor.forms[0]["inputs"])

    def test_vector_builders_dedupe_prioritize_and_bound(self):
        form = {"action": f"{self.base_url}/upload-vuln", "method": "POST",
                "enctype": "multipart/form-data",
                "inputs": [{"name": "avatar", "type": "file"},
                           {"name": "caption", "type": "text"}]}
        uploads = _build_upload_vectors([form, dict(form), dict(form)])
        self.assertEqual(len(uploads), 1)
        self.assertEqual(uploads[0]["param"], "avatar")
        self.assertNotIn("avatar", uploads[0]["sibling_fields"])

        api_vectors = [
            {"method": "POST", "url": f"{self.base_url}/api/item{i}", "param": "name",
             "sibling_fields": {"name": "test"}, "content_type": "json"}
            for i in range(12)
        ]
        api_vectors.append(
            {"method": "PATCH", "url": f"{self.base_url}/api/profile-vuln", "param": "is_admin",
             "sibling_fields": {"name": "test", "is_admin": False}, "content_type": "json"})
        # Traffic-import shape (kind/json_template) must also be recognised.
        api_vectors.append(
            {"method": "POST", "url": f"{self.base_url}/api/echo", "param": "name",
             "kind": "json", "json_template": {"name": "test"}})
        json_vectors = _build_json_write_vectors(api_vectors)
        self.assertEqual(len(json_vectors), JSON_WRITE_VECTOR_LIMIT)
        # Privilege-schema endpoint is prioritised into the bounded budget.
        self.assertTrue(json_vectors[0]["url"].endswith("/api/profile-vuln"))
        self.assertIn("is_admin", json_vectors[0]["known_fields"])

        generic = _build_audit_vectors(self.base_url, discovered_forms=[form])
        self.assertNotIn("avatar", {v["param"] for v in generic})

    # ---------- File upload ----------
    def test_upload_public_marker_high_confirmed_no_rce_claim(self):
        with self._sess() as sess:
            finding = test_vector_file_upload(sess, self._upload_vector("/upload-vuln"))
        self.assertIsNotNone(finding)
        self.assertEqual(finding["severity"], "HIGH")
        self.assertEqual(finding["confidence"], "confirmed")
        self.assertIn("publicly fetchable", finding["evidence"])
        self.assertIn("not tested or proven", finding["evidence"])
        self.assertEqual(finding["cwe"], "CWE-434")
        self.assertIn("poc_curl", finding)
        self.assertNotIn("Authorization", finding["poc_curl"])

    def test_upload_status_only_is_high_tentative(self):
        with self._sess() as sess:
            finding = test_vector_file_upload(sess, self._upload_vector("/upload-status-only"))
        self.assertIsNotNone(finding)
        self.assertEqual((finding["severity"], finding["confidence"]), ("HIGH", "tentative"))

    def test_upload_safe_rejects_dangerous_extension_no_finding(self):
        with self._sess() as sess:
            finding = test_vector_file_upload(sess, self._upload_vector("/upload-safe"))
        self.assertIsNone(finding)

    # ---------- Mass assignment ----------
    def test_mass_assignment_persisted_high_and_privilege_never_sent(self):
        vector = self._json_vector("/api/profile-vuln", ["name", "is_admin"],
                                   {"name": "test", "is_admin": False})
        with self._sess() as sess:
            finding = test_vector_mass_assignment(sess, vector)
        self.assertIsNotNone(finding)
        self.assertEqual((finding["severity"], finding["confidence"]), ("HIGH", "confirmed"))
        self.assertTrue(finding["param"].startswith("ws_mass_marker_"))
        self.assertIn("deliberately not modified", finding["evidence"])
        # The privilege field must never appear in any probe body.
        sent = [body for path, body in CriticalMockHandler.json_bodies
                if path == "/api/profile-vuln"]
        self.assertTrue(sent)
        self.assertTrue(all("is_admin" not in body for body in sent), sent)

    def test_mass_assignment_without_privilege_schema_is_medium(self):
        vector = self._json_vector("/api/profile-vuln", ["name"])
        with self._sess() as sess:
            finding = test_vector_mass_assignment(sess, vector)
        self.assertIsNotNone(finding)
        self.assertEqual(finding["severity"], "MEDIUM")

    def test_mass_assignment_whitelist_and_echo_traps(self):
        with self._sess() as sess:
            safe = test_vector_mass_assignment(
                sess, self._json_vector("/api/profile-safe", ["name"]))
            echo = test_vector_mass_assignment(
                sess, self._json_vector("/api/echo", ["name"]))
        self.assertIsNone(safe)
        self.assertIsNone(echo)

    def test_mass_assignment_privilege_schema_only_low_tentative(self):
        vector = self._json_vector("/api/profile-safe", ["name", "role"],
                                   {"name": "test", "role": "user"})
        with self._sess() as sess:
            finding = test_vector_mass_assignment(sess, vector)
        self.assertIsNotNone(finding)
        self.assertEqual((finding["severity"], finding["confidence"]), ("LOW", "tentative"))
        sent = [body for path, body in CriticalMockHandler.json_bodies
                if path == "/api/profile-safe"]
        self.assertTrue(all("role" not in body for body in sent), sent)

    # ---------- Prototype pollution ----------
    def test_prototype_pollution_fresh_object_confirmed(self):
        with self._sess() as sess:
            finding = test_vector_prototype_pollution(
                sess, self._json_vector("/api/pp-vuln", ["name"]))
        self.assertIsNotNone(finding)
        self.assertEqual((finding["severity"], finding["confidence"]), ("HIGH", "confirmed"))
        self.assertEqual(finding["param"], "__proto__")
        self.assertEqual(finding["cwe"], "CWE-1321")

    def test_prototype_pollution_safe_and_echo_traps(self):
        with self._sess() as sess:
            safe = test_vector_prototype_pollution(
                sess, self._json_vector("/api/pp-safe", ["name"]))
            echo = test_vector_prototype_pollution(
                sess, self._json_vector("/api/echo", ["name"]))
            # Trap: persisting/returning submitted JSON (mass assignment) is
            # not prototype pollution when the marker stays inside __proto__.
            persisted = test_vector_prototype_pollution(
                sess, self._json_vector("/api/profile-vuln", ["name"]))
        self.assertIsNone(safe)
        self.assertIsNone(echo)
        self.assertIsNone(persisted)

    # ---------- Pipeline integration / dedupe / budget ----------
    def test_pipeline_reports_all_three_and_dedupes_upload(self):
        form = {"action": f"{self.base_url}/upload-vuln", "method": "POST",
                "enctype": "multipart/form-data",
                "inputs": [{"name": "avatar", "type": "file"},
                           {"name": "caption", "type": "text"}]}
        api_vectors = [
            {"method": "POST", "url": f"{self.base_url}/api/profile-vuln", "param": "name",
             "sibling_fields": {"name": "test", "is_admin": False}, "content_type": "json"},
            {"method": "POST", "url": f"{self.base_url}/api/profile-vuln", "param": "is_admin",
             "sibling_fields": {"name": "test", "is_admin": False}, "content_type": "json"},
            {"method": "POST", "url": f"{self.base_url}/api/pp-vuln", "param": "name",
             "sibling_fields": {"name": "test"}, "content_type": "json"},
        ]
        res = run_dast_audit(self.base_url, discovered_forms=[form, dict(form)],
                             api_vectors=api_vectors, enable_blind=False)
        types = [f["type"] for f in res["findings"]]
        self.assertEqual(res["upload_vectors_tested"], 1)
        self.assertEqual(res["json_write_vectors_tested"], 2)
        self.assertEqual(types.count(
            "Unrestricted File Upload (Dangerous Extension Accepted)"), 1, types)
        self.assertIn("Mass Assignment (Unrestricted Field Binding)", types)
        self.assertIn("Prototype Pollution (JSON)", types)
        for finding in res["findings"]:
            self.assertIn("location", finding)
            self.assertIn("poc_curl", finding)

    def test_pipeline_json_write_budget_is_bounded(self):
        api_vectors = [
            {"method": "POST", "url": f"{self.base_url}/api/item{i}", "param": "name",
             "sibling_fields": {"name": "test"}, "content_type": "json"}
            for i in range(12)
        ]
        res = run_dast_audit(self.base_url, api_vectors=api_vectors, enable_blind=False)
        self.assertEqual(res["json_write_vectors_tested"], JSON_WRITE_VECTOR_LIMIT)
        # Generic fast checks may touch every vector; the critical-surface
        # budget bounds endpoints receiving mass-assignment/PP marker probes.
        probed_paths = {
            path for path, body in CriticalMockHandler.json_bodies
            if "__proto__" in body or "constructor" in body
            or any(k.startswith("ws_mass_marker_") for k in body)
        }
        self.assertLessEqual(len(probed_paths), JSON_WRITE_VECTOR_LIMIT)
        critical = [f for f in res["findings"]
                    if "Mass Assignment" in f["type"] or "Prototype Pollution" in f["type"]]
        self.assertEqual(critical, [])


if __name__ == "__main__":
    unittest.main()
