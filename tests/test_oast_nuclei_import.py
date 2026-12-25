"""Tests for external (user-configured) OAST + safe Nuclei template import.

All servers are local fakes; all templates are hand-written examples.
No community templates are downloaded and no third-party OAST is contacted.
"""

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qs, urlparse

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from core.http_client import PersistentSession
from core.nuclei_import import convert_nuclei_template, import_nuclei_templates
from core.oast import OastClient, build_external_oast_client, oast_config_from_env
from modules.templates_scanner import evaluate_template, load_templates, validate_template

# Built dynamically so no token-shaped literal lands in the repo.
SECRET = "unit-" + "oast-" + "token-" + "0123456789abcdef"


class _FakeOastHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    callbacks = []
    poll_auths = []
    callback_auths = []
    expected_auth = ""

    def log_message(self, fmt, *args):
        return

    def _send(self, status, body, ctype="application/json"):
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        path = urlparse(self.path).path
        auth = self.headers.get("Authorization", "")
        if path.startswith(("/ws-oast/", "/cb/")):
            type(self).callbacks.append(path.rsplit("/", 1)[-1])
            type(self).callback_auths.append(auth)
            self._send(200, "ok", "text/plain")
            return
        if path == "/poll" or path.startswith("/poll/"):
            type(self).poll_auths.append(auth)
            if auth != type(self).expected_auth:
                self._send(401, '{"error": "unauthorized"}')
                return
            wanted = path.rsplit("/", 1)[-1] if path.startswith("/poll/") else None
            interactions = [
                {"unique-id": tok, "remote-address": "203.0.113.7",
                 "protocol": "http", "echo-auth": auth}
                for tok in type(self).callbacks
                if wanted is None or tok == wanted
            ]
            self._send(200, json.dumps({"interactions": interactions}))
            return
        self._send(404, "{}")


class _FakeTargetHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def _send(self, status, body, headers=None):
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/exposed-config":
            self._send(200, "example-config-marker version 1.2.3",
                       {"X-Example": "yes"})
        elif parsed.path == "/b":
            self._send(200, "marker-b")
        elif parsed.path == "/fetch":
            url = parse_qs(parsed.query).get("url", [""])[0]
            if url:
                with urllib.request.urlopen(url, timeout=3) as resp:
                    resp.read()
            self._send(200, "fetched")
        else:
            self._send(404, "nope")


def _start(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(
        target=lambda: server.serve_forever(poll_interval=0.05), daemon=True)
    thread.start()
    return server, thread, f"http://127.0.0.1:{server.server_address[1]}"


def _stop(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


VALID_TEMPLATE = """\
id: example-config-exposure
info:
  name: Example Config Exposure
  severity: critical
  description: Example config marker is publicly readable.
  tags: exposure,config
  classification:
    cwe-id: CWE-200
http:
  - method: GET
    path:
      - "{{BaseURL}}/exposed-config"
    headers:
      X-Probe: websentinel-import-test
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words: ["example-config-marker"]
      - type: regex
        regex: ["version\\\\s+1\\\\.2\\\\.3"]
      - type: dsl
        dsl: ["status_code == 200 && icontains(header_value('x-example'), 'yes')"]
    extractors:
      - type: regex
        name: version
        group: 1
        regex: ["version\\\\s+([0-9.]+)"]
"""


def _template(tid, name, body, severity="high", tags="exposure"):
    return (
        f"id: {tid}\n"
        "info:\n"
        f"  name: {name}\n"
        f"  severity: {severity}\n"
        f"  tags: {tags}\n"
        f"{body}"
    )


def _http_block(path="/x", method="GET", extra="", matchers=None):
    if matchers is None:
        matchers = (
            "    matchers:\n"
            "      - type: status\n"
            "        status: [200]\n"
        )
    return (
        "http:\n"
        f"  - method: {method}\n"
        "    path:\n"
        f'      - "{{{{BaseURL}}}}{path}"\n'
        f"{extra}"
        f"{matchers}"
    )


class ExternalOastTests(unittest.TestCase):
    def setUp(self):
        _FakeOastHandler.callbacks = []
        _FakeOastHandler.poll_auths = []
        _FakeOastHandler.callback_auths = []
        _FakeOastHandler.expected_auth = f"Bearer {SECRET}"
        self.oast_server, self.oast_thread, self.oast_base = _start(_FakeOastHandler)
        self.target_server, self.target_thread, self.target_base = _start(_FakeTargetHandler)

    def tearDown(self):
        _stop(self.oast_server, self.oast_thread)
        _stop(self.target_server, self.target_thread)

    def test_external_oast_callback_correlation_and_token_redaction(self):
        with mock.patch.dict(os.environ, {"WS_TEST_OAST_TOKEN": SECRET}):
            client = OastClient(
                server_url=self.oast_base,
                auth_token_env="WS_TEST_OAST_TOKEN",
                timeout=2.0,
                poll_interval=0.05,
            )
        with client:
            self.assertTrue(client.enabled)
            self.assertEqual(client.mode, "external")
            self.assertEqual(client.poll_url, self.oast_base + "/poll")
            self.assertTrue(client.auth_configured)
            self.assertEqual(client.auth_source, "env")

            token, cb_url = client.register_probe("Blind SSRF", "GET /fetch [url]")
            token2, cb_url2 = client.register_probe("Blind SSRF", "GET /other [url]")
            self.assertNotEqual(token, token2)
            self.assertNotIn(SECRET, cb_url)
            self.assertIn(token, cb_url)

            # Simulate the target fetching only the second callback.
            with urllib.request.urlopen(cb_url2, timeout=3) as resp:
                resp.read()
            self.assertEqual(_FakeOastHandler.callback_auths, [""])

            hits = client.poll_hits(wait_seconds=2.0, token=token2)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["token"], token2)
            self.assertEqual(hits[0]["remote_addr"], "203.0.113.7")
            self.assertEqual(_FakeOastHandler.poll_auths[-1], f"Bearer {SECRET}")
            # The un-hit probe stays un-correlated.
            self.assertEqual(client.poll_hits(token=token), [])

            for blob in (repr(client), json.dumps(client.safe_summary()),
                         json.dumps(hits), client.last_poll_error, cb_url):
                self.assertNotIn(SECRET, blob)

    def test_placeholder_callback_and_per_probe_poll_url(self):
        client = OastClient(
            server_url=self.oast_base + "/cb/{{token}}",
            poll_url=self.oast_base + "/poll/{{token}}",
            auth_token=SECRET,
            timeout=2.0,
            poll_interval=0.05,
        )
        with client:
            token, cb_url = client.register_probe("Template", self.target_base)
            self.assertEqual(cb_url, f"{self.oast_base}/cb/{token}")
            with urllib.request.urlopen(cb_url, timeout=3) as resp:
                resp.read()
            hits = client.poll_hits(wait_seconds=2.0, token=token)
            self.assertEqual([h["token"] for h in hits], [token])
            self.assertNotIn(SECRET, json.dumps(hits))

    def test_wrong_auth_no_hit_and_error_redacted(self):
        wrong = "wrong-" + SECRET
        client = OastClient(server_url=self.oast_base, auth_token=wrong,
                            timeout=2.0, poll_interval=0.05)
        with client:
            token, cb_url = client.register_probe("Blind SSRF", "x")
            with urllib.request.urlopen(cb_url, timeout=3) as resp:
                resp.read()
            self.assertEqual(client.poll_hits(token=token), [])
            self.assertIn("401", client.last_poll_error)
            self.assertNotIn(wrong, client.last_poll_error)
            self.assertNotIn(wrong, repr(client))

    def test_oast_config_validation_and_factory(self):
        self.assertIsNone(build_external_oast_client())
        with self.assertRaises(ValueError):
            build_external_oast_client(auth_token_env="WS_TEST_OAST_TOKEN")
        with self.assertRaises(ValueError):
            OastClient(server_url=self.oast_base, auth_token_env="WS_TEST_OAST_MISSING_XYZ")
        with self.assertRaises(ValueError):
            OastClient(server_url="https://user:pass@oast.example.invalid")
        with self.assertRaises(ValueError):
            OastClient(server_url=f"https://oast.example.invalid/{SECRET}",
                       auth_token=SECRET)
        with self.assertRaises(ValueError):
            OastClient(server_url="ftp://oast.example.invalid")
        client = build_external_oast_client(server_url=self.oast_base, timeout=999)
        self.assertEqual(client.timeout, 30.0)  # bounded
        client.close()

        cfg = oast_config_from_env({
            "WEBSENTINEL_OAST_SERVER": "https://oast.example.invalid",
            "WEBSENTINEL_OAST_TOKEN_ENV": "MY_OAST_TOKEN",
        })
        self.assertEqual(cfg, {"server_url": "https://oast.example.invalid",
                               "auth_token_env": "MY_OAST_TOKEN"})
        self.assertIsNone(oast_config_from_env({}))

    def test_local_listener_still_works(self):
        with OastClient(listen_addr="127.0.0.1:0") as client:
            token, cb_url = client.register_probe("Local", "x")
            with urllib.request.urlopen(cb_url, timeout=3) as resp:
                resp.read()
            hits = client.poll_hits(wait_seconds=1.0, token=token)
            self.assertEqual([h["token"] for h in hits], [token])


class NucleiImportTests(unittest.TestCase):
    def setUp(self):
        _FakeOastHandler.callbacks = []
        _FakeOastHandler.poll_auths = []
        _FakeOastHandler.callback_auths = []
        _FakeOastHandler.expected_auth = f"Bearer {SECRET}"
        self.oast_server, self.oast_thread, self.oast_base = _start(_FakeOastHandler)
        self.target_server, self.target_thread, self.target_base = _start(_FakeTargetHandler)
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()
        _stop(self.oast_server, self.oast_thread)
        _stop(self.target_server, self.target_thread)

    def _write(self, name, text):
        path = os.path.join(self.tmp.name, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_valid_template_imported_and_matches_fake_server(self):
        path = self._write("valid.yaml", VALID_TEMPLATE)
        result = import_nuclei_templates(path, existing_templates=[])
        self.assertEqual(result["summary"]["imported"], 1, result)
        self.assertEqual(result["rejected"], [])
        tmpl = result["templates"][0]
        self.assertEqual(tmpl["severity"], "CRITICAL")
        self.assertIn("nuclei-import", tmpl["tags"])
        ok, errors = validate_template(tmpl)
        self.assertTrue(ok, errors)

        with PersistentSession(timeout=3) as sess:
            finding = evaluate_template(sess, self.target_base, tmpl)
        self.assertIsNotNone(finding)
        self.assertEqual(finding["id"], "example-config-exposure")
        self.assertEqual(finding["severity"], "CRITICAL")
        self.assertIn("version: 1.2.3", finding["extracted"])

        # Imported rules merge into load_templates and obey severity filters
        # (the Critical Hunt selection path).
        merged = load_templates(extra_templates=result["templates"],
                                severities=["CRITICAL"])
        self.assertIn("example-config-exposure", {t["id"] for t in merged})
        merged_low = load_templates(extra_templates=result["templates"],
                                    severities=["LOW"])
        self.assertNotIn("example-config-exposure", {t["id"] for t in merged_low})

    def test_multi_path_template_becomes_bounded_matrix(self):
        text = _template(
            "multi-path-example", "Multi Path Example",
            "http:\n"
            "  - method: GET\n"
            "    path:\n"
            '      - "{{BaseURL}}/a"\n'
            '      - "{{BaseURL}}/b"\n'
            "    matchers-condition: and\n"
            "    matchers:\n"
            "      - type: status\n"
            "        status: [200]\n"
            "      - type: word\n"
            '        words: ["marker-b"]\n',
        )
        result = import_nuclei_templates(self._write("multi.yaml", text),
                                         existing_templates=[])
        self.assertEqual(result["summary"]["imported"], 1, result)
        with PersistentSession(timeout=3) as sess:
            finding = evaluate_template(sess, self.target_base,
                                        result["templates"][0])
        self.assertIsNotNone(finding)
        self.assertTrue(finding["url"].endswith("/b"))

    def test_interactsh_template_uses_configured_oast_only(self):
        text = _template(
            "blind-fetch-example", "Blind Fetch Example",
            _http_block(
                path="/fetch?url={{interactsh-url}}",
                matchers=(
                    "    matchers:\n"
                    "      - type: dsl\n"
                    '        dsl: ["interactsh_protocol == \'http\'"]\n'
                ),
            ),
        )
        result = import_nuclei_templates(self._write("oast.yaml", text),
                                         existing_templates=[])
        self.assertEqual(result["summary"]["imported"], 1, result)
        tmpl = result["templates"][0]
        self.assertIn("{{oast-url}}", json.dumps(tmpl))
        self.assertNotIn("interactsh-url", json.dumps(tmpl))

        client = OastClient(server_url=self.oast_base, auth_token=SECRET,
                            timeout=2.0, poll_interval=0.05)
        with client, PersistentSession(timeout=3) as sess:
            finding = evaluate_template(sess, self.target_base, tmpl,
                                        oast_client=client)
            skipped = evaluate_template(sess, self.target_base, tmpl,
                                        oast_client=None)
        self.assertIsNotNone(finding)
        self.assertIsNone(skipped)
        self.assertNotIn(SECRET, json.dumps(finding))

    def test_dangerous_and_unsupported_templates_rejected(self):
        cases = {
            "code.yaml": _template("code-example", "Code Example",
                                   "code:\n  - engine: python\n    source: print(1)\n"),
            "flow.yaml": _template("flow-example", "Flow Example",
                                   "flow: http(1)\n" + _http_block()),
            "network.yaml": _template("network-example", "Network Example",
                                      "network:\n  - host: example.invalid\n"),
            "raw.yaml": _template(
                "raw-example", "Raw Example",
                "http:\n  - raw:\n      - \"GET / HTTP/1.1\"\n"
                "    matchers:\n      - type: status\n        status: [200]\n"),
            "post.yaml": _template("post-example", "Post Example",
                                   _http_block(path="/delete", method="POST")),
            "shell.yaml": _template("shell-example", "Shell Example",
                                    _http_block(path="/x?q=$(id)")),
            "sql.yaml": _template("sql-example", "Sql Example",
                                  _http_block(path="/x?q=1;DROP TABLE users")),
            "metadata.yaml": _template(
                "metadata-example", "Metadata Example",
                _http_block(path="/fetch?url=http://169.254.169.254/latest/meta-data/")),
            "auth-header.yaml": _template(
                "auth-header-example", "Auth Header Example",
                _http_block(extra="    headers:\n      Authorization: Bearer embedded\n")),
            "secret-extractor.yaml": _template(
                "secret-extractor-example", "Secret Extractor Example",
                _http_block(matchers=(
                    "    matchers:\n      - type: status\n        status: [200]\n"
                    "    extractors:\n      - type: regex\n        name: api_key\n"
                    "        group: 1\n        regex: [\"key=([A-Za-z0-9]+)\"]\n"))),
            "binary.yaml": _template(
                "binary-example", "Binary Example",
                _http_block(matchers=(
                    "    matchers:\n      - type: binary\n        binary: [\"89504e47\"]\n"))),
            "dsl-unknown.yaml": _template(
                "dsl-unknown-example", "Dsl Unknown Example",
                _http_block(matchers=(
                    "    matchers:\n      - type: dsl\n"
                    "        dsl: [\"contains(response, 'x')\"]\n"))),
            "dsl-eval.yaml": _template(
                "dsl-eval-example", "Dsl Eval Example",
                _http_block(matchers=(
                    "    matchers:\n      - type: dsl\n"
                    "        dsl: [\"eval(body) == true\"]\n"))),
            "dos.yaml": _template("dos-example", "Dos Example", _http_block(),
                                  tags="dos,exposure"),
            "offtarget.yaml": _template(
                "offtarget-example", "Offtarget Example",
                "http:\n  - method: GET\n    path:\n"
                '      - "https://evil.example.invalid/x"\n'
                "    matchers:\n      - type: status\n        status: [200]\n"),
            "placeholder.yaml": _template(
                "placeholder-example", "Placeholder Example",
                _http_block(path="/x?r={{randstr}}")),
            "payload-placeholder.yaml": _template(
                "payload-placeholder-example", "Payload Placeholder Example",
                _http_block(path="/x?r={{p}}", extra=(
                    "    attack: batteringram\n"
                    "    payloads:\n      p: [\"{{randstr}}\"]\n"))),
            "xxe.yaml": _template(
                "xxe-example", "Xxe Example",
                _http_block(path="/x", extra=(
                    "    body: '<!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>'\n"))),
        }
        for fname, text in cases.items():
            self._write(fname, text)
        result = import_nuclei_templates(self.tmp.name, existing_templates=[])
        self.assertEqual(result["summary"]["imported"], 0, result)
        self.assertEqual(result["summary"]["rejected"], len(cases), result)
        by_source = {os.path.basename(r["source"]): " ".join(r["errors"])
                     for r in result["rejected"]}
        self.assertIn("unsupported top-level", by_source["code.yaml"])
        self.assertIn("unsupported top-level", by_source["network.yaml"])
        self.assertIn("unsupported field", by_source["raw.yaml"])
        self.assertIn("read-only", by_source["post.yaml"])
        self.assertIn("rejected", by_source["shell.yaml"])
        self.assertIn("SQL", by_source["sql.yaml"])
        self.assertIn("metadata", by_source["metadata.yaml"])
        self.assertIn("Authorization", by_source["auth-header.yaml"])
        self.assertIn("secret-looking extractor", by_source["secret-extractor.yaml"])
        self.assertIn("unsupported matcher type", by_source["binary.yaml"])
        self.assertIn("unsupported DSL variable", by_source["dsl-unknown.yaml"])
        self.assertIn("DSL", by_source["dsl-eval.yaml"])
        self.assertIn("destructive/intrusive", by_source["dos.yaml"])
        self.assertIn("off-target", by_source["offtarget.yaml"])
        self.assertIn("unsupported placeholder", by_source["placeholder.yaml"])
        self.assertIn("unsupported placeholder", by_source["payload-placeholder.yaml"])
        self.assertIn("XXE", by_source["xxe.yaml"])

    def test_dedupe_against_batch_and_builtin(self):
        self._write("one.yaml", VALID_TEMPLATE)
        self._write("two.yaml", VALID_TEMPLATE.replace(
            "Example Config Exposure", "Totally Different Name"))
        self._write("three.yaml", VALID_TEMPLATE.replace(
            "example-config-exposure", "another-config-exposure"))
        result = import_nuclei_templates(self.tmp.name, existing_templates=[])
        self.assertEqual(result["summary"]["imported"], 1, result)
        self.assertEqual(result["summary"]["duplicates"], 2, result)
        reasons = " ".join(d["reason"] for d in result["duplicates"])
        self.assertIn("id already used", reasons)
        self.assertIn("name already used", reasons)

        builtin_dup = _template("env_file_leak", "Some New Env Check", _http_block())
        result2 = import_nuclei_templates(
            self._write("builtin-dup.yaml", builtin_dup))  # dedupe vs built-ins
        self.assertEqual(result2["summary"]["imported"], 0, result2)
        self.assertEqual(result2["summary"]["duplicates"], 1, result2)

    def test_skipped_and_convert_api(self):
        txt = self._write("notes.txt", "not a template")
        result = import_nuclei_templates(
            [txt, os.path.join(self.tmp.name, "missing.yaml")],
            existing_templates=[])
        self.assertEqual(result["summary"]["skipped"], 2, result)
        self.assertEqual(result["summary"]["imported"], 0)

        converted = convert_nuclei_template({
            "id": "unknown-sev-example",
            "info": {"name": "Unknown Sev Example", "severity": "unknown"},
            "http": [{"method": "GET", "path": ["{{BaseURL}}/x"],
                      "matchers": [{"type": "status", "status": [200]}]}],
        })
        self.assertEqual(converted["errors"], [])
        self.assertEqual(converted["template"]["severity"], "INFO")
        self.assertTrue(any("unknown" in w for w in converted["warnings"]))

        with_vars = convert_nuclei_template({
            "id": "vars-example",
            "info": {"name": "Vars Example", "severity": "low"},
            "variables": {"marker": "hello-marker"},
            "http": [{"method": "GET", "path": ["{{BaseURL}}/x?q={{marker}}"],
                      "matchers": [{"type": "word", "words": ["{{marker}}"]}]}],
        })
        self.assertEqual(with_vars["errors"], [])
        self.assertIn("hello-marker", with_vars["template"]["request"]["path"])
        self.assertEqual(with_vars["template"]["matchers"][0]["words"],
                         ["hello-marker"])


if __name__ == "__main__":
    unittest.main()
