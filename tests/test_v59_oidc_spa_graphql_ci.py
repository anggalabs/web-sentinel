"""Offline unit & integration tests for v5.9.0:

- Pure-stdlib YAML multiline wrapped plain scalars & block scalars (OpenAPI YAML)
- OpenAPI multi-spec deduplication, custom path-param object harvesting, and cross-module corroboration
- Passive OAuth2 / OIDC Discovery & JWKS security hygiene checks (plus clean RFC 9700 zero-FP check)
- SPA lazy-loaded JS chunk discovery (Next.js, Vite modulepreload/dynamic import, Webpack) & Wave 2 inspection
- Deep GraphQL: nested object subfields in AuthZ, alias limit policy, and query depth limit policy
- GitHub Actions workflow Node 24 upgrade & CI benchmark gate hygiene
"""

import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from core.http_client import PersistentSession
from core.knowledge import enrich_finding
from core.reporter import Reporter
from core.yaml_lite import loads_yaml_lite
from modules.api_audit import (
    _build_gql_depth_probe,
    _extract_gql_query_details,
    _parse_spec_document,
    audit_graphql_endpoint,
    parse_openapi_spec,
    run_api_discovery,
)
from modules.auth_audit import _harvest_object_urls, audit_bola_idor, audit_graphql_authz, audit_oauth_oidc
from modules.crawler import extract_js_chunk_urls, run_web_crawler


def _start_server(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


def _stop_server(srv):
    srv.shutdown()
    srv.server_close()


class TestV59YamlLiteAndApiTuning(unittest.TestCase):
    def test_yaml_lite_multiline_plain_and_block_scalars_openapi(self):
        yaml_doc = """openapi: 3.0.1
info:
  title: Sample Book API
  description: Multiline plain description
    that wraps onto a second indented line
    and continues cleanly.
  version: "1.0"
paths:
  /books/v1:
    get:
      summary: List all books
      description: |-
        Returns all public and private books.
        Includes title and owner fields.
      responses:
        "200":
          description: OK
  /books/v1/{book_title}:
    get:
      summary: Fetch book by title
      parameters:
        - name: book_title
          in: path
          required: true
          schema:
            type: string
      responses:
        "200":
          description: Book details
  /users/v1/{username}:
    get:
      summary: Fetch user profile
      parameters:
        - name: username
          in: path
          required: true
          schema:
            type: string
      responses:
        "200":
          description: User profile
"""
        parsed_yaml = loads_yaml_lite(yaml_doc)
        self.assertIsInstance(parsed_yaml, dict)
        self.assertIn("paths", parsed_yaml)
        self.assertEqual(len(parsed_yaml["paths"]), 3)
        self.assertIn("second indented line", parsed_yaml["info"]["description"])

        doc = _parse_spec_document(yaml_doc)
        self.assertIsInstance(doc, dict)
        spec = parse_openapi_spec(doc, "http://api.local")
        self.assertGreaterEqual(len(spec["endpoints"]), 3)
        tmpl_urls = [t["template"] for t in spec["resource_templates"]]
        self.assertIn("http://api.local/books/v1/{book_title}", tmpl_urls)
        self.assertIn("http://api.local/users/v1/{username}", tmpl_urls)

    def test_api_discovery_deduplicates_multiple_spec_formats(self):
        spec_obj = {
            "openapi": "3.0.0",
            "info": {"title": "DupSpec", "version": "1.0"},
            "paths": {
                "/books/v1": {
                    "get": {"summary": "List books", "responses": {"200": {"description": "OK"}}},
                    "post": {
                        "summary": "Create book",
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {"book_title": {"type": "string"}},
                                    }
                                }
                            }
                        },
                        "responses": {"201": {"description": "Created"}},
                    },
                },
                "/books/v1/{book_title}": {
                    "get": {
                        "parameters": [{"name": "book_title", "in": "path", "required": True}],
                        "responses": {"200": {"description": "OK"}},
                    }
                },
            },
        }
        spec_json = json.dumps(spec_obj).encode()
        spec_yaml = (
            "openapi: 3.0.0\ninfo:\n  title: DupSpec\n  version: '1.0'\npaths:\n"
            "  /books/v1:\n    get:\n      summary: List books\n"
            "    post:\n      summary: Create book\n"
            "  /books/v1/{book_title}:\n    get:\n      parameters:\n"
            "        - name: book_title\n          in: path\n          required: true\n"
        ).encode()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/openapi.json":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(spec_json)
                elif self.path == "/openapi.yaml":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/yaml")
                    self.end_headers()
                    self.wfile.write(spec_yaml)
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                self.send_response(404)
                self.end_headers()

        srv, base = _start_server(Handler)
        sess = PersistentSession(timeout=5)
        try:
            res = run_api_discovery(base, session=sess, timeout=5)
            self.assertEqual(len(res["endpoints"]), len(set(res["endpoints"])))
            tmpl_keys = [t.get("template") for t in res["resource_templates"]]
            self.assertEqual(len(tmpl_keys), len(set(tmpl_keys)))
            vec_keys = [(v.get("method"), v.get("url"), v.get("param"), v.get("content_type")) for v in res["api_vectors"]]
            self.assertEqual(len(vec_keys), len(set(vec_keys)))
        finally:
            sess.close()
            _stop_server(srv)

    def test_cross_module_openapi_and_graphql_corroboration(self):
        rep = Reporter("api.local")
        rep.add_result("API Security Audit", {
            "findings": [
                {
                    "name": "Exposed OpenAPI/Swagger Specification",
                    "severity": "MEDIUM",
                    "url": "http://api.local/openapi.json",
                    "confidence": "confirmed",
                    "evidence": "Spec exposes 12 routes.",
                },
                {
                    "name": "GraphQL Introspection Enabled (POST)",
                    "severity": "MEDIUM",
                    "url": "http://api.local/graphql",
                    "confidence": "confirmed",
                    "evidence": "Introspection exposed 15 types.",
                },
            ],
            "specs": [],
            "graphql_endpoints": [],
        })
        rep.add_result("Template Vulnerability Audit", {
            "findings": [
                {
                    "name": "OpenAPI / Swagger Documentation Exposed",
                    "severity": "LOW",
                    "url": "http://api.local/openapi.json",
                    "confidence": "confirmed",
                    "evidence": "Matched openapi signature.",
                },
                {
                    "name": "GraphQL Introspection Exposed",
                    "severity": "MEDIUM",
                    "url": "http://api.local/graphql",
                    "confidence": "confirmed",
                    "evidence": "Matched __schema.",
                },
            ],
        })
        findings = rep.extract_security_findings()
        openapi_hits = [f for f in findings if "openapi.json" in f.get("location", "")]
        gql_hits = [f for f in findings if "/graphql" in f.get("location", "")]
        self.assertEqual(len(openapi_hits), 1)
        self.assertEqual(len(gql_hits), 1)
        self.assertIn("Template Vulnerability Audit", openapi_hits[0].get("corroborated_by", []))
        self.assertIn("Template Vulnerability Audit", gql_hits[0].get("corroborated_by", []))

    def test_openapi_custom_path_param_bola_harvesting(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                auth = self.headers.get("Authorization", "")
                if self.path == "/books/v1":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    if auth == "Bearer alice-token":
                        self.wfile.write(json.dumps({"Books": [{"book_title": "alice-diary", "user": "alice"}]}).encode())
                    else:
                        self.wfile.write(json.dumps({"Books": [{"book_title": "bob-notes", "user": "bob"}]}).encode())
                elif self.path == "/books/v1/alice-diary":
                    if auth in ("Bearer alice-token", "Bearer bob-token"):
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({"book_title": "alice-diary", "secret": "private-alice-entry", "owner": "alice"}).encode())
                    else:
                        self.send_response(401)
                        self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

        srv, base = _start_server(Handler)
        p_sess = PersistentSession(timeout=5, default_headers={"Authorization": "Bearer alice-token"})
        s_sess = PersistentSession(timeout=5, default_headers={"Authorization": "Bearer bob-token"})
        u_sess = PersistentSession(timeout=5)
        try:
            templates = [{
                "template": f"{base}/books/v1/{{book_title}}",
                "sample_url": f"{base}/books/v1/1",
                "path_params": ["book_title"],
            }]
            harvested = _harvest_object_urls(p_sess, resource_templates=templates, api_endpoints=[f"{base}/books/v1"])
            self.assertTrue(any("/books/v1/alice-diary" in u for u in harvested))
            findings, tested = audit_bola_idor(p_sess, s_sess, u_sess, base, harvested)
            self.assertTrue(any("/books/v1/alice-diary" in t.get("url", "") for t in tested))
            self.assertTrue(any("BOLA" in f.get("name", "") for f in findings))
        finally:
            p_sess.close()
            s_sess.close()
            u_sess.close()
            _stop_server(srv)


class TestV59OAuthOidcJwks(unittest.TestCase):
    def test_insecure_oidc_and_jwks_detection(self):
        # Construct synthetic JWK key fields dynamically (no static secrets)
        pub_mod = "0" + "A" * 42
        priv_exp = "1" + "B" * 42
        sym_val = "2" + "C" * 32

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/.well-known/openid-configuration":
                    doc = {
                        "issuer": "https://auth.example.test",
                        "authorization_endpoint": "https://auth.example.test/authorize",
                        "token_endpoint": "http://auth.example.test/oauth/token",
                        "jwks_uri": "/.well-known/jwks.json",
                        "id_token_signing_alg_values_supported": ["RS256", "none"],
                        "response_types_supported": ["code", "token", "id_token token"],
                        "code_challenge_methods_supported": ["S256", "plain"],
                        "grant_types_supported": ["authorization_code", "password"],
                    }
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps(doc).encode())
                elif self.path == "/.well-known/jwks.json":
                    jwks = {
                        "keys": [
                            {"kty": "RSA", "kid": "dup-key", "use": "sig", "n": pub_mod, "e": "AQAB", "d": priv_exp},
                            {"kty": "oct", "kid": "dup-key", "k": sym_val},
                        ]
                    }
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps(jwks).encode())
                else:
                    self.send_response(404)
                    self.end_headers()

        srv, base = _start_server(Handler)
        sess = PersistentSession(timeout=5)
        try:
            findings, checked = audit_oauth_oidc(sess, base)
            self.assertGreaterEqual(len(checked), 2)
            names = [f["name"] for f in findings]
            self.assertTrue(any("none" in n.lower() for n in names))
            self.assertTrue(any("implicit" in n.lower() for n in names))
            self.assertTrue(any("plain" in n.lower() for n in names))
            self.assertTrue(any("cleartext" in n.lower() for n in names))
            self.assertTrue(any("password" in n.lower() for n in names))
            self.assertTrue(any("private" in n.lower() or "symmetric" in n.lower() for n in names))
            self.assertTrue(any("duplicate" in n.lower() for n in names))

            # Verify knowledge base CWE enrichment
            jwks_hit = next(f for f in findings if "jwks" in f["name"].lower() and f["severity"] == "CRITICAL")
            enriched_jwks = enrich_finding({"title": jwks_hit["name"], "severity": jwks_hit["severity"]})
            self.assertEqual(enriched_jwks.get("cwe"), "CWE-321")

            oidc_hit = next(f for f in findings if "implicit" in f["name"].lower())
            enriched_oidc = enrich_finding({"title": oidc_hit["name"], "severity": oidc_hit["severity"]})
            self.assertEqual(enriched_oidc.get("cwe"), "CWE-287")
        finally:
            sess.close()
            _stop_server(srv)

    def test_hardened_oidc_and_jwks_zero_false_positives(self):
        pub_mod = "0" + "D" * 42

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/.well-known/openid-configuration":
                    doc = {
                        "issuer": "https://auth.example.test",
                        "authorization_endpoint": "https://auth.example.test/authorize",
                        "token_endpoint": "https://auth.example.test/token",
                        "jwks_uri": "/oauth/jwks.json",
                        "id_token_signing_alg_values_supported": ["RS256", "ES256"],
                        "response_types_supported": ["code"],
                        "code_challenge_methods_supported": ["S256"],
                        "grant_types_supported": ["authorization_code", "refresh_token"],
                    }
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps(doc).encode())
                elif self.path in ("/oauth/jwks.json", "/.well-known/jwks.json"):
                    jwks = {
                        "keys": [
                            {"kty": "RSA", "kid": "key-2026-a", "use": "sig", "n": pub_mod, "e": "AQAB"},
                            {"kty": "RSA", "kid": "key-2026-b", "use": "sig", "n": pub_mod, "e": "AQAB"},
                        ]
                    }
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps(jwks).encode())
                else:
                    self.send_response(404)
                    self.end_headers()

        srv, base = _start_server(Handler)
        sess = PersistentSession(timeout=5)
        try:
            findings, checked = audit_oauth_oidc(sess, base)
            self.assertEqual(findings, [])
            # Duplicate JWKS content across /oauth/jwks.json and /.well-known/jwks.json should be deduplicated
            self.assertEqual(len(checked), 2)
        finally:
            sess.close()
            _stop_server(srv)

    def test_oidc_missing_pkce_detection(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/.well-known/oauth-authorization-server":
                    doc = {
                        "issuer": "https://auth.example.test",
                        "authorization_endpoint": "https://auth.example.test/authorize",
                        "token_endpoint": "https://auth.example.test/token",
                        "response_types_supported": ["code"],
                        "grant_types_supported": ["authorization_code"],
                    }
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps(doc).encode())
                else:
                    self.send_response(404)
                    self.end_headers()

        srv, base = _start_server(Handler)
        sess = PersistentSession(timeout=5)
        try:
            findings, _ = audit_oauth_oidc(sess, base)
            self.assertTrue(any("missing pkce" in f["name"].lower() and f["severity"] == "MEDIUM" for f in findings))
        finally:
            sess.close()
            _stop_server(srv)


class TestV59SpaLazyChunkDiscovery(unittest.TestCase):
    def test_extract_js_chunk_urls_next_vite_webpack(self):
        sample_js = """
        const buildManifest = "/_next/static/build99/_buildManifest.js";
        const adminPage = "static/chunks/pages/admin-9a1b.js";
        const viteChunk = "/assets/AdminDashboard-C99x.js";
        const dynMod = () => import(/* webpackChunkName: "billing" */ "./billing.chunk.mjs");
        const ignoreMap = "/_next/static/chunks/main.js.map";
        const externalCdn = "https://cdn.otherdomain.example/assets/ext.js";
        """
        urls = extract_js_chunk_urls(sample_js, "https://app.local/_next/static/chunks/webpack.js", "app.local")
        self.assertIn("https://app.local/_next/static/build99/_buildManifest.js", urls)
        self.assertIn("https://app.local/_next/static/chunks/pages/admin-9a1b.js", urls)
        self.assertIn("https://app.local/assets/AdminDashboard-C99x.js", urls)
        self.assertIn("https://app.local/_next/static/chunks/billing.chunk.mjs", urls)
        self.assertFalse(any(u.endswith(".map") for u in urls))
        self.assertFalse(any("otherdomain" in u for u in urls))

    def test_crawler_fetches_modulepreload_and_wave2_lazy_chunks(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/":
                    html = (
                        "<!doctype html><html><head>"
                        '<link rel="modulepreload" href="/assets/preload-auth.js">'
                        '<script src="/_next/static/chunks/main.js"></script>'
                        "</head><body><h1>SPA Shell</h1></body></html>"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(html.encode())
                elif self.path == "/assets/preload-auth.js":
                    js = 'export const authApi = "/api/v2/internal/audit?org=acme";'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.end_headers()
                    self.wfile.write(js.encode())
                elif self.path == "/_next/static/chunks/main.js":
                    js = (
                        'const loadAdmin = () => import("./lazy-admin.js");'
                        'const billing = "static/chunks/pages/billing.js";'
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.end_headers()
                    self.wfile.write(js.encode())
                elif self.path == "/_next/static/chunks/lazy-admin.js":
                    js = 'fetch("/api/v2/admin/export?format=csv");'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.end_headers()
                    self.wfile.write(js.encode())
                elif self.path == "/_next/static/chunks/pages/billing.js":
                    js = 'fetch("/api/v2/billing/invoices?limit=10");'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.end_headers()
                    self.wfile.write(js.encode())
                else:
                    self.send_response(404)
                    self.end_headers()

        srv, base = _start_server(Handler)
        sess = PersistentSession(timeout=5)
        try:
            res = run_web_crawler(base, max_pages=5, max_depth=1, max_scripts=20, session=sess, mine_params=False, threads=4)
            self.assertGreaterEqual(res["lazy_chunks_discovered"], 3)
            self.assertIn(f"{base}/assets/preload-auth.js", res["scripts"])
            self.assertIn(f"{base}/_next/static/chunks/lazy-admin.js", res["scripts"])
            self.assertIn(f"{base}/_next/static/chunks/pages/billing.js", res["scripts"])
            self.assertTrue(any("/api/v2/internal/audit" in ep for ep in res["endpoints"]))
            self.assertTrue(any("/api/v2/admin/export" in ep for ep in res["endpoints"]))
            self.assertTrue(any("/api/v2/billing/invoices" in ep for ep in res["endpoints"]))
            self.assertIn("org", res["parameters"])
            self.assertIn("format", res["parameters"])
        finally:
            sess.close()
            _stop_server(srv)


_DEEP_GQL_SCHEMA = {
    "data": {
        "__schema": {
            "queryType": {
                "name": "Query",
                "fields": [
                    {
                        "name": "viewer",
                        "args": [],
                        "type": {"kind": "OBJECT", "name": "Viewer", "ofType": None},
                    },
                    {
                        "name": "nodeUser",
                        "args": [],
                        "type": {"kind": "OBJECT", "name": "UserNode", "ofType": None},
                    },
                ],
            },
            "mutationType": {"name": "Mutation", "fields": []},
            "types": [
                {
                    "name": "Viewer",
                    "kind": "OBJECT",
                    "enumValues": None,
                    "inputFields": None,
                    "fields": [
                        {"name": "profile", "args": [], "type": {"kind": "OBJECT", "name": "Profile", "ofType": None}},
                    ],
                },
                {
                    "name": "Profile",
                    "kind": "OBJECT",
                    "enumValues": None,
                    "inputFields": None,
                    "fields": [
                        {"name": "id", "args": [], "type": {"kind": "SCALAR", "name": "ID", "ofType": None}},
                        {"name": "email", "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}},
                        {"name": "role", "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}},
                    ],
                },
                {
                    "name": "UserNode",
                    "kind": "OBJECT",
                    "enumValues": None,
                    "inputFields": None,
                    "fields": [
                        {"name": "id", "args": [], "type": {"kind": "SCALAR", "name": "ID", "ofType": None}},
                        {"name": "friend", "args": [], "type": {"kind": "OBJECT", "name": "UserNode", "ofType": None}},
                    ],
                },
            ],
        }
    }
}


class TestV59DeepGraphQL(unittest.TestCase):
    def test_graphql_nested_fields_and_depth_probe_builder(self):
        schema = _DEEP_GQL_SCHEMA["data"]["__schema"]
        details = _extract_gql_query_details(schema)
        viewer = next(d for d in details if d["name"] == "viewer")
        self.assertEqual(viewer["scalar_fields"], [])
        self.assertEqual(len(viewer["nested_fields"]), 1)
        self.assertEqual(viewer["nested_fields"][0]["name"], "profile")
        self.assertIn("email", viewer["nested_fields"][0]["scalars"])

        depth_q = _build_gql_depth_probe(schema, target_depth=8)
        self.assertIn("nodeUser", depth_q)
        self.assertGreaterEqual(depth_q.count("friend"), 7)
        self.assertIn("__typename", depth_q)

    def test_graphql_alias_and_depth_limit_findings_and_zero_fp(self):
        class VulnerableGqlHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length).decode("utf-8", "ignore")
                if raw.lstrip().startswith("["):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps([{"data": {"__typename": "Query"}}, {"data": {"__typename": "Query"}}]).encode())
                    return
                body = json.loads(raw)
                q = body.get("query", "")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if "__schema" in q:
                    self.wfile.write(json.dumps(_DEEP_GQL_SCHEMA).encode())
                elif "a9:__typename" in q:
                    self.wfile.write(json.dumps({"data": {f"a{i}": "Query" for i in range(10)}}).encode())
                elif q.count("friend") >= 6:
                    self.wfile.write(json.dumps({"data": {"nodeUser": {"__typename": "UserNode"}}}).encode())
                else:
                    self.wfile.write(json.dumps({"errors": [{"message": "Cannot query field"}]}).encode())

        class HardenedGqlHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length).decode("utf-8", "ignore")
                if raw.lstrip().startswith("["):
                    self.send_response(400)
                    self.end_headers()
                    return
                body = json.loads(raw)
                q = body.get("query", "")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if "__schema" in q:
                    self.wfile.write(json.dumps(_DEEP_GQL_SCHEMA).encode())
                elif "a9:__typename" in q:
                    self.wfile.write(json.dumps({"errors": [{"message": "Alias limit exceeded"}]}).encode())
                elif q.count("friend") >= 6:
                    self.wfile.write(json.dumps({"errors": [{"message": "Max query depth 5 exceeded"}]}).encode())
                else:
                    self.wfile.write(json.dumps({"errors": [{"message": "Unknown field"}]}).encode())

        srv_v, base_v = _start_server(VulnerableGqlHandler)
        srv_h, base_h = _start_server(HardenedGqlHandler)
        sess = PersistentSession(timeout=5)
        try:
            res_v = audit_graphql_endpoint(sess, f"{base_v}/graphql")
            self.assertTrue(res_v["info"]["alias_overloading"])
            self.assertTrue(res_v["info"]["no_depth_limit"])
            v_names = [f["name"] for f in res_v["findings"]]
            self.assertIn("GraphQL Alias Limit Not Enforced", v_names)
            self.assertIn("GraphQL Query Depth Limit Not Enforced", v_names)

            res_h = audit_graphql_endpoint(sess, f"{base_h}/graphql")
            self.assertFalse(res_h["info"]["alias_overloading"])
            self.assertFalse(res_h["info"]["no_depth_limit"])
            h_names = [f["name"] for f in res_h["findings"]]
            self.assertNotIn("GraphQL Alias Limit Not Enforced", h_names)
            self.assertNotIn("GraphQL Query Depth Limit Not Enforced", h_names)
        finally:
            sess.close()
            _stop_server(srv_v)
            _stop_server(srv_h)

    def test_graphql_authz_nested_object_subfield_detection(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = json.loads(self.rfile.read(length).decode("utf-8", "ignore"))
                q = body.get("query", "")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if "viewer" in q and "profile" in q and "email" in q:
                    # Unauthenticated access leaks Alice's nested profile object
                    self.wfile.write(json.dumps({
                        "data": {"viewer": {"profile": {"id": "101", "email": "alice@corp.local", "role": "admin"}}}
                    }).encode())
                else:
                    self.wfile.write(json.dumps({"errors": [{"message": "Selection of profile subfields required"}]}).encode())

        srv, base = _start_server(Handler)
        p_sess = PersistentSession(timeout=5, default_headers={"Authorization": "Bearer alice-token"})
        u_sess = PersistentSession(timeout=5)
        try:
            gql_details = _extract_gql_query_details(_DEEP_GQL_SCHEMA["data"]["__schema"])
            findings, tested = audit_graphql_authz(
                p_sess,
                u_sess,
                [{"url": f"{base}/graphql", "queries": ["viewer"], "query_details": [d for d in gql_details if d["name"] == "viewer"]}],
            )
            self.assertGreaterEqual(len(tested), 1)
            self.assertTrue(any("viewer" in f.get("name", "") or "viewer" in f.get("evidence", "") for f in findings))
        finally:
            p_sess.close()
            u_sess.close()
            _stop_server(srv)


class TestV59CiWorkflowHygiene(unittest.TestCase):
    def test_workflows_and_action_use_node24_and_benchmark_gates(self):
        ci_path = os.path.join(ROOT_DIR, ".github", "workflows", "ci.yml")
        rel_path = os.path.join(ROOT_DIR, ".github", "workflows", "release.yml")
        dock_path = os.path.join(ROOT_DIR, ".github", "workflows", "docker.yml")
        act_path = os.path.join(ROOT_DIR, "action.yml")

        with open(ci_path, encoding="utf-8") as f:
            ci_txt = f.read()
        with open(rel_path, encoding="utf-8") as f:
            rel_txt = f.read()
        with open(dock_path, encoding="utf-8") as f:
            dock_txt = f.read()
        with open(act_path, encoding="utf-8") as f:
            act_txt = f.read()

        for name, txt in (("ci.yml", ci_txt), ("release.yml", rel_txt), ("docker.yml", dock_txt), ("action.yml", act_txt)):
            self.assertNotIn("actions/checkout@v4", txt, f"{name} still references Node 20 checkout@v4")
            self.assertNotIn("actions/setup-python@v5", txt, f"{name} still references Node 20 setup-python@v5")
            self.assertNotIn("actions/upload-artifact@v4", txt, f"{name} still references Node 20 upload-artifact@v4")
            self.assertNotIn("actions/download-artifact@v4", txt, f"{name} still references Node 20 download-artifact@v4")
            self.assertNotIn("github/codeql-action/upload-sarif@v3", txt, f"{name} still references upload-sarif@v3")

        self.assertIn("-W error::ResourceWarning", ci_txt)
        self.assertIn("benchmarks/accuracy_benchmark.py", ci_txt)
        self.assertIn("benchmarks/realworld_benchmark.py", ci_txt)
        self.assertIn("--validate-templates", ci_txt)


if __name__ == "__main__":
    unittest.main()
