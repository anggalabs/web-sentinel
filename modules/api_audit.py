"""
API-Aware Discovery, OpenAPI Security Coverage & GraphQL Deep Audit Module.

Capabilities:
- Discovers and parses OpenAPI 3.x / Swagger 2.0 specs (JSON and YAML) into structured DAST vectors
- Extracts REST path parameters & write operations for DAST & Module 12 BOLA/BFLA audits
- Audits OpenAPI specs for write operations missing declared security schemes
- Deep-audits GraphQL endpoints (/graphql, /api/graphql, /v1/graphql):
  * Schema Introspection (POST JSON) & Query/Mutation discovery
  * Field-suggestion disclosure (schema leakage via error hints)
  * Query batching acceptance (DoS / rate-limit amplification hygiene)
- Attaches redacted `poc_curl` reproducers to every finding
"""

import json
import re
from urllib.parse import urljoin, urlparse

from core.config import DEFAULT_TIMEOUT
from core.concurrency import ScanCancelled
from core.http_client import PersistentSession, managed_session, normalize_url, build_curl_reproducer
from core.yaml_lite import load_yaml_text
from core.ui import print_info, print_success, print_warning, Colors

COMMON_SPEC_PATHS = [
    "/openapi.json",
    "/openapi.yaml",
    "/openapi.yml",
    "/swagger.json",
    "/swagger.yaml",
    "/swagger.yml",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api/openapi.json",
    "/api/openapi.yaml",
    "/api/swagger.json",
    "/docs/openapi.json",
    "/docs/openapi.yaml",
]

_PATH_PARAM_RE = re.compile(r"\{([^}/]+)\}")

COMMON_GRAPHQL_PATHS = [
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
]

SAMPLE_BY_TYPE = {
    "string": "test",
    "integer": 1,
    "number": 1,
    "boolean": True,
    "array": ["test"],
    "object": {},
}


def _resolve_ref(doc: dict, schema: dict) -> dict:
    if not isinstance(schema, dict):
        return {}
    ref = schema.get("$ref")
    if not ref or not isinstance(ref, str) or not ref.startswith("#/"):
        return schema
    node = doc
    for part in ref[2:].split("/"):
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return schema
    return node if isinstance(node, dict) else schema


def _parse_spec_document(body: str):
    """Parse an OpenAPI/Swagger spec from JSON or YAML text safely."""
    text = (body or "").strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            doc = json.loads(text)
            return doc if isinstance(doc, dict) else None
        except Exception:
            return None
    low = text[:1024].lower()
    if ("openapi:" in low or "swagger:" in low) and "paths:" in text.lower():
        try:
            doc = load_yaml_text(text)
            return doc if isinstance(doc, dict) else None
        except Exception:
            return None
    return None


def parse_openapi_spec(spec: dict, base_url: str) -> dict:
    """Parse an OpenAPI 3.x or Swagger 2.0 dict into endpoints, DAST vectors, templates & write ops."""
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        return {
            "endpoints": [], "vectors": [], "unauthenticated_ops": [],
            "resource_templates": [], "write_operations": [], "version": "", "title": "",
        }

    version = str(spec.get("openapi") or spec.get("swagger") or "")
    title = str((spec.get("info") or {}).get("title") or "API")
    global_security = spec.get("security") or []
    has_security_schemes = bool(
        ((spec.get("components") or {}).get("securitySchemes")) or spec.get("securityDefinitions")
    )

    api_base = base_url.rstrip("/")
    if spec.get("servers") and isinstance(spec["servers"], list):
        srv_url = str((spec["servers"][0] or {}).get("url") or "")
        if srv_url.startswith("/"):
            api_base = urljoin(base_url, srv_url).rstrip("/")
    elif spec.get("basePath"):
        api_base = urljoin(base_url, str(spec["basePath"])).rstrip("/")

    endpoints = []
    vectors = []
    unauth_ops = []
    resource_templates = []
    write_operations = []
    seen_templates = set()

    for raw_path, methods_obj in list(spec["paths"].items())[:120]:
        if not isinstance(methods_obj, dict):
            continue
        path_params = _PATH_PARAM_RE.findall(raw_path)
        concrete_path = _PATH_PARAM_RE.sub("1", raw_path)
        norm_raw = raw_path if raw_path.startswith("/") else "/" + raw_path
        norm_concrete = concrete_path if concrete_path.startswith("/") else "/" + concrete_path
        template_url = f"{api_base}{norm_raw}"
        full_url = f"{api_base}{norm_concrete}"

        if path_params and template_url not in seen_templates:
            seen_templates.add(template_url)
            resource_templates.append({
                "template": template_url,
                "sample_url": full_url,
                "path_params": list(path_params),
            })

        for method, op in methods_obj.items():
            m_upper = method.upper()
            if m_upper not in ("GET", "POST", "PUT", "PATCH", "DELETE") or not isinstance(op, dict):
                continue
            endpoints.append(f"{m_upper} {full_url}")

            if path_params and m_upper == "GET":
                for pp in path_params:
                    vectors.append({
                        "method": "GET",
                        "url": full_url,
                        "url_template": template_url,
                        "param": pp,
                        "sibling_fields": {},
                        "content_type": "path",
                    })

            # OpenAPI security coverage check for write operations
            op_sec = op.get("security")
            if m_upper in ("POST", "PUT", "PATCH", "DELETE"):
                is_explicit_empty = isinstance(op_sec, list) and len(op_sec) == 0
                lacks_auth = is_explicit_empty or (op_sec is None and not global_security)
                if lacks_auth and not any(pub in raw_path.lower() for pub in ("login", "register", "signup", "token", "health")):
                    unauth_ops.append(f"{m_upper} {raw_path}")

            op_siblings = {}
            for p in op.get("parameters") or []:
                p = _resolve_ref(spec, p)
                if p.get("in") == "query" and p.get("name"):
                    vectors.append({
                        "method": m_upper,
                        "url": full_url,
                        "param": p["name"],
                        "sibling_fields": {},
                        "content_type": "form",
                    })
                elif p.get("in") == "body" and isinstance(p.get("schema"), dict):
                    schema = _resolve_ref(spec, p["schema"])
                    props = schema.get("properties") or {}
                    siblings = {k: SAMPLE_BY_TYPE.get((v or {}).get("type", "string"), "test")
                                for k, v in props.items() if isinstance(v, dict)}
                    op_siblings.update(siblings)
                    for prop_name in props:
                        vectors.append({
                            "method": m_upper,
                            "url": full_url,
                            "param": prop_name,
                            "sibling_fields": siblings,
                            "content_type": "json",
                        })

            req_body = _resolve_ref(spec, op.get("requestBody") or {})
            content = req_body.get("content") or {}
            json_media = content.get("application/json") or content.get("*/*")
            if isinstance(json_media, dict) and isinstance(json_media.get("schema"), dict):
                schema = _resolve_ref(spec, json_media["schema"])
                props = schema.get("properties") or {}
                siblings = {k: SAMPLE_BY_TYPE.get((v or {}).get("type", "string"), "test")
                            for k, v in props.items() if isinstance(v, dict)}
                op_siblings.update(siblings)
                for prop_name in props:
                    vectors.append({
                        "method": m_upper,
                        "url": full_url,
                        "param": prop_name,
                        "sibling_fields": siblings,
                        "content_type": "json",
                    })

            if m_upper in ("POST", "PUT", "PATCH", "DELETE"):
                write_operations.append({
                    "method": m_upper,
                    "url": full_url,
                    "raw_path": raw_path,
                    "sample_body": op_siblings,
                })

    return {
        "version": version,
        "title": title,
        "has_security_schemes": has_security_schemes,
        "endpoints": endpoints,
        "vectors": vectors[:100],
        "unauthenticated_ops": unauth_ops[:25],
        "resource_templates": resource_templates[:40],
        "write_operations": write_operations[:30],
    }


def audit_graphql_endpoint(session: PersistentSession, gql_url: str) -> dict:
    """Deep-audit a GraphQL endpoint for introspection, field suggestions, and batching."""
    findings = []
    info = {"url": gql_url, "introspection": False, "field_suggestions": False, "batching": False, "types_count": 0}
    hdrs = {"Content-Type": "application/json", "Accept": "application/json"}

    # 1. Introspection check
    intro_body = json.dumps({"query": "{__schema{queryType{name} mutationType{name} types{name}}}"})
    try:
        resp = session.request("POST", gql_url, headers=hdrs, body=intro_body, follow_redirects=False)
        if resp["status"] == 200 and '"__schema"' in resp.get("body", ""):
            data = json.loads(resp["body"])
            schema = ((data.get("data") or {}).get("__schema")) or {}
            if schema:
                types = schema.get("types") or []
                info["introspection"] = True
                info["types_count"] = len(types)
                findings.append({
                    "name": "GraphQL Introspection Enabled (POST)",
                    "severity": "MEDIUM",
                    "url": gql_url,
                    "confidence": "confirmed",
                    "evidence": f"GraphQL introspection exposed {len(types)} schema types.",
                    "poc_curl": build_curl_reproducer("POST", gql_url, headers=hdrs, body=intro_body),
                })
    except ScanCancelled:
        raise
    except Exception:
        return {"detected": False, "info": info, "findings": []}

    # Check if endpoint actually speaks GraphQL before extra checks
    is_gql = info["introspection"]
    probe_body = json.dumps({"query": "{ __ws_nonexistent_field_probe }"})
    try:
        p_resp = session.request("POST", gql_url, headers=hdrs, body=probe_body, follow_redirects=False)
        p_text = p_resp.get("body", "")
        if '"errors"' in p_text:
            is_gql = True
            if "did you mean" in p_text.lower():
                info["field_suggestions"] = True
                findings.append({
                    "name": "GraphQL Field Suggestion Schema Disclosure",
                    "severity": "LOW",
                    "url": gql_url,
                    "confidence": "confirmed",
                    "evidence": "GraphQL error message returns 'Did you mean ...' field hints, enabling schema discovery.",
                    "poc_curl": build_curl_reproducer("POST", gql_url, headers=hdrs, body=probe_body),
                })
    except ScanCancelled:
        raise
    except Exception:
        pass

    if not is_gql:
        return {"detected": False, "info": info, "findings": []}

    # 3. Query Batching check
    batch_body = json.dumps([{"query": "{__typename}"}, {"query": "{__typename}"}])
    try:
        b_resp = session.request("POST", gql_url, headers=hdrs, body=batch_body, follow_redirects=False)
        if b_resp["status"] == 200 and b_resp.get("body", "").lstrip().startswith("["):
            arr = json.loads(b_resp["body"])
            if isinstance(arr, list) and len(arr) >= 2:
                info["batching"] = True
                findings.append({
                    "name": "GraphQL Query Batching Enabled",
                    "severity": "LOW",
                    "url": gql_url,
                    "confidence": "confirmed",
                    "evidence": "Endpoint executes batched JSON query arrays; enforce batch limits to mitigate rate-limit amplification.",
                    "poc_curl": build_curl_reproducer("POST", gql_url, headers=hdrs, body=batch_body),
                })
    except ScanCancelled:
        raise
    except Exception:
        pass

    return {"detected": True, "info": info, "findings": findings}


def run_api_discovery(
    base_url: str,
    candidate_urls: list = None,
    proxy: str = None,
    session: PersistentSession = None,
    timeout: float = DEFAULT_TIMEOUT,
    cancel_event=None,
) -> dict:
    """Discover OpenAPI/Swagger specs & GraphQL endpoints, audit security coverage & extract DAST vectors."""
    base_url = normalize_url(base_url)
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    probe_urls = [urljoin(origin + "/", p.lstrip("/")) for p in COMMON_SPEC_PATHS]
    gql_urls = [urljoin(origin + "/", p.lstrip("/")) for p in COMMON_GRAPHQL_PATHS]

    for u in (candidate_urls or []):
        low = u.lower()
        if any(tok in low for tok in ("openapi", "swagger", "api-docs")) and u not in probe_urls:
            probe_urls.append(u)
        if "graphql" in low and u.split("?")[0] not in gql_urls:
            gql_urls.append(u.split("?")[0])

    specs_found = []
    graphql_found = []
    all_endpoints = []
    all_vectors = []
    all_templates = []
    all_write_ops = []
    findings = []

    with managed_session(session, timeout=timeout, proxy_url=proxy, follow_redirects=True,
                         cancel_event=cancel_event) as sess:
        for spec_url in probe_urls:
            if cancel_event is not None and cancel_event.is_set():
                break
            try:
                resp = sess.request(
                    "GET", spec_url,
                    headers={"Accept": "application/json, application/yaml, text/yaml, */*"},
                    follow_redirects=True,
                )
                if resp["status"] != 200:
                    continue
                doc = _parse_spec_document(resp.get("body", ""))
                if not doc or not (doc.get("openapi") or doc.get("swagger")) or not isinstance(doc.get("paths"), dict):
                    continue
                parsed_spec = parse_openapi_spec(doc, origin)
                specs_found.append({
                    "url": spec_url,
                    "title": parsed_spec["title"],
                    "version": parsed_spec["version"],
                    "endpoints_count": len(parsed_spec["endpoints"]),
                    "vectors_count": len(parsed_spec["vectors"]),
                    "unauthenticated_ops_count": len(parsed_spec["unauthenticated_ops"]),
                })
                all_endpoints.extend(parsed_spec["endpoints"])
                all_vectors.extend(parsed_spec["vectors"])
                all_templates.extend(parsed_spec["resource_templates"])
                all_write_ops.extend(parsed_spec["write_operations"])
                findings.append({
                    "name": f"Exposed OpenAPI/Swagger Schema ({parsed_spec['title']})",
                    "severity": "MEDIUM",
                    "url": spec_url,
                    "confidence": "confirmed",
                    "evidence": (
                        f"Spec {parsed_spec['version']} exposes {len(parsed_spec['endpoints'])} operations "
                        f"and {len(parsed_spec['vectors'])} input fields."
                    ),
                    "poc_curl": build_curl_reproducer("GET", spec_url),
                })
                if parsed_spec["unauthenticated_ops"]:
                    sample_ops = ", ".join(parsed_spec["unauthenticated_ops"][:5])
                    findings.append({
                        "name": "OpenAPI Write Operations Missing Security Scheme",
                        "severity": "LOW",
                        "url": spec_url,
                        "confidence": "likely",
                        "evidence": f"{len(parsed_spec['unauthenticated_ops'])} write operation(s) omit security requirements: {sample_ops}",
                    })
                print_warning(
                    f"Discovered OpenAPI/Swagger spec @ {spec_url} "
                    f"({len(parsed_spec['endpoints'])} endpoints, {len(parsed_spec['vectors'])} DAST vectors)"
                )
            except ScanCancelled:
                break
            except Exception:
                continue

        # GraphQL deep audit
        for gql_url in gql_urls[:5]:
            if cancel_event is not None and cancel_event.is_set():
                break
            res = audit_graphql_endpoint(sess, gql_url)
            if res["detected"]:
                graphql_found.append(res["info"])
                findings.extend(res["findings"])
                print_warning(
                    f"GraphQL endpoint audited @ {gql_url} "
                    f"(introspection={res['info']['introspection']}, batching={res['info']['batching']}, "
                    f"suggestions={res['info']['field_suggestions']})"
                )

    if specs_found or graphql_found:
        print_success(
            f"API discovery complete: {len(specs_found)} OpenAPI spec(s), "
            f"{len(graphql_found)} GraphQL endpoint(s), {len(all_vectors)} DAST vector(s)."
        )
    else:
        print_info("No public OpenAPI/Swagger specification or GraphQL endpoint discovered.")

    return {
        "specs_found": specs_found,
        "graphql_endpoints": graphql_found,
        "endpoints": all_endpoints[:150],
        "api_vectors": all_vectors[:100],
        "resource_templates": all_templates[:40],
        "write_operations": all_write_ops[:30],
        "findings": findings,
    }
