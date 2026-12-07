"""
API-Aware Discovery & Schema Parser Module.
Discovers OpenAPI 3.x / Swagger 2.0 specifications and GraphQL schemas, parses endpoints,
methods, query parameters, and JSON request body schemas into structured vectors for DAST.
"""

import json
from urllib.parse import urljoin, urlparse

from core.config import DEFAULT_TIMEOUT
from core.concurrency import ScanCancelled
from core.http_client import PersistentSession, managed_session, normalize_url
from core.ui import print_info, print_success, print_warning, Colors

COMMON_SPEC_PATHS = [
    "/openapi.json",
    "/swagger.json",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api/openapi.json",
    "/api/swagger.json",
    "/docs/openapi.json",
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
    """Resolve local JSON Pointer $ref (e.g. '#/components/schemas/User') one level."""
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


def parse_openapi_spec(spec: dict, base_url: str) -> dict:
    """Parse an OpenAPI 3.x or Swagger 2.0 JSON object into endpoints & DAST vectors."""
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        return {"endpoints": [], "vectors": [], "version": "", "title": ""}

    version = str(spec.get("openapi") or spec.get("swagger") or "")
    title = str((spec.get("info") or {}).get("title") or "API")

    # Determine API base path
    api_base = base_url.rstrip("/")
    if spec.get("servers") and isinstance(spec["servers"], list):
        srv_url = str((spec["servers"][0] or {}).get("url") or "")
        if srv_url.startswith("/"):
            api_base = urljoin(base_url, srv_url).rstrip("/")
    elif spec.get("basePath"):
        api_base = urljoin(base_url, str(spec["basePath"])).rstrip("/")

    endpoints = []
    vectors = []

    for raw_path, methods_obj in list(spec["paths"].items())[:80]:
        if not isinstance(methods_obj, dict):
            continue
        # Replace path templates like /users/{id} with concrete sample value
        concrete_path = raw_path
        while "{" in concrete_path and "}" in concrete_path:
            start = concrete_path.index("{")
            end = concrete_path.index("}", start)
            concrete_path = concrete_path[:start] + "1" + concrete_path[end + 1:]
        full_url = f"{api_base}{concrete_path if concrete_path.startswith('/') else '/' + concrete_path}"

        for method, op in methods_obj.items():
            m_upper = method.upper()
            if m_upper not in ("GET", "POST", "PUT", "PATCH", "DELETE") or not isinstance(op, dict):
                continue
            endpoints.append(f"{m_upper} {full_url}")

            # Query parameters (OpenAPI 3 & Swagger 2)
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
                # Swagger 2 body parameter
                elif p.get("in") == "body" and isinstance(p.get("schema"), dict):
                    schema = _resolve_ref(spec, p["schema"])
                    props = schema.get("properties") or {}
                    siblings = {k: SAMPLE_BY_TYPE.get((v or {}).get("type", "string"), "test")
                                for k, v in props.items() if isinstance(v, dict)}
                    for prop_name in props:
                        vectors.append({
                            "method": m_upper,
                            "url": full_url,
                            "param": prop_name,
                            "sibling_fields": siblings,
                            "content_type": "json",
                        })

            # OpenAPI 3 requestBody JSON schema
            req_body = _resolve_ref(spec, op.get("requestBody") or {})
            content = req_body.get("content") or {}
            json_media = content.get("application/json") or content.get("*/*")
            if isinstance(json_media, dict) and isinstance(json_media.get("schema"), dict):
                schema = _resolve_ref(spec, json_media["schema"])
                props = schema.get("properties") or {}
                siblings = {k: SAMPLE_BY_TYPE.get((v or {}).get("type", "string"), "test")
                            for k, v in props.items() if isinstance(v, dict)}
                for prop_name in props:
                    vectors.append({
                        "method": m_upper,
                        "url": full_url,
                        "param": prop_name,
                        "sibling_fields": siblings,
                        "content_type": "json",
                    })

    return {
        "version": version,
        "title": title,
        "endpoints": endpoints,
        "vectors": vectors[:60],
    }


def run_api_discovery(
    base_url: str,
    candidate_urls: list = None,
    proxy: str = None,
    session: PersistentSession = None,
    timeout: float = DEFAULT_TIMEOUT,
    cancel_event=None,
) -> dict:
    """Discover OpenAPI/Swagger specifications and extract structured JSON vectors for DAST."""
    base_url = normalize_url(base_url)
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    probe_urls = [urljoin(origin + "/", p.lstrip("/")) for p in COMMON_SPEC_PATHS]
    for u in (candidate_urls or []):
        low = u.lower()
        if any(tok in low for tok in ("openapi", "swagger", "api-docs")):
            if u not in probe_urls:
                probe_urls.append(u)

    specs_found = []
    all_endpoints = []
    all_vectors = []
    findings = []

    with managed_session(session, timeout=timeout, proxy_url=proxy, follow_redirects=True,
                         cancel_event=cancel_event) as sess:
        for spec_url in probe_urls:
            if cancel_event is not None and cancel_event.is_set():
                break
            try:
                resp = sess.request("GET", spec_url, headers={"Accept": "application/json"}, follow_redirects=True)
                if resp["status"] != 200 or not resp["body"].strip().startswith("{"):
                    continue
                doc = json.loads(resp["body"])
                if not (doc.get("openapi") or doc.get("swagger")) or not isinstance(doc.get("paths"), dict):
                    continue
                parsed_spec = parse_openapi_spec(doc, origin)
                specs_found.append({
                    "url": spec_url,
                    "title": parsed_spec["title"],
                    "version": parsed_spec["version"],
                    "endpoints_count": len(parsed_spec["endpoints"]),
                    "vectors_count": len(parsed_spec["vectors"]),
                })
                all_endpoints.extend(parsed_spec["endpoints"])
                all_vectors.extend(parsed_spec["vectors"])
                findings.append({
                    "name": f"Exposed OpenAPI/Swagger Schema ({parsed_spec['title']})",
                    "severity": "MEDIUM",
                    "url": spec_url,
                    "evidence": (
                        f"Spec {parsed_spec['version']} exposes {len(parsed_spec['endpoints'])} operations "
                        f"and {len(parsed_spec['vectors'])} input fields."
                    ),
                })
                print_warning(
                    f"Discovered OpenAPI/Swagger spec @ {spec_url} "
                    f"({len(parsed_spec['endpoints'])} endpoints, {len(parsed_spec['vectors'])} DAST vectors)"
                )
            except ScanCancelled:
                break
            except Exception:
                continue

    if specs_found:
        print_success(f"API discovery extracted {len(all_vectors)} structured API vectors from {len(specs_found)} spec(s).")
    else:
        print_info("No public OpenAPI/Swagger specification discovered.")

    return {
        "specs_found": specs_found,
        "endpoints": all_endpoints[:100],
        "api_vectors": all_vectors[:60],
        "findings": findings,
    }
