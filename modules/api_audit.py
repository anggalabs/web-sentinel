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

import base64
import json
import os
import re
import socket
import ssl
from urllib.parse import urljoin, urlparse

from core.config import DEFAULT_TIMEOUT
from core.discovery import (
    DiscoveryCollector,
    discovery_from_graphql,
    discovery_from_openapi,
)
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
    "/api-docs/swagger-ui-init.js",
    "/swagger/swagger-ui-init.js",
    "/docs/swagger-ui-init.js",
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
_SAMPLE_BY_FORMAT = {
    "email": "audit@example.com",
    "uuid": "00000000-0000-0000-0000-000000000001",
    "uri": "https://example.com",
    "url": "https://example.com",
    "date": "2026-01-01",
    "date-time": "2026-01-01T00:00:00Z",
}


def _resolve_ref(doc: dict, schema: dict, depth: int = 0, seen: set = None) -> dict:
    """Resolve chained OpenAPI 3.0/3.1 JSON Pointer $ref safely with cycle & depth guards."""
    if not isinstance(schema, dict) or depth > 8:
        return schema if isinstance(schema, dict) else {}
    ref = schema.get("$ref")
    if not ref or not isinstance(ref, str) or not ref.startswith("#/"):
        return schema
    visited = set(seen or ())
    if ref in visited:
        return {}
    visited.add(ref)

    node = doc
    for raw_part in ref[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return schema
    if not isinstance(node, dict):
        return schema
    resolved = _resolve_ref(doc, node, depth=depth + 1, seen=visited)
    # OpenAPI 3.1 permits sibling keywords alongside $ref
    if len(schema) > 1:
        merged = dict(resolved)
        for k, v in schema.items():
            if k != "$ref":
                merged[k] = v
        return merged
    return resolved


def _primary_schema_type(schema: dict) -> str:
    raw = schema.get("type")
    if isinstance(raw, list):
        for item in raw:
            if item and str(item).lower() != "null":
                return str(item).lower()
        return "string"
    if isinstance(raw, str) and raw:
        return raw.lower()
    if schema.get("properties") or schema.get("allOf"):
        return "object"
    if schema.get("items"):
        return "array"
    return "string"


def _sample_value_for_schema(doc: dict, schema: dict, depth: int = 0, seen: set = None):
    if not isinstance(schema, dict) or depth > 4:
        return "test"
    s = _resolve_ref(doc, schema, depth=depth, seen=seen)
    if "example" in s and s["example"] is not None:
        return s["example"]
    if isinstance(s.get("examples"), list) and s["examples"]:
        return s["examples"][0]
    if "default" in s and s["default"] is not None:
        return s["default"]
    if isinstance(s.get("enum"), list) and s["enum"]:
        return s["enum"][0]

    for comp_key in ("oneOf", "anyOf"):
        branches = s.get(comp_key)
        if isinstance(branches, list) and branches:
            for br in branches:
                rb = _resolve_ref(doc, br, depth=depth + 1, seen=seen)
                if rb and _primary_schema_type(rb) != "null":
                    return _sample_value_for_schema(doc, rb, depth=depth + 1, seen=seen)

    stype = _primary_schema_type(s)
    if stype == "object" or s.get("allOf"):
        _, sample_obj = _extract_schema_properties(doc, s, depth=depth + 1, seen=seen)
        return sample_obj
    if stype == "array":
        item_s = s.get("items")
        if isinstance(item_s, dict):
            return [_sample_value_for_schema(doc, item_s, depth=depth + 1, seen=seen)]
        return ["test"]
    fmt = str(s.get("format") or "").lower()
    if stype == "string" and fmt in _SAMPLE_BY_FORMAT:
        return _SAMPLE_BY_FORMAT[fmt]
    return SAMPLE_BY_TYPE.get(stype, "test")


def _extract_schema_properties(doc: dict, schema: dict, depth: int = 0, seen: set = None) -> tuple:
    """Resolve OpenAPI 3.0/3.1 schema ($ref, allOf, oneOf, anyOf) -> (props_dict, sample_body_dict)."""
    if not isinstance(schema, dict) or depth > 6:
        return {}, {}
    s = _resolve_ref(doc, schema, depth=depth, seen=seen)
    merged_props = {}

    if isinstance(s.get("allOf"), list):
        for sub in s["allOf"]:
            sub_props, _ = _extract_schema_properties(doc, sub, depth=depth + 1, seen=seen)
            merged_props.update(sub_props)

    for comp_key in ("oneOf", "anyOf"):
        branches = s.get(comp_key)
        if isinstance(branches, list) and not merged_props and not s.get("properties"):
            best_props = {}
            for br in branches:
                br_props, _ = _extract_schema_properties(doc, br, depth=depth + 1, seen=seen)
                if len(br_props) > len(best_props):
                    best_props = br_props
            merged_props.update(best_props)

    if isinstance(s.get("properties"), dict):
        for pname, pschema in s["properties"].items():
            if isinstance(pschema, dict):
                merged_props[pname] = _resolve_ref(doc, pschema, depth=depth + 1, seen=seen)

    sample_body = {
        pname: _sample_value_for_schema(doc, pschema, depth=depth + 1, seen=seen)
        for pname, pschema in merged_props.items()
    }
    return merged_props, sample_body


def _parse_spec_document(body: str):
    """Parse an OpenAPI/Swagger spec from JSON, YAML, or swagger-ui-init.js safely."""
    text = (body or "").strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            doc = json.loads(text)
            return doc if isinstance(doc, dict) else None
        except Exception:
            return None
    # swagger-ui-express embeds the OpenAPI spec as `"swaggerDoc": { ... }` inside swagger-ui-init.js
    m_sw = re.search(r'"swaggerDoc"\s*:\s*\{', text)
    if m_sw:
        try:
            decoder = json.JSONDecoder()
            doc, _ = decoder.raw_decode(text, m_sw.end() - 1)
            if isinstance(doc, dict) and (doc.get("openapi") or doc.get("swagger")):
                return doc
        except Exception:
            pass
    low = text[:1024].lower()
    if ("openapi:" in low or "swagger:" in low) and ("paths:" in text.lower() or "webhooks:" in text.lower()):
        try:
            doc = load_yaml_text(text)
            return doc if isinstance(doc, dict) else None
        except Exception:
            return None
    return None


def parse_openapi_spec(spec: dict, base_url: str) -> dict:
    """Parse an OpenAPI 3.0/3.1 or Swagger 2.0 dict into endpoints, DAST vectors, templates, webhooks & write ops."""
    has_paths = isinstance(spec, dict) and isinstance(spec.get("paths"), dict)
    has_webhooks = isinstance(spec, dict) and isinstance(spec.get("webhooks"), dict)
    if not has_paths and not has_webhooks:
        return {
            "endpoints": [], "vectors": [], "unauthenticated_ops": [],
            "resource_templates": [], "write_operations": [], "webhooks": [],
            "version": "", "title": "",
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
    webhooks_out = []
    seen_templates = set()

    for raw_path, methods_obj in list((spec.get("paths") or {}).items())[:120]:
        if not isinstance(methods_obj, dict):
            continue
        path_item = _resolve_ref(spec, methods_obj)
        inherited_params = list(path_item.get("parameters") or [])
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

        for method, op in path_item.items():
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
            combined_params = inherited_params + list(op.get("parameters") or [])
            for p in combined_params:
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
                    props, siblings = _extract_schema_properties(spec, p["schema"])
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
            json_media = (
                content.get("application/json")
                or content.get("application/problem+json")
                or content.get("application/merge-patch+json")
                or content.get("*/*")
            )
            if isinstance(json_media, dict) and isinstance(json_media.get("schema"), dict):
                props, siblings = _extract_schema_properties(spec, json_media["schema"])
                op_siblings.update(siblings)
                for prop_name in props:
                    vectors.append({
                        "method": m_upper,
                        "url": full_url,
                        "param": prop_name,
                        "sibling_fields": siblings,
                        "content_type": "json",
                    })

            # OpenAPI multipart/form-data: emit upload vectors for binary/file
            # properties so the DAST file-upload checker can probe them with
            # an inert text marker (field name comes from the schema, never guessed).
            mp_media = content.get("multipart/form-data")
            if isinstance(mp_media, dict) and isinstance(mp_media.get("schema"), dict):
                mp_props, mp_siblings = _extract_schema_properties(spec, mp_media["schema"])
                for prop_name, prop_schema in mp_props.items():
                    fmt = str((prop_schema or {}).get("format") or "").lower()
                    if fmt in ("binary", "byte") or any(
                        hint in prop_name.lower() for hint in ("file", "upload", "avatar", "image", "picture", "attachment")
                    ):
                        vectors.append({
                            "method": m_upper,
                            "url": full_url,
                            "param": prop_name,
                            "sibling_fields": {
                                k: v for k, v in mp_siblings.items() if k != prop_name
                            },
                            "content_type": "multipart",
                        })

            if m_upper in ("POST", "PUT", "PATCH", "DELETE"):
                write_operations.append({
                    "method": m_upper,
                    "url": full_url,
                    "raw_path": raw_path,
                    "sample_body": op_siblings,
                })

    # OpenAPI 3.1 webhooks support
    for wh_name, wh_obj in list((spec.get("webhooks") or {}).items())[:40]:
        if not isinstance(wh_obj, dict):
            continue
        wh_item = _resolve_ref(spec, wh_obj)
        for method, op in wh_item.items():
            m_upper = method.upper()
            if m_upper not in ("POST", "PUT", "PATCH", "DELETE", "GET") or not isinstance(op, dict):
                continue
            op_sec = op.get("security")
            has_sec = bool(op_sec) or (op_sec is None and bool(global_security))
            webhooks_out.append({"name": wh_name, "method": m_upper, "has_security": has_sec})
            if not has_sec:
                unauth_ops.append(f"WEBHOOK {m_upper} {wh_name}")

    return {
        "version": version,
        "title": title,
        "has_security_schemes": has_security_schemes,
        "endpoints": endpoints,
        "vectors": vectors[:100],
        "unauthenticated_ops": unauth_ops[:25],
        "resource_templates": resource_templates[:40],
        "write_operations": write_operations[:30],
        "webhooks": webhooks_out[:40],
    }


def discovery_from_openapi_spec(spec: dict, base_url: str) -> dict:
    """Scored/deduped discovery vectors from a raw OpenAPI/Swagger document.

    Thin wrapper over ``core.discovery.discovery_from_openapi`` so the
    coordinator can merge OpenAPI vectors with crawl/js/har/auth-crawl
    vectors via ``core.discovery.merge_discovery_results``.
    """
    return discovery_from_openapi(spec, base_url)


def discovery_from_graphql_info(info_or_schema: dict, gql_url: str) -> dict:
    """Scored/deduped discovery vectors from a GraphQL schema or audit info."""
    return discovery_from_graphql(info_or_schema, gql_url)


_GQL_PREFERRED_SCALARS = (
    "id", "uuid", "email", "username", "login", "name", "role", "status",
    "title", "owner", "userid", "accountid", "orderid", "total", "amount",
)

_GQL_INTROSPECTION_RICH = (
    "{__schema{"
    "queryType{name fields{name "
    "args{name defaultValue type{kind name ofType{kind name ofType{kind name ofType{kind name}}}}} "
    "type{kind name ofType{kind name ofType{kind name ofType{kind name}}}}}} "
    "mutationType{name fields{name}} "
    "types{name kind enumValues{name} "
    "inputFields{name defaultValue type{kind name ofType{kind name ofType{kind name}}}} "
    "fields{name args{name type{kind}} type{kind name ofType{kind name ofType{kind name}}}}}}}"
)

_GQL_INTROSPECTION_COMPACT = (
    "{__schema{queryType{name fields{name}} mutationType{name fields{name}} types{name fields{name}}}}"
)


def _unwrap_gql_type(type_obj) -> dict:
    """Unwrap GraphQL NON_NULL / LIST type wrappers into {name, kind, required, is_list}."""
    cur = type_obj if isinstance(type_obj, dict) else {}
    required = str(cur.get("kind") or "").upper() == "NON_NULL"
    is_list = False
    depth = 0
    while isinstance(cur, dict) and depth < 8:
        kind = str(cur.get("kind") or "").upper()
        if kind == "LIST":
            is_list = True
        if kind in ("NON_NULL", "LIST") and isinstance(cur.get("ofType"), dict):
            cur = cur["ofType"]
            depth += 1
            continue
        return {
            "name": str(cur.get("name") or ""),
            "kind": kind or "SCALAR",
            "required": required,
            "is_list": is_list,
        }
    return {"name": "", "kind": "SCALAR", "required": required, "is_list": is_list}


def _extract_gql_query_details(schema: dict) -> list:
    """Build structured root-query field metadata (arguments + safe scalar subfields) from __schema."""
    types = [t for t in (schema.get("types") or []) if isinstance(t, dict) and t.get("name")]
    types_by_name = {t["name"]: t for t in types}
    q_type = schema.get("queryType") or {}
    raw_fields = q_type.get("fields") or []
    if not raw_fields and q_type.get("name") in types_by_name:
        raw_fields = types_by_name[q_type["name"]].get("fields") or []

    details = []
    for fld in raw_fields:
        if not isinstance(fld, dict):
            continue
        fname = str(fld.get("name") or "").strip()
        if not fname or fname.startswith("__"):
            continue
        parsed_args = []
        for arg in (fld.get("args") or [])[:12]:
            if not isinstance(arg, dict) or not arg.get("name"):
                continue
            tinfo = _unwrap_gql_type(arg.get("type"))
            tdef = types_by_name.get(tinfo["name"]) or {}
            enum_vals = [
                str(ev.get("name"))
                for ev in (tdef.get("enumValues") or [])[:6]
                if isinstance(ev, dict) and ev.get("name")
            ]
            input_fields = []
            if tinfo["kind"] == "INPUT_OBJECT":
                for inf in (tdef.get("inputFields") or [])[:8]:
                    if not isinstance(inf, dict) or not inf.get("name"):
                        continue
                    itinfo = _unwrap_gql_type(inf.get("type"))
                    itdef = types_by_name.get(itinfo["name"]) or {}
                    ienums = [
                        str(ev.get("name"))
                        for ev in (itdef.get("enumValues") or [])[:4]
                        if isinstance(ev, dict) and ev.get("name")
                    ]
                    input_fields.append({
                        "name": str(inf["name"]),
                        "type": itinfo["name"],
                        "kind": itinfo["kind"],
                        "required": itinfo["required"],
                        "is_list": itinfo["is_list"],
                        "default": inf.get("defaultValue"),
                        "enum_values": ienums,
                    })
            parsed_args.append({
                "name": str(arg["name"]),
                "type": tinfo["name"],
                "kind": tinfo["kind"],
                "required": tinfo["required"],
                "is_list": tinfo["is_list"],
                "default": arg.get("defaultValue"),
                "enum_values": enum_vals,
                "input_fields": input_fields,
            })

        def _collect_scalars(type_def: dict) -> list:
            preferred = []
            other = []
            for sf in (type_def.get("fields") or []):
                if not isinstance(sf, dict) or not sf.get("name"):
                    continue
                sf_name = str(sf["name"])
                if sf_name.startswith("__"):
                    continue
                sf_args = sf.get("args") or []
                if any(
                    isinstance(a, dict) and str((a.get("type") or {}).get("kind") or "").upper() == "NON_NULL"
                    for a in sf_args
                ):
                    continue
                sf_type = _unwrap_gql_type(sf.get("type")) if sf.get("type") else {"kind": "SCALAR"}
                if sf_type["kind"] in ("SCALAR", "ENUM"):
                    if sf_name.lower() in _GQL_PREFERRED_SCALARS:
                        preferred.append(sf_name)
                    else:
                        other.append(sf_name)
            return (preferred + other)[:6]

        rtinfo = _unwrap_gql_type(fld.get("type")) if fld.get("type") else {"name": "", "kind": "", "required": False, "is_list": False}
        scalar_fields = []
        nested_fields = []
        if rtinfo["kind"] in ("OBJECT", "INTERFACE") and rtinfo["name"] in types_by_name:
            tdef = types_by_name[rtinfo["name"]]
            scalar_fields = _collect_scalars(tdef)
            for sf in (tdef.get("fields") or []):
                if len(nested_fields) >= 2:
                    break
                if not isinstance(sf, dict) or not sf.get("name"):
                    continue
                sf_name = str(sf["name"])
                if sf_name.startswith("__"):
                    continue
                sf_args = sf.get("args") or []
                if any(
                    isinstance(a, dict) and str((a.get("type") or {}).get("kind") or "").upper() == "NON_NULL"
                    for a in sf_args
                ):
                    continue
                sf_type = _unwrap_gql_type(sf.get("type")) if sf.get("type") else {"kind": "", "name": ""}
                if sf_type["kind"] in ("OBJECT", "INTERFACE") and sf_type["name"] in types_by_name:
                    sub_scalars = _collect_scalars(types_by_name[sf_type["name"]])
                    if sub_scalars:
                        nested_fields.append({"name": sf_name, "scalars": sub_scalars[:4]})

        details.append({
            "name": fname,
            "args": parsed_args,
            "return_type": rtinfo["name"],
            "return_kind": rtinfo["kind"],
            "scalar_fields": scalar_fields,
            "nested_fields": nested_fields,
        })
        if len(details) >= 40:
            break
    return details


def _build_gql_depth_probe(schema: dict, target_depth: int = 8) -> str:
    """Build a bounded read-only GraphQL query of depth `target_depth` on a cyclic schema reference."""
    types = [t for t in (schema.get("types") or []) if isinstance(t, dict) and t.get("name")]
    types_by_name = {t["name"]: t for t in types}
    q_type = schema.get("queryType") or {}
    root_fields = q_type.get("fields") or []
    if not root_fields and q_type.get("name") in types_by_name:
        root_fields = types_by_name[q_type["name"]].get("fields") or []

    def _has_required_arg(fld: dict) -> bool:
        return any(
            isinstance(a, dict) and str((a.get("type") or {}).get("kind") or "").upper() == "NON_NULL"
            for a in (fld.get("args") or [])
        )

    def _object_edges(type_name: str) -> list:
        tdef = types_by_name.get(type_name) or {}
        edges = []
        for sf in (tdef.get("fields") or []):
            if not isinstance(sf, dict) or not sf.get("name"):
                continue
            sf_name = str(sf["name"])
            if sf_name.startswith("__") or _has_required_arg(sf):
                continue
            sft = _unwrap_gql_type(sf.get("type")) if sf.get("type") else {"kind": "", "name": ""}
            if sft["kind"] in ("OBJECT", "INTERFACE") and sft["name"] in types_by_name:
                edges.append((sf_name, sft["name"]))
        return edges

    for rf in root_fields:
        if not isinstance(rf, dict) or not rf.get("name") or str(rf["name"]).startswith("__"):
            continue
        if _has_required_arg(rf):
            continue
        rt = _unwrap_gql_type(rf.get("type")) if rf.get("type") else {"kind": "", "name": ""}
        if rt["kind"] not in ("OBJECT", "INTERFACE") or rt["name"] not in types_by_name:
            continue
        start_type = rt["name"]
        cycle_fields = []
        # Check self-cycle (A -> A) or 2-step cycle (A -> B -> A)
        edges_a = _object_edges(start_type)
        for fname_a, next_type in edges_a:
            if next_type == start_type:
                cycle_fields = [fname_a]
                break
        if not cycle_fields:
            for fname_a, type_b in edges_a:
                for fname_b, back_type in _object_edges(type_b):
                    if back_type == start_type:
                        cycle_fields = [fname_a, fname_b]
                        break
                if cycle_fields:
                    break
        if cycle_fields:
            chain = [str(rf["name"])]
            idx = 0
            while len(chain) < max(4, int(target_depth)):
                chain.append(cycle_fields[idx % len(cycle_fields)])
                idx += 1
            inner = "{ __typename }"
            for seg in reversed(chain):
                inner = f"{{ {seg} {inner} }}"
            return inner
    return ""


def audit_graphql_endpoint(session: PersistentSession, gql_url: str) -> dict:
    """Deep-audit a GraphQL endpoint for introspection, field suggestions, batching, alias limits, and depth limits."""
    findings = []
    info = {
        "url": gql_url,
        "introspection": False,
        "field_suggestions": False,
        "batching": False,
        "alias_overloading": False,
        "no_depth_limit": False,
        "types_count": 0,
        "queries": [],
        "query_details": [],
        "mutations": [],
    }
    schema_doc = {}
    hdrs = {"Content-Type": "application/json", "Accept": "application/json"}

    # 1. Introspection check (rich argument/subfield query with compact fallback)
    intro_body = json.dumps({"query": _GQL_INTROSPECTION_RICH})
    try:
        resp = session.request("POST", gql_url, headers=hdrs, body=intro_body, follow_redirects=False)
        if not (resp["status"] == 200 and '"__schema"' in resp.get("body", "")):
            compact_body = json.dumps({"query": _GQL_INTROSPECTION_COMPACT})
            fallback_resp = session.request("POST", gql_url, headers=hdrs, body=compact_body, follow_redirects=False)
            if fallback_resp["status"] == 200 and '"__schema"' in fallback_resp.get("body", ""):
                resp = fallback_resp
                intro_body = compact_body
        if resp["status"] == 200 and '"__schema"' in resp.get("body", ""):
            data = json.loads(resp["body"])
            schema = ((data.get("data") or {}).get("__schema")) or {}
            if schema:
                schema_doc = schema
                types = schema.get("types") or []
                q_type = schema.get("queryType") or {}
                m_type = schema.get("mutationType") or {}
                q_fields = [f.get("name") for f in (q_type.get("fields") or []) if isinstance(f, dict) and f.get("name")]
                m_fields = [f.get("name") for f in (m_type.get("fields") or []) if isinstance(f, dict) and f.get("name")]
                if not q_fields and q_type.get("name"):
                    for t in types:
                        if isinstance(t, dict) and t.get("name") == q_type["name"]:
                            q_fields = [f.get("name") for f in (t.get("fields") or []) if isinstance(f, dict) and f.get("name")]
                if not m_fields and m_type.get("name"):
                    for t in types:
                        if isinstance(t, dict) and t.get("name") == m_type["name"]:
                            m_fields = [f.get("name") for f in (t.get("fields") or []) if isinstance(f, dict) and f.get("name")]
                info["introspection"] = True
                info["types_count"] = len(types)
                info["queries"] = q_fields[:40]
                info["query_details"] = _extract_gql_query_details(schema)
                info["mutations"] = m_fields[:40]
                mut_note = f", {len(m_fields)} mutation(s)" if m_fields else ""
                findings.append({
                    "name": "GraphQL Introspection Enabled (POST)",
                    "severity": "MEDIUM",
                    "url": gql_url,
                    "confidence": "confirmed",
                    "evidence": f"GraphQL introspection exposed {len(types)} schema types{mut_note}.",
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

    # 4. GraphQL Alias Limit check (10 harmless __typename aliases)
    alias_expr = " ".join(f"a{i}:__typename" for i in range(10))
    alias_body = json.dumps({"query": f"{{ {alias_expr} }}"})
    try:
        a_resp = session.request("POST", gql_url, headers=hdrs, body=alias_body, follow_redirects=False)
        if a_resp["status"] == 200 and a_resp.get("body"):
            a_data = json.loads(a_resp["body"])
            if (
                isinstance(a_data, dict)
                and not a_data.get("errors")
                and isinstance(a_data.get("data"), dict)
                and all(f"a{i}" in a_data["data"] for i in range(10))
            ):
                info["alias_overloading"] = True
                findings.append({
                    "name": "GraphQL Alias Limit Not Enforced",
                    "severity": "LOW",
                    "url": gql_url,
                    "confidence": "confirmed",
                    "evidence": "GraphQL endpoint resolved 10 aliased selections in one operation without an alias-count policy.",
                    "poc_curl": build_curl_reproducer("POST", gql_url, headers=hdrs, body=alias_body),
                })
    except ScanCancelled:
        raise
    except Exception:
        pass

    # 5. GraphQL Query Depth Limit check (bounded depth=8 on cyclic schema object)
    if schema_doc:
        depth_q = _build_gql_depth_probe(schema_doc, target_depth=8)
        if depth_q:
            depth_body = json.dumps({"query": depth_q})
            try:
                d_resp = session.request("POST", gql_url, headers=hdrs, body=depth_body, follow_redirects=False)
                if d_resp["status"] == 200 and d_resp.get("body"):
                    d_data = json.loads(d_resp["body"])
                    if (
                        isinstance(d_data, dict)
                        and not d_data.get("errors")
                        and isinstance(d_data.get("data"), dict)
                    ):
                        info["no_depth_limit"] = True
                        findings.append({
                            "name": "GraphQL Query Depth Limit Not Enforced",
                            "severity": "MEDIUM",
                            "url": gql_url,
                            "confidence": "confirmed",
                            "evidence": "GraphQL endpoint accepted a cyclic nested query at depth 8 without a max-depth guard.",
                            "poc_curl": build_curl_reproducer("POST", gql_url, headers=hdrs, body=depth_body),
                        })
            except ScanCancelled:
                raise
            except Exception:
                pass

    return {"detected": True, "info": info, "findings": findings}


_WS_SENSITIVE_HINTS = (
    "/admin", "/internal", "/private", "/user", "/account", "/profile",
    "/chat", "/message", "/notify", "/notification", "/order", "/stream",
    "/events", "/socket.io", "/cable", "/graphql", "/ws/auth", "/ws/me",
)


def _ws_handshake_check(
    ws_url: str,
    headers: dict = None,
    origin: str = "",
    timeout: float = DEFAULT_TIMEOUT,
) -> dict:
    """Perform a non-destructive RFC 6455 HTTP/1.1 WebSocket Upgrade handshake check (closes immediately)."""
    parsed = urlparse(ws_url)
    scheme = (parsed.scheme or "ws").lower()
    if scheme == "http":
        scheme = "ws"
    elif scheme == "https":
        scheme = "wss"
    if scheme not in ("ws", "wss") or not parsed.hostname:
        return {"status": 0, "headers": {}, "upgraded": False}

    host = parsed.hostname
    port = parsed.port or (443 if scheme == "wss" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    host_hdr = host if (port == 80 and scheme == "ws") or (port == 443 and scheme == "wss") else f"{host}:{port}"
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")

    req_lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host_hdr}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {ws_key}",
        "Sec-WebSocket-Version: 13",
    ]
    if origin:
        req_lines.append(f"Origin: {origin}")
    for hk, hv in (headers or {}).items():
        lk = str(hk).lower()
        if lk in ("host", "upgrade", "connection", "sec-websocket-key", "sec-websocket-version", "origin"):
            continue
        safe_v = str(hv).replace("\r", "").replace("\n", "")
        req_lines.append(f"{hk}: {safe_v}")
    raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8", errors="replace")

    sock = None
    try:
        raw_sock = socket.create_connection((host, port), timeout=timeout)
        if scheme == "wss":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = raw_sock
        sock.settimeout(timeout)
        sock.sendall(raw_req)
        chunks = []
        total = 0
        while total < 4096:
            data = sock.recv(1024)
            if not data:
                break
            chunks.append(data)
            total += len(data)
            if b"\r\n\r\n" in b"".join(chunks):
                break
        head_raw = b"".join(chunks).split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", errors="replace")
        lines = head_raw.split("\r\n")
        if not lines or not lines[0].upper().startswith("HTTP/"):
            return {"status": 0, "headers": {}, "upgraded": False}
        parts = lines[0].split(" ", 2)
        status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        resp_hdrs = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                resp_hdrs[k.strip().lower()] = v.strip()
        upgraded = (
            status == 101
            and "websocket" in resp_hdrs.get("upgrade", "").lower()
            and bool(resp_hdrs.get("sec-websocket-accept"))
        )
        return {"status": status, "headers": resp_hdrs, "upgraded": upgraded}
    except Exception:
        return {"status": 0, "headers": {}, "upgraded": False}
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def audit_websocket_endpoints(
    session: PersistentSession,
    ws_urls: list,
    base_url: str,
    timeout: float = DEFAULT_TIMEOUT,
    cancel_event=None,
) -> dict:
    """Audit discovered WebSocket endpoints for Origin validation (CSWSH) and unauthenticated handshake acceptance."""
    audited = []
    findings = []
    if not ws_urls:
        return {"audited": audited, "findings": findings}

    parsed_base = urlparse(base_url)
    target_host = (parsed_base.hostname or "").lower()
    trusted_origin = f"{parsed_base.scheme or 'https'}://{parsed_base.netloc}" if parsed_base.netloc else ""
    untrusted_origin = "https://ws-origin-check.example"

    auth_headers = dict(session.default_headers or {}) if session else {}
    cookie_jar = session.get_cookies(target_host) if (session and target_host) else {}
    cookie_header = auth_headers.get("Cookie", "")
    if cookie_jar:
        jar_str = "; ".join(f"{k}={v}" for k, v in cookie_jar.items())
        cookie_header = f"{cookie_header}; {jar_str}".strip("; ") if cookie_header else jar_str
        auth_headers["Cookie"] = cookie_header

    has_cookies = bool(cookie_header)
    has_auth = has_cookies or any(k.lower() in ("authorization", "x-api-key") for k in auth_headers)

    seen = set()
    for raw_ws in list(ws_urls):
        if len(audited) >= 10 or (cancel_event is not None and cancel_event.is_set()):
            break
        ws_u = str(raw_ws or "").strip()
        if not ws_u or ws_u in seen:
            continue
        wp = urlparse(ws_u)
        ws_host = (wp.hostname or "").lower()
        if target_host and ws_host and ws_host != target_host and not ws_host.endswith("." + target_host):
            continue
        seen.add(ws_u)

        # 1. Baseline trusted-origin handshake check
        base_hs = _ws_handshake_check(ws_u, headers=auth_headers, origin=trusted_origin, timeout=timeout)
        if not base_hs["upgraded"]:
            continue
        audited.append(ws_u)

        # 2. Cross-origin handshake check (CSWSH / Origin header policy)
        cross_hdrs = {"Cookie": cookie_header} if has_cookies else {}
        cross_hs = _ws_handshake_check(ws_u, headers=cross_hdrs, origin=untrusted_origin, timeout=timeout)
        if cross_hs["upgraded"]:
            http_equiv = ws_u.replace("wss://", "https://", 1).replace("ws://", "http://", 1)
            poc_hdrs = {
                "Upgrade": "websocket",
                "Connection": "Upgrade",
                "Sec-WebSocket-Version": "13",
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                "Origin": untrusted_origin,
            }
            if has_cookies:
                poc_hdrs["Cookie"] = cookie_header
                findings.append({
                    "name": "WebSocket Missing Origin Validation (CSWSH)",
                    "severity": "HIGH",
                    "url": ws_u,
                    "confidence": "confirmed",
                    "cwe": "CWE-1385",
                    "evidence": (
                        f"Cookie-authenticated WebSocket handshake accepted untrusted Origin '{untrusted_origin}' "
                        "with HTTP 101 Switching Protocols."
                    ),
                    "poc_curl": build_curl_reproducer("GET", http_equiv, headers=poc_hdrs),
                })
            else:
                findings.append({
                    "name": "WebSocket Permissive Cross-Origin Handshake",
                    "severity": "MEDIUM",
                    "url": ws_u,
                    "confidence": "firm",
                    "cwe": "CWE-1385",
                    "evidence": (
                        f"WebSocket handshake accepted untrusted Origin '{untrusted_origin}' "
                        "with HTTP 101 Switching Protocols; enforce an explicit Origin allowlist."
                    ),
                    "poc_curl": build_curl_reproducer("GET", http_equiv, headers=poc_hdrs),
                })

        # 3. Unauthenticated handshake check on sensitive paths when session is authenticated
        path_low = (wp.path or "/").lower()
        if has_auth and any(h in path_low for h in _WS_SENSITIVE_HINTS):
            unauth_hs = _ws_handshake_check(ws_u, headers={}, origin=trusted_origin, timeout=timeout)
            if unauth_hs["upgraded"]:
                http_equiv = ws_u.replace("wss://", "https://", 1).replace("ws://", "http://", 1)
                findings.append({
                    "name": "Unauthenticated WebSocket Handshake Accepted",
                    "severity": "MEDIUM",
                    "url": ws_u,
                    "confidence": "firm",
                    "cwe": "CWE-1385",
                    "evidence": (
                        f"Sensitive WebSocket path '{wp.path}' accepted HTTP 101 Upgrade without session cookies "
                        "or Authorization headers."
                    ),
                    "poc_curl": build_curl_reproducer(
                        "GET",
                        http_equiv,
                        headers={
                            "Upgrade": "websocket",
                            "Connection": "Upgrade",
                            "Sec-WebSocket-Version": "13",
                            "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                        },
                    ),
                })

    return {"audited": audited, "findings": findings}


def run_api_discovery(
    base_url: str,
    candidate_urls: list = None,
    websocket_urls: list = None,
    proxy: str = None,
    session: PersistentSession = None,
    timeout: float = DEFAULT_TIMEOUT,
    cancel_event=None,
    use_async: bool = False,
) -> dict:
    """Discover OpenAPI/Swagger specs & GraphQL endpoints, audit security coverage & extract DAST vectors."""
    base_url = normalize_url(base_url)
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    probe_urls = [urljoin(origin + "/", p.lstrip("/")) for p in COMMON_SPEC_PATHS]
    gql_urls = [urljoin(origin + "/", p.lstrip("/")) for p in COMMON_GRAPHQL_PATHS]

    base_host = (parsed.hostname or "").lower()
    for u in (candidate_urls or []):
        cand_host = (urlparse(str(u)).hostname or "").lower()
        if cand_host and base_host and cand_host != base_host \
                and not cand_host.endswith("." + base_host):
            continue  # same-scope: never probe foreign spec/GraphQL URLs
        low = u.lower()
        if any(tok in low for tok in ("openapi", "swagger", "api-docs")) and u not in probe_urls:
            probe_urls.append(u)
        if "graphql" in low and u.split("?")[0] not in gql_urls:
            gql_urls.append(u.split("?")[0])

    specs_found = []
    graphql_found = []
    discovery = DiscoveryCollector(origin, target_domain=base_host)
    all_endpoints = []
    all_vectors = []
    all_templates = []
    all_write_ops = []
    all_webhooks = []
    findings = []

    def _consume_spec_response(spec_url: str, resp: dict):
        if not resp or resp.get("status") != 200:
            return
        doc = _parse_spec_document(resp.get("body", ""))
        if not doc or not (doc.get("openapi") or doc.get("swagger")) or not (
            isinstance(doc.get("paths"), dict) or isinstance(doc.get("webhooks"), dict)
        ):
            return
        parsed_spec = parse_openapi_spec(doc, origin)
        for vec in discovery_from_openapi(doc, origin)["vectors"]:
            discovery.add_vector(vec, source="openapi",
                                 auth_only=bool(vec.get("auth_only")))
        specs_found.append({
            "url": spec_url,
            "title": parsed_spec["title"],
            "version": parsed_spec["version"],
            "endpoints_count": len(parsed_spec["endpoints"]),
            "vectors_count": len(parsed_spec["vectors"]),
            "webhooks_count": len(parsed_spec.get("webhooks") or []),
            "unauthenticated_ops_count": len(parsed_spec["unauthenticated_ops"]),
        })
        all_endpoints.extend(parsed_spec["endpoints"])
        all_vectors.extend(parsed_spec["vectors"])
        all_templates.extend(parsed_spec["resource_templates"])
        all_write_ops.extend(parsed_spec["write_operations"])
        all_webhooks.extend(parsed_spec.get("webhooks") or [])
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
                "evidence": f"{len(parsed_spec['unauthenticated_ops'])} write/webhook operation(s) omit security requirements: {sample_ops}",
            })
        print_warning(
            f"Discovered OpenAPI/Swagger spec @ {spec_url} "
            f"({len(parsed_spec['endpoints'])} endpoints, {len(parsed_spec['vectors'])} DAST vectors)"
        )

    spec_mode = "threaded-h1"
    with managed_session(session, timeout=timeout, proxy_url=proxy, follow_redirects=True,
                         cancel_event=cancel_event) as sess:
        can_async = (
            bool(use_async)
            and not sess.proxy_url
            and not sess.http2_requested
            and sess.reauth_callback is None
        )
        accept_hdr = {"Accept": "application/json, application/yaml, text/yaml, */*"}
        if can_async and probe_urls and not (cancel_event is not None and cancel_event.is_set()):
            from core.async_http import run_async_batch

            spec_mode = "async-h1"
            specs = [
                {"method": "GET", "url": u, "headers": accept_hdr, "follow_redirects": True}
                for u in probe_urls
            ]
            resps = run_async_batch(
                specs,
                concurrency=min(16, len(specs)),
                timeout=sess.timeout,
                delay=sess.delay,
                default_headers=sess.default_headers,
                user_agent=sess.user_agent,
                telemetry=sess.telemetry,
                cancel_event=cancel_event,
            )
            for spec_url, resp in zip(probe_urls, resps):
                if cancel_event is not None and cancel_event.is_set():
                    break
                _consume_spec_response(spec_url, resp)
        else:
            for spec_url in probe_urls:
                if cancel_event is not None and cancel_event.is_set():
                    break
                try:
                    resp = sess.request("GET", spec_url, headers=accept_hdr, follow_redirects=True)
                    _consume_spec_response(spec_url, resp)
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
                for vec in discovery_from_graphql(res["info"], gql_url)["vectors"]:
                    discovery.add_vector(vec, source="graphql")
                graphql_found.append(res["info"])
                findings.extend(res["findings"])
                print_warning(
                    f"GraphQL endpoint audited @ {gql_url} "
                    f"(introspection={res['info']['introspection']}, batching={res['info']['batching']}, "
                    f"suggestions={res['info']['field_suggestions']})"
                )

        # Active WebSocket handshake security audit (Origin / CSWSH & unauthenticated upgrade)
        ws_targets = list(websocket_urls or [])
        for u in (candidate_urls or []):
            if str(u).lower().startswith(("ws://", "wss://")) and u not in ws_targets:
                ws_targets.append(u)
        ws_audit = audit_websocket_endpoints(
            sess, ws_targets, base_url, timeout=timeout, cancel_event=cancel_event
        )
        ws_audited = ws_audit.get("audited", [])
        if ws_audit.get("findings"):
            findings.extend(ws_audit["findings"])
        if ws_audited:
            print_info(f"Audited {len(ws_audited)} live WebSocket endpoint(s) for Origin/Auth handshake hygiene.")

    all_endpoints = list(dict.fromkeys(all_endpoints))
    dedup_vectors, seen_v = [], set()
    for v in all_vectors:
        vk = (v.get("method"), v.get("url"), v.get("param"), v.get("content_type"))
        if vk not in seen_v:
            seen_v.add(vk)
            dedup_vectors.append(v)
    all_vectors = dedup_vectors

    dedup_tpls, seen_t = [], set()
    for t in all_templates:
        tk = t.get("template")
        if tk and tk not in seen_t:
            seen_t.add(tk)
            dedup_tpls.append(t)
    all_templates = dedup_tpls

    dedup_wops, seen_w = [], set()
    for w in all_write_ops:
        wk = (w.get("method"), w.get("url"))
        if wk not in seen_w:
            seen_w.add(wk)
            dedup_wops.append(w)
    all_write_ops = dedup_wops

    dedup_wh, seen_wh = [], set()
    for wh in all_webhooks:
        whk = (wh.get("name"), wh.get("method"))
        if whk not in seen_wh:
            seen_wh.add(whk)
            dedup_wh.append(wh)
    all_webhooks = dedup_wh

    if specs_found or graphql_found or ws_audited:
        print_success(
            f"API discovery complete: {len(specs_found)} OpenAPI spec(s), "
            f"{len(graphql_found)} GraphQL endpoint(s), {len(ws_audited)} WebSocket(s), {len(all_vectors)} DAST vector(s)."
        )
    else:
        print_info("No public OpenAPI/Swagger specification or GraphQL endpoint discovered.")

    discovery_result = discovery.finalize()
    return {
        "mode": spec_mode,
        "specs_found": specs_found,
        "graphql_endpoints": graphql_found,
        "websockets_audited": len(ws_audited),
        "websocket_endpoints_audited": ws_audited,
        "webhooks": all_webhooks[:40],
        "endpoints": all_endpoints[:150],
        "api_vectors": all_vectors[:100],
        "resource_templates": all_templates[:40],
        "write_operations": all_write_ops[:30],
        "findings": findings,
        # Aggressive discovery layer: scored openapi/graphql vectors +
        # per-source stats for coordinator merging.
        "discovery": discovery_result,
        "discovery_stats": discovery_result["discovery_stats"],
        "discovery_vectors": discovery_result["api_vectors"],
    }
