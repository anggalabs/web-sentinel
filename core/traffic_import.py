"""
Browser HAR 1.2 & Burp Suite XML Traffic Importer for Web-Sentinel (Pure Python Stdlib).

Extracts real-world authenticated endpoints, query/form/JSON API DAST vectors,
parameters, discovered hosts, and observed JWTs from:
- Chrome / Firefox / Edge DevTools HAR exports (`*.har`, HAR 1.2 JSON)
- Burp Suite "Save items" XML exports (`*.xml`, base64 or raw HTTP requests)

Never prints or echoes raw Authorization/Cookie secret values in summaries.
"""

import base64
import json
import os
import re
import xml.etree.ElementTree as ET
from urllib.parse import parse_qs, urlparse

from core.auth import extract_bearer_or_jwt_tokens
from core.discovery import (
    discovery_from_traffic_bundle,
    extract_object_ids_from_url,
    harvest_object_ids,
)

MAX_TRAFFIC_BYTES = 25 * 1024 * 1024  # 25 MiB safety cap
_STATIC_EXTS = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".css",
)


def _new_bundle(source_type: str) -> dict:
    return {
        "source_type": source_type,
        "requests_parsed": 0,
        "urls": [],
        "parameterized_endpoints": [],
        "forms": [],
        "api_vectors": [],
        "api_endpoints": [],
        "params": [],
        "hosts": [],
        "tokens": [],
        "object_ids": [],
        "discovery": {},
        "discovery_stats": {},
    }


def _is_static_asset(url: str) -> bool:
    path = (urlparse(url).path or "").lower()
    return any(path.endswith(ext) for ext in _STATIC_EXTS)


def _record_request(
    bundle: dict,
    seen: dict,
    method: str,
    url: str,
    headers: dict = None,
    body_text: str = "",
    content_type: str = "",
    form_fields: dict = None,
):
    method = str(method or "GET").upper().strip()
    url = str(url or "").strip()
    if not url.startswith(("http://", "https://")):
        return
    if _is_static_asset(url):
        return

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        return

    bundle["requests_parsed"] += 1
    if host not in seen["hosts"]:
        seen["hosts"].add(host)
        bundle["hosts"].append(host)

    if url not in seen["urls"]:
        seen["urls"].append(url) if isinstance(seen["urls"], list) else seen["urls"].add(url)
        bundle["urls"].append(url)

    # Extract query params
    qs = parse_qs(parsed.query, keep_blank_values=True)
    if qs:
        if url not in seen["param_eps"]:
            seen["param_eps"].add(url)
            bundle["parameterized_endpoints"].append(url)
        for p in qs:
            if p and p not in seen["params"]:
                seen["params"].add(p)
                bundle["params"].append(p)

    # Harvest JWTs from request headers (for Module 12 passive JWT hygiene)
    hdrs = headers or {}
    for tok in extract_bearer_or_jwt_tokens(hdrs):
        tok_val = tok.get("token") if isinstance(tok, dict) else str(tok)
        if tok_val and tok_val not in seen["tokens"]:
            seen["tokens"].add(tok_val)
            bundle["tokens"].append(tok)

    ct_low = str(content_type or "").lower()
    if not ct_low:
        for k, v in hdrs.items():
            if str(k).lower() == "content-type":
                ct_low = str(v).lower()
                break

    for oid in extract_object_ids_from_url(url, source=bundle["source_type"]):
        okey = (oid["param"], oid["value"], oid["url"])
        if okey not in seen["object_ids"]:
            seen["object_ids"].add(okey)
            bundle["object_ids"].append(oid)

    base_ep = f"{method} {parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
    if method in ("POST", "PUT", "PATCH", "DELETE") or "json" in ct_low or "/api/" in (parsed.path or "").lower():
        if base_ep not in seen["api_eps"]:
            seen["api_eps"].add(base_ep)
            bundle["api_endpoints"].append(base_ep)

    body_str = str(body_text or "").strip()

    # 1. JSON API payload vectors
    if body_str and ("json" in ct_low or (body_str.startswith("{") and body_str.endswith("}"))):
        try:
            obj = json.loads(body_str)
        except Exception:
            obj = None
        if isinstance(obj, dict) and obj:
            # GraphQL-over-HTTP: operation variables are the real inputs.
            gql_query = obj.get("query") or obj.get("mutation")
            if isinstance(gql_query, str) and ("graphql" in (parsed.path or "").lower()
                                               or "{" in gql_query):
                gql_vars = obj.get("variables") if isinstance(obj.get("variables"), dict) else {}
                for vname in list(gql_vars)[:25]:
                    if vname not in seen["params"]:
                        seen["params"].add(vname)
                        bundle["params"].append(vname)
                    vec_key = (method, f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}", vname, "graphql")
                    if vec_key not in seen["vectors"]:
                        seen["vectors"].add(vec_key)
                        bundle["api_vectors"].append({
                            "url": f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}",
                            "method": "POST", "param": vname, "kind": "graphql",
                            "json_template": {"variables": gql_vars},
                            "source": bundle["source_type"],
                        })
                for oid in harvest_object_ids(gql_vars, url=url, source=bundle["source_type"]):
                    okey = (oid["param"], oid["value"], oid["url"])
                    if okey not in seen["object_ids"]:
                        seen["object_ids"].add(okey)
                        bundle["object_ids"].append(oid)
                return
            for oid in harvest_object_ids(obj, url=url, source=bundle["source_type"]):
                okey = (oid["param"], oid["value"], oid["url"])
                if okey not in seen["object_ids"]:
                    seen["object_ids"].add(okey)
                    bundle["object_ids"].append(oid)
            flat_template = {}
            for k, v in obj.items():
                if isinstance(v, (str, int, float, bool)) or v is None:
                    flat_template[str(k)] = v
                else:
                    flat_template[str(k)] = "test"
            for pname in flat_template:
                if pname and pname not in seen["params"]:
                    seen["params"].add(pname)
                    bundle["params"].append(pname)
                vec_key = (method, f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}", pname, "json")
                if vec_key not in seen["vectors"]:
                    seen["vectors"].add(vec_key)
                    bundle["api_vectors"].append({
                        "url": f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}",
                        "method": method if method in ("POST", "PUT", "PATCH", "DELETE") else "POST",
                        "param": pname,
                        "kind": "json",
                        "json_template": dict(flat_template),
                        "source": bundle["source_type"],
                    })
            return

    # 2. Form-urlencoded payload vectors
    inputs = {}
    if form_fields:
        for k, v in form_fields.items():
            if k:
                inputs[str(k)] = str(v or "")
    elif body_str and ("x-www-form-urlencoded" in ct_low or ("=" in body_str and not body_str.startswith("<"))):
        parsed_form = parse_qs(body_str, keep_blank_values=True)
        for k, vals in parsed_form.items():
            if k:
                inputs[str(k)] = vals[0] if vals else ""

    if inputs:
        action_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
        form_key = (method, action_url, tuple(sorted(inputs.keys())))
        if form_key not in seen["forms"]:
            seen["forms"].add(form_key)
            bundle["forms"].append({
                "action": action_url,
                "method": method if method in ("POST", "PUT", "PATCH") else "POST",
                "inputs": [{"name": k, "type": "text", "value": v} for k, v in inputs.items()],
            })
        for pname in inputs:
            if pname and pname not in seen["params"]:
                seen["params"].add(pname)
                bundle["params"].append(pname)


def _init_seen() -> dict:
    return {
        "hosts": set(),
        "urls": set(),
        "param_eps": set(),
        "params": set(),
        "tokens": set(),
        "api_eps": set(),
        "vectors": set(),
        "forms": set(),
        "object_ids": set(),
    }


def _harvest_response_json(bundle: dict, seen: dict, url: str, body_text: str):
    """Harvest object IDs from a JSON response body (bounded, id-fields only)."""
    text = str(body_text or "").strip()
    if not text or text[:1] not in ("{", "["):
        return
    try:
        obj = json.loads(text[:512 * 1024])
    except Exception:
        return
    for oid in harvest_object_ids(obj, url=url, source=bundle["source_type"]):
        okey = (oid["param"], oid["value"], oid["url"])
        if okey not in seen["object_ids"]:
            seen["object_ids"].add(okey)
            bundle["object_ids"].append(oid)


def _finalize_bundle(bundle: dict) -> dict:
    """Attach scored/deduped discovery vectors + per-source stats."""
    anchor = (bundle.get("urls") or [""])[0]
    discovery = discovery_from_traffic_bundle(bundle, base_url=anchor,
                                              target_domain="*")
    bundle["discovery"] = discovery
    bundle["discovery_stats"] = discovery["discovery_stats"]
    # Scored DAST-ready vectors (graphql excluded there, kept in discovery).
    bundle["scored_vectors"] = discovery["api_vectors"]
    return bundle


def parse_har_data(raw_text: str) -> dict:
    """Parse a HAR 1.2 JSON string into a normalized Web-Sentinel traffic bundle."""
    if not raw_text or not str(raw_text).strip():
        raise ValueError("HAR input kosong.")
    if len(raw_text.encode("utf-8", errors="ignore")) > MAX_TRAFFIC_BYTES:
        raise ValueError("HAR file melebihi batas aman 25 MiB.")
    data = json.loads(raw_text)
    log_obj = data.get("log") if isinstance(data, dict) else None
    if not isinstance(log_obj, dict) or not isinstance(log_obj.get("entries"), list):
        raise ValueError("Format HAR tidak valid: objek 'log.entries' tidak ditemukan.")

    bundle = _new_bundle("har")
    seen = _init_seen()

    for entry in log_obj["entries"]:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request")
        if not isinstance(req, dict):
            continue
        method = req.get("method", "GET")
        url = req.get("url", "")
        headers = {}
        for h in req.get("headers") or []:
            if isinstance(h, dict) and h.get("name"):
                headers[str(h["name"])] = str(h.get("value") or "")
        post_data = req.get("postData") if isinstance(req.get("postData"), dict) else {}
        mime = str(post_data.get("mimeType") or "")
        text = str(post_data.get("text") or "")
        form_fields = {}
        for p in post_data.get("params") or []:
            if isinstance(p, dict) and p.get("name"):
                form_fields[str(p["name"])] = str(p.get("value") or "")
        _record_request(
            bundle,
            seen,
            method=method,
            url=url,
            headers=headers,
            body_text=text,
            content_type=mime,
            form_fields=form_fields or None,
        )
        resp_obj = entry.get("response") if isinstance(entry.get("response"), dict) else {}
        content_obj = resp_obj.get("content") if isinstance(resp_obj.get("content"), dict) else {}
        if content_obj.get("text"):
            _harvest_response_json(bundle, seen, url, str(content_obj["text"]))

    return _finalize_bundle(bundle)


def load_har_file(path: str) -> dict:
    """Load and parse a `.har` file from disk."""
    full = os.path.expanduser(str(path))
    if not os.path.isfile(full):
        raise FileNotFoundError(f"HAR file tidak ditemukan: {path}")
    if os.path.getsize(full) > MAX_TRAFFIC_BYTES:
        raise ValueError("HAR file melebihi batas aman 25 MiB.")
    with open(full, "r", encoding="utf-8", errors="ignore") as fh:
        return parse_har_data(fh.read())


def _parse_raw_http_request(raw_http: str) -> tuple:
    """Parse raw HTTP request text into (method, target_path, headers, body)."""
    normalized = raw_http.replace("\r\n", "\n")
    head, _, body = normalized.partition("\n\n")
    lines = head.splitlines()
    if not lines:
        return "GET", "/", {}, ""
    parts = lines[0].strip().split(" ")
    method = parts[0].upper() if parts else "GET"
    target_path = parts[1] if len(parts) >= 2 else "/"
    headers = {}
    for ln in lines[1:]:
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        if k.strip():
            headers[k.strip()] = v.strip()
    return method, target_path, headers, body


def parse_burp_xml_data(raw_text: str) -> dict:
    """Parse a Burp Suite XML items export string into a normalized traffic bundle."""
    if not raw_text or not str(raw_text).strip():
        raise ValueError("Burp XML input kosong.")
    if len(raw_text.encode("utf-8", errors="ignore")) > MAX_TRAFFIC_BYTES:
        raise ValueError("Burp XML file melebihi batas aman 25 MiB.")
    # Guard against XML entity expansion declarations
    if re.search(r"<!ENTITY\b", raw_text, re.IGNORECASE):
        raise ValueError("XML berisi deklarasi <!ENTITY> yang ditolak demi keamanan.")

    root = ET.fromstring(raw_text)
    items = root.findall(".//item") if root.tag != "item" else [root]
    if not items and root.tag != "items":
        raise ValueError("Format Burp XML tidak valid: tag <items>/<item> tidak ditemukan.")

    bundle = _new_bundle("burp")
    seen = _init_seen()

    for item in items:
        url_el = item.find("url")
        url = (url_el.text or "").strip() if url_el is not None else ""
        method_el = item.find("method")
        fallback_method = (method_el.text or "GET").strip().upper() if method_el is not None else "GET"

        req_el = item.find("request")
        raw_http = ""
        if req_el is not None and req_el.text:
            if str(req_el.attrib.get("base64", "")).lower() == "true":
                try:
                    raw_http = base64.b64decode(req_el.text.strip()).decode("utf-8", errors="replace")
                except Exception:
                    raw_http = ""
            else:
                raw_http = req_el.text

        if raw_http:
            method, target_path, headers, body = _parse_raw_http_request(raw_http)
        else:
            method, target_path, headers, body = fallback_method, "/", {}, ""

        if not url:
            proto_el = item.find("protocol")
            host_el = item.find("host")
            port_el = item.find("port")
            proto = (proto_el.text or "https").strip().lower() if proto_el is not None else "https"
            host = (host_el.text or "").strip() if host_el is not None else ""
            port = (port_el.text or "").strip() if port_el is not None else ""
            if host:
                netloc = host
                if port and not ((proto == "http" and port == "80") or (proto == "https" and port == "443")):
                    netloc = f"{host}:{port}"
                if target_path.startswith(("http://", "https://")):
                    url = target_path
                else:
                    url = f"{proto}://{netloc}{target_path if target_path.startswith('/') else '/' + target_path}"

        if url:
            _record_request(
                bundle,
                seen,
                method=method,
                url=url,
                headers=headers,
                body_text=body,
            )
            resp_el = item.find("response")
            if resp_el is not None and resp_el.text:
                raw_resp = resp_el.text
                if str(resp_el.attrib.get("base64", "")).lower() == "true":
                    try:
                        raw_resp = base64.b64decode(raw_resp.strip()).decode(
                            "utf-8", errors="replace")
                    except Exception:
                        raw_resp = ""
                _head, _sep, resp_body = raw_resp.replace("\r\n", "\n").partition("\n\n")
                _harvest_response_json(bundle, seen, url, resp_body)

    return _finalize_bundle(bundle)


def load_burp_xml_file(path: str) -> dict:
    """Load and parse a Burp Suite XML export file from disk."""
    full = os.path.expanduser(str(path))
    if not os.path.isfile(full):
        raise FileNotFoundError(f"Burp XML file tidak ditemukan: {path}")
    if os.path.getsize(full) > MAX_TRAFFIC_BYTES:
        raise ValueError("Burp XML file melebihi batas aman 25 MiB.")
    with open(full, "r", encoding="utf-8", errors="ignore") as fh:
        return parse_burp_xml_data(fh.read())


def summarize_traffic_bundle(bundle: dict) -> dict:
    """Return safe, secret-free telemetry counts for CLI & Web UI previews."""
    b = bundle or {}
    return {
        "source_type": b.get("source_type", "unknown"),
        "requests_parsed": int(b.get("requests_parsed", 0)),
        "urls": len(b.get("urls") or []),
        "parameterized_endpoints": len(b.get("parameterized_endpoints") or []),
        "forms": len(b.get("forms") or []),
        "api_vectors": len(b.get("api_vectors") or []),
        "api_endpoints": len(b.get("api_endpoints") or []),
        "params": len(b.get("params") or []),
        "hosts": list(b.get("hosts") or [])[:25],
        "tokens_detected": len(b.get("tokens") or []),
        "object_ids": len(b.get("object_ids") or []),
        "discovery_stats": b.get("discovery_stats") or {},
    }
