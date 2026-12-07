"""
Template-Based Vulnerability Scanner Engine v3 (JSON + Nuclei-Compatible YAML).

v3 Capabilities:
- Loads native JSON and YAML/YML detection rules (via PyYAML if installed, else stdlib yaml_lite)
- Normalizes Nuclei-style YAML schemas (id, info.{name,severity,tags,classification}, http[].{method,path,matchers})
- Matchers: status, word, header/location, regex, size (min/max/values), duration (ms), negative
- Extractors: regex capture groups for reports & step-to-step variable chaining
- Multi-step chained requests (`requests: [...]`), dynamic variables ({{BaseURL}}, {{RootURL}}, {{Hostname}}, {{Host}})
- Generates redacted Proof-of-Concept `poc_curl` reproducers on every hit
- Community template updater (`--update-templates`) with strict schema validation before installation
"""

import os
import re
import sys
import json
import zipfile
import io
from urllib.parse import urljoin, urlparse
from concurrent.futures import as_completed

from core.config import DEFAULT_TIMEOUT, VERSION
from core.concurrency import ScanThreadPool, ScanCancelled
from core.http_client import PersistentSession, managed_session, normalize_url, build_curl_reproducer
from core.yaml_lite import load_yaml_text
from core.ui import print_info, print_warning, print_danger, print_success, print_table, Colors

VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
VALID_MATCHER_TYPES = {"status", "word", "header", "regex", "size", "duration", "oast"}
TEMPLATE_EXTENSIONS = (".json", ".yaml", ".yml")


def _resolve_templates_dir() -> str:
    """Find the bundled templates/ directory across source checkout and pip-installed layouts."""
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(os.path.dirname(here), "templates"),
        os.path.join(here, "templates"),
        os.path.join(sys.prefix, "templates"),
    ]
    env_dir = os.environ.get("WEBSENTINEL_TEMPLATES_DIR")
    if env_dir:
        candidates.insert(0, env_dir)
    for cand in candidates:
        if os.path.isdir(cand) and any(f.endswith(TEMPLATE_EXTENSIONS) for f in os.listdir(cand)):
            return cand
    return candidates[0]


def normalize_template(raw: dict) -> dict:
    """Normalize either a native Web-Sentinel template or a Nuclei-style YAML template."""
    if not isinstance(raw, dict):
        return raw

    # Native Web-Sentinel template already has top-level `name` & `request`/`requests`
    if "info" not in raw and ("request" in raw or "requests" in raw):
        out = dict(raw)
        if "severity" in out:
            out["severity"] = str(out["severity"]).upper()
        if isinstance(out.get("tags"), str):
            out["tags"] = [t.strip() for t in out["tags"].split(",") if t.strip()]
        return out

    # Nuclei-compatible schema translation
    info = raw.get("info") if isinstance(raw.get("info"), dict) else {}
    tags_raw = info.get("tags", raw.get("tags", []))
    if isinstance(tags_raw, str):
        tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
    elif isinstance(tags_raw, list):
        tags = [str(t).strip() for t in tags_raw if str(t).strip()]
    else:
        tags = []

    classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
    cwe_id = classification.get("cwe-id") or classification.get("cwe") or raw.get("cwe")
    if isinstance(cwe_id, list):
        cwe_id = cwe_id[0] if cwe_id else ""

    refs = info.get("reference") or raw.get("references") or []
    if isinstance(refs, str):
        refs = [refs]

    http_blocks = raw.get("http") or raw.get("requests") or []
    if isinstance(http_blocks, dict):
        http_blocks = [http_blocks]

    steps = []
    matchers = list(raw.get("matchers") or [])
    extractors = list(raw.get("extractors") or [])
    m_cond = raw.get("matchers_condition") or raw.get("matchers-condition") or "and"

    for blk in http_blocks:
        if not isinstance(blk, dict):
            continue
        method = str(blk.get("method", "GET")).upper()
        paths = blk.get("path")
        if isinstance(paths, list):
            path_list = paths
        elif isinstance(paths, str):
            path_list = [paths]
        else:
            path_list = ["/"]

        headers = blk.get("headers") if isinstance(blk.get("headers"), dict) else None
        body = blk.get("body")
        follow = bool(blk.get("redirects") or blk.get("follow_redirects"))

        for p in path_list:
            clean_p = str(p).replace("{{BaseURL}}", "").replace("{{RootURL}}", "")
            if not clean_p.startswith(("http://", "https://", "/")):
                clean_p = "/" + clean_p
            step = {"method": method, "path": clean_p, "follow_redirects": follow}
            if headers:
                step["headers"] = headers
            if body is not None:
                step["body"] = body
            if blk.get("extract_vars"):
                step["extract_vars"] = blk["extract_vars"]
            steps.append(step)

        if blk.get("matchers") and not matchers:
            for m in blk["matchers"]:
                if not isinstance(m, dict):
                    continue
                nm = dict(m)
                if "status" in nm and "values" not in nm:
                    nm["values"] = nm.pop("status")
                if "case-insensitive" in nm and "case_insensitive" not in nm:
                    nm["case_insensitive"] = nm.pop("case-insensitive")
                matchers.append(nm)
        if blk.get("matchers-condition"):
            m_cond = blk["matchers-condition"]
        if blk.get("extractors") and not extractors:
            extractors.extend(blk["extractors"])

    out = {
        "id": raw.get("id") or "",
        "name": info.get("name") or raw.get("name") or "",
        "severity": str(info.get("severity") or raw.get("severity") or "MEDIUM").upper(),
        "category": info.get("category") or raw.get("category") or (tags[0].title() if tags else "Security Audit"),
        "tags": tags,
        "description": info.get("description") or raw.get("description") or "",
        "cwe": str(cwe_id or ""),
        "references": [str(r) for r in refs if r],
        "matchers_condition": str(m_cond).lower(),
        "matchers": matchers,
        "extractors": extractors,
    }
    if len(steps) == 1:
        out["request"] = steps[0]
    elif len(steps) > 1:
        out["requests"] = steps
    elif isinstance(raw.get("request"), dict):
        out["request"] = raw["request"]
    return out


def parse_template_text(text: str, filename: str = "") -> dict:
    """Parse raw JSON or YAML template text and normalize to internal schema."""
    low = (filename or "").lower()
    if low.endswith(".json") or (text or "").lstrip().startswith("{"):
        raw = json.loads(text)
    else:
        raw = load_yaml_text(text)
    return normalize_template(raw)


def validate_template(tmpl: dict) -> tuple:
    """Validate a JSON or YAML detection template schema. Returns (is_valid: bool, errors: list)."""
    if not isinstance(tmpl, dict):
        return False, ["Template harus berupa objek JSON/YAML."]
    norm = normalize_template(tmpl)
    errors = []

    for req_field in ("id", "name", "severity"):
        if not norm.get(req_field):
            errors.append(f"Field wajib '{req_field}' belum diisi.")

    sev = str(norm.get("severity", "")).upper()
    if sev and sev not in VALID_SEVERITIES:
        errors.append(f"Severity tidak valid '{sev}' (pilih: {', '.join(sorted(VALID_SEVERITIES))}).")

    has_single = isinstance(norm.get("request"), dict)
    has_multi = isinstance(norm.get("requests"), list) and len(norm["requests"]) > 0
    if not has_single and not has_multi:
        errors.append("Template harus memiliki 'request', 'requests', atau 'http' (non-kosong).")

    steps = norm.get("requests") if has_multi else ([norm["request"]] if has_single else [])
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            errors.append(f"Step request #{idx + 1} harus berupa objek.")
            continue
        if not step.get("path"):
            errors.append(f"Step request #{idx + 1} wajib memiliki 'path'.")

    matchers = norm.get("matchers")
    if not isinstance(matchers, list) or not matchers:
        errors.append("Template wajib memiliki minimal satu matcher pada 'matchers'.")
    else:
        for idx, m in enumerate(matchers):
            if not isinstance(m, dict):
                errors.append(f"Matcher #{idx + 1} harus berupa objek.")
                continue
            mtype = str(m.get("type", "")).lower()
            if mtype not in VALID_MATCHER_TYPES:
                errors.append(f"Matcher #{idx + 1} tipe tidak dikenal: '{mtype}'.")
            if mtype == "regex" or m.get("regex"):
                for pat in m.get("regex") or []:
                    try:
                        re.compile(pat)
                    except re.error as exc:
                        errors.append(f"Regex matcher #{idx + 1} tidak valid ({pat}): {exc}")

    return len(errors) == 0, errors


def load_templates(
    templates_dir: str = None,
    extra_dirs: list = None,
    tags: list = None,
    severities: list = None,
) -> list:
    """Load JSON & YAML templates from bundled + optional extra dirs with tag/severity filtering."""
    dirs = []
    if templates_dir:
        dirs.append(os.path.expanduser(templates_dir))
    else:
        dirs.append(_resolve_templates_dir())
    user_cache = os.path.expanduser("~/.websentinel/templates")
    if os.path.isdir(user_cache) and user_cache not in dirs:
        dirs.append(user_cache)
    for d in (extra_dirs or []):
        if d:
            exp = os.path.expanduser(d)
            if exp not in dirs:
                dirs.append(exp)

    templates = []
    seen_ids = set()
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for fname in sorted(os.listdir(d)):
            if not fname.endswith(TEMPLATE_EXTENSIONS):
                continue
            path = os.path.join(d, fname)
            try:
                with open(path, "r", encoding="utf-8") as f:
                    tmpl = parse_template_text(f.read(), filename=fname)
                if not isinstance(tmpl, dict):
                    continue
                tid = tmpl.get("id") or fname
                if tid in seen_ids:
                    continue
                seen_ids.add(tid)
                tmpl.setdefault("file", fname)
                templates.append(tmpl)
            except Exception:
                pass

    if tags:
        wanted_tags = {t.strip().lower() for t in tags if t and t.strip()}
        if wanted_tags:
            filtered = []
            for t in templates:
                t_tags = {str(x).lower() for x in (t.get("tags") or [])}
                t_tags.add(str(t.get("category", "")).lower())
                t_tags.add(str(t.get("id", "")).lower())
                if t_tags & wanted_tags or any(wt in str(t.get("id", "")).lower() for wt in wanted_tags):
                    filtered.append(t)
            templates = filtered

    if severities:
        wanted_sev = {s.strip().upper() for s in severities if s and s.strip()}
        if wanted_sev:
            templates = [t for t in templates if str(t.get("severity", "")).upper() in wanted_sev]

    return templates


def update_templates_from_source(
    source_url: str,
    dest_dir: str = None,
    proxy: str = None,
    timeout: float = 20.0,
) -> dict:
    """Download a ZIP archive of JSON/YAML templates, validate each rule, and install to dest_dir."""
    dest = os.path.expanduser(dest_dir or "~/.websentinel/templates")
    os.makedirs(dest, exist_ok=True)
    installed = 0
    rejected = 0

    with PersistentSession(timeout=timeout, proxy_url=proxy, user_agent=f"WebSentinel/{VERSION}",
                           max_bytes=15 * 1024 * 1024, use_cookie_jar=False) as sess:
        resp = sess.request("GET", source_url, follow_redirects=True)
        if resp["status"] != 200:
            raise RuntimeError(f"Gagal mengunduh template (HTTP {resp['status']}).")

        raw = resp["bytes"]
        if zipfile.is_zipfile(io.BytesIO(raw)):
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                for member in zf.namelist():
                    base = os.path.basename(member)
                    if not base or not base.endswith(TEMPLATE_EXTENSIONS):
                        continue
                    try:
                        text = zf.read(member).decode("utf-8", errors="ignore")
                        tmpl = parse_template_text(text, filename=base)
                        ok, _ = validate_template(tmpl)
                        if not ok:
                            rejected += 1
                            continue
                        safe_name = re.sub(r"[^A-Za-z0-9._\-]", "_", base)
                        with open(os.path.join(dest, safe_name), "w", encoding="utf-8") as out_fh:
                            out_fh.write(text)
                        installed += 1
                    except Exception:
                        rejected += 1
        else:
            text = resp["body"]
            tmpl = parse_template_text(text, filename=os.path.basename(urlparse(source_url).path))
            ok, errs = validate_template(tmpl)
            if not ok:
                raise ValueError(f"Template tidak valid: {'; '.join(errs)}")
            tid = re.sub(r"[^A-Za-z0-9_\-]", "_", str(tmpl["id"]))
            with open(os.path.join(dest, f"{tid}.json"), "w", encoding="utf-8") as out_fh:
                json.dump(tmpl, out_fh, indent=2)
            installed = 1

    return {"dest_dir": dest, "installed": installed, "rejected": rejected}


def _render_vars(value, variables: dict):
    if isinstance(value, str):
        out = value
        for k, v in variables.items():
            out = out.replace("{{" + k + "}}", str(v))
        return out
    if isinstance(value, dict):
        return {k: _render_vars(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [_render_vars(v, variables) for v in value]
    return value


def _extract_target_text(resp: dict, matcher: dict) -> str:
    part = matcher.get("part", "body").lower()
    headers_str = "\n".join(f"{k}: {v}" for k, v in resp["headers"].items())
    if part == "header":
        hdr_name = matcher.get("header")
        if hdr_name:
            return resp["headers_lower"].get(hdr_name.lower(), "")
        return headers_str
    if part == "location":
        return resp["headers_lower"].get("location", "")
    if part == "all":
        return headers_str + "\n\n" + resp["body"]
    return resp["body"]


def _match_condition(checks: list, condition: str) -> bool:
    if not checks:
        return False
    return all(checks) if condition.lower() == "and" else any(checks)


def _eval_single_matcher(resp: dict, matcher: dict, oast_client=None, oast_token: str = None) -> bool:
    mtype = matcher.get("type", "").lower()
    cond = matcher.get("condition", "or").lower()
    matched = False

    if mtype == "oast":
        if oast_client is not None and oast_client.enabled and oast_token:
            hits = oast_client.poll_hits(wait_seconds=float(matcher.get("wait_seconds", 0.8)), token=oast_token)
            matched = bool(hits)
        if matcher.get("negative"):
            return not matched
        return matched

    if mtype == "status":
        matched = resp["status"] in matcher.get("values", matcher.get("status", [200]))

    elif mtype in ("word", "header"):
        effective = {**matcher, "part": "header"} if (mtype == "header" and "part" not in matcher) else matcher
        target_text = _extract_target_text(resp, effective)
        case_ins = bool(effective.get("case_insensitive") or effective.get("case-insensitive"))

        if effective.get("regex"):
            flags = re.I if case_ins else 0
            checks = [bool(re.search(p, target_text, flags)) for p in effective.get("regex", [])]
            matched = _match_condition(checks, cond)
        else:
            haystack = target_text.lower() if case_ins else target_text
            words = [w.lower() if case_ins else w for w in effective.get("words", [])]
            checks = [w in haystack for w in words]
            matched = _match_condition(checks, cond)

    elif mtype == "regex":
        target_text = _extract_target_text(resp, matcher)
        flags = re.I if (matcher.get("case_insensitive") or matcher.get("case-insensitive")) else 0
        checks = [bool(re.search(p, target_text, flags)) for p in matcher.get("regex", [])]
        matched = _match_condition(checks, cond)

    elif mtype == "size":
        size = len(resp.get("bytes") if resp.get("bytes") is not None else resp.get("body", "").encode("utf-8"))
        checks = []
        if "values" in matcher:
            checks.append(size in matcher["values"])
        if "min" in matcher:
            checks.append(size >= int(matcher["min"]))
        if "max" in matcher:
            checks.append(size <= int(matcher["max"]))
        matched = all(checks) if checks else False

    elif mtype == "duration":
        ms = float(resp.get("elapsed", 0.0)) * 1000.0
        checks = []
        if "min_ms" in matcher:
            checks.append(ms >= float(matcher["min_ms"]))
        if "max_ms" in matcher:
            checks.append(ms <= float(matcher["max_ms"]))
        matched = all(checks) if checks else False

    if matcher.get("negative"):
        return not matched
    return matched


def _run_extractors(resp: dict, extractors: list) -> list:
    out = []
    for ex in extractors or []:
        target_text = _extract_target_text(resp, ex)
        group = ex.get("group", 0)
        name = ex.get("name", "value")
        flags = re.I if ex.get("case_insensitive") else 0
        for pattern in ex.get("regex", []):
            try:
                for m in re.finditer(pattern, target_text, flags):
                    try:
                        val = m.group(group)
                    except (IndexError, re.error):
                        val = m.group(0)
                    val = (val or "").strip()
                    if val:
                        entry = f"{name}: {val}" if name else val
                        if entry not in out:
                            out.append(entry)
                    if len(out) >= 10:
                        return out
            except re.error:
                continue
    return out


def _extract_step_vars(resp: dict, extract_vars: list, variables: dict):
    for spec in extract_vars or []:
        var_name = spec.get("name")
        pattern = spec.get("regex")
        if not var_name or not pattern:
            continue
        text = _extract_target_text(resp, spec)
        group = spec.get("group", 1)
        flags = re.I if spec.get("case_insensitive") else 0
        try:
            m = re.search(pattern, text, flags)
            if m:
                try:
                    variables[var_name] = m.group(group).strip()
                except IndexError:
                    variables[var_name] = m.group(0).strip()
        except re.error:
            continue


def _template_uses_oast(tmpl: dict) -> bool:
    raw = json.dumps(tmpl)
    if "{{oast-url}}" in raw or "{{interactsh-url}}" in raw:
        return True
    return any(str(m.get("type", "")).lower() == "oast" for m in (tmpl.get("matchers") or []))


def evaluate_template(session: PersistentSession, base_url: str, template: dict, oast_client=None):
    """Execute single or multi-step JSON/YAML template request(s) and evaluate matchers."""
    tmpl = normalize_template(template)
    parsed = urlparse(base_url)
    root_url = f"{parsed.scheme}://{parsed.netloc}"
    variables = {
        "BaseURL": base_url.rstrip("/"),
        "RootURL": root_url,
        "Hostname": parsed.hostname or "",
        "Host": parsed.netloc or parsed.hostname or "",
    }

    oast_token = None
    if _template_uses_oast(tmpl):
        if oast_client is None or not oast_client.enabled:
            return None
        oast_token, cb_url = oast_client.register_probe(
            f"Template: {tmpl.get('name', tmpl.get('id', 'oast'))}",
            base_url,
        )
        variables["oast-url"] = cb_url
        variables["interactsh-url"] = cb_url

    steps = tmpl.get("requests")
    if not isinstance(steps, list) or not steps:
        steps = [tmpl.get("request", {})]

    last_resp = None
    last_method = "GET"
    last_path = "/"
    last_url = base_url
    last_headers = None
    last_body = None

    for step in steps:
        method = _render_vars(step.get("method", "GET"), variables)
        path = _render_vars(step.get("path", "/"), variables)
        target_url = path if path.startswith(("http://", "https://")) else urljoin(base_url, path)
        headers = _render_vars(step.get("headers"), variables)
        body = _render_vars(step.get("body"), variables)
        follow = step.get("follow_redirects", False)

        try:
            resp = session.request(
                method,
                target_url,
                headers=headers,
                body=body,
                follow_redirects=follow,
            )
        except ScanCancelled:
            raise
        except Exception:
            return None

        last_resp = resp
        last_method = method
        last_path = path
        last_url = target_url
        last_headers = headers
        last_body = body
        if step.get("extract_vars"):
            _extract_step_vars(resp, step["extract_vars"], variables)

    if last_resp is None:
        return None

    matchers = tmpl.get("matchers", [])
    if not matchers:
        return None

    cond = tmpl.get("matchers_condition", "and").lower()
    results = [_eval_single_matcher(last_resp, m, oast_client=oast_client, oast_token=oast_token) for m in matchers]
    is_hit = all(results) if cond == "and" else any(results)

    if is_hit:
        finding = {
            "id": tmpl.get("id"),
            "name": tmpl.get("name"),
            "severity": tmpl.get("severity", "MEDIUM"),
            "category": tmpl.get("category", "General"),
            "tags": list(tmpl.get("tags") or []),
            "path": last_path,
            "url": last_url,
            "status": last_resp["status"],
            "description": tmpl.get("description", ""),
            "confidence": "confirmed",
            "poc_curl": build_curl_reproducer(last_method, last_url, headers=last_headers, body=last_body),
        }
        if tmpl.get("cwe"):
            finding["cwe"] = tmpl["cwe"]
        if tmpl.get("references"):
            finding["references"] = tmpl["references"]
        extracted = _run_extractors(last_resp, tmpl.get("extractors", []))
        if extracted:
            finding["extracted"] = extracted
        return finding
    return None


def run_template_scanner(
    base_url: str,
    threads: int = 15,
    proxy: str = None,
    session: PersistentSession = None,
    timeout: float = DEFAULT_TIMEOUT,
    templates_dir: str = None,
    extra_templates_dirs: list = None,
    tags: list = None,
    severities: list = None,
    oast_client=None,
    cancel_event=None,
):
    """Main runner for Template Vulnerability Scanner v3 (JSON + YAML)."""
    base_url = normalize_url(base_url)
    if not base_url.endswith("/"):
        base_url += "/"

    templates = load_templates(
        templates_dir=templates_dir,
        extra_dirs=extra_templates_dirs,
        tags=tags,
        severities=severities,
    )
    print_info(f"Loaded {len(templates)} security templates (JSON + YAML).")
    print_info(f"Executing Template Vulnerability Audit on: {Colors.BOLD}{base_url}{Colors.RESET}")

    findings = []

    with managed_session(session, timeout=timeout, proxy_url=proxy, follow_redirects=False,
                         cancel_event=cancel_event) as sess:
        with ScanThreadPool(max_workers=threads, cancel_event=cancel_event) as executor:
            futures = {
                executor.submit(evaluate_template, sess, base_url, tmpl, oast_client): tmpl
                for tmpl in templates
            }
            for future in as_completed(futures):
                if cancel_event is not None and cancel_event.is_set():
                    break
                try:
                    res = future.result()
                except ScanCancelled:
                    break
                if res:
                    findings.append(res)
                    sev = res["severity"]
                    ext_info = f" ({', '.join(res['extracted'][:2])})" if res.get("extracted") else ""
                    if sev == "CRITICAL":
                        print_danger(f"[{sev}] {res['name']} -> {res['url']}{ext_info}")
                    elif sev == "HIGH":
                        print_warning(f"[{sev}] {res['name']} -> {res['url']}{ext_info}")
                    else:
                        print_info(f"[{sev}] {res['name']} -> {res['url']}{ext_info}")

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda x: sev_order.get(x["severity"], 5))

    table_rows = []
    for f in findings:
        sev_color = Colors.RED if f["severity"] == "CRITICAL" else Colors.YELLOW if f["severity"] == "HIGH" else Colors.CYAN
        colored_sev = f"{sev_color}{f['severity']}{Colors.RESET}"
        table_rows.append([colored_sev, f["name"], f["path"], f["category"]])

    print("\n")
    if findings:
        print_danger(f"Identified {len(findings)} potential security vulnerabilities:")
        print_table(["Severity", "Vulnerability Name", "Matched Path", "Category"], table_rows)
    else:
        print_success("No template vulnerabilities detected matching loaded rules.")

    return {
        "templates_tested": len(templates),
        "vulnerabilities_found": len(findings),
        "findings": findings,
    }
