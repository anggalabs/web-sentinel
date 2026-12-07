"""
Template-Based Vulnerability Scanner Engine v2.
Loads JSON detection templates and executes them using PersistentSession & ScanThreadPool.

v2 Capabilities:
- Matchers: status, word, header/location, regex, size (min/max/values), duration (ms), negative
- Extractors: regex capture groups for reports & step-to-step variable chaining
- Multi-step chained requests (`requests: [...]`) alongside single `request: {...}`
- Dynamic template variables: {{BaseURL}}, {{RootURL}}, {{Hostname}}, {{Host}} + extracted vars
- Tag & severity filtering (`tags`, `severities`) + custom `--templates-dir`
- Built-in template schema validator (`validate_template`)
"""

import os
import re
import sys
import json
from urllib.parse import urljoin, urlparse
from concurrent.futures import as_completed

from core.config import DEFAULT_TIMEOUT
from core.concurrency import ScanThreadPool, ScanCancelled
from core.http_client import PersistentSession, managed_session, normalize_url
from core.ui import print_info, print_warning, print_danger, print_success, print_table, Colors

VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
VALID_MATCHER_TYPES = {"status", "word", "header", "regex", "size", "duration"}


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
        if os.path.isdir(cand) and any(f.endswith(".json") for f in os.listdir(cand)):
            return cand
    return candidates[0]


def validate_template(tmpl: dict) -> tuple:
    """Validate a JSON detection template schema. Returns (is_valid: bool, errors: list)."""
    errors = []
    if not isinstance(tmpl, dict):
        return False, ["Template harus berupa objek JSON."]

    for req_field in ("id", "name", "severity"):
        if not tmpl.get(req_field):
            errors.append(f"Field wajib '{req_field}' belum diisi.")

    sev = str(tmpl.get("severity", "")).upper()
    if sev and sev not in VALID_SEVERITIES:
        errors.append(f"Severity tidak valid '{sev}' (pilih: {', '.join(sorted(VALID_SEVERITIES))}).")

    has_single = isinstance(tmpl.get("request"), dict)
    has_multi = isinstance(tmpl.get("requests"), list) and len(tmpl["requests"]) > 0
    if not has_single and not has_multi:
        errors.append("Template harus memiliki 'request' (objek) atau 'requests' (list non-kosong).")

    steps = tmpl.get("requests") if has_multi else ([tmpl["request"]] if has_single else [])
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            errors.append(f"Step request #{idx + 1} harus berupa objek.")
            continue
        if not step.get("path"):
            errors.append(f"Step request #{idx + 1} wajib memiliki 'path'.")

    matchers = tmpl.get("matchers")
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
    """Load detection templates from bundled + optional extra dirs with optional tag/severity filter."""
    dirs = []
    if templates_dir:
        dirs.append(os.path.expanduser(templates_dir))
    else:
        dirs.append(_resolve_templates_dir())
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
            if not fname.endswith(".json"):
                continue
            path = os.path.join(d, fname)
            try:
                with open(path, "r", encoding="utf-8") as f:
                    tmpl = json.load(f)
                tid = tmpl.get("id") or fname
                if tid in seen_ids:
                    continue
                seen_ids.add(tid)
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


def _render_vars(value, variables: dict):
    """Replace {{VarName}} placeholders in strings, dicts, or lists."""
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
    """Select which part of the HTTP response a matcher inspects."""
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


def _eval_single_matcher(resp: dict, matcher: dict) -> bool:
    """Evaluate a single status, word, header, regex, size, or duration matcher."""
    mtype = matcher.get("type", "").lower()
    cond = matcher.get("condition", "or").lower()
    matched = False

    if mtype == "status":
        matched = resp["status"] in matcher.get("values", [200])

    elif mtype in ("word", "header"):
        effective = {**matcher, "part": "header"} if (mtype == "header" and "part" not in matcher) else matcher
        target_text = _extract_target_text(resp, effective)
        case_ins = bool(effective.get("case_insensitive"))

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
        flags = re.I if matcher.get("case_insensitive") else 0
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
    """Pull values out of a matched response (e.g. version strings, tokens)."""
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
    """Extract variables from a multi-step response into `variables` for subsequent steps."""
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


def evaluate_template(session: PersistentSession, base_url: str, template: dict):
    """Execute single or multi-step template HTTP request(s) and evaluate matchers."""
    parsed = urlparse(base_url)
    root_url = f"{parsed.scheme}://{parsed.netloc}"
    variables = {
        "BaseURL": base_url.rstrip("/"),
        "RootURL": root_url,
        "Hostname": parsed.hostname or "",
        "Host": parsed.netloc or parsed.hostname or "",
    }

    steps = template.get("requests")
    if not isinstance(steps, list) or not steps:
        steps = [template.get("request", {})]

    last_resp = None
    last_path = "/"
    last_url = base_url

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
        last_path = path
        last_url = target_url
        if step.get("extract_vars"):
            _extract_step_vars(resp, step["extract_vars"], variables)

    if last_resp is None:
        return None

    matchers = template.get("matchers", [])
    if not matchers:
        return None

    cond = template.get("matchers_condition", "and").lower()
    results = [_eval_single_matcher(last_resp, m) for m in matchers]
    is_hit = all(results) if cond == "and" else any(results)

    if is_hit:
        finding = {
            "id": template.get("id"),
            "name": template.get("name"),
            "severity": template.get("severity", "MEDIUM"),
            "category": template.get("category", "General"),
            "tags": list(template.get("tags") or []),
            "path": last_path,
            "url": last_url,
            "status": last_resp["status"],
            "description": template.get("description", ""),
        }
        extracted = _run_extractors(last_resp, template.get("extractors", []))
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
    cancel_event=None,
):
    """Main runner for Template Vulnerability Scanner v2."""
    base_url = normalize_url(base_url)
    if not base_url.endswith("/"):
        base_url += "/"

    templates = load_templates(
        templates_dir=templates_dir,
        extra_dirs=extra_templates_dirs,
        tags=tags,
        severities=severities,
    )
    print_info(f"Loaded {len(templates)} security templates.")
    print_info(f"Executing Template Vulnerability Audit on: {Colors.BOLD}{base_url}{Colors.RESET}")

    findings = []

    with managed_session(session, timeout=timeout, proxy_url=proxy, follow_redirects=False,
                         cancel_event=cancel_event) as sess:
        with ScanThreadPool(max_workers=threads, cancel_event=cancel_event) as executor:
            futures = {
                executor.submit(evaluate_template, sess, base_url, tmpl): tmpl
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
