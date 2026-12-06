"""
Template-Based Vulnerability Scanner Engine.
Loads JSON detection templates and executes them using PersistentSession.
Supports status, word, regex, header/location, and negative matchers.
"""

import os
import re
import sys
import json
from urllib.parse import urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.config import DEFAULT_TIMEOUT
from core.http_client import PersistentSession, managed_session, normalize_url
from core.ui import print_info, print_warning, print_danger, print_success, print_table, Colors


def _resolve_templates_dir() -> str:
    """Find the templates/ directory across source checkout and pip-installed layouts."""
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(os.path.dirname(here), "templates"),  # source checkout: ../templates
        os.path.join(here, "templates"),                   # packaged alongside modules/
        os.path.join(sys.prefix, "templates"),             # data_files install
    ]
    env_dir = os.environ.get("WEBSENTINEL_TEMPLATES_DIR")
    if env_dir:
        candidates.insert(0, env_dir)
    for cand in candidates:
        if os.path.isdir(cand) and any(f.endswith(".json") for f in os.listdir(cand)):
            return cand
    return candidates[0]


def load_templates(templates_dir: str = None) -> list:
    """Load all detection template definitions from the templates folder."""
    if not templates_dir:
        templates_dir = _resolve_templates_dir()

    templates = []
    if not os.path.exists(templates_dir):
        return templates

    for fname in sorted(os.listdir(templates_dir)):
        if fname.endswith(".json"):
            path = os.path.join(templates_dir, fname)
            try:
                with open(path, "r", encoding="utf-8") as f:
                    templates.append(json.load(f))
            except Exception:
                pass
    return templates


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
    """Evaluate a single status, word, header, or regex matcher."""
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

    if matcher.get("negative"):
        return not matched
    return matched


def _run_extractors(resp: dict, extractors: list) -> list:
    """Pull values out of a matched response (e.g. version strings, tokens).

    Each extractor: {"part": body|header|all, "regex": [...], "group": 1, "name": "..."}.
    Returns a capped, deduplicated list of '{name}: {value}' strings for the report."""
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


def evaluate_template(session: PersistentSession, base_url: str, template: dict):
    """Execute template HTTP request and evaluate matchers."""
    req_meta = template.get("request", {})
    method = req_meta.get("method", "GET")
    path = req_meta.get("path", "/")
    target_url = urljoin(base_url, path)
    follow = req_meta.get("follow_redirects", False)

    try:
        resp = session.request(
            method,
            target_url,
            headers=req_meta.get("headers"),
            body=req_meta.get("body"),
            follow_redirects=follow,
        )
    except Exception:
        return None

    matchers = template.get("matchers", [])
    if not matchers:
        return None

    cond = template.get("matchers_condition", "and").lower()
    results = [_eval_single_matcher(resp, m) for m in matchers]
    is_hit = all(results) if cond == "and" else any(results)

    if is_hit:
        finding = {
            "id": template.get("id"),
            "name": template.get("name"),
            "severity": template.get("severity", "MEDIUM"),
            "category": template.get("category", "General"),
            "path": path,
            "url": target_url,
            "status": resp["status"],
            "description": template.get("description", ""),
        }
        extracted = _run_extractors(resp, template.get("extractors", []))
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
):
    """Main runner for Template Vulnerability Scanner."""
    base_url = normalize_url(base_url)
    if not base_url.endswith("/"):
        base_url += "/"

    templates = load_templates(templates_dir=templates_dir)
    print_info(f"Loaded {len(templates)} security templates.")
    print_info(f"Executing Template Vulnerability Audit on: {Colors.BOLD}{base_url}{Colors.RESET}")

    findings = []

    with managed_session(session, timeout=timeout, proxy_url=proxy, follow_redirects=False) as sess:
        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {
                executor.submit(evaluate_template, sess, base_url, tmpl): tmpl
                for tmpl in templates
            }
            for future in as_completed(futures):
                res = future.result()
                if res:
                    findings.append(res)
                    sev = res["severity"]
                    if sev == "CRITICAL":
                        print_danger(f"[{sev}] {res['name']} -> {res['url']}")
                    elif sev == "HIGH":
                        print_warning(f"[{sev}] {res['name']} -> {res['url']}")
                    else:
                        print_info(f"[{sev}] {res['name']} -> {res['url']}")

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: sev_order.get(x["severity"], 4))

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
