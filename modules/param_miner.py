"""
Parameter mining (Arjun-style): discover hidden query parameters a target processes
but does not link anywhere, then feed them into the DAST module as test vectors.

Detection is reflection-based (high signal, low false positive): a unique canary value is
sent as each candidate parameter; if the canary is reflected in the response (and was not
in the baseline), the parameter is "seen" by the application. A secondary signal flags
parameters that change the response length well beyond baseline jitter.

Pure standard library.
"""

import uuid
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.config import DEFAULT_TIMEOUT
from core.http_client import PersistentSession, managed_session, normalize_url
from core.ui import print_info, print_success, Colors

# Common parameter names worth probing (kept compact to stay fast).
CANDIDATE_PARAMS = [
    "id", "page", "q", "query", "search", "s", "keyword", "lang", "locale", "ref", "src",
    "url", "uri", "redirect", "redirect_url", "return", "returnUrl", "next", "dest", "target",
    "callback", "jsonp", "file", "filename", "path", "dir", "folder", "download", "doc", "view",
    "template", "theme", "include", "page_id", "cat", "category", "action", "do", "cmd", "exec",
    "debug", "test", "admin", "token", "key", "api_key", "apikey", "access", "user", "username",
    "email", "name", "type", "format", "output", "mode", "sort", "order", "filter", "limit",
    "offset", "start", "count", "data", "json", "xml", "html", "content", "body", "message",
    "comment", "title", "desc", "value", "code", "hash", "sig", "signature", "ts", "time",
]


def _inject(url: str, param: str, value: str) -> str:
    sep = "&" if urlparse(url).query else "?"
    return f"{url}{sep}{param}={value}"


def _probe(session, url, param, canary, baseline_len):
    """Return param name if the canary reflects or the response length shifts materially."""
    try:
        resp = session.request("GET", _inject(url, param, canary), follow_redirects=False)
        body = resp.get("body", "")
        if canary in body:
            return (param, "reflected")
        # Secondary signal: large, stable length change vs baseline.
        if baseline_len and abs(len(body) - baseline_len) > max(64, int(baseline_len * 0.25)):
            return (param, "length-change")
    except Exception:
        pass
    return None


def mine_parameters(
    target_url: str,
    candidates: list = None,
    proxy: str = None,
    session: PersistentSession = None,
    timeout: float = DEFAULT_TIMEOUT,
    threads: int = 15,
) -> dict:
    """Probe candidate parameters against target_url. Returns a result dict."""
    target_url = normalize_url(target_url)
    candidates = list(dict.fromkeys(candidates or CANDIDATE_PARAMS))  # dedupe, keep order
    canary = "wsmine" + uuid.uuid4().hex[:8]
    print_info(f"Mining {len(candidates)} candidate parameters on: {Colors.BOLD}{target_url}{Colors.RESET}")

    discovered = []
    with managed_session(session, timeout=timeout, proxy_url=proxy, follow_redirects=False) as sess:
        # Baseline with a random, almost-certainly-ignored parameter.
        try:
            base = sess.request("GET", _inject(target_url, "wsbaseline" + uuid.uuid4().hex[:6], canary),
                                follow_redirects=False)
            baseline_len = len(base.get("body", ""))
            canary_in_baseline = canary in base.get("body", "")
        except Exception:
            baseline_len, canary_in_baseline = 0, False

        if canary_in_baseline:
            # The app reflects any parameter value: reflection signal is unreliable here.
            print_info("Target reflects arbitrary parameters; skipping reflection-based mining.")
            return {"candidates_tested": len(candidates), "discovered_count": 0,
                    "discovered": [], "note": "target reflects any parameter"}

        with ThreadPoolExecutor(max_workers=threads) as ex:
            futures = {ex.submit(_probe, sess, target_url, p, canary, baseline_len): p for p in candidates}
            for fut in as_completed(futures):
                res = fut.result()
                if res:
                    discovered.append({"param": res[0], "signal": res[1]})

    discovered.sort(key=lambda d: d["param"])
    if discovered:
        print_success(f"Discovered {len(discovered)} hidden parameter(s): "
                      f"{Colors.CYAN}{', '.join(d['param'] for d in discovered)}{Colors.RESET}")
    else:
        print_info("No hidden parameters discovered.")

    return {
        "candidates_tested": len(candidates),
        "discovered_count": len(discovered),
        "discovered": discovered,
        "parameters": [d["param"] for d in discovered],
    }
