"""
Dynamic Baseline Diffing Engine for Web-Sentinel (Zero External Dependencies).

Captures multi-sample baselines for an HTTP endpoint, masks high-churn dynamic
tokens (timestamps, UUIDs, CSRF nonces, hex trace IDs, epoch integers), learns
per-endpoint volatile line skeletons/prefixes, and determines whether a probe
response represents a genuinely meaningful behavioural change rather than
routine page jitter.
"""

import difflib
import re


_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_RFC_DATE_RE = re.compile(
    r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+\d{1,2}\s+"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}\s+"
    r"\d{2}:\d{2}:\d{2}\s+(?:GMT|UTC|[+-]\d{4})\b"
)
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_CSRF_INPUT_NV_RE = re.compile(
    r"""(?i)(name\s*=\s*["'][^"']*(?:csrf|xsrf|nonce|_token|authenticity_token|__requestverificationtoken)[^"']*["'][^>]{0,160}?value\s*=\s*["'])([^"']*)(["'])"""
)
_CSRF_INPUT_VN_RE = re.compile(
    r"""(?i)(value\s*=\s*["'])([^"']*)(["'][^>]{0,160}?name\s*=\s*["'][^"']*(?:csrf|xsrf|nonce|_token|authenticity_token|__requestverificationtoken)[^"']*["'])"""
)
_NONCE_ATTR_RE = re.compile(
    r"""(?i)(\b(?:data-)?nonce\s*=\s*["'])([^"']{4,128})(["'])"""
)
_JSON_DYN_STR_RE = re.compile(
    r"""(?i)("(?:request_?id|trace_?id|correlation_?id|span_?id|csrf_?token|xsrf_?token|nonce|timestamp|server_?time|generated_?at|updated_?at|created_?at|etag|build_?id)"\s*:\s*")([^"\\]{1,160})(")"""
)
_JSON_DYN_NUM_RE = re.compile(
    r"""(?i)("(?:timestamp|server_?time|generated_?at|elapsed_?ms|duration_?ms|latency_?ms|uptime|now|ts)"\s*:\s*)(-?\d+(?:\.\d+)?)"""
)
_EPOCH_RE = re.compile(r"\b(?:1[5-9]\d{8}(?:\d{3})?|20\d{8}(?:\d{3})?)\b")
_LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{24,128}\b")
_NUM_SKELETON_RE = re.compile(r"\b\d+(?:\.\d+)?\b")

_DIFF_CHAR_CAP = 16384


def normalize_dynamic_body(text: str) -> str:
    """Mask routine dynamic tokens so identical templates compare cleanly."""
    if not text:
        return ""
    out = str(text).replace("\r\n", "\n").replace("\r", "\n")
    out = _ISO_TS_RE.sub("<TS>", out)
    out = _RFC_DATE_RE.sub("<DATE>", out)
    out = _UUID_RE.sub("<UUID>", out)
    out = _CSRF_INPUT_NV_RE.sub(r"\1<CSRF>\3", out)
    out = _CSRF_INPUT_VN_RE.sub(r"\1<CSRF>\3", out)
    out = _NONCE_ATTR_RE.sub(r"\1<NONCE>\3", out)
    out = _JSON_DYN_STR_RE.sub(r"\1<DYN>\3", out)
    out = _JSON_DYN_NUM_RE.sub(r"\1<DYN_NUM>", out)
    out = _EPOCH_RE.sub("<EPOCH>", out)
    out = _LONG_HEX_RE.sub("<HEX>", out)
    return out


def _line_skeleton(line: str) -> str:
    """Replace bare numbers in a line to recognize numeric counter/timing jitter."""
    return _NUM_SKELETON_RE.sub("#", line.strip())


def _common_prefix(a: str, b: str) -> str:
    limit = min(len(a), len(b))
    i = 0
    while i < limit and a[i] == b[i]:
        i += 1
    # If the two lines diverged inside an alphanumeric token (e.g. "xxx..." vs "xxxxxx..." or "12ms" vs "19ms"),
    # backtrack to the token boundary so the learned prefix doesn't over-fit on the varying token itself.
    if i > 0 and ((i < len(a) and a[i].isalnum()) or (i < len(b) and b[i].isalnum())):
        j = i
        while j > 0 and a[j - 1].isalnum():
            j -= 1
        if j >= 8:
            i = j
    return a[:i]


def _filter_volatile_lines(norm_text: str, baseline: dict) -> str:
    """Remove lines learned as volatile during multi-sample baseline capture."""
    if not norm_text:
        return ""
    dyn_lines = set(baseline.get("dynamic_lines") or ())
    dyn_skeletons = set(baseline.get("dynamic_skeletons") or ())
    dyn_prefixes = tuple(baseline.get("dynamic_line_prefixes") or ())
    if not dyn_lines and not dyn_skeletons and not dyn_prefixes:
        return norm_text

    kept = []
    for raw_line in norm_text.splitlines():
        stripped = raw_line.strip()
        if stripped in dyn_lines:
            continue
        if dyn_skeletons and _line_skeleton(stripped) in dyn_skeletons:
            continue
        if dyn_prefixes and any(stripped.startswith(p) for p in dyn_prefixes):
            continue
        kept.append(raw_line)
    return "\n".join(kept)


def _extract_diff_snippet(base_text: str, probe_text: str, max_len: int = 180) -> str:
    """Return a concise first-difference snippet between baseline and probe text."""
    base_lines = set(line.strip() for line in base_text.splitlines() if line.strip())
    for line in probe_text.splitlines():
        s = line.strip()
        if s and s not in base_lines:
            return (s[:max_len] + "...") if len(s) > max_len else s
    cleaned = " ".join(probe_text.split())
    return (cleaned[:max_len] + "...") if len(cleaned) > max_len else cleaned


def _extract_marker_snippet(raw_body: str, marker: str, max_len: int = 180) -> str:
    idx = raw_body.find(marker)
    if idx < 0:
        return ""
    start = max(0, idx - 60)
    end = min(len(raw_body), idx + len(marker) + 80)
    snippet = " ".join(raw_body[start:end].split())
    return (snippet[:max_len] + "...") if len(snippet) > max_len else snippet


def build_baseline_from_responses(responses: list, url: str = "", method: str = "GET") -> dict:
    """Construct an endpoint baseline profile from 1..N captured HTTP response dicts."""
    valid = [r for r in (responses or []) if isinstance(r, dict) and r.get("status") is not None]
    if not valid:
        return {
            "ok": False,
            "url": url,
            "method": method.upper(),
            "statuses": [],
            "stable_status": None,
            "status_stable": False,
            "raw_lengths": [],
            "length_min": 0,
            "length_max": 0,
            "length_jitter": 0,
            "normalized_body": "",
            "filtered_body": "",
            "raw_sample": "",
            "dynamic_lines": [],
            "dynamic_skeletons": [],
            "dynamic_line_prefixes": [],
            "baseline_similarity": 1.0,
            "is_volatile": False,
            "headers_lower": {},
        }

    statuses = [int(r["status"]) for r in valid]
    raw_bodies = [str(r.get("body") or "") for r in valid]
    raw_lengths = [len(b) for b in raw_bodies]
    norm_bodies = [normalize_dynamic_body(b) for b in raw_bodies]

    dynamic_lines = set()
    dynamic_skeletons = set()
    dynamic_prefixes = set()
    similarities = []

    ref_norm = norm_bodies[0]
    ref_lines = [ln.strip() for ln in ref_norm.splitlines()]
    ref_line_set = set(ref_lines)

    for other in norm_bodies[1:]:
        sim = difflib.SequenceMatcher(
            None, ref_norm[:_DIFF_CHAR_CAP], other[:_DIFF_CHAR_CAP]
        ).ratio()
        similarities.append(sim)

        other_lines = [ln.strip() for ln in other.splitlines()]
        other_line_set = set(other_lines)
        for ln in ref_line_set ^ other_line_set:
            if ln:
                dynamic_lines.add(ln)

        # Pairwise line comparison catches changing counters & random quotes at same position
        for a_ln, b_ln in zip(ref_lines, other_lines):
            if a_ln == b_ln:
                continue
            if a_ln:
                dynamic_lines.add(a_ln)
            if b_ln:
                dynamic_lines.add(b_ln)
            skel_a = _line_skeleton(a_ln)
            skel_b = _line_skeleton(b_ln)
            if skel_a and skel_a == skel_b:
                dynamic_skeletons.add(skel_a)
            prefix = _common_prefix(a_ln, b_ln).strip()
            if len(prefix) >= 8:
                dynamic_prefixes.add(prefix)

    baseline = {
        "ok": True,
        "url": url or str(valid[0].get("url") or ""),
        "method": method.upper(),
        "statuses": statuses,
        "stable_status": statuses[0],
        "status_stable": len(set(statuses)) == 1,
        "raw_lengths": raw_lengths,
        "length_min": min(raw_lengths),
        "length_max": max(raw_lengths),
        "length_jitter": max(raw_lengths) - min(raw_lengths),
        "normalized_body": ref_norm,
        "raw_sample": raw_bodies[0][:8192],
        "dynamic_lines": sorted(dynamic_lines),
        "dynamic_skeletons": sorted(dynamic_skeletons),
        "dynamic_line_prefixes": sorted(dynamic_prefixes),
        "headers_lower": dict(valid[0].get("headers_lower") or {}),
    }
    baseline["filtered_body"] = _filter_volatile_lines(ref_norm, baseline)

    # Re-measure similarity after volatile line filtering
    filtered_sims = []
    base_filt = baseline["filtered_body"]
    for other in norm_bodies[1:]:
        other_filt = _filter_volatile_lines(other, baseline)
        filtered_sims.append(
            difflib.SequenceMatcher(
                None, base_filt[:_DIFF_CHAR_CAP], other_filt[:_DIFF_CHAR_CAP]
            ).ratio()
        )
    all_sims = filtered_sims or similarities or [1.0]
    baseline["baseline_similarity"] = round(min(all_sims), 4)
    baseline["is_volatile"] = bool(
        len(set(raw_bodies)) > 1
        or baseline["length_jitter"] > 0
        or baseline["dynamic_lines"]
        or baseline["baseline_similarity"] < 0.99
    )
    return baseline


def capture_endpoint_baseline(
    session,
    url: str,
    method: str = "GET",
    headers: dict = None,
    body=None,
    samples: int = 2,
    max_bytes: int = 65536,
    follow_redirects: bool = False,
) -> dict:
    """Issue `samples` baseline requests to calibrate dynamic noise on an endpoint."""
    count = max(1, min(int(samples or 2), 4))
    responses = []
    for _ in range(count):
        try:
            resp = session.request(
                method,
                url,
                headers=headers,
                body=body,
                follow_redirects=follow_redirects,
                max_bytes=max_bytes,
            )
            if resp:
                responses.append(resp)
        except Exception:
            break
    return build_baseline_from_responses(responses, url=url, method=method)


def is_meaningful_diff(
    baseline: dict,
    resp: dict,
    min_extra_bytes: int = 48,
    min_similarity_drop: float = 0.08,
    probe_marker: str = None,
) -> dict:
    """Compare a probe response against a calibrated baseline, ignoring dynamic noise.

    Returns a dict:
        {
            "changed": bool,
            "reason": str,
            "status_changed": bool,
            "length_delta": int,
            "similarity": float,
            "evidence_snippet": str,
        }
    """
    if not baseline or not baseline.get("ok") or not isinstance(resp, dict):
        return {
            "changed": False,
            "reason": "no-baseline",
            "status_changed": False,
            "length_delta": 0,
            "similarity": 1.0,
            "evidence_snippet": "",
        }

    probe_status = resp.get("status")
    probe_raw = str(resp.get("body") or "")
    base_raw = str(baseline.get("raw_sample") or "")

    # 1. Exact reflection of a unique probe marker not present in baseline
    if probe_marker and probe_marker in probe_raw and probe_marker not in base_raw:
        return {
            "changed": True,
            "reason": "marker-reflected",
            "status_changed": bool(
                baseline.get("status_stable") and probe_status != baseline.get("stable_status")
            ),
            "length_delta": abs(len(probe_raw) - baseline.get("length_min", 0)),
            "similarity": 0.0,
            "evidence_snippet": _extract_marker_snippet(probe_raw, probe_marker),
        }

    # 2. Meaningful HTTP status transition (ignore transient 429/503 throttling)
    status_changed = bool(
        baseline.get("status_stable")
        and probe_status is not None
        and probe_status != baseline.get("stable_status")
        and probe_status not in (429, 503)
    )
    if status_changed:
        return {
            "changed": True,
            "reason": f"status-change ({baseline.get('stable_status')}->{probe_status})",
            "status_changed": True,
            "length_delta": abs(len(probe_raw) - baseline.get("length_min", 0)),
            "similarity": 0.0,
            "evidence_snippet": f"HTTP {baseline.get('stable_status')} -> HTTP {probe_status}",
        }

    # 3. Normalized + volatile-line-filtered body comparison
    base_filt = str(baseline.get("filtered_body") or "")
    probe_norm = normalize_dynamic_body(probe_raw)
    probe_filt = _filter_volatile_lines(probe_norm, baseline)

    length_delta = abs(len(probe_filt) - len(base_filt))
    similarity = round(
        difflib.SequenceMatcher(
            None, base_filt[:_DIFF_CHAR_CAP], probe_filt[:_DIFF_CHAR_CAP]
        ).ratio(),
        4,
    )

    jitter = int(baseline.get("length_jitter") or 0)
    base_sim = float(baseline.get("baseline_similarity") or 1.0)
    effective_byte_threshold = max(int(min_extra_bytes), jitter * 3 + 24)
    effective_sim_threshold = max(
        0.25, min(1.0 - float(min_similarity_drop), base_sim - 0.06)
    )

    changed = False
    reason = "unchanged"
    if length_delta >= effective_byte_threshold and similarity < effective_sim_threshold:
        changed = True
        reason = f"body-diff (+{length_delta}B, sim={similarity:.2f})"
    elif similarity < max(0.20, effective_sim_threshold - 0.12) and length_delta >= 12:
        changed = True
        reason = f"content-shift (sim={similarity:.2f}, delta={length_delta}B)"

    snippet = _extract_diff_snippet(base_filt, probe_filt) if changed else ""
    return {
        "changed": changed,
        "reason": reason,
        "status_changed": False,
        "length_delta": length_delta,
        "similarity": similarity,
        "evidence_snippet": snippet,
    }
