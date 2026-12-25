"""Safe importer for community Nuclei YAML templates (read-only subset).

Community templates are untrusted input: they are parsed as data only
(``core.yaml_lite.load_yaml_text`` -- PyYAML ``safe_load`` when installed,
else the stdlib subset parser), never executed, and converted into the same
normalized dict shape ``modules.templates_scanner`` already evaluates, so
imported rules work with the template scanner, severity/tag/pack filtering
and Critical Hunt without any new execution path.  DSL matchers go through
the existing AST-whitelist validator (``core.dsl``); there is no ``eval``.

Supported subset
----------------
* ``id`` + ``info.{name,severity,description,tags,reference,classification}``
  (``severity: unknown`` maps to ``INFO`` with a warning).
* One ``http`` block (legacy ``requests`` accepted), or several blocks when
  matchers live only on the last block (earlier blocks are read-only setup).
* Read-only methods only: ``GET`` / ``HEAD`` / ``OPTIONS``; a single path or
  a path list (converted to a bounded ``batteringram`` payload matrix);
  simple scalar ``headers`` and a small ``body``; ``redirects``.
* ``payloads`` + ``attack`` (``batteringram``/``pitchfork``/``clusterbomb``)
  with bounded combinations; scalar ``variables`` inlined into request
  fields; ``{{BaseURL}}`` / ``{{RootURL}}`` / payload placeholders and
  ``{{interactsh-url}}`` (rewritten to ``{{oast-url}}``, so callbacks only
  ever go to the operator-configured OAST server).
* Matchers: ``status``, ``word``, ``regex``, ``size``, ``dsl`` (existing safe
  DSL, known variables only), ``negative``, ``case-insensitive``,
  ``condition``, ``part: body|header|all``; an ``interactsh_protocol``
  matcher becomes the internal ``oast`` matcher.
* Regex extractors with non-secret names/patterns (bounded); extracted
  values appear in findings, hence the secret screening below.

Rejected (reported per file with reasons, never partially imported)
--------------------------------------------------------------------
* Executable / non-HTTP protocols: ``code``, ``flow``, ``workflows``,
  ``network``, ``dns``, ``ssl``, ``file``, ``headless``, ``javascript``,
  ``websocket``, ``tcp``/``udp`` and any unknown top-level key.
* Raw/complex requests: ``raw``, ``unsafe``, ``req-condition``, ``fuzzing``,
  ``race``/``pipeline``, cookie-reuse controls, unknown ``http`` keys,
  non-read-only methods (``POST``/``PUT``/``PATCH``/``DELETE``/...),
  absolute off-target URLs, unknown ``{{...}}`` placeholders/helpers.
* Dangerous request content (path/headers/body/payload values): shell/RCE
  and deserialization payloads, SQL write/drop/exfiltration, XXE entities,
  JNDI/LDAP/RMI callbacks, cloud-metadata endpoints, XSS script payloads,
  embedded credentials (``Authorization``/``Cookie`` headers, ``Host`` and
  request-smuggling headers), and templates tagged ``dos`` / ``fuzz`` /
  ``bruteforce`` / ``default-login`` / ``intrusive`` / ``destructive``.
* Unsupported matchers/extractors: ``binary``/``xpath``/``json`` matchers,
  encoded words, DSL with unknown variables/functions, non-regex extractors
  and secret-looking extractors (password/token/key/credential/...).
* Oversized files/templates, invalid schema/DSL/regex, and duplicates of
  built-in (or earlier-imported) templates by id or normalized name.

Nothing is downloaded: the operator supplies local files/directories.
"""

import os
import re

from core.dsl import validate_dsl_expression
from core.yaml_lite import load_yaml_text

__all__ = [
    "convert_nuclei_template",
    "import_nuclei_templates",
    "SUPPORTED_MATCHER_TYPES",
    "REJECTED_TAGS",
]

MAX_FILE_BYTES = 256 * 1024
MAX_FILES = 500
MAX_HTTP_BLOCKS = 4
MAX_PATHS_PER_BLOCK = 8
MAX_MATCHERS = 16
MAX_EXTRACTORS = 4
MAX_PAYLOAD_KEYS = 4
MAX_PAYLOAD_VALUES = 16
MAX_PAYLOAD_COMBINATIONS = 64
MAX_HEADERS = 16
MAX_BODY_CHARS = 4096
MAX_PATH_CHARS = 2048

SUPPORTED_MATCHER_TYPES = {"status", "word", "regex", "dsl", "size"}
READ_ONLY_METHODS = {"GET", "HEAD", "OPTIONS"}
REJECTED_TAGS = {
    "dos", "fuzz", "fuzzing", "bruteforce", "brute-force",
    "default-login", "intrusive", "destructive",
}
_SEVERITIES = {"critical", "high", "medium", "low", "info"}
_ALLOWED_TOP_KEYS = {
    "id", "info", "http", "requests", "variables",
    "stop-at-first-match", "metadata", "digest",
}
_ALLOWED_HTTP_KEYS = {
    "method", "path", "headers", "body", "matchers", "matchers-condition",
    "extractors", "redirects", "max-redirects", "attack", "payloads",
    "stop-at-first-match",
}
_FORBIDDEN_HEADERS = {
    "host", "content-length", "transfer-encoding", "connection",
    "authorization", "cookie", "proxy-authorization", "proxy-connection",
}
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,127}$")
_PLACEHOLDER_RE = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
_SECRET_WORD_RE = re.compile(
    r"(password|passwd|secret|token|api[-_ ]?key|private[-_ ]?key|credential|"
    r"cookie|session|authorization|aws[_-]?secret|access[_-]?key)", re.I)
# Sent-field (path/headers/body/payload) destructive/exploit payload screen.
# Matcher words are response indicators and are intentionally NOT screened.
_DANGEROUS_SENT_PATTERNS = [
    (r"<!ENTITY|<!DOCTYPE[^>]*SYSTEM", "XXE entity payload"),
    (r"\$\{\s*jndi\s*:|ldap://|rmi://|dns://", "JNDI/LDAP/RMI external callback payload"),
    (r"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254",
     "cloud metadata endpoint"),
    (r"(?i)\b(drop\s+(table|database)|truncate\s+table|delete\s+from|insert\s+into|"
     r"update\s+\w+\s+set|alter\s+table|create\s+table|xp_cmdshell|into\s+(out|dump)file|"
     r"load_file\s*\(|union\s+(all\s+)?select)\b", "destructive/exfiltrating SQL payload"),
    (r"(?i)(/bin/(ba)?sh\b|cmd\.exe|powershell|os\.system|subprocess|__import__|"
     r"\bsystem\s*\(|\bexec\s*\(|\beval\s*\(|passthru\s*\(|shell_exec|popen\s*\()",
     "command/code execution payload"),
    (r"\$\(|`[^`]+`|\|\s*(sh|bash|nc|netcat|curl|wget)\b|;\s*(rm|chmod|chown|mkfs|dd)\b|"
     r"&&\s*(curl|wget|nc|sh|bash)\b", "shell command chaining payload"),
    (r"(?i)(__class__|__subclasses__|__builtins__|T\(java|ognl|ysoserial|unserialize\s*\(|"
     r"file_put_contents|move_uploaded_file|unlink\s*\()", "deserialization/file-write payload"),
    (r"(?i)(<script\b|onerror\s*=|onload\s*=|javascript\s*:|<svg[^>]+on\w+\s*=)",
     "XSS script payload"),
]
_DANGEROUS_SENT_RES = [(re.compile(p), why) for p, why in _DANGEROUS_SENT_PATTERNS]
_REDOS_RE = re.compile(r"(\(\?:?[^()]*[*+][^()]*\))[*+]|\\[1-9]")
_DSL_KNOWN_VARS = {
    "status_code", "body", "all_headers", "header", "content_length",
    "duration", "duration_ms", "content_type", "location", "server", "url",
    "true", "false", "null",
}
_DSL_FUNCTIONS = {
    "contains", "icontains", "contains_any", "contains_all", "startswith",
    "endswith", "regex", "len", "tolower", "toupper", "trim", "header_value",
    "has_header", "to_int", "to_str", "md5", "sha256", "base64_encode",
    "base64_decode", "url_encode", "url_decode", "json_field",
}


def _norm_name(name) -> str:
    return re.sub(r"[^a-z0-9]+", " ", str(name or "").lower()).strip()


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _screen_sent(value: str, where: str, errors: list):
    for pattern, why in _DANGEROUS_SENT_RES:
        if pattern.search(value or ""):
            errors.append(f"{where}: rejected {why}.")
            return


def _check_placeholders(value: str, where: str, allowed: set, errors: list) -> str:
    """Validate {{...}} placeholders; rewrite interactsh-url to oast-url."""
    out = value or ""
    for match in _PLACEHOLDER_RE.finditer(out):
        name = match.group(1).strip()
        if name in ("interactsh-url", "oast-url"):
            continue
        if name not in allowed:
            errors.append(f"{where}: unsupported placeholder '{{{{{name}}}}}' rejected.")
    if "{{" in _PLACEHOLDER_RE.sub("", out):
        errors.append(f"{where}: malformed placeholder rejected.")
    return out.replace("{{interactsh-url}}", "{{oast-url}}")


def _inline_matcher_vars(value: str, where: str, variables: dict, errors: list) -> str:
    """Inline scalar template variables in matcher words/regex; reject the rest."""
    out = value
    for vname, vvalue in (variables or {}).items():
        out = out.replace("{{" + vname + "}}", vvalue)
    for match in _PLACEHOLDER_RE.finditer(out):
        errors.append(f"{where}: unsupported placeholder "
                      f"'{{{{{match.group(1).strip()}}}}}' in matcher rejected.")
    return out


def _convert_matcher(raw, idx: int, payload_keys: set, errors: list, warnings: list,
                     variables: dict = None):
    where = f"matcher #{idx + 1}"
    if not isinstance(raw, dict):
        errors.append(f"{where}: must be a mapping.")
        return None
    mtype = str(raw.get("type") or "").strip().lower()
    part = str(raw.get("part") or "body").strip().lower()
    allowed_keys = {
        "type", "part", "condition", "negative", "case-insensitive", "name",
        "status", "words", "regex", "dsl", "size", "internal",
    }
    unknown = set(raw) - allowed_keys
    if unknown and (mtype in SUPPORTED_MATCHER_TYPES or mtype == "dsl"
                    or part.startswith("interactsh")):
        errors.append(f"{where}: unsupported field(s) {sorted(unknown)} rejected.")
        return None
    if raw.get("internal"):
        errors.append(f"{where}: internal-only matcher rejected (semantics unsupported).")
        return None
    # Out-of-band correlation matcher -> internal oast matcher.
    if part.startswith("interactsh"):
        warnings.append(f"{where}: interactsh matcher converted to oast matcher "
                        "(protocol not distinguished).")
        return {"type": "oast"}
    if mtype == "dsl":
        exprs = [str(e) for e in _as_list(raw.get("dsl"))]
        if exprs and all(re.fullmatch(
                r"\s*interactsh_protocol\s*(==|!=)\s*['\"][a-z]+['\"]\s*", e) for e in exprs):
            warnings.append(f"{where}: interactsh_protocol DSL converted to oast matcher.")
            return {"type": "oast"}
    if mtype not in SUPPORTED_MATCHER_TYPES:
        errors.append(f"{where}: unsupported matcher type '{mtype or '?'}' rejected "
                      f"(supported: {', '.join(sorted(SUPPORTED_MATCHER_TYPES))}).")
        return None
    if part not in ("body", "header", "all", "location"):
        errors.append(f"{where}: unsupported part '{part}' rejected.")
        return None
    cond = str(raw.get("condition") or ("and" if mtype == "dsl" else "or")).strip().lower()
    if cond not in ("and", "or"):
        errors.append(f"{where}: condition must be 'and' or 'or'.")
        return None

    out = {"type": mtype, "condition": cond}
    if part != "body":
        out["part"] = part
    if raw.get("negative"):
        out["negative"] = True
    if raw.get("case-insensitive"):
        out["case_insensitive"] = True

    if mtype == "status":
        values = _as_list(raw.get("status"))
        if not values or len(values) > 16 or any(
                not isinstance(v, int) or isinstance(v, bool) or not 100 <= v <= 599
                for v in values):
            errors.append(f"{where}: status matcher needs 1-16 HTTP status codes.")
            return None
        out["values"] = values
    elif mtype == "word":
        words = _as_list(raw.get("words"))
        if not words or len(words) > 32 or any(
                not isinstance(w, str) or not w or len(w) > 512 for w in words):
            errors.append(f"{where}: word matcher needs 1-32 non-empty words (<=512 chars).")
            return None
        out["words"] = [_inline_matcher_vars(w, where, variables, errors) for w in words]
    elif mtype == "regex":
        patterns = _as_list(raw.get("regex"))
        if not patterns or len(patterns) > 16 or any(
                not isinstance(p, str) or not p or len(p) > 512 for p in patterns):
            errors.append(f"{where}: regex matcher needs 1-16 patterns (<=512 chars).")
            return None
        for pat in patterns:
            if _REDOS_RE.search(pat):
                errors.append(f"{where}: regex rejected (nested quantifier/backreference, ReDoS risk).")
                return None
            try:
                re.compile(pat)
            except re.error as exc:
                errors.append(f"{where}: invalid regex ({exc}).")
                return None
        out["regex"] = [_inline_matcher_vars(p, where, variables, errors)
                        for p in patterns]
    elif mtype == "size":
        values = _as_list(raw.get("size"))
        if not values or any(not isinstance(v, int) or isinstance(v, bool) or v < 0
                              for v in values):
            errors.append(f"{where}: size matcher needs non-negative integer sizes.")
            return None
        out["values"] = values
    elif mtype == "dsl":
        exprs = _as_list(raw.get("dsl"))
        if not exprs or len(exprs) > 8 or any(not isinstance(e, str) or not e.strip()
                                               for e in exprs):
            errors.append(f"{where}: dsl matcher needs 1-8 expressions.")
            return None
        for expr in exprs:
            ok, err = validate_dsl_expression(expr)
            if not ok:
                errors.append(f"{where}: unsafe/invalid DSL rejected ({err}).")
                return None
            # Reject variables the internal DSL cannot supply (e.g. nuclei's
            # request/response/matched/header_<name>) instead of silently
            # evaluating them as empty strings.
            no_strings = re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", "''", expr)
            for ident in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", no_strings):
                if ident not in _DSL_KNOWN_VARS and ident not in _DSL_FUNCTIONS \
                        and ident not in payload_keys \
                        and ident not in ("and", "or", "not", "in"):
                    errors.append(f"{where}: unsupported DSL variable '{ident}' rejected.")
                    return None
        out["dsl"] = exprs
    return out


def _convert_extractors(raw_list, errors: list, warnings: list) -> list:
    out = []
    items = _as_list(raw_list)
    if len(items) > MAX_EXTRACTORS:
        errors.append(f"extractors: at most {MAX_EXTRACTORS} supported.")
        return out
    for idx, raw in enumerate(items):
        where = f"extractor #{idx + 1}"
        if not isinstance(raw, dict):
            errors.append(f"{where}: must be a mapping.")
            continue
        if str(raw.get("type") or "regex").strip().lower() != "regex":
            errors.append(f"{where}: only regex extractors are supported.")
            continue
        if set(raw) - {"type", "name", "part", "regex", "group",
                        "case-insensitive", "internal"}:
            errors.append(f"{where}: unsupported field(s) rejected.")
            continue
        name = str(raw.get("name") or "value").strip()
        patterns = _as_list(raw.get("regex"))
        part = str(raw.get("part") or "body").strip().lower()
        group = raw.get("group", 0)
        if _SECRET_WORD_RE.search(name) or any(
                isinstance(p, str) and _SECRET_WORD_RE.search(p) for p in patterns):
            errors.append(f"{where}: secret-looking extractor rejected "
                          "(extracted values would land in reports).")
            continue
        if part not in ("body", "header", "all"):
            errors.append(f"{where}: unsupported part '{part}' rejected.")
            continue
        if not patterns or len(patterns) > 4 or any(
                not isinstance(p, str) or not p or len(p) > 512 for p in patterns):
            errors.append(f"{where}: needs 1-4 regex patterns (<=512 chars).")
            continue
        bad = False
        for pat in patterns:
            if _REDOS_RE.search(pat):
                errors.append(f"{where}: regex rejected (ReDoS risk).")
                bad = True
                break
            try:
                re.compile(pat)
            except re.error as exc:
                errors.append(f"{where}: invalid regex ({exc}).")
                bad = True
                break
        if bad:
            continue
        if not isinstance(group, int) or isinstance(group, bool) or not 0 <= group <= 9:
            errors.append(f"{where}: group must be an integer 0-9.")
            continue
        out.append({"name": name[:64], "part": part, "regex": patterns, "group": group})
    if out:
        warnings.append("extractors: extracted values will appear in findings/reports.")
    return out


def convert_nuclei_template(raw, source_name: str = "") -> dict:
    """Convert one parsed Nuclei template dict to the internal template shape.

    Returns ``{"template": dict|None, "errors": [...], "warnings": [...]}``;
    ``template`` is ``None`` whenever ``errors`` is non-empty (no partial
    import).  Pure data transformation -- nothing is executed or fetched.
    """
    errors, warnings = [], []
    if not isinstance(raw, dict):
        return {"template": None, "errors": ["template must be a YAML mapping."],
                "warnings": warnings}

    unknown_top = set(raw) - _ALLOWED_TOP_KEYS
    if unknown_top:
        errors.append(
            f"unsupported top-level section(s) {sorted(unknown_top)} rejected "
            "(only http/requests templates are imported; code/flow/network/"
            "dns/headless/etc. are never executed).")
    if "digest" in raw:
        warnings.append("digest/signature present but not verified.")

    tid = str(raw.get("id") or "").strip()
    if not _ID_RE.match(tid):
        errors.append("id: missing or invalid (letters/digits/._- only, <=128 chars).")
    info = raw.get("info") if isinstance(raw.get("info"), dict) else {}
    if not info:
        errors.append("info: missing mapping (name/severity required).")
    name = str(info.get("name") or "").strip()
    if not name or len(name) > 256:
        errors.append("info.name: missing or too long (>256 chars).")
    severity_raw = str(info.get("severity") or "").strip().lower()
    if severity_raw == "unknown":
        severity = "INFO"
        warnings.append("info.severity 'unknown' mapped to INFO.")
    elif severity_raw in _SEVERITIES:
        severity = severity_raw.upper()
    else:
        severity = "INFO"
        errors.append(f"info.severity: '{severity_raw or '?'}' not supported "
                      "(critical/high/medium/low/info).")

    tags_raw = info.get("tags", [])
    if isinstance(tags_raw, str):
        tags = [t.strip().lower() for t in tags_raw.split(",") if t.strip()]
    elif isinstance(tags_raw, list):
        tags = [str(t).strip().lower() for t in tags_raw if str(t).strip()]
    else:
        tags = []
        errors.append("info.tags: must be a string or list.")
    tags = [t for t in tags if re.fullmatch(r"[a-z0-9][a-z0-9._\-]{0,63}", t)][:32]
    bad_tags = sorted(set(tags) & REJECTED_TAGS)
    if bad_tags:
        errors.append(f"info.tags: {bad_tags} template(s) rejected as "
                      "destructive/intrusive for safe import.")

    # Scalar variables are inlined into request fields only.
    variables = {}
    raw_vars = raw.get("variables")
    if raw_vars is not None:
        if not isinstance(raw_vars, dict) or len(raw_vars) > 16:
            errors.append("variables: must be a mapping of at most 16 scalars.")
        else:
            for key, value in raw_vars.items():
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-]*", str(key)) \
                        or not isinstance(value, (str, int, float, bool)) \
                        or len(str(value)) > 512:
                    errors.append(f"variables.{key}: only short scalar values supported.")
                else:
                    variables[str(key)] = str(value)
            if variables:
                warnings.append("variables: scalar values inlined into request fields.")

    if "http" in raw and "requests" in raw:
        errors.append("http/requests: provide only one request section.")
    blocks = raw.get("http", raw.get("requests"))
    if isinstance(blocks, dict):
        blocks = [blocks]
    if not isinstance(blocks, list) or not blocks:
        errors.append("http: missing or empty (only HTTP templates are supported).")
        blocks = []
    if len(blocks) > MAX_HTTP_BLOCKS:
        errors.append(f"http: at most {MAX_HTTP_BLOCKS} blocks supported.")

    steps = []
    matchers = []
    extractors = []
    matchers_condition = "and"
    attack = None
    payloads = None
    stop_first = raw.get("stop-at-first-match")

    for b_idx, blk in enumerate(blocks):
        where = f"http block #{b_idx + 1}"
        is_last = b_idx == len(blocks) - 1
        if not isinstance(blk, dict):
            errors.append(f"{where}: must be a mapping.")
            continue
        unknown = set(blk) - _ALLOWED_HTTP_KEYS
        if unknown:
            errors.append(f"{where}: unsupported field(s) {sorted(unknown)} rejected "
                          "(raw/unsafe/fuzzing/req-condition/cookie controls are not imported).")
            continue
        method = str(blk.get("method") or "GET").strip().upper()
        if method not in READ_ONLY_METHODS:
            errors.append(f"{where}: method {method} rejected "
                          "(safe import is read-only: GET/HEAD/OPTIONS).")
            continue
        if blk.get("matchers") and not is_last:
            errors.append(f"{where}: matchers on non-final blocks rejected "
                          "(internal engine matches the final response).")
        if blk.get("extractors") and not is_last:
            errors.append(f"{where}: extractors on non-final blocks rejected.")

        # Payloads matrix (bounded, screened).
        blk_payloads = blk.get("payloads")
        payload_keys = set()
        if blk_payloads is not None:
            if payloads is not None:
                errors.append(f"{where}: payloads on multiple blocks rejected.")
            elif not isinstance(blk_payloads, dict) or not blk_payloads \
                    or len(blk_payloads) > MAX_PAYLOAD_KEYS:
                errors.append(f"{where}: payloads must be a mapping of "
                              f"1-{MAX_PAYLOAD_KEYS} lists.")
            else:
                payloads = {}
                for key, values in blk_payloads.items():
                    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-]*", str(key)):
                        errors.append(f"{where}: invalid payload name '{key}'.")
                        continue
                    values = _as_list(values)
                    if not values or len(values) > MAX_PAYLOAD_VALUES or any(
                            not isinstance(v, (str, int, float, bool))
                            or len(str(v)) > 512 for v in values):
                        errors.append(f"{where}: payload '{key}' needs "
                                      f"1-{MAX_PAYLOAD_VALUES} short scalar values.")
                        continue
                    for v in values:
                        _check_placeholders(
                            str(v), f"{where} payload '{key}'",
                            {"BaseURL", "RootURL"}, errors)
                        _screen_sent(str(v), f"{where} payload '{key}'", errors)
                    payloads[str(key)] = [
                        str(v).replace("{{interactsh-url}}", "{{oast-url}}")
                        for v in values]
                    payload_keys.add(str(key))
                blk_attack = str(blk.get("attack") or
                                 ("batteringram" if len(payloads) == 1 else "pitchfork")).lower()
                if blk_attack not in ("batteringram", "pitchfork", "clusterbomb"):
                    errors.append(f"{where}: unsupported attack mode '{blk_attack}'.")
                else:
                    attack = blk_attack
                    lengths = [len(v) for v in payloads.values()] or [1]
                    combos = (lengths[0] if attack == "batteringram"
                              else min(lengths) if attack == "pitchfork"
                              else _product(lengths))
                    if combos > MAX_PAYLOAD_COMBINATIONS:
                        errors.append(f"{where}: payload combinations {combos} exceed "
                                      f"import cap {MAX_PAYLOAD_COMBINATIONS}.")
        elif blk.get("attack"):
            errors.append(f"{where}: attack without payloads rejected.")

        allowed_placeholders = {"BaseURL", "RootURL", "Hostname", "Host"} | payload_keys

        def render_request_value(value, field):
            text = str(value)
            for vname, vvalue in variables.items():
                text = text.replace("{{" + vname + "}}", vvalue)
            text = _check_placeholders(text, f"{where} {field}",
                                       allowed_placeholders, errors)
            if "{{Hostname}}" in text or "{{Host}}" in text:
                errors.append(f"{where} {field}: Host/Hostname placeholders rejected "
                              "(off-target confusion risk).")
            _screen_sent(text, f"{where} {field}", errors)
            return text

        paths = _as_list(blk.get("path"))
        if not paths or len(paths) > MAX_PATHS_PER_BLOCK or any(
                not isinstance(p, str) or not p.strip() or len(p) > MAX_PATH_CHARS
                for p in paths):
            errors.append(f"{where}: path needs 1-{MAX_PATHS_PER_BLOCK} strings "
                          f"(<= {MAX_PATH_CHARS} chars).")
            paths = []
        clean_paths = []
        for p in paths:
            text = render_request_value(p.strip(), "path")
            stripped = text.replace("{{BaseURL}}", "").replace("{{RootURL}}", "")
            if re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", stripped) or stripped.startswith("//"):
                errors.append(f"{where} path: absolute/off-target URLs rejected; "
                              "use {{{{BaseURL}}}}/path.")
                continue
            if "\\" in stripped:
                errors.append(f"{where} path: backslashes rejected.")
                continue
            if not stripped:
                stripped = "/"
            elif not stripped.startswith("/") and not stripped.startswith("{{"):
                stripped = "/" + stripped
            clean_paths.append(stripped)

        headers = {}
        raw_headers = blk.get("headers")
        if raw_headers is not None:
            if not isinstance(raw_headers, dict) or len(raw_headers) > MAX_HEADERS:
                errors.append(f"{where}: headers must be a mapping of at most {MAX_HEADERS}.")
            else:
                for hname, hvalue in raw_headers.items():
                    hname = str(hname).strip()
                    if not _HEADER_NAME_RE.match(hname):
                        errors.append(f"{where}: invalid header name '{hname}'.")
                        continue
                    if hname.lower() in _FORBIDDEN_HEADERS:
                        errors.append(f"{where}: header '{hname}' rejected "
                                      "(credentials/smuggling/vhost override).")
                        continue
                    if not isinstance(hvalue, (str, int, float)) or len(str(hvalue)) > 1024 \
                            or "\r" in str(hvalue) or "\n" in str(hvalue):
                        errors.append(f"{where}: header '{hname}' value invalid/too long.")
                        continue
                    headers[hname] = render_request_value(hvalue, f"header {hname}")

        body = blk.get("body")
        if body is not None:
            if not isinstance(body, str) or len(body) > MAX_BODY_CHARS:
                errors.append(f"{where}: body must be a string <= {MAX_BODY_CHARS} chars.")
                body = None
            else:
                body = render_request_value(body, "body")

        if blk.get("max-redirects") is not None:
            warnings.append(f"{where}: max-redirects ignored (engine default applies).")
        follow = bool(blk.get("redirects"))
        if stop_first is None and blk.get("stop-at-first-match") is not None:
            stop_first = blk.get("stop-at-first-match")

        if len(clean_paths) > 1:
            if payloads is not None:
                errors.append(f"{where}: multiple paths combined with payloads rejected.")
            elif any("{{" in p for p in clean_paths):
                errors.append(f"{where}: multiple paths with placeholders rejected.")
            else:
                # Nuclei tries each path; internal engine equivalent is a
                # batteringram payload matrix over the path suffixes.
                payloads = {"imported_path": clean_paths}
                attack = "batteringram"
                clean_paths = ["{{imported_path}}"]
                warnings.append(f"{where}: path list converted to bounded payload matrix.")
        for clean_path in clean_paths:
            step = {"method": method, "path": clean_path, "follow_redirects": follow}
            if headers:
                step["headers"] = dict(headers)
            if body is not None:
                step["body"] = body
            steps.append(step)

        if is_last:
            if blk.get("matchers-condition") is not None:
                matchers_condition = str(blk["matchers-condition"]).strip().lower()
                if matchers_condition not in ("and", "or"):
                    errors.append(f"{where}: matchers-condition must be 'and' or 'or'.")
                    matchers_condition = "and"
            raw_matchers = _as_list(blk.get("matchers"))
            if len(raw_matchers) > MAX_MATCHERS:
                errors.append(f"{where}: at most {MAX_MATCHERS} matchers supported.")
            for m_idx, raw_matcher in enumerate(raw_matchers[:MAX_MATCHERS]):
                converted = _convert_matcher(raw_matcher, m_idx, payload_keys,
                                             errors, warnings, variables=variables)
                if converted:
                    matchers.append(converted)
            extractors = _convert_extractors(blk.get("extractors"), errors, warnings)

    if blocks and not matchers and not errors:
        errors.append("matchers: at least one supported matcher is required.")
    if errors:
        return {"template": None, "errors": errors, "warnings": warnings}

    classification = info.get("classification") if isinstance(
        info.get("classification"), dict) else {}
    cwe = classification.get("cwe-id") or classification.get("cwe") or ""
    if isinstance(cwe, list):
        cwe = cwe[0] if cwe else ""
    refs = [str(r) for r in _as_list(info.get("reference"))
            if isinstance(r, str) and r.startswith(("http://", "https://"))][:10]
    if "nuclei-import" not in tags:
        tags = tags + ["nuclei-import"]
    if any(m.get("type") == "oast" for m in matchers) and "oast" not in tags:
        tags.append("oast")

    template = {
        "id": tid,
        "name": name,
        "severity": severity,
        "category": tags[0].title() if tags and tags[0] != "nuclei-import"
                    else "Security Audit",
        "tags": tags,
        "description": str(info.get("description") or "").strip()[:2000],
        "cwe": str(cwe or ""),
        "references": refs,
        "matchers_condition": matchers_condition,
        "matchers": matchers,
        "extractors": extractors,
        "origin": "nuclei-import",
    }
    if info.get("remediation"):
        template["remediation"] = str(info["remediation"]).strip()[:2000]
    if source_name:
        template["file"] = os.path.basename(str(source_name))
    if attack is not None and payloads is not None:
        template["attack"] = attack
        template["payloads"] = payloads
    if stop_first is not None:
        template["stop_at_first_match"] = bool(stop_first)
    if len(steps) == 1:
        template["request"] = steps[0]
    else:
        template["requests"] = steps

    # Final gate: the exact validator the scanner/CLI use for built-ins.
    try:
        from modules.templates_scanner import validate_template
    except Exception:  # pragma: no cover - scanner is part of the repo
        validate_template = None
    if validate_template is not None:
        ok, validation_errors = validate_template(template)
        if not ok:
            return {"template": None,
                    "errors": [f"internal validation: {e}" for e in validation_errors],
                    "warnings": warnings}
    return {"template": template, "errors": [], "warnings": warnings}


def _product(values) -> int:
    total = 1
    for value in values:
        total *= value
    return total


def _collect_files(paths, recursive: bool, max_files: int):
    files, skipped = [], []
    for raw_path in paths:
        path = os.path.expanduser(str(raw_path))
        if os.path.isfile(path):
            if path.lower().endswith((".yaml", ".yml")):
                files.append(path)
            else:
                skipped.append({"source": path,
                                "reason": "not a .yaml/.yml Nuclei template file"})
        elif os.path.isdir(path):
            if recursive:
                for dirpath, dirnames, filenames in os.walk(path):
                    dirnames[:] = sorted(d for d in dirnames
                                         if not d.startswith("."))
                    for fname in sorted(filenames):
                        if fname.lower().endswith((".yaml", ".yml")):
                            files.append(os.path.join(dirpath, fname))
            else:
                for fname in sorted(os.listdir(path)):
                    fpath = os.path.join(path, fname)
                    if os.path.isfile(fpath) and fname.lower().endswith((".yaml", ".yml")):
                        files.append(fpath)
        else:
            skipped.append({"source": path, "reason": "path does not exist"})
    if len(files) > max_files:
        skipped.append({"source": "",
                        "reason": f"file cap {max_files} reached; "
                                  f"{len(files) - max_files} file(s) not examined"})
        files = files[:max_files]
    return files, skipped


def import_nuclei_templates(
    paths,
    existing_templates: list = None,
    include_builtin: bool = True,
    recursive: bool = True,
    max_files: int = MAX_FILES,
    max_file_bytes: int = MAX_FILE_BYTES,
) -> dict:
    """Import local Nuclei YAML file(s)/directory(ies) into internal templates.

    ``paths`` is a path or iterable of paths (files or directories; nothing
    is downloaded).  Duplicates are detected by id (case-insensitive) and
    normalized name against ``existing_templates`` -- or, when that is
    ``None`` and ``include_builtin`` is true, against the bundled templates
    via ``load_templates()`` -- and within the import batch itself.

    Returns ``{"templates": [...], "imported": [{source,id,name,warnings}],
    "rejected": [{source,id,errors}], "duplicates": [{source,id,name,reason}],
    "skipped": [{source,reason}], "warnings": [...],
    "summary": {files_seen, imported, rejected, duplicates, skipped}}``.
    Pass ``result["templates"]`` to ``load_templates(extra_templates=...)`` /
    ``run_template_scanner(extra_templates=...)`` or ``evaluate_template``.
    """
    if isinstance(paths, (str, os.PathLike)):
        paths = [paths]
    paths = list(paths or [])
    if not paths:
        raise ValueError("import_nuclei_templates: at least one file/directory path is required.")
    max_files = max(1, min(int(max_files or MAX_FILES), 5000))
    max_file_bytes = max(1024, min(int(max_file_bytes or MAX_FILE_BYTES), 4 * 1024 * 1024))

    warnings = []
    existing = existing_templates
    if existing is None and include_builtin:
        try:
            from modules.templates_scanner import load_templates
            existing = load_templates()
        except Exception as exc:  # pragma: no cover
            existing = []
            warnings.append(f"built-in templates unavailable for dedupe: {exc}")
    seen_ids = {}
    seen_names = {}
    for tmpl in existing or []:
        if isinstance(tmpl, dict):
            if tmpl.get("id"):
                seen_ids.setdefault(str(tmpl["id"]).lower(), "existing template")
            if tmpl.get("name"):
                seen_names.setdefault(_norm_name(tmpl["name"]), "existing template")

    files, skipped = _collect_files(paths, recursive, max_files)
    templates, imported, rejected, duplicates = [], [], [], []
    for fpath in files:
        try:
            if os.path.getsize(fpath) > max_file_bytes:
                rejected.append({"source": fpath, "id": "",
                                 "errors": [f"file exceeds {max_file_bytes} bytes."]})
                continue
            with open(fpath, "r", encoding="utf-8") as fh:
                text = fh.read()
        except (OSError, UnicodeDecodeError) as exc:
            rejected.append({"source": fpath, "id": "",
                             "errors": [f"cannot read file: {exc}"]})
            continue
        try:
            raw = load_yaml_text(text)
        except Exception as exc:
            rejected.append({"source": fpath, "id": "",
                             "errors": [f"YAML parse failed: {exc}"]})
            continue
        raw_id = str(raw.get("id") or "").strip() if isinstance(raw, dict) else ""
        raw_name = ""
        if isinstance(raw, dict) and isinstance(raw.get("info"), dict):
            raw_name = str(raw["info"].get("name") or "").strip()
        dup_reason = None
        if raw_id and raw_id.lower() in seen_ids:
            dup_reason = f"id already used by {seen_ids[raw_id.lower()]}"
        elif raw_name and _norm_name(raw_name) in seen_names:
            dup_reason = f"name already used by {seen_names[_norm_name(raw_name)]}"
        if dup_reason:
            duplicates.append({"source": fpath, "id": raw_id, "name": raw_name,
                               "reason": dup_reason})
            continue
        result = convert_nuclei_template(raw, source_name=fpath)
        if result["template"] is None:
            rejected.append({"source": fpath, "id": raw_id,
                             "errors": result["errors"]})
            continue
        tmpl = result["template"]
        seen_ids[tmpl["id"].lower()] = f"imported template {tmpl['id']}"
        seen_names[_norm_name(tmpl["name"])] = f"imported template {tmpl['id']}"
        templates.append(tmpl)
        imported.append({"source": fpath, "id": tmpl["id"], "name": tmpl["name"],
                         "warnings": result["warnings"]})

    return {
        "templates": templates,
        "imported": imported,
        "rejected": rejected,
        "duplicates": duplicates,
        "skipped": skipped,
        "warnings": warnings,
        "summary": {
            "files_seen": len(files),
            "imported": len(imported),
            "rejected": len(rejected),
            "duplicates": len(duplicates),
            "skipped": len(skipped),
        },
    }
