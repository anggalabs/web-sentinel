"""Critical Hunt profile, prioritisation, chaining and summary (pure stdlib).

This module is the read-only logic core for a "Critical Hunt" pass over
results Web-Sentinel already produced.  It never probes anything: no network,
no filesystem, no mutation of caller data.  The coordinator (CLI / Web UI)
wires the profile data below into the existing pipeline and decides whether
chain findings are appended to a report.

Existing names this module maps onto (verified against the v5.10.0 tree):

- Module IDs / labels: ``sentinel.MODULE_LABELS`` (``"1"`` .. ``"12"``).
- Reporting profile: ``--profile bugbounty`` / ``--bounty`` (the only
  high-signal choice next to ``appsec``); bugbounty raises the defaults to
  ``--max-sub-scan 15`` and ``--max-pages 60``.
- Template filtering: ``--severity critical,high`` and ``--template-pack``
  with the pack IDs from ``modules.templates_scanner.TEMPLATE_PACKS``.
- Wordlists: ``--wordlist-profile`` IDs from ``core.config.WORDLIST_PROFILES``.
- Auth: ``--auth-profile`` + ``--auth-profile-secondary`` (two accounts are
  required for cross-account BOLA/IDOR in Module 12); opt-in
  ``--authz-write-probes`` / ``--csrf-verify`` / ``--session-replay`` stay
  opt-in here too.
- Findings: the aggregated reporter shape ``{severity, module, title,
  location, detail, confidence, ...}`` (raw module findings with
  ``name``/``type``/``url``/``evidence`` are also accepted).  Confidence uses
  the reporter's three tiers: ``confirmed`` / ``firm`` / ``tentative``.
- Host scoring magnitudes mirror ``modules.web_prober.score_web_host``
  (+25 per high-value token, status/tech bonuses, -25 low-value hosts) and
  DAST vectors use the ``{method, url, param, sibling_fields, content_type}``
  shape built by ``modules.dast_scanner._build_audit_vectors``.

Chain findings deliberately do **not** set ``corroborated_by``:
``core.reporter.normalize_confidence`` upgrades any finding carrying that
field to ``confirmed``, which would silently erase the confidence caps
applied here (a chain is an inference over its ingredients, not a proof).
"""

import re
from urllib.parse import urlparse

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEV_RANK = {name: idx for idx, name in enumerate(SEVERITIES)}
CONFIDENCES = ("confirmed", "firm", "tentative")
_CONF_RANK = {name: idx for idx, name in enumerate(CONFIDENCES)}

CHAIN_TYPES = (
    "ssrf_cloud_metadata",
    "open_redirect_oauth",
    "subdomain_takeover_cookie_scope",
    "exposed_secret_service",
    "bola_excessive_data",
)

# Existing identifiers (see module docstring); kept as data so this core
# module does not import sentinel/modules and stays dependency-free.
_MODULE_LABELS = {
    "1": "Subdomain Enumeration",
    "2": "Port Scanner",
    "3": "Security Headers & Tech",
    "4": "Web Crawler & API Discovery",
    "5": "Directory Fuzzer",
    "6": "Misconfiguration Audit",
    "7": "Template Vulnerability Audit",
    "8": "Threat Intelligence & CVE Hunter",
    "9": "DAST Injection Audit",
    "10": "TLS/SSL Audit",
    "11": "DNS & Email Security",
    "12": "Authentication & Access Control",
}
_KNOWN_TEMPLATE_PACKS = (
    "quick-wins", "cloud-devops", "api-graphql", "modern-cloud-ai",
    "java-spring", "php-cms", "python-web", "secrets-vcs", "v4-dsl",
)
_KNOWN_WORDLIST_PROFILES = ("quick", "api", "cloud", "backup", "full")


# --------------------------------------------------------------------------
# 1. Critical Hunt profile (data the CLI / Web UI can consume)
# --------------------------------------------------------------------------

CRITICAL_HUNT_PROFILE = {
    "name": "critical",
    "label": "Critical Hunt",
    "description": (
        "High-signal pass focused on critical/high impact: template "
        "exposures, DAST injection, auth/access-control, subdomain "
        "takeover, and explicit exploit chaining over existing findings."
    ),
    # Existing --profile choices are appsec|bugbounty; Critical Hunt builds
    # on the bugbounty high-signal reporting filter, it is not a third
    # reporter profile unless the coordinator adds one.
    "base_profile": "bugbounty",
    "severity_floor": "HIGH",
    # The floor governs headline/template selection only.  Lower-severity
    # findings (e.g. a LOW cookie-scope note) must be retained as chain
    # ingredients or chaining silently loses evidence.
    "chain_ingredients_below_floor_retained": True,
    # Focused subset of the existing 1-12 pipeline.  2 (ports), 8 (threat
    # intel) and 10 (TLS) are optional: useful context, low critical yield
    # per request compared with the pathways below.
    "modules": ["1", "3", "4", "5", "6", "7", "9", "11", "12"],
    "optional_modules": ["2", "8", "10"],
    "module_labels": dict(_MODULE_LABELS),
    "pathways": [
        {
            "id": "template-high-critical",
            "label": "Template exposures (high/critical)",
            "modules": ["7"],
            "template_severities": ["critical", "high"],
            "template_packs": ["quick-wins", "secrets-vcs", "cloud-devops", "api-graphql"],
        },
        {
            "id": "dast-injection",
            "label": "DAST injection (SQLi/XSS/LFI/SSTI/SSRF/redirect/cmd)",
            "modules": ["9"],
            "enable_blind": True,
            "vector_order": "core.critical.prioritize_dast_vectors",
        },
        {
            "id": "auth-access-control",
            "label": "Auth & access control (JWT/OAuth/BOLA/BOPLA/BFLA)",
            "modules": ["12"],
            "requires_auth_contexts_for_bola": 2,
        },
        {
            "id": "subdomain-takeover",
            "label": "Subdomain takeover (dangling CNAME + fingerprint)",
            "modules": ["1", "11"],
            "host_order": "core.critical.prioritize_hosts",
        },
        {
            "id": "chaining",
            "label": "Exploit chaining over existing findings (no probing)",
            "modules": [],
            "function": "core.critical.build_critical_chains",
            "chain_types": list(CHAIN_TYPES),
        },
    ],
    # Keys are existing CLI dest names / ScanContext fields.
    "flags": {
        "profile": "bugbounty",
        "severity": ["critical", "high"],
        "template_pack": ["quick-wins", "secrets-vcs", "cloud-devops", "api-graphql"],
        "wordlist_profile": "quick",
        "max_sub_scan": 15,
        "max_pages": 60,
        "max_scripts": 40,
        "no_blind": False,
        # State-changing / active auth probes remain explicit opt-ins.
        "authz_write_probes": False,
        "csrf_verify": False,
        "session_replay": False,
    },
    "budgets": {
        # Aligned with existing bugbounty defaults / DAST runner defaults
        # (blind_vector_limit=12, in-band SSRF budget of 10 vectors).
        "max_sub_scan": 15,
        "max_pages": 60,
        "max_scripts": 40,
        "dast_blind_vector_limit": 12,
        "dast_ssrf_budget": 10,
        # Critical-Hunt prioritisation budgets, applied only through the
        # explicit select_* helpers below (prioritise_* never drops items).
        "prioritized_host_limit": 15,
        "prioritized_vector_limit": None,
    },
    "requires": {
        "auth_contexts_for_bola": 2,
        "auth_profile_flags": ["--auth-profile", "--auth-profile-secondary"],
    },
    "chaining": {
        "enabled": True,
        "function": "core.critical.build_critical_chains",
        "chain_types": list(CHAIN_TYPES),
    },
}


def _deep_copy(value):
    if isinstance(value, dict):
        return {k: _deep_copy(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_deep_copy(v) for v in value]
    return value


def critical_hunt_profile():
    """Return a fresh copy of the Critical Hunt profile dict.

    Shape: ``{name, label, description, base_profile, severity_floor,
    chain_ingredients_below_floor_retained, modules, optional_modules,
    module_labels, pathways, flags, budgets, requires, chaining}`` where
    ``modules``/``optional_modules`` are existing module ID strings,
    ``flags`` keys are existing CLI dest names, and ``pathways`` describes
    each hunt pathway.  Callers may mutate the returned dict freely.
    """
    return _deep_copy(CRITICAL_HUNT_PROFILE)


def validate_critical_profile(profile=None):
    """Return a list of validation errors for a profile dict ([] = valid).

    Checks module IDs, template pack / wordlist IDs and the severity floor
    against the existing catalogues named in the module docstring.
    """
    prof = CRITICAL_HUNT_PROFILE if profile is None else profile
    errors = []
    if not isinstance(prof, dict):
        return ["profile is not a dict"]
    for key in ("modules", "optional_modules"):
        for mod_id in prof.get(key) or []:
            if str(mod_id) not in _MODULE_LABELS:
                errors.append("unknown module id in %s: %r" % (key, mod_id))
    overlap = set(prof.get("modules") or []) & set(prof.get("optional_modules") or [])
    if overlap:
        errors.append("modules also listed optional: %s" % ", ".join(sorted(overlap)))
    floor = str(prof.get("severity_floor") or "").upper()
    if floor not in SEVERITIES:
        errors.append("invalid severity_floor: %r" % (prof.get("severity_floor"),))
    flags = prof.get("flags") or {}
    for pack in flags.get("template_pack") or []:
        if pack not in _KNOWN_TEMPLATE_PACKS:
            errors.append("unknown template pack: %r" % (pack,))
    wordlist = flags.get("wordlist_profile")
    if wordlist and wordlist not in _KNOWN_WORDLIST_PROFILES:
        errors.append("unknown wordlist profile: %r" % (wordlist,))
    for sev in flags.get("severity") or []:
        if str(sev).upper() not in SEVERITIES:
            errors.append("invalid template severity: %r" % (sev,))
    return errors


def meets_severity_floor(finding, severity_floor="HIGH"):
    """True when a finding's severity is at or above ``severity_floor``."""
    floor_rank = _SEV_RANK.get(str(severity_floor or "HIGH").upper(), 1)
    return _SEV_RANK.get(_severity(finding), 4) <= floor_rank


# --------------------------------------------------------------------------
# Shared finding accessors (aggregated reporter shape + raw module shape)
# --------------------------------------------------------------------------

def _text(value, limit=600):
    return str(value or "").strip()[:limit]


def _title(finding):
    return _text(finding.get("title") or finding.get("name") or finding.get("type"))


def _location(finding):
    return _text(
        finding.get("location") or finding.get("url") or finding.get("path")
        or finding.get("host"), 500)


def _detail(finding):
    return _text(
        finding.get("detail") or finding.get("evidence")
        or finding.get("description") or finding.get("evidence_snippet"))


def _severity(finding):
    sev = str((finding or {}).get("severity") or "INFO").strip().upper()
    return sev if sev in _SEV_RANK else "INFO"


def _confidence(finding):
    """Normalise confidence to confirmed/firm/tentative (reporter tiers).

    Mirrors ``core.reporter.normalize_confidence`` keyword handling without
    mutating the finding and without its ``corroborated_by`` upgrade, so a
    chain ingredient keeps the confidence it was actually reported with.
    """
    raw = str(finding.get("confidence") or "").strip().lower()
    if raw in ("confirmed", "high", "certain"):
        return "confirmed"
    if raw in ("tentative", "low", "possible", "speculative"):
        return "tentative"
    if raw == "firm":
        return "firm"
    blob = (_title(finding) + " " + _detail(finding)).lower()
    if any(kw in blob for kw in (
            "anti-csrf", "potential", "dangling", "heuristic", "dom sink",
            "unverified")):
        return "tentative"
    if "oast callback" in blob or "out-of-band" in blob:
        return "confirmed"
    if "verified" in blob and "unverified" not in blob:
        return "confirmed"
    return "firm"


def _weakest_confidence(findings, cap=None):
    worst = max((_CONF_RANK[_confidence(f)] for f in findings), default=2)
    if cap is not None:
        worst = max(worst, _CONF_RANK[cap])
    return CONFIDENCES[worst]


def _host_of(location):
    text = _text(location, 500)
    if not text or text == "-":
        return ""
    if "://" in text:
        try:
            return (urlparse(text).hostname or "").lower()
        except ValueError:
            return ""
    head = text.split("/", 1)[0].split("?", 1)[0].strip("[]").lower()
    if ":" in head:
        head = head.split(":", 1)[0]
    if re.match(r"^[a-z0-9.\-_]+$", head) and ("." in head or head == "localhost"):
        return head
    return ""


def _path_of(location):
    text = _text(location, 500)
    if "://" in text:
        try:
            return (urlparse(text).path or "/").lower()
        except ValueError:
            return ""
    if text.startswith("/"):
        return text.split("?", 1)[0].lower()
    if "/" in text:
        return ("/" + text.split("/", 1)[1].split("?", 1)[0]).lower()
    return ""


def _parent_domain(host):
    labels = [p for p in (host or "").split(".") if p]
    return ".".join(labels[-2:]) if len(labels) >= 2 else (host or "")


def _host_relation(a, b):
    """3=same host, 2=subdomain/parent or siblings, 1=one side unknown, 0=other."""
    if not a or not b:
        return 1
    if a == b:
        return 3
    if a.endswith("." + b) or b.endswith("." + a):
        return 2
    if _parent_domain(a) == _parent_domain(b):
        return 2
    return 0


def _is_chain_finding(finding):
    return bool(finding.get("chain_type")) or _text(finding.get("module")) == "Critical Hunt"


def _usable_ingredients(findings):
    """Deduped, non-chain findings eligible as chain ingredients.

    Findings suppressed only by the bugbounty noise filter
    (``suppressed_reason == "profile:bugbounty"``) stay eligible: that
    filter hides e.g. cookie findings from the headline list, but they are
    exactly the evidence a takeover chain needs.  Findings suppressed for
    any other reason (ignore rules / triage) are respected and excluded.
    """
    best = {}
    order = []
    for idx, finding in enumerate(findings or []):
        if not isinstance(finding, dict) or _is_chain_finding(finding):
            continue
        if finding.get("suppressed"):
            reason = str(finding.get("suppressed_reason") or "")
            if not reason.startswith("profile:"):
                continue
        key = (_title(finding).lower(), _location(finding).lower())
        rank = (_SEV_RANK[_severity(finding)], _CONF_RANK[_confidence(finding)], idx)
        if key not in best:
            best[key] = (rank, finding)
            order.append(key)
        elif rank < best[key][0]:
            best[key] = (rank, finding)
    return [best[key][1] for key in order]


# --------------------------------------------------------------------------
# 2. Asset (host / subdomain) prioritisation
# --------------------------------------------------------------------------

# Same tokens as modules.web_prober._HIGH_VALUE_HOST_TOKENS, plus the extra
# critical-hunt tokens the prober does not know (vpn/git/login/...).
_PROBER_HOST_TOKENS = (
    "admin", "adm", "staging", "stg", "stage", "dev", "uat", "qa", "sandbox",
    "internal", "intranet", "api", "graphql", "swagger", "auth", "sso", "oauth",
    "jenkins", "gitlab", "gitea", "grafana", "kibana", "jira", "confluence",
    "vault", "consul", "sonar", "harbor", "portal", "dashboard", "billing",
    "pay", "upload", "debug", "test", "beta", "preview", "panel", "cms", "corp",
)
_EXTRA_HOST_TOKENS = (
    "vpn", "git", "login", "account", "private", "backup", "database",
    "redis", "elastic", "mongo", "kubernetes", "k8s", "docker", "deploy",
    "prod", "production", "wallet", "checkout", "secure", "remote",
    "gateway", "proxy", "ci", "ops",
)
_HIGH_VALUE_HOST_TOKENS = _PROBER_HOST_TOKENS + _EXTRA_HOST_TOKENS
_LOW_VALUE_HOST_TOKENS = (
    "autodiscover", "spf", "dkim", "dmarc", "bounce", "mx", "ns1", "ns2",
    "static", "assets", "media", "cdn",
)
_HIGH_VALUE_TECH = {
    "Spring Boot", "Laravel", "Django", "FastAPI / Starlette", "WordPress",
    "PHP", "IIS / ASP.NET",
}


def _segments(text):
    return [s for s in re.split(r"[^a-z0-9]+", str(text or "").lower()) if s]


def _token_matches(token, segments):
    for seg in segments:
        if seg == token:
            return True
        # staging2 / api-v2 style suffixes and plurals, without matching
        # unrelated words that merely contain a short token (capital != api).
        if seg.startswith(token) and seg[len(token):].strip("0123456789") in ("", "s", "es"):
            return True
        if len(token) >= 6 and token in seg:
            return True
    return False


def score_critical_host(host_or_service, status=None, title="", tech=None):
    """Score one host for Critical Hunt priority; return ``(score, tags)``.

    Accepts a hostname/URL string or a live-service dict as produced by
    ``modules.web_prober`` (``host``/``url``/``status``/``title``/``tech``/
    ``priority_score``/``tags``).  Magnitudes mirror
    ``score_web_host``: +25 per high-value token, +15 HTTP 200, +20
    auth-gated 401/403, +12 server error, +5 redirect, +10 high-value
    tech, -25 low-value host.  When a service dict already carries the
    prober's ``priority_score`` it is used as the base (no double counting)
    and only the extra Critical Hunt tokens (vpn/git/login/...) are added.
    Tags are deterministic, in token-definition order.
    """
    service = host_or_service if isinstance(host_or_service, dict) else {}
    host = _text(service.get("host") or service.get("url") or host_or_service, 300)
    hostname = _host_of(host) or host.lower().split("/", 1)[0]
    eff_title = title or service.get("title") or ""
    eff_tech = tech if tech is not None else service.get("tech")
    eff_status = status if status is not None else service.get("status")
    segments = _segments(hostname) + _segments(eff_title)

    base = service.get("priority_score")
    if isinstance(base, (int, float)) and not isinstance(base, bool):
        score = int(base)
        tags = [str(t) for t in (service.get("tags") or [])]
        for tok in _EXTRA_HOST_TOKENS:
            if tok not in tags and _token_matches(tok, segments):
                score += 25
                tags.append(tok)
        return score, tags[:8]

    score = 0
    tags = []
    for tok in _HIGH_VALUE_HOST_TOKENS:
        if _token_matches(tok, segments):
            score += 25
            if tok not in tags:
                tags.append(tok)
    first_label = hostname.split(".", 1)[0]
    if first_label in _LOW_VALUE_HOST_TOKENS:
        score -= 25
    try:
        status_int = int(eff_status) if eff_status is not None else 0
    except (TypeError, ValueError):
        status_int = 0
    if status_int == 200:
        score += 15
    elif status_int in (401, 403):
        score += 20
        tags.append("auth-gated")
    elif status_int in (500, 502, 503):
        score += 12
        tags.append("server-error")
    elif status_int in (301, 302, 307, 308):
        score += 5
    if any(t in _HIGH_VALUE_TECH for t in (eff_tech or [])):
        score += 10
    return score, tags[:8]


def _host_label(item):
    if isinstance(item, dict):
        return _text(item.get("host") or item.get("url"), 300)
    return _text(item, 300)


def prioritize_hosts(hosts):
    """Return hosts/services sorted by Critical Hunt priority (best first).

    Nothing is dropped.  Dict inputs are copied and annotated with
    ``critical_score`` / ``critical_tags``; string inputs stay strings.
    Ordering is deterministic: score descending, then host label, then URL,
    then original position.
    """
    decorated = []
    for idx, item in enumerate(hosts or []):
        score, tags = score_critical_host(item)
        if isinstance(item, dict):
            entry = dict(item)
            entry["critical_score"] = score
            entry["critical_tags"] = tags
        else:
            entry = item
        url = _text(item.get("url"), 300) if isinstance(item, dict) else ""
        decorated.append((-score, _host_label(item).lower(), url.lower(), idx, entry))
    decorated.sort(key=lambda row: row[:4])
    return [row[4] for row in decorated]


def select_priority_hosts(hosts, limit):
    """Budget-explicit host selection: top ``limit`` of prioritize_hosts()."""
    if limit is None:
        return prioritize_hosts(hosts)
    limit = int(limit)
    if limit < 0:
        raise ValueError("limit must be >= 0")
    return prioritize_hosts(hosts)[:limit]


# --------------------------------------------------------------------------
# 3. DAST vector prioritisation
# --------------------------------------------------------------------------

# Parameter-name weights.  The top tier is the Critical Hunt list
# (id/url/uri/file/path/template/cmd/command/redirect/next/upload/json/
# api/auth/token); lower tiers reuse the DAST module's own hint families
# (LFI / redirect / SSRF parameter hints in modules.dast_scanner).
_PARAM_WEIGHTS = (
    (60, ("cmd", "command", "exec", "shell")),
    (55, ("template", "file", "path", "upload", "filename", "filepath")),
    (50, ("id", "url", "uri", "redirect", "next", "token", "auth")),
    (45, ("json", "data", "body", "xml", "webhook", "callback")),
    (40, ("api", "proxy", "fetch", "endpoint", "include", "load", "dir",
          "dest", "goto", "return", "continue", "redir", "target", "host",
          "domain", "src", "link", "image", "avatar", "doc", "view",
          "page", "password", "secret", "key", "user", "account", "email")),
    (10, ("q", "query", "search", "name", "title", "comment", "message",
          "content", "text", "input", "value", "lang", "locale", "sort",
          "order", "filter", "type", "format", "ref")),
)
_PARAM_WEIGHT_MAP = {}
for _weight, _names in _PARAM_WEIGHTS:
    for _name in _names:
        _PARAM_WEIGHT_MAP.setdefault(_name, _weight)
# Compound names that tokenisation alone would miss (userId -> user+id is
# handled by camel splitting; userid needs the explicit entry).
_COMPOUND_ID_PARAMS = {
    "userid", "accountid", "orderid", "customerid", "profileid", "objectid",
    "recordid", "itemid", "documentid", "fileid", "invoiceid", "tenantid",
}
_PATH_TOKENS = (
    "api", "admin", "auth", "oauth", "upload", "graphql", "internal",
    "users", "orders", "account", "token", "login", "debug", "actuator",
    "webhook", "import", "export",
)
_WRITE_METHODS = {"POST": 20, "PUT": 20, "PATCH": 20, "DELETE": 25}


def _param_tokens(param):
    raw = str(param or "")
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", raw)
    return [t for t in re.split(r"[^a-z0-9]+", spaced.lower()) if t]


def _param_weight(param):
    tokens = _param_tokens(param)
    compact = "".join(tokens)
    if compact in _COMPOUND_ID_PARAMS:
        return 50, "id"
    best_weight, best_name = 0, ""
    for tok in tokens:
        weight = _PARAM_WEIGHT_MAP.get(tok, 0)
        if weight > best_weight:
            best_weight, best_name = weight, tok
    if best_weight:
        return best_weight, best_name
    # Long tokens embedded in a compound name (redirecturl, uploadfile);
    # short tokens (id/url/api) are exact-token only so "valid"/"curl"
    # do not score as id/url parameters.
    for name, weight in _PARAM_WEIGHT_MAP.items():
        if len(name) >= 4 and name in compact and weight > best_weight:
            best_weight, best_name = weight, name
    return best_weight, best_name


def score_dast_vector(vector):
    """Score one DAST vector; return ``(score, reasons)``.

    ``vector`` is the existing ``{method, url, param, sibling_fields,
    content_type}`` dict (``content_type`` may be ``form``/``json``/``path``
    from the API audit, or ``multipart``/``xml`` from imported traffic).
    High-value parameter names dominate, then write methods, JSON /
    multipart / path-parameter vectors, and high-value URL paths, so e.g.
    ``POST /api/users [json:id]`` and ``GET /go [url]`` both rank far above
    ``GET /search [q]``.  Reasons are deterministic strings such as
    ``"param:url"``, ``"method:POST"``, ``"content_type:json"``.
    """
    vec = vector if isinstance(vector, dict) else {}
    param = _text(vec.get("param") or vec.get("name"), 120)
    method = _text(vec.get("method") or "GET", 16).upper() or "GET"
    content_type = _text(vec.get("content_type") or "form", 40).lower()
    url = _text(vec.get("url") or vec.get("action"), 500)
    score = 0
    reasons = []

    weight, matched = _param_weight(param)
    if weight:
        score += weight
        reasons.append("param:%s" % matched)
    if method in _WRITE_METHODS:
        score += _WRITE_METHODS[method]
        reasons.append("method:%s" % method)
    elif method in ("HEAD", "OPTIONS"):
        score -= 10
        reasons.append("method:%s" % method)

    if content_type == "json":
        score += 20
        reasons.append("content_type:json")
        siblings = vec.get("sibling_fields")
        if isinstance(siblings, dict) and len(siblings) >= 3:
            score += 5
            reasons.append("json:sibling_fields")
    elif "multipart" in content_type:
        score += 30
        reasons.append("content_type:multipart")
    elif content_type == "xml":
        score += 15
        reasons.append("content_type:xml")
    elif content_type == "path" or (param and ("{%s}" % param) in str(vec.get("url_template") or "")):
        score += 25
        reasons.append("path_param")
    elif content_type == "form" and method == "POST":
        score += 5
        reasons.append("content_type:form")

    path_segments = set(_segments(_path_of(url)))
    path_hits = [tok for tok in _PATH_TOKENS if tok in path_segments]
    if path_hits:
        score += min(30, 10 * len(path_hits))
        reasons.extend("path:%s" % tok for tok in path_hits[:3])
    return score, reasons


def prioritize_dast_vectors(vectors):
    """Return DAST vectors sorted by priority (best first), dropping none.

    The same dict objects are returned in a new list.  Sorting is stable:
    equal scores keep their original relative order, so the result is
    deterministic for a given input.  Use :func:`select_dast_vectors` when
    a budget must actually truncate the list.
    """
    items = list(vectors or [])
    decorated = [(-score_dast_vector(vec)[0], idx, vec) for idx, vec in enumerate(items)]
    decorated.sort(key=lambda row: (row[0], row[1]))
    return [row[2] for row in decorated]


def select_dast_vectors(vectors, limit):
    """Budget-explicit vector selection: top ``limit`` prioritised vectors."""
    if limit is None:
        return prioritize_dast_vectors(vectors)
    limit = int(limit)
    if limit < 0:
        raise ValueError("limit must be >= 0")
    return prioritize_dast_vectors(vectors)[:limit]


# --------------------------------------------------------------------------
# 4. Chaining / correlation over existing findings
# --------------------------------------------------------------------------

def _blob(finding):
    return " ".join((_title(finding), _detail(finding), _location(finding))).lower()


def _is_ssrf(f):
    blob = _blob(f)
    return "ssrf" in blob or "server-side request forgery" in blob


def _ssrf_proves_metadata(f):
    blob = _blob(f)
    return (
        ("ami-id" in blob and "instance-id" in blob)
        or "169.254.169.254" in blob
        or "metadata.google" in blob
        or ("cloud metadata" in _title(f).lower())
        or ("imds" in blob and "metadata" in blob)
    )


_CLOUD_CONTEXT_WORDS = (
    "cloud metadata", "imds", "169.254.169.254", "metadata.google",
    "aws credentials", "s3 bucket", "kubeconfig", "terraform state",
    "service account", "gcp metadata", "azure metadata", "instance metadata",
)


def _is_cloud_context(f):
    if _is_ssrf(f):
        return False
    blob = _blob(f)
    return any(word in blob for word in _CLOUD_CONTEXT_WORDS)


def _is_open_redirect(f):
    return "open redirect" in _title(f).lower()


def _is_oauth_context(f):
    blob = _blob(f)
    return any(word in blob for word in (
        "oauth", "oidc", "openid", "/authorize", "authorization endpoint",
        "authorization server"))


def _is_takeover(f):
    title = _title(f).lower()
    return "subdomain takeover" in title or "dangling cname" in title


_SESSION_COOKIE_WORDS = ("session", "sess", "auth", "token", "sso", "jwt", "login")


def _cookie_scope_evidence(f):
    """Return 'explicit', 'session', or '' for cookie/session-scope evidence.

    A generic "Cookie 'theme' Missing Flags" finding proves nothing about
    cookie scope, so it does not qualify: either the finding states a
    domain/scope, or it concerns a session/auth cookie (or a session
    fixation / replay finding) whose tossing from a taken-over subdomain
    is the chain being claimed.
    """
    title = _title(f).lower()
    blob = _blob(f)
    if "cookie" in blob and any(word in blob for word in (
            "domain=", "domain scope", "parent domain", "shared cookie",
            "cookie scope", "scoped to", "domain attribute")):
        return "explicit"
    if "session fixation" in title or "session replay" in title or \
            "post-logout" in title:
        return "session"
    if "cookie" in title and any(word in title for word in _SESSION_COOKIE_WORDS):
        return "session"
    if "session cookie" in blob or "auth cookie" in blob:
        return "session"
    return ""


_SECRET_TITLE_WORDS = (
    "hardcoded secret", "exposed secret", "secret exposure", "credentials exposure",
    "aws credentials", "ssh private", "private key", "kubeconfig",
    "terraform state", "wp-config", "environment variables (.env)",
    ".env exposure", "exposed config", "config exposure", "api key exposed",
    "exposed api key", "npmrc", "pypirc", "firebase", "supabase",
)
_SECRET_PATH_WORDS = (
    "/.env", "/.git/config", "/.aws/credentials", "id_rsa", "/kubeconfig",
    "terraform.tfstate", "wp-config", "/.npmrc", "/.pypirc",
)


def _is_exposed_secret(f):
    title = _title(f).lower()
    if any(word in title for word in _SECRET_TITLE_WORDS):
        return True
    if "secret" in title and any(w in title for w in ("expos", "leak", "hardcoded")):
        return True
    path = _path_of(_location(f))
    return any(word in path for word in _SECRET_PATH_WORDS)


_SERVICE_WORDS = (
    "docker registry", "kubernetes", "jenkins", "gitlab", "grafana",
    "kibana", "elasticsearch", "redis", "mongodb", "mysql", "postgresql",
    "database", "vault", "consul", "firebase", "s3 bucket", "actuator",
    "swagger", "openapi", "graphql", "admin panel", "admin console",
    "api documentation", "api docs", "auth endpoint", "login portal",
    "keycloak", "argocd", "minio", "prometheus", "wordpress", "phpmyadmin",
    "adminer", "supabase", "postgrest",
)
# Secret-type -> service keywords that secret plausibly unlocks.  A generic
# secret (.env / hardcoded) has no hints and may chain with any service on
# the same host; a typed secret (AWS keys) only chains with a matching one.
_SECRET_SERVICE_HINTS = (
    (("aws", "s3"), ("aws", "s3 bucket")),
    (("kube", "kubernetes"), ("kubernetes",)),
    (("docker",), ("docker registry",)),
    (("gitlab",), ("gitlab",)),
    (("github",), ("github",)),
    (("jenkins",), ("jenkins",)),
    (("firebase",), ("firebase",)),
    (("supabase",), ("supabase", "postgrest")),
    (("database", "mysql", "postgres", "mongo", "redis", "elastic"),
     ("database", "mysql", "postgresql", "mongodb", "redis", "elasticsearch")),
    (("jwt",), ("auth endpoint", "login portal", "keycloak", "api")),
    (("vault",), ("vault",)),
    (("wordpress", "wp-config"), ("wordpress",)),
)


def _service_match(secret, candidate):
    """True when candidate is a service finding the secret plausibly unlocks."""
    if candidate is secret or _is_exposed_secret(candidate):
        return False
    cand_blob = (_title(candidate) + " " + _location(candidate)).lower()
    if not any(word in cand_blob for word in _SERVICE_WORDS):
        return False
    secret_blob = _blob(secret)
    hinted = [services for keys, services in _SECRET_SERVICE_HINTS
              if any(key in secret_blob for key in keys)]
    if not hinted:
        return True
    return any(word in cand_blob for services in hinted for word in services)


def _is_bola(f):
    blob = _blob(f)
    return bool(re.search(r"\bbola\b|\bidor\b|object level authorization", blob))


def _is_excessive_data(f):
    blob = _blob(f)
    return any(word in blob for word in (
        "excessive data", "bopla", "object property level",
        "sensitive data", "sensitive properties", "sensitive property")) \
        and not _is_bola(f)


def _best_partner(primary, candidates, min_relation=1):
    """Pick the strongest related partner finding, deterministically."""
    primary_host = _host_of(_location(primary))
    ranked = []
    for cand in candidates:
        if cand is primary:
            continue
        relation = _host_relation(primary_host, _host_of(_location(cand)))
        if relation < min_relation or relation == 0:
            continue
        ranked.append((
            -relation,
            _SEV_RANK[_severity(cand)],
            _CONF_RANK[_confidence(cand)],
            _title(cand).lower(),
            _location(cand).lower(),
            cand,
        ))
    if not ranked:
        return None
    ranked.sort(key=lambda row: row[:5])
    return ranked[0][5]


def _ingredient_ref(finding):
    return {
        "title": _title(finding),
        "location": _location(finding),
        "module": _text(finding.get("module")),
        "severity": _severity(finding),
        "confidence": _confidence(finding),
    }


def _make_chain(chain_type, title, severity, confidence, location,
                ingredients, impact, cwe, remediation):
    refs = [_ingredient_ref(f) for f in ingredients]
    evidence_parts = []
    for ref in refs:
        where = " at %s" % ref["location"] if ref["location"] else ""
        evidence_parts.append("'%s'%s (%s, %s)" % (
            ref["title"] or "finding", where, ref["severity"], ref["confidence"]))
    detail = "Chain evidence: %s. %s" % (" + ".join(evidence_parts), impact)
    locations = []
    for ref in refs:
        if ref["location"] and ref["location"] not in locations:
            locations.append(ref["location"])
    return {
        "severity": severity,
        "module": "Critical Hunt",
        "title": title,
        "name": title,
        "type": chain_type,
        "chain_type": chain_type,
        "location": location,
        "url": location,
        "detail": detail,
        "evidence": detail,
        "evidence_snippet": detail[:180],
        "confidence": confidence,
        "cwe": cwe,
        "remediation": remediation,
        "chain_ingredients": refs,
        "affected_locations": locations[:50],
        "affected_count": len(locations),
    }


def build_critical_chains(findings):
    """Build explicit exploit-chain findings from existing findings only.

    A chain is emitted only when every ingredient finding is present (see
    module docstring for the suppressed-finding rule); nothing is inferred
    from a single generic finding.  At most one chain per (chain type,
    primary finding) is produced, duplicates are removed, the input list
    and its dicts are never mutated, and existing chain findings are
    ignored so re-running over an augmented list is idempotent.

    Chains: ``ssrf_cloud_metadata``, ``open_redirect_oauth``,
    ``subdomain_takeover_cookie_scope``, ``exposed_secret_service`` and
    ``bola_excessive_data``.  Each chain is a reporter-shaped finding
    ``{severity, module: "Critical Hunt", title, name, type, chain_type,
    location, url, detail, evidence, evidence_snippet, confidence, cwe,
    remediation, chain_ingredients, affected_locations, affected_count}``
    sorted by severity, then confidence, then title/location.
    """
    items = _usable_ingredients(findings)
    chains = []
    seen = set()

    def emit(chain, primary):
        key = (chain["chain_type"], _title(primary).lower(),
               _location(primary).lower(), chain["location"].lower())
        if key not in seen:
            seen.add(key)
            chains.append(chain)

    # 1. SSRF + cloud metadata / cloud context.
    cloud_contexts = [f for f in items if _is_cloud_context(f)]
    for primary in [f for f in items if _is_ssrf(f)]:
        if _ssrf_proves_metadata(primary):
            emit(_make_chain(
                "ssrf_cloud_metadata",
                "Chain: SSRF to Cloud Metadata Exposure",
                "CRITICAL", _weakest_confidence([primary]),
                _location(primary), [primary],
                "The SSRF response itself exposed cloud instance metadata, "
                "so cloud credential material reachable from the metadata "
                "service must be assumed compromised until rotated.",
                "CWE-918",
                "Block server-side requests to link-local/metadata "
                "addresses, enforce IMDSv2, and rotate any cloud "
                "credentials the metadata service could have issued.",
            ), primary)
            continue
        partner = _best_partner(primary, cloud_contexts)
        if partner is None:
            continue
        emit(_make_chain(
            "ssrf_cloud_metadata",
            "Chain: SSRF with Cloud Context (Metadata Reachability)",
            "CRITICAL",
            _weakest_confidence([primary, partner], cap="firm"),
            _location(primary), [primary, partner],
            "A confirmed SSRF primitive coexists with cloud context on the "
            "same host, making cloud metadata / credential access the "
            "priority impact to verify manually.",
            "CWE-918",
            "Block server-side requests to link-local/metadata addresses, "
            "enforce IMDSv2, and allowlist outbound destinations.",
        ), primary)

    # 2. Open redirect + OAuth / authorize endpoint.
    oauth_contexts = [f for f in items if _is_oauth_context(f) and not _is_open_redirect(f)]
    for primary in [f for f in items if _is_open_redirect(f)]:
        on_authorize = any(word in _blob(primary) for word in (
            "oauth", "oidc", "/authorize", "openid"))
        partner = None if on_authorize else _best_partner(primary, oauth_contexts)
        if not on_authorize and partner is None:
            continue
        ingredients = [primary] + ([partner] if partner is not None else [])
        blob = " ".join(_blob(f) for f in ingredients)
        severity = "CRITICAL" if ("implicit" in blob or "response_type=token" in blob) else "HIGH"
        emit(_make_chain(
            "open_redirect_oauth",
            "Chain: Open Redirect on OAuth / Authorize Flow",
            severity, _weakest_confidence(ingredients, cap="firm"),
            _location(primary), ingredients,
            "An open redirect coexists with an OAuth/OIDC authorize flow on "
            "the same host; if redirect_uri validation shares the flaw, "
            "authorization codes or tokens can be delivered to an attacker.",
            "CWE-601",
            "Allowlist redirect targets and enforce exact redirect_uri "
            "matching on the authorization server.",
        ), primary)

    # 3. Subdomain takeover + cookie scope / session evidence.
    cookie_findings = [(f, _cookie_scope_evidence(f)) for f in items]
    cookie_findings = [(f, kind) for f, kind in cookie_findings if kind]
    for primary in [f for f in items if _is_takeover(f)]:
        takeover_host = _host_of(_location(primary))
        candidates = []
        for cand, kind in cookie_findings:
            cand_host = _host_of(_location(cand))
            # Scope must be verifiable: the cookie/session host is the
            # takeover host, its parent, or a sibling under the same parent.
            if takeover_host and cand_host and \
                    _host_relation(takeover_host, cand_host) >= 2:
                candidates.append((cand, kind))
            elif kind == "explicit" and takeover_host and \
                    _parent_domain(takeover_host) in _blob(cand):
                candidates.append((cand, kind))
        if not candidates:
            continue
        partner = _best_partner(primary, [c for c, _k in candidates], min_relation=1)
        if partner is None:
            continue
        kind = dict((id(c), k) for c, k in candidates)[id(partner)]
        confirmed_takeover = "confirmed" in _title(primary).lower() or \
            _confidence(primary) == "confirmed"
        severity = "CRITICAL" if (kind == "explicit" and confirmed_takeover) else "HIGH"
        cap = None if kind == "explicit" else "tentative"
        emit(_make_chain(
            "subdomain_takeover_cookie_scope",
            "Chain: Subdomain Takeover with Cookie / Session Scope",
            severity, _weakest_confidence([primary, partner], cap=cap),
            _location(primary), [primary, partner],
            "A take-overable subdomain sits inside the cookie/session scope "
            "evidenced by the partner finding, enabling session cookie "
            "tossing or fixation from attacker-controlled content.",
            "CWE-350",
            "Remove the dangling DNS record, scope cookies to the exact "
            "host (no parent Domain attribute), and rotate sessions.",
        ), primary)

    # 4. Exposed secret / config + related service.
    for primary in [f for f in items if _is_exposed_secret(f)]:
        candidates = [f for f in items if _service_match(primary, f)]
        partner = _best_partner(primary, candidates)
        if partner is None:
            continue
        severity = "CRITICAL" if _severity(primary) in ("CRITICAL", "HIGH") else "HIGH"
        emit(_make_chain(
            "exposed_secret_service",
            "Chain: Exposed Secret / Config with Related Service",
            severity, _weakest_confidence([primary, partner], cap="firm"),
            _location(primary), [primary, partner],
            "Exposed secret/config material coexists with a related "
            "service on the same host; credential validity was not proven, "
            "so treat the secret as compromised and verify manually.",
            "CWE-798",
            "Remove the exposed material, rotate the secret, and audit "
            "the related service for use of the leaked credential.",
        ), primary)

    # 5. BOLA/IDOR + excessive data / BOPLA / sensitive data.
    excessive = [f for f in items if _is_excessive_data(f)]
    for primary in [f for f in items if _is_bola(f)]:
        partner = _best_partner(primary, excessive)
        if partner is None:
            continue
        same_path = _path_of(_location(primary)) and \
            _path_of(_location(primary)) == _path_of(_location(partner))
        severity = "CRITICAL" if (
            _severity(primary) in ("CRITICAL", "HIGH")
            and _severity(partner) in ("CRITICAL", "HIGH")) else "HIGH"
        cap = None if same_path else "firm"
        emit(_make_chain(
            "bola_excessive_data",
            "Chain: BOLA / IDOR with Excessive Data Exposure",
            severity, _weakest_confidence([primary, partner], cap=cap),
            _location(primary), [primary, partner],
            "Cross-account object access coexists with excessive/sensitive "
            "data exposure, so other users' sensitive fields are the "
            "priority impact to verify and remediate together.",
            "CWE-639",
            "Enforce per-object authorization on every read/write and "
            "return only the fields the client needs (BOPLA allowlist).",
        ), primary)

    chains.sort(key=lambda c: (
        _SEV_RANK[c["severity"]], _CONF_RANK[c["confidence"]],
        c["title"].lower(), c["location"].lower()))
    return chains


# --------------------------------------------------------------------------
# 5. Critical Hunt summary + Markdown renderer
# --------------------------------------------------------------------------

def _findings_from_modules(modules):
    """Best-effort raw findings from a reporter ``modules`` dict.

    Only used when the caller does not pass aggregated findings; the
    coordinator should prefer ``Reporter.extract_security_findings()``.
    """
    out = []
    if not isinstance(modules, dict):
        return out
    for mod_name, data in modules.items():
        if not isinstance(data, dict):
            continue
        for raw in data.get("findings") or []:
            if isinstance(raw, dict):
                entry = dict(raw)
                entry.setdefault("module", mod_name)
                out.append(entry)
        if mod_name == "Web Crawler":
            for sec in data.get("exposed_secrets") or []:
                if isinstance(sec, dict):
                    out.append({
                        "severity": sec.get("severity", "MEDIUM"),
                        "module": mod_name,
                        "title": "Hardcoded Secret: %s" % sec.get("type", "Secret"),
                        "location": sec.get("source", ""),
                        "detail": sec.get("evidence", ""),
                        "confidence": "confirmed" if sec.get("confidence") == "high" else "likely",
                    })
        if mod_name == "Security Headers & Tech":
            for ci in data.get("cookie_issues") or []:
                if isinstance(ci, dict):
                    out.append({
                        "severity": "LOW",
                        "module": mod_name,
                        "title": "Cookie '%s' Missing Flags" % ci.get("cookie", ""),
                        "location": data.get("final_url", ""),
                        "detail": ", ".join(ci.get("missing_flags") or []),
                        "confidence": "confirmed",
                    })
    return out


def _count_value(value):
    """Normalise an int / bool / collection count input to int or None."""
    if value is None:
        return None
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, dict):
        return sum(1 for v in value.values() if v)
    if isinstance(value, (list, tuple, set)):
        return len([v for v in value if v])
    return None


_PATHWAY_MODULE_KEYS = (
    ("Template Vulnerability Audit", "template high/critical pathway"),
    ("DAST Injection Audit", "DAST injection pathway"),
    ("Authentication & Access Control", "auth/access-control pathway"),
    ("DNS & Email Security", "subdomain takeover pathway"),
)


def build_critical_summary(findings=None, modules=None, auth_contexts=None,
                           bola_tested=None, coverage=None):
    """Summarise a Critical Hunt pass into a structured dict.

    ``findings`` is the aggregated reporter finding list (derived from
    ``modules`` when omitted).  ``modules`` is the reporter module-results
    dict, used for pathway coverage notes and to derive ``bola_tested``
    from Module 12 when not given.  ``auth_contexts`` is the number of
    configured auth accounts (int, or a collection/dict of contexts) and
    ``bola_tested`` the number of cross-account BOLA probes actually run
    (int/bool/collection); both default to unknown.  ``coverage`` is an
    optional ``core.coverage.assess_scan_coverage`` result.

    Returns ``{profile, severity_floor, critical_confirmed, chains, high,
    coverage_notes, counts, auth}``.  ``critical_confirmed`` / ``high`` are
    the original finding dicts (chain findings excluded, suppressed
    findings excluded); ``counts`` carries flat totals plus
    ``by_severity`` / ``by_confidence``.  When fewer than two auth contexts
    are configured — or BOLA probes demonstrably did not run — a coverage
    note states explicitly that cross-account BOLA was **not tested** and
    must not be read as safe.
    """
    items = list(findings) if findings is not None else _findings_from_modules(modules)
    items = [f for f in items if isinstance(f, dict)]
    headline = [f for f in items if not f.get("suppressed") and not _is_chain_finding(f)]
    chains = build_critical_chains(items)

    def sort_key(f):
        return (_SEV_RANK[_severity(f)], _CONF_RANK[_confidence(f)],
                _title(f).lower(), _location(f).lower())

    critical_confirmed = sorted(
        [f for f in headline
         if _severity(f) == "CRITICAL" and _confidence(f) == "confirmed"],
        key=sort_key)
    high = sorted([f for f in headline if _severity(f) == "HIGH"], key=sort_key)

    by_severity = {sev: 0 for sev in SEVERITIES}
    by_confidence = {conf: 0 for conf in CONFIDENCES}
    for f in headline:
        by_severity[_severity(f)] += 1
        by_confidence[_confidence(f)] += 1
    counts = {
        "total": len(headline),
        "critical": by_severity["CRITICAL"],
        "critical_confirmed": len(critical_confirmed),
        "high": by_severity["HIGH"],
        "medium": by_severity["MEDIUM"],
        "low": by_severity["LOW"],
        "info": by_severity["INFO"],
        "chains": len(chains),
        "chains_critical": sum(1 for c in chains if c["severity"] == "CRITICAL"),
        "chains_high": sum(1 for c in chains if c["severity"] == "HIGH"),
        "by_severity": by_severity,
        "by_confidence": by_confidence,
    }

    auth_count = _count_value(auth_contexts)
    bola_count = _count_value(bola_tested)
    if bola_count is None and isinstance(modules, dict):
        auth_mod = modules.get("Authentication & Access Control")
        if isinstance(auth_mod, dict):
            bola_count = _count_value(auth_mod.get("bola_tested"))

    notes = []
    if bola_count is not None and bola_count > 0:
        bola_coverage = "tested"
    elif auth_count is not None and auth_count < 2:
        bola_coverage = "not_tested"
        notes.append(
            "Cross-account BOLA/IDOR was NOT tested: only %d auth context(s) "
            "configured. Two accounts (--auth-profile and "
            "--auth-profile-secondary) are required; the absence of BOLA "
            "findings is not evidence that object-level authorization is "
            "safe." % auth_count)
    elif bola_count is not None and bola_count == 0:
        bola_coverage = "not_tested"
        notes.append(
            "Cross-account BOLA/IDOR was NOT tested: 0 BOLA probes ran "
            "(bola_tested=0). The absence of BOLA findings is not evidence "
            "that object-level authorization is safe.")
    else:
        bola_coverage = "unknown"
        notes.append(
            "Cross-account BOLA/IDOR coverage is unknown: auth context "
            "count / bola_tested were not provided. Do not treat the "
            "absence of BOLA findings as evidence of safety.")

    if isinstance(modules, dict) and modules:
        for key, pathway in _PATHWAY_MODULE_KEYS:
            if key not in modules:
                notes.append(
                    "No '%s' module result present; the %s is not evidenced "
                    "as having run." % (key, pathway))
    if isinstance(coverage, dict) and coverage.get("status") in ("DEGRADED", "BLOCKED"):
        notes.append("Scan coverage %s (%s/100): %s" % (
            coverage.get("status"), coverage.get("coverage_score", "?"),
            coverage.get("summary") or "results may be incomplete."))
        for warning in coverage.get("warnings") or []:
            notes.append(str(warning))

    return {
        "profile": "critical",
        "severity_floor": CRITICAL_HUNT_PROFILE["severity_floor"],
        "critical_confirmed": critical_confirmed,
        "chains": chains,
        "high": high,
        "coverage_notes": notes,
        "counts": counts,
        "auth": {
            "auth_contexts": auth_count,
            "bola_tested": bola_count,
            "bola_coverage": bola_coverage,
        },
    }


def _md_cell(value, limit=220):
    """Escape scan-derived text for a Markdown table cell / inline span."""
    text = " ".join(str(value or "").split())
    text = text.replace("\\", "\\\\").replace("|", "\\|").replace("`", "\\`")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    return text[:limit]


def _md_finding_rows(findings, limit=20):
    lines = []
    for f in findings[:limit]:
        lines.append("| **%s** | %s | %s | %s | `%s` |" % (
            _md_cell(_severity(f)), _md_cell(_confidence(f)),
            _md_cell(f.get("module") or "-"),
            _md_cell(_title(f) or "Finding"),
            _md_cell(_location(f) or "-", 300)))
    if len(findings) > limit:
        lines.append("| | | | _+%d more_ | |" % (len(findings) - limit))
    return lines


def render_critical_summary_markdown(summary):
    """Render a concise English Markdown Critical Hunt section.

    Accepts the dict from :func:`build_critical_summary` (or a raw findings
    list, which is summarised first).  All scan-derived text is escaped for
    Markdown tables (pipes, backticks, angle brackets, newlines).
    """
    if isinstance(summary, (list, tuple)):
        summary = build_critical_summary(findings=list(summary))
    summary = summary if isinstance(summary, dict) else {}
    counts = summary.get("counts") or {}
    lines = [
        "## Critical Hunt Summary",
        "",
        "- **Confirmed critical:** %d | **High:** %d | **Chains:** %d "
        "(%d critical, %d high) | **Total findings:** %d" % (
            counts.get("critical_confirmed", 0), counts.get("high", 0),
            counts.get("chains", 0), counts.get("chains_critical", 0),
            counts.get("chains_high", 0), counts.get("total", 0)),
        "",
    ]
    sections = (
        ("Confirmed Critical Findings", summary.get("critical_confirmed") or []),
        ("Exploit Chains", summary.get("chains") or []),
        ("High Severity Findings", summary.get("high") or []),
    )
    for heading, findings in sections:
        lines.append("### %s" % heading)
        if findings:
            lines.append("| Severity | Confidence | Module | Finding | Location |")
            lines.append("| :--- | :--- | :--- | :--- | :--- |")
            lines.extend(_md_finding_rows(findings))
            if heading == "Exploit Chains":
                lines.append("")
                for chain in findings[:20]:
                    lines.append("- **%s**: %s" % (
                        _md_cell(_title(chain)), _md_cell(_detail(chain), 400)))
        else:
            lines.append("_None._")
        lines.append("")
    notes = summary.get("coverage_notes") or []
    lines.append("### Coverage Notes")
    if notes:
        lines.extend("- %s" % _md_cell(note, 500) for note in notes)
    else:
        lines.append("_No coverage gaps recorded._")
    lines.append("")
    return "\n".join(lines)
