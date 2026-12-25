"""
Template-Based Vulnerability Scanner Engine v4 (JSON + Nuclei-Compatible YAML).

v4 Capabilities:
- Loads native JSON and YAML/YML detection rules (via PyYAML if installed, else stdlib yaml_lite)
- Normalizes Nuclei-style YAML schemas (id, info.{name,severity,tags,classification}, http[].{method,path,payloads,attack,matchers})
- Matchers: status, word, header/location, regex, size (min/max/values), duration (ms), oast, dsl (safe AST evaluator), negative
- Payloads Matrix: batteringram, pitchfork, and clusterbomb variable substitution with bounded combinations & stop_at_first_match
- Extractors: regex capture groups for reports & step-to-step variable chaining
- Multi-step chained requests (`requests: [...]`), dynamic variables ({{BaseURL}}, {{RootURL}}, {{Hostname}}, {{Host}}, {{oast-url}})
- Generates redacted Proof-of-Concept `poc_curl` reproducers on every hit
- Community template updater (`--update-templates`) with strict schema & DSL validation before installation
"""

import io
import itertools
import json
import os
import re
import sys
import zipfile
from concurrent.futures import as_completed
from urllib.parse import urljoin, urlparse

from core.concurrency import ScanCancelled, ScanThreadPool
from core.config import DEFAULT_TIMEOUT, VERSION
from core.dsl import eval_dsl_expression, validate_dsl_expression
from core.http_client import PersistentSession, build_curl_reproducer, managed_session, normalize_url
from core.ui import Colors, LiveProgress, print_danger, print_info, print_success, print_table, print_warning
from core.yaml_lite import load_yaml_text

VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
VALID_MATCHER_TYPES = {"status", "word", "header", "regex", "size", "duration", "oast", "dsl"}
VALID_ATTACK_MODES = {"batteringram", "pitchfork", "clusterbomb"}
DEFAULT_MAX_PAYLOAD_COMBINATIONS = 64
HARD_MAX_PAYLOAD_COMBINATIONS = 256
TEMPLATE_EXTENSIONS = (".json", ".yaml", ".yml")
_PAYLOAD_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-]*$")

TEMPLATE_PACKS = {
    "quick-wins": {
        "name": "Quick Wins (High-Signal)",
        "description": "Critical & High impact exposures ideal for fast Bug Bounty & CI sweeps.",
        "severities": ["CRITICAL", "HIGH"],
        "tags": ["credentials", "debug", "actuator"],
        "id_tokens": ["env_file", "git_", "aws_credentials", "ssh_private", "backup_sql", "wp_config", "kubeconfig", "terraform_state", "werkzeug", "django_debug", "laravel_debug", "docker_registry", "elasticsearch", "firebase", "s3_bucket"],
    },
    "cloud-devops": {
        "name": "Cloud, Containers & DevOps",
        "description": "Cloud storage, Kubernetes, Docker, CI/CD, Terraform, Consul, Vault, Argo CD, Traefik, MinIO & observability.",
        "tags": ["cloud", "devops", "docker", "kubernetes", "cicd", "terraform", "helm", "consul", "vault", "argocd", "traefik", "minio", "s3", "monitoring"],
        "id_tokens": ["docker", "kube", "helm", "terraform", "consul", "vault", "argocd", "traefik", "minio", "jenkins", "gitlab_ci", "github_actions", "travis_ci", "ansible", "grafana", "kibana", "prometheus", "firebase", "s3_bucket", "aws_credentials"],
    },
    "api-graphql": {
        "name": "API, OpenAPI & GraphQL",
        "description": "Swagger/OpenAPI specs, GraphQL introspection, GraphiQL, Playground/Altair, PostgREST, FastAPI & API docs.",
        "tags": ["api", "graphql", "swagger", "openapi", "docs", "postgrest", "supabase"],
        "id_tokens": ["swagger", "openapi", "graphql", "graphiql", "fastapi", "supabase", "actuator_mappings"],
    },
    "modern-cloud-ai": {
        "name": "Modern Stack, SPA & AI/LLM",
        "description": "AI/LLM endpoints (Ollama, vLLM/OpenAI, MCP), Next.js/Vite dev leaks, Argo CD, Vault, Keycloak, Supabase & Traefik.",
        "tags": ["ai", "llm", "mcp", "vite", "nextjs", "keycloak", "supabase", "argocd", "vault", "traefik", "minio"],
        "id_tokens": ["ollama", "openai_compat", "mcp_", "argocd", "vault", "keycloak", "supabase", "nextjs", "vite", "traefik", "minio"],
    },
    "java-spring": {
        "name": "Java & Spring Boot",
        "description": "Spring Boot Actuator endpoints (heapdump, env, beans, mappings, matrix) & Tomcat.",
        "tags": ["java", "spring", "actuator", "tomcat"],
        "id_tokens": ["spring_actuator", "actuator_", "tomcat", "exposed_config_matrix"],
    },
    "php-cms": {
        "name": "PHP, Laravel, Symfony & WordPress",
        "description": "WordPress, Laravel, Symfony, phpinfo, phpMyAdmin, Adminer & Composer exposures.",
        "tags": ["php", "laravel", "symfony", "wordpress", "composer"],
        "id_tokens": ["wp_", "wordpress", "laravel", "symfony", "phpinfo", "phpmyadmin", "adminer", "composer"],
    },
    "python-web": {
        "name": "Python Web & Frameworks",
        "description": "Django DEBUG pages, Flask/Werkzeug debugger, FastAPI docs & PyPI credentials.",
        "tags": ["python", "django", "flask", "werkzeug", "fastapi"],
        "id_tokens": ["django", "werkzeug", "fastapi", "pypirc"],
    },
    "secrets-vcs": {
        "name": "Secrets, Credentials & Source Control",
        "description": "Leaked .env, .git, .svn, AWS/SSH/npm/PyPI keys, kubeconfig, SQL backups & app configs.",
        "tags": ["credentials", "vcs", "config"],
        "id_tokens": ["env_file", "git_", "svn_", "aws_credentials", "ssh_private", "npmrc", "pypirc", "kubeconfig", "backup_sql", "wp_config", "exposed_config_matrix", "terraform_state"],
    },
    "v4-dsl": {
        "name": "Engine v4 (Matrix & DSL Rules)",
        "description": "Rules powered by Template Engine v4 payloads matrices and safe AST DSL matchers.",
        "tags": ["dsl"],
        "require_v4": True,
    },
}


def _normalize_pack_entry(raw: dict) -> tuple:
    """Validate and normalize a custom pack manifest dict into (pack_id, spec)."""
    if not isinstance(raw, dict):
        return None, None
    pid = re.sub(r"[^a-z0-9._-]+", "-", str(raw.get("id") or "").strip().lower()).strip("-")
    if not pid:
        return None, None
    spec = {
        "name": str(raw.get("name") or pid).strip(),
        "description": str(raw.get("description") or "Custom template pack.").strip(),
        "tags": [str(x).strip().lower() for x in (raw.get("tags") or []) if str(x).strip()],
        "severities": [str(x).strip().upper() for x in (raw.get("severities") or []) if str(x).strip()],
        "id_tokens": [str(x).strip().lower() for x in (raw.get("id_tokens") or raw.get("ids") or []) if str(x).strip()],
        "require_v4": bool(raw.get("require_v4", False)),
        "custom": True,
    }
    return pid, spec


def _parse_pack_manifest_file(fpath: str) -> dict:
    """Load one or more pack definitions from a YAML/JSON manifest file."""
    with open(fpath, "r", encoding="utf-8") as fh:
        raw_text = fh.read()
    if fpath.lower().endswith((".yaml", ".yml")):
        data = load_yaml_text(raw_text)
    else:
        data = json.loads(raw_text)

    entries = []
    if isinstance(data, list):
        entries = data
    elif isinstance(data, dict):
        if isinstance(data.get("packs"), list):
            entries = data["packs"]
        elif isinstance(data.get("packs"), dict):
            for k, v in data["packs"].items():
                if isinstance(v, dict):
                    item = dict(v)
                    item.setdefault("id", k)
                    entries.append(item)
        else:
            entries = [data]

    out = {}
    for entry in entries:
        pid, spec = _normalize_pack_entry(entry)
        if pid:
            spec["source_file"] = fpath
            out[pid] = spec
    return out


def load_custom_template_packs(packs_dirs: list = None) -> dict:
    """Discover custom JSON/YAML template packs from ~/.websentinel/packs and explicit directories."""
    dirs = []
    env_dir = os.environ.get("WEBSENTINEL_PACKS_DIR")
    if env_dir:
        dirs.append(os.path.expanduser(env_dir))
    default_dir = os.path.expanduser("~/.websentinel/packs")
    if default_dir not in dirs:
        dirs.append(default_dir)
    for d in (packs_dirs or []):
        if d:
            exp = os.path.expanduser(str(d))
            if exp not in dirs:
                dirs.append(exp)

    custom = {}
    for d in dirs:
        if os.path.isfile(d) and d.lower().endswith(TEMPLATE_EXTENSIONS):
            try:
                custom.update(_parse_pack_manifest_file(d))
            except Exception:
                pass
            continue
        if not os.path.isdir(d):
            continue
        for fname in sorted(os.listdir(d)):
            if not fname.lower().endswith(TEMPLATE_EXTENSIONS):
                continue
            fpath = os.path.join(d, fname)
            try:
                custom.update(_parse_pack_manifest_file(fpath))
            except Exception:
                pass
    return custom


def get_all_template_packs(packs_dirs: list = None) -> dict:
    """Return merged dict of built-in TEMPLATE_PACKS plus discovered custom packs."""
    merged = {pid: {**spec, "custom": False} for pid, spec in TEMPLATE_PACKS.items()}
    merged.update(load_custom_template_packs(packs_dirs=packs_dirs))
    return merged


def resolve_template_packs(packs, packs_dirs: list = None) -> list:
    """Normalize and validate template pack identifiers (or direct pack manifest paths)."""
    if not packs:
        return []
    raw = [packs] if isinstance(packs, str) else list(packs)
    extra_paths = list(packs_dirs or [])
    tokens = []
    for item in raw:
        s = str(item).strip()
        if not s:
            continue
        exp = os.path.expanduser(s)
        if os.path.isfile(exp) and exp.lower().endswith(TEMPLATE_EXTENSIONS):
            extra_paths.append(exp)
            loaded = _parse_pack_manifest_file(exp)
            for pid in loaded:
                if pid not in tokens:
                    tokens.append(pid)
            continue
        for tok in s.split(","):
            pid = tok.strip().lower()
            if pid and pid not in tokens:
                tokens.append(pid)

    catalog = get_all_template_packs(packs_dirs=extra_paths)
    out = []
    for pid in tokens:
        if pid not in catalog:
            valid = ", ".join(sorted(catalog.keys()))
            raise ValueError(f"Template pack tidak dikenal: '{pid}'. Pilihan: {valid}")
        if pid not in out:
            out.append(pid)
    return out


def template_matches_pack(tmpl: dict, pack_id: str, packs_catalog: dict = None) -> bool:
    """Return True if a normalized template belongs to the specified built-in or custom pack."""
    catalog = packs_catalog if packs_catalog is not None else get_all_template_packs()
    spec = catalog.get(str(pack_id).lower())
    if not spec:
        return False
    if spec.get("require_v4"):
        has_payloads = bool(tmpl.get("payloads"))
        has_dsl = any(str(m.get("type", "")).lower() == "dsl" for m in (tmpl.get("matchers") or []))
        if has_payloads or has_dsl:
            return True
    sev = str(tmpl.get("severity", "")).upper()
    t_tags = {str(x).lower() for x in (tmpl.get("tags") or [])}
    tid = str(tmpl.get("id", "")).lower()

    if spec.get("severities") and sev in spec["severities"] and not spec.get("require_v4"):
        if not spec.get("tags") and not spec.get("id_tokens"):
            return True
    if spec.get("tags") and (t_tags & set(spec["tags"])):
        if spec.get("severities"):
            if sev in spec["severities"]:
                return True
        else:
            return True
    if spec.get("id_tokens") and any(tok in tid for tok in spec["id_tokens"]):
        return True
    return False


def list_template_packs(templates: list = None, extra_dirs: list = None, packs_dirs: list = None) -> list:
    """Return built-in and custom template packs enriched with live matching rule counts."""
    loaded = templates if templates is not None else load_templates(extra_dirs=extra_dirs)
    catalog_map = get_all_template_packs(packs_dirs=packs_dirs)
    catalog = []
    for pid, spec in catalog_map.items():
        matched = [t for t in loaded if template_matches_pack(t, pid, packs_catalog=catalog_map)]
        catalog.append({
            "id": pid,
            "name": spec["name"],
            "description": spec["description"],
            "count": len(matched),
            "custom": bool(spec.get("custom", False)),
            "sample_ids": [t.get("id", "") for t in matched[:6]],
        })
    return catalog


def scaffold_template(
    template_id: str,
    dest_dir: str = None,
    fmt: str = "yaml",
    severity: str = "HIGH",
    path: str = "/.well-known/example-config",
) -> dict:
    """Generate a validated Engine v4 YAML/JSON template starter file."""
    clean_id = re.sub(r"[^a-zA-Z0-9_\-]+", "_", str(template_id or "").strip().lower()).strip("_")
    if not clean_id:
        raise ValueError("Template ID tidak boleh kosong.")
    sev = str(severity or "HIGH").strip().upper()
    if sev not in VALID_SEVERITIES:
        sev = "HIGH"
    title = " ".join(part.capitalize() for part in re.split(r"[_\-]+", clean_id) if part) or clean_id
    dest = os.path.expanduser(dest_dir or "~/.websentinel/templates")
    os.makedirs(dest, exist_ok=True)
    ext = "json" if str(fmt).lower() == "json" else "yaml"
    out_path = os.path.join(dest, f"{clean_id}.{ext}")

    if ext == "json":
        obj = {
            "id": clean_id,
            "name": f"{title} Exposure",
            "severity": sev,
            "category": "Misconfiguration",
            "tags": ["custom", "audit"],
            "description": f"Checks whether {path} exposes sensitive configuration or diagnostic data.",
            "request": {"method": "GET", "path": path},
            "matchers_condition": "and",
            "matchers": [
                {"type": "status", "values": [200]},
                {"type": "dsl", "dsl": ["status_code == 200 && len(body) > 0 && !icontains(body, '<html')"]},
            ],
        }
        content = json.dumps(obj, indent=2) + "\n"
    else:
        content = (
            f"id: {clean_id}\n"
            f"info:\n"
            f"  name: {title} Exposure\n"
            f"  severity: {sev.lower()}\n"
            f"  category: Misconfiguration\n"
            f"  tags: custom,audit,dsl\n"
            f"  description: Checks whether {path} exposes sensitive configuration or diagnostic data.\n"
            f"http:\n"
            f"  - method: GET\n"
            f"    path:\n"
            f"      - \"{{{{BaseURL}}}}{path}\"\n"
            f"    matchers-condition: and\n"
            f"    matchers:\n"
            f"      - type: status\n"
            f"        status:\n"
            f"          - 200\n"
            f"      - type: dsl\n"
            f"        dsl:\n"
            f"          - \"status_code == 200 && len(body) > 0 && !icontains(body, '<html')\"\n"
        )

    parsed = parse_template_text(content, filename=os.path.basename(out_path))
    ok, errs = validate_template(parsed)
    if not ok:
        raise ValueError(f"Generated template failed validation: {'; '.join(errs)}")
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return {"id": clean_id, "path": out_path, "format": ext, "valid": True}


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


def _normalize_matcher(m: dict) -> dict:
    nm = dict(m)
    if "status" in nm and "values" not in nm:
        nm["values"] = nm.pop("status")
    if "case-insensitive" in nm and "case_insensitive" not in nm:
        nm["case_insensitive"] = nm.pop("case-insensitive")
    if "dsl" in nm and isinstance(nm["dsl"], str):
        nm["dsl"] = [nm["dsl"]]
    return nm


def _normalize_step_path(raw_path: str) -> str:
    clean_p = str(raw_path).replace("{{BaseURL}}", "").replace("{{RootURL}}", "")
    if not clean_p:
        return "/"
    if clean_p.startswith(("http://", "https://", "/", "{{")):
        return clean_p
    return "/" + clean_p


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
        if "attack" in out and out["attack"] is not None:
            out["attack"] = str(out["attack"]).strip().lower()
        if "stop-at-first-match" in out and "stop_at_first_match" not in out:
            out["stop_at_first_match"] = bool(out.pop("stop-at-first-match"))
        if isinstance(out.get("matchers"), list):
            out["matchers"] = [_normalize_matcher(m) if isinstance(m, dict) else m for m in out["matchers"]]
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
    matchers = [_normalize_matcher(m) if isinstance(m, dict) else m for m in (raw.get("matchers") or [])]
    extractors = list(raw.get("extractors") or [])
    m_cond = raw.get("matchers_condition") or raw.get("matchers-condition") or "and"
    attack = raw.get("attack")
    payloads = raw.get("payloads")
    stop_first = raw.get("stop_at_first_match")
    if stop_first is None and "stop-at-first-match" in raw:
        stop_first = raw.get("stop-at-first-match")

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

        if blk.get("attack") and not attack:
            attack = blk["attack"]
        if blk.get("payloads") is not None and payloads is None:
            payloads = blk["payloads"]
        if stop_first is None:
            if "stop_at_first_match" in blk:
                stop_first = blk["stop_at_first_match"]
            elif "stop-at-first-match" in blk:
                stop_first = blk["stop-at-first-match"]

        for p in path_list:
            clean_p = _normalize_step_path(p)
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
                matchers.append(_normalize_matcher(m))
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
    if attack is not None:
        out["attack"] = str(attack).strip().lower()
    if payloads is not None:
        out["payloads"] = payloads
    if stop_first is not None:
        out["stop_at_first_match"] = bool(stop_first)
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


def _estimate_payload_combinations(payloads: dict, attack: str = None) -> int:
    if not isinstance(payloads, dict) or not payloads:
        return 1
    lists = [v for v in payloads.values() if isinstance(v, list)]
    if not lists or any(len(v) == 0 for v in lists):
        return 0
    mode = (attack or ("batteringram" if len(lists) == 1 else "pitchfork")).lower()
    if mode == "batteringram":
        return len(lists[0])
    if mode == "pitchfork":
        return min(len(v) for v in lists)
    if mode == "clusterbomb":
        total = 1
        for v in lists:
            total *= len(v)
        return total
    return 0


def expand_payload_matrix(
    payloads: dict = None,
    attack: str = None,
    max_combinations: int = DEFAULT_MAX_PAYLOAD_COMBINATIONS,
) -> list:
    """Expand template `payloads` into a list of variable dicts according to `attack` mode.

    Modes:
    - `batteringram`: iterates values from the primary list and binds each value to every key.
    - `pitchfork`: zips payload lists in lockstep (stops at shortest list).
    - `clusterbomb`: Cartesian product across all payload lists (bounded by `max_combinations`).
    """
    if not payloads or not isinstance(payloads, dict):
        return [{}]

    keys = list(payloads.keys())
    lists = [list(payloads[k]) for k in keys if isinstance(payloads[k], list) and payloads[k]]
    if len(lists) != len(keys):
        return [{}]

    cap = max(1, min(int(max_combinations or DEFAULT_MAX_PAYLOAD_COMBINATIONS), HARD_MAX_PAYLOAD_COMBINATIONS))
    mode = (attack or ("batteringram" if len(keys) == 1 else "pitchfork")).strip().lower()
    combos = []

    if mode == "batteringram":
        for val in lists[0][:cap]:
            combos.append({k: val for k in keys})
    elif mode == "pitchfork":
        for row in itertools.islice(zip(*lists), cap):
            combos.append({k: v for k, v in zip(keys, row)})
    elif mode == "clusterbomb":
        for row in itertools.islice(itertools.product(*lists), cap):
            combos.append({k: v for k, v in zip(keys, row)})
    else:
        return [{}]

    return combos or [{}]


def validate_template(tmpl: dict) -> tuple:
    """Validate a JSON or YAML detection template schema (Engine v4). Returns (is_valid: bool, errors: list)."""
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

    # Validate Engine v4 payloads matrix & attack mode
    attack = norm.get("attack")
    if attack is not None and str(attack).lower() not in VALID_ATTACK_MODES:
        errors.append(
            f"Mode attack tidak valid '{attack}' (pilih: {', '.join(sorted(VALID_ATTACK_MODES))})."
        )

    if "payloads" in norm and norm["payloads"] is not None:
        payloads = norm["payloads"]
        if not isinstance(payloads, dict) or not payloads:
            errors.append("Field 'payloads' harus berupa mapping non-kosong (nama_var -> list nilai).")
        else:
            for pkey, pvals in payloads.items():
                if not isinstance(pkey, str) or not _PAYLOAD_KEY_RE.match(pkey):
                    errors.append(f"Nama variabel payload tidak valid: '{pkey}'.")
                if not isinstance(pvals, list) or not pvals:
                    errors.append(f"Payload '{pkey}' harus berupa list non-kosong.")
                elif any(isinstance(v, (dict, list)) for v in pvals):
                    errors.append(f"Nilai di dalam payload '{pkey}' harus berupa skalar (string/angka/bool).")
            est = _estimate_payload_combinations(payloads, attack=attack)
            if est > HARD_MAX_PAYLOAD_COMBINATIONS:
                errors.append(
                    f"Kombinasi matrix payloads terlalu besar ({est} > batas {HARD_MAX_PAYLOAD_COMBINATIONS})."
                )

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
            if mtype == "dsl":
                dsl_list = m.get("dsl")
                if isinstance(dsl_list, str):
                    dsl_list = [dsl_list]
                if not isinstance(dsl_list, list) or not dsl_list:
                    errors.append(f"DSL matcher #{idx + 1} wajib memiliki list ekspresi pada field 'dsl'.")
                else:
                    for expr in dsl_list:
                        ok_dsl, err_dsl = validate_dsl_expression(expr)
                        if not ok_dsl:
                            errors.append(f"DSL matcher #{idx + 1} tidak valid: {err_dsl}")

    return len(errors) == 0, errors


def load_templates(
    templates_dir: str = None,
    extra_dirs: list = None,
    tags: list = None,
    severities: list = None,
    packs: list = None,
    packs_dirs: list = None,
    extra_templates: list = None,
) -> list:
    """Load JSON & YAML templates from bundled + optional extra dirs with pack/tag/severity filtering.

    ``extra_templates`` are already-normalized template dicts (e.g. from
    ``core.nuclei_import.import_nuclei_templates``); they are merged after
    file templates (existing ids win) and before pack/tag/severity filters,
    so imported rules participate in Critical Hunt selection like built-ins.
    """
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

    for tmpl in extra_templates or []:
        if not isinstance(tmpl, dict):
            continue
        norm = normalize_template(tmpl)
        if not isinstance(norm, dict):
            continue
        tid = norm.get("id")
        if not tid or str(tid).lower() in {str(x).lower() for x in seen_ids}:
            continue
        ok, _ = validate_template(norm)
        if not ok:
            continue
        seen_ids.add(tid)
        templates.append(norm)

    if packs:
        extra_pack_paths = list(packs_dirs or [])
        for p in ([packs] if isinstance(packs, str) else list(packs)):
            exp = os.path.expanduser(str(p).strip())
            if os.path.isfile(exp) and exp.lower().endswith(TEMPLATE_EXTENSIONS):
                extra_pack_paths.append(exp)
        pack_catalog = get_all_template_packs(packs_dirs=extra_pack_paths)
        pack_ids = resolve_template_packs(packs, packs_dirs=extra_pack_paths)
        if pack_ids:
            templates = [
                t for t in templates
                if any(template_matches_pack(t, pid, packs_catalog=pack_catalog) for pid in pack_ids)
            ]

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
            out = out.replace("{{" + str(k) + "}}", str(v))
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


def _eval_single_matcher(
    resp: dict,
    matcher: dict,
    oast_client=None,
    oast_token: str = None,
    variables: dict = None,
) -> bool:
    mtype = matcher.get("type", "").lower()
    default_cond = "and" if mtype == "dsl" else "or"
    cond = matcher.get("condition", default_cond).lower()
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

    elif mtype == "dsl":
        exprs = matcher.get("dsl") or []
        if isinstance(exprs, str):
            exprs = [exprs]
        checks = []
        for expr in exprs:
            try:
                checks.append(eval_dsl_expression(expr, resp=resp, variables=variables))
            except Exception:
                checks.append(False)
        matched = _match_condition(checks, cond)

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


def _build_finding(
    tmpl: dict,
    last_resp: dict,
    last_method: str,
    last_path: str,
    last_url: str,
    last_headers,
    last_body,
    payload_combo: dict = None,
) -> dict:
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
    if payload_combo:
        finding["matched_payloads"] = dict(payload_combo)
    extracted = _run_extractors(last_resp, tmpl.get("extractors", []))
    if extracted:
        finding["extracted"] = extracted
    return finding


def evaluate_template_all(
    session: PersistentSession,
    base_url: str,
    template: dict,
    oast_client=None,
    cancel_event=None,
    stop_at_first_match: bool = None,
) -> list:
    """Execute single/multi-step + payloads-matrix JSON/YAML template and return matching findings."""
    tmpl = normalize_template(template)
    matchers = tmpl.get("matchers", [])
    if not matchers:
        return []

    uses_oast = _template_uses_oast(tmpl)
    if uses_oast and (oast_client is None or not oast_client.enabled):
        return []

    parsed = urlparse(base_url)
    root_url = f"{parsed.scheme}://{parsed.netloc}"
    base_vars = {
        "BaseURL": base_url.rstrip("/"),
        "RootURL": root_url,
        "Hostname": parsed.hostname or "",
        "Host": parsed.netloc or parsed.hostname or "",
    }

    steps = tmpl.get("requests")
    if not isinstance(steps, list) or not steps:
        steps = [tmpl.get("request", {})]

    combos = expand_payload_matrix(
        tmpl.get("payloads"),
        attack=tmpl.get("attack"),
        max_combinations=tmpl.get("max_payload_combinations", DEFAULT_MAX_PAYLOAD_COMBINATIONS),
    )
    if stop_at_first_match is None:
        stop_first = tmpl.get("stop_at_first_match", True)
    else:
        stop_first = bool(stop_at_first_match)

    cond = tmpl.get("matchers_condition", "and").lower()
    findings = []

    for combo in combos:
        if cancel_event is not None and cancel_event.is_set():
            break

        variables = dict(base_vars)
        if combo:
            variables.update(combo)

        oast_token = None
        if uses_oast:
            oast_token, cb_url = oast_client.register_probe(
                f"Template: {tmpl.get('name', tmpl.get('id', 'oast'))}",
                base_url,
            )
            variables["oast-url"] = cb_url
            variables["interactsh-url"] = cb_url

        last_resp = None
        last_method = "GET"
        last_path = "/"
        last_url = base_url
        last_headers = None
        last_body = None
        failed_step = False

        for step in steps:
            method = _render_vars(step.get("method", "GET"), variables)
            raw_path = _render_vars(step.get("path", "/"), variables)
            path = raw_path if str(raw_path).startswith(("http://", "https://", "/")) else ("/" + str(raw_path))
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
                failed_step = True
                break

            last_resp = resp
            last_method = method
            last_path = path
            last_url = target_url
            last_headers = headers
            last_body = body
            if step.get("extract_vars"):
                _extract_step_vars(resp, step["extract_vars"], variables)

        if failed_step or last_resp is None:
            continue

        results = [
            _eval_single_matcher(
                last_resp, m, oast_client=oast_client, oast_token=oast_token, variables=variables
            )
            for m in matchers
        ]
        is_hit = all(results) if cond == "and" else any(results)
        if is_hit:
            findings.append(
                _build_finding(
                    tmpl,
                    last_resp,
                    last_method,
                    last_path,
                    last_url,
                    last_headers,
                    last_body,
                    payload_combo=combo if combo else None,
                )
            )
            if stop_first:
                break

    return findings


def evaluate_template(session: PersistentSession, base_url: str, template: dict, oast_client=None):
    """Execute single/multi-step/matrix JSON/YAML template and return the first matching finding or None."""
    hits = evaluate_template_all(
        session,
        base_url,
        template,
        oast_client=oast_client,
        stop_at_first_match=True,
    )
    return hits[0] if hits else None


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
    packs: list = None,
    packs_dirs: list = None,
    oast_client=None,
    cancel_event=None,
    use_async: bool = False,
    extra_templates: list = None,
):
    """Main runner for Template Vulnerability Scanner v4 (JSON + YAML · Payloads Matrix + DSL).

    ``extra_templates``: normalized imported template dicts (see
    ``core.nuclei_import``) merged via ``load_templates``.
    """
    base_url = normalize_url(base_url)
    if not base_url.endswith("/"):
        base_url += "/"

    templates = load_templates(
        templates_dir=templates_dir,
        extra_dirs=extra_templates_dirs,
        tags=tags,
        severities=severities,
        packs=packs,
        packs_dirs=packs_dirs,
        extra_templates=extra_templates,
    )
    print_info(f"Loaded {len(templates)} security templates (Engine v4 · JSON + YAML).")
    print_info(f"Executing Template Vulnerability Audit on: {Colors.BOLD}{base_url}{Colors.RESET}")

    findings = []

    def _record_hits(hits: list):
        for res in hits or []:
            findings.append(res)
            sev = res["severity"]
            ext_info = f" ({', '.join(res['extracted'][:2])})" if res.get("extracted") else ""
            if sev == "CRITICAL":
                print_danger(f"[{sev}] {res['name']} -> {res['url']}{ext_info}")
            elif sev == "HIGH":
                print_warning(f"[{sev}] {res['name']} -> {res['url']}{ext_info}")
            else:
                print_info(f"[{sev}] {res['name']} -> {res['url']}{ext_info}")

    with managed_session(session, timeout=timeout, proxy_url=proxy, follow_redirects=False,
                         cancel_event=cancel_event) as sess:
        # Optional stdlib async batch fast-path for single-step, non-OAST, non-proxy templates
        async_candidates = []
        sync_templates = []
        can_async = (
            bool(use_async)
            and not sess.proxy_url
            and not sess.http2_requested
            and sess.reauth_callback is None
        )
        if can_async:
            for tmpl in templates:
                norm = normalize_template(tmpl)
                steps = norm.get("requests")
                is_single = not isinstance(steps, list) or len(steps) <= 1
                if is_single and not norm.get("payloads") and not _template_uses_oast(norm):
                    async_candidates.append(norm)
                else:
                    sync_templates.append(tmpl)
        else:
            sync_templates = list(templates)

        if async_candidates and not (cancel_event is not None and cancel_event.is_set()):
            try:
                from core.async_http import run_async_batch
            except Exception:
                sync_templates = list(templates)
                async_candidates = []
            else:
                parsed = urlparse(base_url)
                root_url = f"{parsed.scheme}://{parsed.netloc}"
                base_vars = {
                    "BaseURL": base_url.rstrip("/"),
                    "RootURL": root_url,
                    "Hostname": parsed.hostname or "",
                    "Host": parsed.netloc or parsed.hostname or "",
                }
                specs = []
                spec_meta = []
                for norm in async_candidates:
                    step = (norm.get("requests") or [norm.get("request", {})])[0]
                    method = _render_vars(step.get("method", "GET"), base_vars)
                    raw_path = _render_vars(step.get("path", "/"), base_vars)
                    path = raw_path if str(raw_path).startswith(("http://", "https://", "/")) else ("/" + str(raw_path))
                    target_url = path if path.startswith(("http://", "https://")) else urljoin(base_url, path)
                    headers = _render_vars(step.get("headers"), base_vars)
                    body = _render_vars(step.get("body"), base_vars)
                    follow = bool(step.get("follow_redirects", False))
                    specs.append({
                        "method": method,
                        "url": target_url,
                        "headers": headers,
                        "body": body,
                        "follow_redirects": follow,
                    })
                    spec_meta.append((norm, method, path, target_url, headers, body))

                responses = run_async_batch(
                    specs,
                    concurrency=max(16, min(int(threads or 15) * 3, 64)),
                    timeout=sess.timeout,
                    delay=sess.delay,
                    default_headers=sess.default_headers,
                    user_agent=sess.user_agent,
                    telemetry=sess.telemetry,
                    cancel_event=cancel_event,
                )
                for resp, (norm, method, path, target_url, headers, body) in zip(responses, spec_meta):
                    if not resp or not resp.get("status"):
                        continue
                    matchers = norm.get("matchers", [])
                    if not matchers:
                        continue
                    cond = norm.get("matchers_condition", "and").lower()
                    results = [
                        _eval_single_matcher(resp, m, variables=base_vars)
                        for m in matchers
                    ]
                    if all(results) if cond == "and" else any(results):
                        _record_hits([_build_finding(norm, resp, method, path, target_url, headers, body)])

        if sync_templates and not (cancel_event is not None and cancel_event.is_set()):
            with LiveProgress("Evaluating templates", len(sync_templates), unit="tpl") as prog:
                with ScanThreadPool(max_workers=threads, cancel_event=cancel_event) as executor:
                    futures = {
                        executor.submit(evaluate_template_all, sess, base_url, tmpl, oast_client, cancel_event): tmpl
                        for tmpl in sync_templates
                    }
                    for future in as_completed(futures):
                        if cancel_event is not None and cancel_event.is_set():
                            break
                        try:
                            hits = future.result()
                        except ScanCancelled:
                            break
                        if hits:
                            prog.finish()
                            _record_hits(hits)
                        prog.update(1)

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda x: sev_order.get(x["severity"], 5))

    table_rows = []
    for f in findings:
        sev_color = Colors.RED if f["severity"] == "CRITICAL" else Colors.YELLOW if f["severity"] == "HIGH" else Colors.CYAN
        colored_sev = f"{sev_color}{f['severity']}{Colors.RESET}"
        table_rows.append([colored_sev, f["name"], f["path"], f["category"]])

    if findings:
        print_danger(f"Identified {len(findings)} potential security vulnerabilities:")
        print_table(["Severity", "Vulnerability Name", "Matched Path", "Category"], table_rows)
    else:
        print_success("No template vulnerabilities detected matching loaded rules.")

    return {
        "templates_tested": len(templates),
        "vulnerabilities_found": len(findings),
        "findings": findings,
        "engine_version": "v4",
        "async_used": bool(use_async and can_async and async_candidates),
    }
