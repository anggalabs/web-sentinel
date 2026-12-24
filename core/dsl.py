"""
Safe Pure-Python AST-Based DSL Evaluator for Web-Sentinel Template Engine v4.

Provides Nuclei-compatible declarative response matching expressions such as:
    status_code == 200 && icontains(header_value("content-type"), "json") && len(body) > 20
    (status_code == 200 || status_code == 206) && !contains(body, "Access Denied")
    json_field(body, "status") == "UP" && has_header("x-powered-by")

Security guarantees:
- NEVER calls Python `eval()` or `exec()`.
- Strictly parses via `ast.parse(..., mode="eval")` and walks a minimal node whitelist.
- Forbids attribute access (`a.b`), indexing/subscripts, comprehensions, lambdas,
  dunder identifiers, keyword/starred call arguments, and unbounded string repeats.
- Enforces expression length, AST node count, and function arity limits at both
  validation time (`validate_dsl_expression`) and evaluation time (`eval_dsl_expression`).
"""

import ast
import base64
import hashlib
import json
import re
import warnings
from urllib.parse import quote, unquote

MAX_DSL_LENGTH = 1024
MAX_DSL_NODES = 128
MAX_REPEAT_LEN = 65536

_ALLOWED_COMPARE_OPS = (
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.In,
    ast.NotIn,
)
_ALLOWED_BIN_OPS = (
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.FloorDiv,
    ast.Mod,
)
_ALLOWED_UNARY_OPS = (ast.Not, ast.UAdd, ast.USub)
_ALLOWED_BOOL_OPS = (ast.And, ast.Or)

# Function name -> (min_args, max_args)
DSL_FUNCTION_ARITY = {
    "contains": (2, 2),
    "icontains": (2, 2),
    "contains_any": (2, 32),
    "contains_all": (2, 32),
    "startswith": (2, 2),
    "endswith": (2, 2),
    "regex": (2, 2),
    "len": (1, 1),
    "tolower": (1, 1),
    "toupper": (1, 1),
    "trim": (1, 1),
    "header_value": (1, 1),
    "has_header": (1, 1),
    "to_int": (1, 1),
    "to_str": (1, 1),
    "md5": (1, 1),
    "sha256": (1, 1),
    "base64_encode": (1, 1),
    "base64_decode": (1, 1),
    "url_encode": (1, 1),
    "url_decode": (1, 1),
    "json_field": (2, 2),
}

ALLOWED_DSL_FUNCTIONS = frozenset(DSL_FUNCTION_ARITY.keys())


class DSLError(ValueError):
    """Raised when a DSL expression is syntactically invalid or uses forbidden constructs."""


def _translate_dsl_ops(expr: str) -> str:
    """Translate C/Nuclei boolean operators (`&&`, `||`, unary `!`) outside string literals."""
    out = []
    n = len(expr)
    i = 0
    in_quote = None
    escaped = False

    while i < n:
        ch = expr[i]
        if in_quote is not None:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue

        if ch in ("'", '"'):
            in_quote = ch
            out.append(ch)
            i += 1
            continue

        if ch == "&" and i + 1 < n and expr[i + 1] == "&":
            out.append(" and ")
            i += 2
            continue
        if ch == "|" and i + 1 < n and expr[i + 1] == "|":
            out.append(" or ")
            i += 2
            continue
        if ch == "!" and not (i + 1 < n and expr[i + 1] == "="):
            out.append(" not ")
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out).strip()


def _parse_and_validate(expr: str) -> ast.Expression:
    if not isinstance(expr, str) or not expr.strip():
        raise DSLError("Ekspresi DSL tidak boleh kosong.")
    if len(expr) > MAX_DSL_LENGTH:
        raise DSLError(f"Ekspresi DSL terlalu panjang (maks {MAX_DSL_LENGTH} karakter).")

    translated = _translate_dsl_ops(expr.strip())
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(translated, mode="eval")
    except SyntaxError as exc:
        raise DSLError(f"Sintaks DSL tidak valid: {exc.msg}") from exc

    node_count = 0
    for node in ast.walk(tree):
        node_count += 1
        if node_count > MAX_DSL_NODES:
            raise DSLError(f"Ekspresi DSL terlalu kompleks (maks {MAX_DSL_NODES} AST node).")
        _check_node_allowed(node)

    return tree


def _check_node_allowed(node: ast.AST) -> None:
    if isinstance(node, (ast.Expression, ast.Load)):
        return
    if isinstance(node, ast.Constant):
        if not isinstance(node.value, (type(None), bool, int, float, str)):
            raise DSLError(f"Tipe literal DSL tidak diizinkan: {type(node.value).__name__}")
        return
    if isinstance(node, ast.Name):
        if node.id.startswith("__"):
            raise DSLError(f"Identifier dunder '{node.id}' dilarang di DSL.")
        return
    if isinstance(node, (ast.List, ast.Tuple)):
        return
    if isinstance(node, ast.BoolOp):
        if not isinstance(node.op, _ALLOWED_BOOL_OPS):
            raise DSLError("Operator boolean DSL tidak didukung.")
        return
    if isinstance(node, _ALLOWED_BOOL_OPS):
        return
    if isinstance(node, ast.UnaryOp):
        if not isinstance(node.op, _ALLOWED_UNARY_OPS):
            raise DSLError(f"Operator unary '{type(node.op).__name__}' tidak diizinkan di DSL.")
        return
    if isinstance(node, _ALLOWED_UNARY_OPS):
        return
    if isinstance(node, ast.BinOp):
        if not isinstance(node.op, _ALLOWED_BIN_OPS):
            raise DSLError(f"Operator aritmatika '{type(node.op).__name__}' tidak diizinkan di DSL.")
        return
    if isinstance(node, _ALLOWED_BIN_OPS):
        return
    if isinstance(node, ast.Compare):
        for op in node.ops:
            if not isinstance(op, _ALLOWED_COMPARE_OPS):
                raise DSLError(f"Operator perbandingan '{type(op).__name__}' tidak diizinkan di DSL.")
        return
    if isinstance(node, _ALLOWED_COMPARE_OPS):
        return
    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name):
            raise DSLError("DSL hanya mengizinkan pemanggilan fungsi built-in langsung.")
        fname = node.func.id
        if fname not in DSL_FUNCTION_ARITY:
            raise DSLError(f"Fungsi DSL tidak dikenal atau dilarang: '{fname}'.")
        if node.keywords or any(isinstance(a, ast.Starred) for a in node.args):
            raise DSLError(f"Fungsi DSL '{fname}' tidak mendukung keyword atau starred arguments.")
        min_a, max_a = DSL_FUNCTION_ARITY[fname]
        argc = len(node.args)
        if argc < min_a or argc > max_a:
            raise DSLError(
                f"Fungsi DSL '{fname}' memerlukan {min_a}..{max_a} argumen (diberikan {argc})."
            )
        if fname == "regex" and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            try:
                re.compile(node.args[0].value)
            except re.error as exc:
                raise DSLError(f"Regex DSL tidak valid ({node.args[0].value}): {exc}") from exc
        return

    raise DSLError(f"Konstruksi DSL tidak diizinkan: {type(node).__name__}.")


def validate_dsl_expression(expr: str) -> tuple:
    """Validate a DSL expression for syntax and safety. Returns (is_valid, error_message)."""
    try:
        _parse_and_validate(expr)
        return True, ""
    except DSLError as exc:
        return False, str(exc)


def _to_str(val) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="ignore")
    return str(val)


def _json_field(text, path):
    """Safely extract a dotted field path (e.g. 'data.user.role' or 'items.0.id') from JSON."""
    raw = _to_str(text).strip()
    if not raw or not raw.startswith(("{", "[")):
        return ""
    try:
        cur = json.loads(raw)
    except Exception:
        return ""
    for part in _to_str(path).split("."):
        if part == "":
            continue
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return ""
        else:
            return ""
    return "" if cur is None else cur


def _make_builtins(headers_lower: dict) -> dict:
    def _contains(haystack, needle) -> bool:
        return _to_str(needle) in _to_str(haystack)

    def _icontains(haystack, needle) -> bool:
        return _to_str(needle).lower() in _to_str(haystack).lower()

    def _contains_any(haystack, *needles) -> bool:
        hs = _to_str(haystack)
        return any(_to_str(n) in hs for n in needles)

    def _contains_all(haystack, *needles) -> bool:
        hs = _to_str(haystack)
        return all(_to_str(n) in hs for n in needles)

    def _startswith(text, prefix) -> bool:
        return _to_str(text).startswith(_to_str(prefix))

    def _endswith(text, suffix) -> bool:
        return _to_str(text).endswith(_to_str(suffix))

    def _regex(pattern, text) -> bool:
        try:
            return re.search(_to_str(pattern), _to_str(text)) is not None
        except re.error:
            return False

    def _len(val) -> int:
        if val is None:
            return 0
        if isinstance(val, (str, bytes, list, tuple, dict)):
            return len(val)
        return len(str(val))

    def _to_int(val) -> int:
        try:
            return int(float(val))
        except (ValueError, TypeError):
            return 0

    def _b64_decode(val) -> str:
        try:
            raw = _to_str(val).encode("utf-8")
            pad = (-len(raw)) % 4
            return base64.b64decode(raw + (b"=" * pad)).decode("utf-8", errors="ignore")
        except Exception:
            return ""

    return {
        "contains": _contains,
        "icontains": _icontains,
        "contains_any": _contains_any,
        "contains_all": _contains_all,
        "startswith": _startswith,
        "endswith": _endswith,
        "regex": _regex,
        "len": _len,
        "tolower": lambda s: _to_str(s).lower(),
        "toupper": lambda s: _to_str(s).upper(),
        "trim": lambda s: _to_str(s).strip(),
        "header_value": lambda name: headers_lower.get(_to_str(name).lower(), ""),
        "has_header": lambda name: _to_str(name).lower() in headers_lower,
        "to_int": _to_int,
        "to_str": _to_str,
        "md5": lambda s: hashlib.md5(_to_str(s).encode("utf-8")).hexdigest(),
        "sha256": lambda s: hashlib.sha256(_to_str(s).encode("utf-8")).hexdigest(),
        "base64_encode": lambda s: base64.b64encode(_to_str(s).encode("utf-8")).decode("ascii"),
        "base64_decode": _b64_decode,
        "url_encode": lambda s: quote(_to_str(s), safe=""),
        "url_decode": lambda s: unquote(_to_str(s)),
        "json_field": _json_field,
    }


def _eval_node(node: ast.AST, variables: dict, funcs: dict):
    if isinstance(node, ast.Expression):
        return _eval_node(node.body, variables, funcs)
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return variables.get(node.id, "")
    if isinstance(node, ast.List):
        return [_eval_node(el, variables, funcs) for el in node.elts]
    if isinstance(node, ast.Tuple):
        return tuple(_eval_node(el, variables, funcs) for el in node.elts)
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            result = True
            for val_node in node.values:
                result = _eval_node(val_node, variables, funcs)
                if not result:
                    return result
            return result
        result = False
        for val_node in node.values:
            result = _eval_node(val_node, variables, funcs)
            if result:
                return result
        return result
    if isinstance(node, ast.UnaryOp):
        operand = _eval_node(node.operand, variables, funcs)
        if isinstance(node.op, ast.Not):
            return not bool(operand)
        if isinstance(node.op, ast.UAdd):
            return +operand
        if isinstance(node.op, ast.USub):
            return -operand
    if isinstance(node, ast.BinOp):
        left = _eval_node(node.left, variables, funcs)
        right = _eval_node(node.right, variables, funcs)
        if isinstance(node.op, ast.Add):
            return left + right
        if isinstance(node.op, ast.Sub):
            return left - right
        if isinstance(node.op, ast.Mult):
            if isinstance(left, (str, list, tuple)) and isinstance(right, int):
                if len(left) * max(0, right) > MAX_REPEAT_LEN:
                    raise DSLError("Hasil perkalian sequence DSL melebihi batas aman.")
            elif isinstance(right, (str, list, tuple)) and isinstance(left, int):
                if len(right) * max(0, left) > MAX_REPEAT_LEN:
                    raise DSLError("Hasil perkalian sequence DSL melebihi batas aman.")
            return left * right
        if isinstance(node.op, ast.Div):
            return 0.0 if right == 0 else left / right
        if isinstance(node.op, ast.FloorDiv):
            return 0 if right == 0 else left // right
        if isinstance(node.op, ast.Mod):
            return 0 if right == 0 else left % right
    if isinstance(node, ast.Compare):
        left = _eval_node(node.left, variables, funcs)
        for op, comp_node in zip(node.ops, node.comparators):
            right = _eval_node(comp_node, variables, funcs)
            if isinstance(op, ast.Eq):
                ok = left == right
            elif isinstance(op, ast.NotEq):
                ok = left != right
            elif isinstance(op, ast.Lt):
                ok = left < right
            elif isinstance(op, ast.LtE):
                ok = left <= right
            elif isinstance(op, ast.Gt):
                ok = left > right
            elif isinstance(op, ast.GtE):
                ok = left >= right
            elif isinstance(op, ast.In):
                ok = (_to_str(left) in right) if isinstance(right, str) else (left in right)
            elif isinstance(op, ast.NotIn):
                ok = (_to_str(left) not in right) if isinstance(right, str) else (left not in right)
            else:
                ok = False
            if not ok:
                return False
            left = right
        return True
    if isinstance(node, ast.Call):
        fn = funcs[node.func.id]
        args = [_eval_node(a, variables, funcs) for a in node.args]
        return fn(*args)
    raise DSLError(f"Node DSL tidak didukung saat evaluasi: {type(node).__name__}")


def build_dsl_context(resp: dict, variables: dict = None) -> tuple:
    """Build (variables_dict, headers_lower_dict) from an HTTP response and template vars."""
    headers = resp.get("headers") or {}
    headers_lower = resp.get("headers_lower") or {str(k).lower(): str(v) for k, v in headers.items()}
    all_headers = "\n".join(f"{k}: {v}" for k, v in headers.items())
    body = resp.get("body", "") or ""
    raw_bytes = resp.get("bytes")
    content_length = len(raw_bytes) if raw_bytes is not None else len(body.encode("utf-8", errors="ignore"))
    elapsed = float(resp.get("elapsed", 0.0) or 0.0)

    env = {
        "true": True,
        "false": False,
        "null": None,
        "status_code": int(resp.get("status", 0) or 0),
        "body": body,
        "all_headers": all_headers,
        "header": all_headers,
        "content_length": content_length,
        "duration": elapsed,
        "duration_ms": round(elapsed * 1000.0, 2),
        "content_type": headers_lower.get("content-type", ""),
        "location": headers_lower.get("location", ""),
        "server": headers_lower.get("server", ""),
        "url": resp.get("url", ""),
    }
    for k, v in (variables or {}).items():
        # Preserve valid identifier variable names alongside safe underscore aliases
        ks = str(k)
        if ks.isidentifier() and not ks.startswith("__"):
            env.setdefault(ks, v)
        safe_k = re.sub(r"[^A-Za-z0-9_]", "_", ks)
        if safe_k.isidentifier() and not safe_k.startswith("__"):
            env.setdefault(safe_k, v)
    return env, headers_lower


def eval_dsl_expression(expr: str, resp: dict = None, variables: dict = None, headers_lower: dict = None) -> bool:
    """Safely evaluate a DSL expression against an HTTP response (or raw variables dict)."""
    tree = _parse_and_validate(expr)
    if resp is not None:
        env, hdrs_low = build_dsl_context(resp, variables=variables)
    else:
        env = {"true": True, "false": False, "null": None}
        env.update(variables or {})
        hdrs_low = {str(k).lower(): str(v) for k, v in (headers_lower or {}).items()}
    funcs = _make_builtins(hdrs_low)
    try:
        return bool(_eval_node(tree, env, funcs))
    except (TypeError, ValueError, KeyError, ZeroDivisionError, DSLError):
        return False
