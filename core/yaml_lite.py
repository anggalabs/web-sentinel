"""
Lightweight YAML loader for Web-Sentinel's Hybrid Core.

If `PyYAML` (`pip install web-sentinel[yaml]`) is installed, delegates to `yaml.safe_load`.
Otherwise falls back to a clean pure-Python YAML-subset parser supporting mappings,
nested blocks, sequences of scalars/mappings, inline flow arrays/objects, quoted strings,
booleans, numbers, block scalars (| / >), and comments — covering Web-Sentinel and
Nuclei-style detection templates with zero external dependencies.
"""

import json
import re

_NUM_INT = re.compile(r"^-?\d+$")
_NUM_FLT = re.compile(r"^-?\d+\.\d+$")


def _strip_comment(line: str) -> str:
    """Strip unquoted `# comment` suffix from a YAML line."""
    in_s = False
    in_d = False
    esc = False
    for idx, ch in enumerate(line):
        if esc:
            esc = False
            continue
        if ch == "\\" and in_d:
            esc = True
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _split_top_level(text: str, sep: str = ",") -> list:
    parts = []
    buf = []
    depth = 0
    in_s = False
    in_d = False
    esc = False
    for ch in text:
        if esc:
            buf.append(ch)
            esc = False
            continue
        if ch == "\\" and in_d:
            buf.append(ch)
            esc = True
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
            buf.append(ch)
        elif ch == '"' and not in_s:
            in_d = not in_d
            buf.append(ch)
        elif not in_s and not in_d:
            if ch in "[{":
                depth += 1
                buf.append(ch)
            elif ch in "]}":
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch == sep and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _find_colon(text: str) -> int:
    """Find first unquoted key:value colon (followed by space or end-of-line)."""
    in_s = False
    in_d = False
    esc = False
    n = len(text)
    for i, ch in enumerate(text):
        if esc:
            esc = False
            continue
        if ch == "\\" and in_d:
            esc = True
            continue
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == ":" and not in_s and not in_d:
            if i + 1 == n or text[i + 1].isspace():
                return i
    return -1


def _parse_scalar(val: str):
    v = val.strip()
    if not v or v in ("null", "Null", "NULL", "~"):
        return None
    if v in ("true", "True", "TRUE"):
        return True
    if v in ("false", "False", "FALSE"):
        return False
    if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
        if len(v) >= 2 and v[0] == '"':
            try:
                return json.loads(v)
            except Exception:
                return v[1:-1]
        return v[1:-1].replace("''", "'")
    if v.startswith("[") and v.endswith("]"):
        inner = v[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in _split_top_level(inner, ",")]
    if v.startswith("{") and v.endswith("}"):
        inner = v[1:-1].strip()
        if not inner:
            return {}
        out = {}
        for pair in _split_top_level(inner, ","):
            ci = _find_colon(pair)
            if ci != -1:
                k = str(_parse_scalar(pair[:ci])).strip()
                out[k] = _parse_scalar(pair[ci + 1:])
        return out
    if _NUM_INT.match(v):
        return int(v)
    if _NUM_FLT.match(v):
        return float(v)
    return v


def _tokenize(text: str) -> list:
    tokens = []
    for raw in text.splitlines():
        cleaned = _strip_comment(raw)
        if not cleaned.strip():
            continue
        if cleaned.strip() in ("---", "..."):
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned[indent:], raw))
    return tokens


def _parse_block_scalar(tokens: list, idx: int, base_indent: int, folded: bool) -> tuple:
    lines = []
    while idx < len(tokens):
        ind, _, raw = tokens[idx]
        if ind <= base_indent:
            break
        lines.append(raw[min(len(raw), base_indent + 2):] if len(raw) >= base_indent + 2 else raw.lstrip())
        idx += 1
    return (" ".join(l.strip() for l in lines) if folded else "\n".join(lines)), idx


def _parse_node(tokens: list, idx: int, min_indent: int):
    if idx >= len(tokens):
        return None, idx
    indent, content, _ = tokens[idx]
    if indent < min_indent:
        return None, idx
    if content.startswith("- ") or content == "-":
        return _parse_list(tokens, idx, indent)
    return _parse_dict(tokens, idx, indent)


def _consume_multiline_scalar(tokens: list, idx: int, base_indent: int, first_val: str) -> tuple:
    """Fold subsequent deeper-indented plain continuation lines into a YAML scalar."""
    if not first_val or first_val.startswith(("[", "{")):
        return first_val, idx
    parts = [first_val]
    while idx < len(tokens):
        ind, content, _ = tokens[idx]
        if ind <= base_indent:
            break
        if content.startswith("- ") or content == "-":
            break
        if _find_colon(content) != -1 and not (first_val.startswith(("'", '"')) and not first_val.endswith(first_val[0])):
            break
        parts.append(content.strip())
        idx += 1
    return " ".join(parts), idx


def _is_block_scalar_header(val_part: str) -> bool:
    return val_part in ("|", ">", "|-", ">-", "|+", ">+")


def _parse_list(tokens: list, idx: int, list_indent: int):
    items = []
    while idx < len(tokens):
        indent, content, _ = tokens[idx]
        if indent < list_indent:
            break
        if indent > list_indent:
            break
        if not (content.startswith("- ") or content == "-"):
            break
        rest = content[2:].strip() if content.startswith("- ") else ""
        idx += 1
        if not rest:
            val, idx = _parse_node(tokens, idx, list_indent + 1)
            items.append(val)
            continue

        ci = _find_colon(rest)
        if ci != -1 and not rest.startswith(("{", "[", '"', "'")):
            # Inline dict entry starting a mapping item: `- key: val`
            key = str(_parse_scalar(rest[:ci])).strip()
            val_part = rest[ci + 1:].strip()
            item_dict = {}
            if _is_block_scalar_header(val_part):
                item_dict[key], idx = _parse_block_scalar(tokens, idx, list_indent, folded=val_part.startswith(">"))
            elif val_part:
                val_part, idx = _consume_multiline_scalar(tokens, idx, list_indent + 2, val_part)
                item_dict[key] = _parse_scalar(val_part)
            else:
                item_dict[key], idx = _parse_node(tokens, idx, list_indent + 2)
            # Merge any subsequent keys indented deeper than the `-`
            if idx < len(tokens) and tokens[idx][0] > list_indent:
                sub_indent = tokens[idx][0]
                if not tokens[idx][1].startswith("-"):
                    extra, idx = _parse_dict(tokens, idx, sub_indent)
                    if isinstance(extra, dict):
                        item_dict.update(extra)
            items.append(item_dict)
        else:
            rest, idx = _consume_multiline_scalar(tokens, idx, list_indent, rest)
            items.append(_parse_scalar(rest))
    return items, idx


def _parse_dict(tokens: list, idx: int, dict_indent: int):
    out = {}
    while idx < len(tokens):
        indent, content, _ = tokens[idx]
        if indent < dict_indent or indent > dict_indent:
            break
        if content.startswith("- ") or content == "-":
            break
        ci = _find_colon(content)
        if ci == -1:
            idx += 1
            continue
        key = str(_parse_scalar(content[:ci])).strip()
        val_part = content[ci + 1:].strip()
        idx += 1
        if _is_block_scalar_header(val_part):
            out[key], idx = _parse_block_scalar(tokens, idx, dict_indent, folded=val_part.startswith(">"))
        elif val_part:
            val_part, idx = _consume_multiline_scalar(tokens, idx, dict_indent, val_part)
            out[key] = _parse_scalar(val_part)
        else:
            if idx < len(tokens) and tokens[idx][0] > dict_indent:
                out[key], idx = _parse_node(tokens, idx, tokens[idx][0])
            elif idx < len(tokens) and tokens[idx][0] == dict_indent and (
                tokens[idx][1].startswith("- ") or tokens[idx][1] == "-"
            ):
                # YAML allows sequence items at the same indent as parent key
                out[key], idx = _parse_list(tokens, idx, dict_indent)
            else:
                out[key] = None
    return out, idx


def loads_yaml_lite(text: str):
    """Pure-Python YAML subset parser (no external dependencies)."""
    stripped = (text or "").strip()
    if not stripped:
        return None
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            return json.loads(stripped)
        except Exception:
            pass
    tokens = _tokenize(text)
    if not tokens:
        return None
    val, _ = _parse_node(tokens, 0, tokens[0][0])
    return val


def load_yaml_text(text: str):
    """Load YAML (or JSON) text using PyYAML if available, else pure-Python yaml_lite."""
    stripped = (text or "").strip()
    if not stripped:
        return None
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            return json.loads(stripped)
        except Exception:
            pass
    try:
        import yaml  # optional extra [yaml]
        return yaml.safe_load(text)
    except ImportError:
        return loads_yaml_lite(text)
