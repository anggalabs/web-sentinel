"""
Official Plugin SDK & Loader for Web-Sentinel.

Allows security engineers and enterprise teams to drop custom audit modules into
`--plugins-dir <folder>` or distribute them as Python packages registering the
`web_sentinel.plugins` entry-point group — without forking Web-Sentinel.

Plugin contract:
    from core.plugin_loader import AuditPlugin

    class MyCustomAudit(AuditPlugin):
        id = "my_custom_audit"
        name = "My Custom Security Audit"
        kind = "passive"  # passive | active | intrusive
        description = "Checks internal security controls."

        def run(self, ctx) -> dict:
            return {"findings": [...]}
"""

import os
import re
import sys
import inspect
import importlib.util
from importlib import metadata as importlib_metadata

from core.ui import print_info, print_warning

VALID_PLUGIN_KINDS = ("passive", "active", "intrusive")


class AuditPlugin:
    """Base class for all external Web-Sentinel audit plugins."""

    id: str = ""
    name: str = ""
    kind: str = "passive"
    description: str = ""

    def run(self, ctx) -> dict:
        raise NotImplementedError("Plugin must implement run(self, ctx) -> dict")

    def meta(self) -> dict:
        return {
            "id": self.id,
            "key": self.name or self.id,
            "name": self.name or self.id,
            "short": (self.name or self.id)[:14],
            "kind": self.kind if self.kind in ("passive", "active", "intrusive") else "passive",
            "desc": self.description or "Custom plugin module.",
            "plugin": True,
        }


def _collect_plugin_classes(module_obj) -> list:
    found = []
    for _, obj in inspect.getmembers(module_obj, inspect.isclass):
        if obj is AuditPlugin:
            continue
        if issubclass(obj, AuditPlugin):
            inst = obj()
            if not inst.id:
                inst.id = obj.__name__.lower()
            if not inst.name:
                inst.name = obj.__name__
            found.append(inst)
    return found


def load_plugins_from_dir(plugins_dir: str) -> list:
    """Load all AuditPlugin subclasses from *.py files inside `plugins_dir`."""
    if not plugins_dir:
        return []
    path = os.path.expanduser(plugins_dir)
    if not os.path.isdir(path):
        return []

    plugins = []
    for fname in sorted(os.listdir(path)):
        if not fname.endswith(".py") or fname.startswith("_"):
            continue
        fpath = os.path.join(path, fname)
        mod_name = f"ws_plugin_{os.path.splitext(fname)[0]}"
        try:
            spec = importlib.util.spec_from_file_location(mod_name, fpath)
            if spec is None or spec.loader is None:
                continue
            mod = importlib.util.module_from_spec(spec)
            sys.modules[mod_name] = mod
            spec.loader.exec_module(mod)
            plugins.extend(_collect_plugin_classes(mod))
        except Exception as exc:
            print_warning(f"Gagal memuat plugin '{fname}': {type(exc).__name__}: {exc}")
    return plugins


def load_entrypoint_plugins() -> list:
    """Discover installed plugins registered via Python `web_sentinel.plugins` entry points."""
    plugins = []
    try:
        eps = importlib_metadata.entry_points()
        group = eps.select(group="web_sentinel.plugins") if hasattr(eps, "select") else eps.get("web_sentinel.plugins", [])
        for ep in group:
            try:
                loaded = ep.load()
                if inspect.isclass(loaded) and issubclass(loaded, AuditPlugin):
                    inst = loaded()
                    if not inst.id:
                        inst.id = ep.name
                    if not inst.name:
                        inst.name = ep.name
                    plugins.append(inst)
                elif isinstance(loaded, AuditPlugin):
                    plugins.append(loaded)
            except Exception as exc:
                print_warning(f"Entry-point plugin '{ep.name}' gagal dimuat: {exc}")
    except Exception:
        pass
    return plugins


def discover_plugins(plugins_dir: str = None, enabled_ids: list = None) -> list:
    """Discover and deduplicate plugins from entry points and optional `--plugins-dir`."""
    all_plugins = []
    seen = set()
    allow = {str(x).strip().lower() for x in (enabled_ids or []) if str(x).strip()}
    for p in load_entrypoint_plugins() + load_plugins_from_dir(plugins_dir):
        if p.id not in seen:
            seen.add(p.id)
            if allow and p.id.lower() not in allow:
                continue
            all_plugins.append(p)
    return all_plugins


def validate_plugins(plugins_dir: str = None) -> dict:
    """Inspect and validate all entry-point and directory plugins without crashing."""
    valid = []
    errors = []
    seen_ids = set()

    def _check_instance(inst, source: str):
        pid = str(getattr(inst, "id", "") or "").strip()
        name = str(getattr(inst, "name", "") or "").strip()
        kind = str(getattr(inst, "kind", "passive") or "passive").strip().lower()
        issues = []
        if not pid or not re.match(r"^[A-Za-z0-9_\-]+$", pid):
            issues.append("invalid or missing plugin 'id'")
        elif pid in seen_ids:
            issues.append(f"duplicate plugin id '{pid}'")
        if not name:
            issues.append("missing plugin 'name'")
        if kind not in VALID_PLUGIN_KINDS:
            issues.append(f"invalid kind '{kind}' (expected passive|active|intrusive)")
        run_fn = getattr(inst, "run", None)
        if not callable(run_fn):
            issues.append("missing callable run(ctx) method")
        elif getattr(type(inst), "run", None) is AuditPlugin.run:
            issues.append("plugin does not override AuditPlugin.run(self, ctx)")

        if issues:
            errors.append({"source": source, "id": pid or "?", "errors": issues})
        else:
            seen_ids.add(pid)
            meta = inst.meta()
            meta["source"] = source
            meta["status"] = "ok"
            valid.append(meta)

    for inst in load_entrypoint_plugins():
        _check_instance(inst, "entry_point")

    if plugins_dir:
        path = os.path.expanduser(plugins_dir)
        if not os.path.isdir(path):
            errors.append({"source": path, "id": "-", "errors": ["plugins directory does not exist"]})
        else:
            for fname in sorted(os.listdir(path)):
                if not fname.endswith(".py") or fname.startswith("_"):
                    continue
                fpath = os.path.join(path, fname)
                mod_name = f"ws_validate_plugin_{os.path.splitext(fname)[0]}"
                try:
                    spec = importlib.util.spec_from_file_location(mod_name, fpath)
                    if spec is None or spec.loader is None:
                        errors.append({"source": fpath, "id": "-", "errors": ["failed to create module spec"]})
                        continue
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    found = _collect_plugin_classes(mod)
                    if not found:
                        errors.append({"source": fpath, "id": "-", "errors": ["no AuditPlugin subclass found"]})
                    for inst in found:
                        _check_instance(inst, fpath)
                except Exception as exc:
                    errors.append({"source": fpath, "id": "-", "errors": [f"{type(exc).__name__}: {exc}"]})

    return {"ok": len(errors) == 0, "valid": valid, "errors": errors}


def scaffold_plugin(
    plugin_id: str,
    dest_dir: str = None,
    name: str = "",
    kind: str = "passive",
) -> dict:
    """Generate a runnable, validated AuditPlugin starter file in `dest_dir`."""
    clean_id = re.sub(r"[^a-zA-Z0-9_]+", "_", str(plugin_id or "").strip().lower()).strip("_")
    if not clean_id or clean_id[0].isdigit():
        raise ValueError("Plugin ID harus diawali huruf dan hanya berisi huruf/angka/underscore.")
    clean_kind = str(kind or "passive").strip().lower()
    if clean_kind not in VALID_PLUGIN_KINDS:
        clean_kind = "passive"
    cls_name = "".join(p.capitalize() for p in clean_id.split("_") if p) + "Plugin"
    display_name = str(name or "").strip() or (" ".join(p.capitalize() for p in clean_id.split("_") if p) + " Audit")
    dest = os.path.expanduser(dest_dir or "plugins")
    os.makedirs(dest, exist_ok=True)
    out_path = os.path.join(dest, f"{clean_id}.py")

    code = (
        f'"""Custom Web-Sentinel AuditPlugin: {display_name}."""\n\n'
        "from core.plugin_loader import AuditPlugin\n\n\n"
        f"class {cls_name}(AuditPlugin):\n"
        f'    id = "{clean_id}"\n'
        f'    name = "{display_name}"\n'
        f'    kind = "{clean_kind}"\n'
        f'    description = "Custom security audit check generated by Web-Sentinel."\n\n'
        "    def run(self, ctx) -> dict:\n"
        "        findings = []\n"
        "        with ctx.build_session(follow_redirects=True) as sess:\n"
        '            resp = sess.request("GET", ctx.url)\n'
        '            if resp.get("status") == 200 and "X-Debug-Token" in (resp.get("headers") or {}):\n'
        "                findings.append({\n"
        f'                    "title": "{display_name}: Debug Header Exposed",\n'
        '                    "severity": "MEDIUM",\n'
        '                    "location": ctx.url,\n'
        '                    "detail": "Response exposed X-Debug-Token header.",\n'
        "                })\n"
        '        return {"findings": findings, "checked_url": ctx.url}\n'
    )
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(code)
    return {"id": clean_id, "class_name": cls_name, "name": display_name, "kind": clean_kind, "path": out_path}


def execute_plugin(plugin: AuditPlugin, ctx) -> dict:
    """Safely run a plugin and record its output into ctx.reporter."""
    print_info(f"Running Plugin: {plugin.name} ({plugin.id})")
    try:
        res = plugin.run(ctx)
        if not isinstance(res, dict):
            res = {"result": res, "findings": []}
    except Exception as exc:
        print_warning(f"Plugin '{plugin.id}' error: {type(exc).__name__}: {exc}")
        res = {"error": f"{type(exc).__name__}: {exc}", "findings": []}
    ctx.reporter.add_result(f"Plugin: {plugin.name}", res)
    return res
