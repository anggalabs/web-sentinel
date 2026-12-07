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
import sys
import inspect
import importlib.util
from importlib import metadata as importlib_metadata

from core.ui import print_info, print_warning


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


def discover_plugins(plugins_dir: str = None) -> list:
    """Discover and deduplicate plugins from entry points and optional `--plugins-dir`."""
    all_plugins = []
    seen = set()
    for p in load_entrypoint_plugins() + load_plugins_from_dir(plugins_dir):
        if p.id not in seen:
            seen.add(p.id)
            all_plugins.append(p)
    return all_plugins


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
