"""
Checkpoint & Resume manager for long-running or interrupted Web-Sentinel scans.

Persists correlated ScanContext fields and partial Reporter outputs to SQLite after
every completed module so scans can be resumed cleanly with `--resume <scan_id>` or
via the Web Dashboard without redoing completed modules.
"""

from core.storage import SentinelStore

_CORRELATED_FIELDS = (
    "detected_tech",
    "detected_packages",
    "banner_versions",
    "discovered_params",
    "discovered_endpoints",
    "discovered_forms",
    "discovered_subdomains",
    "live_web_services",
    "historical_urls",
    "api_vectors",
    "api_endpoints",
    "api_resource_templates",
    "api_write_ops",
    "discovered_tokens",
)


def serialize_context_state(ctx) -> dict:
    """Extract serializable correlated context fields and partial reporter modules."""
    correlated = {}
    for field in _CORRELATED_FIELDS:
        if hasattr(ctx, field):
            correlated[field] = getattr(ctx, field)
    return {
        "correlated": correlated,
        "report_modules": dict(ctx.reporter.report_data.get("modules") or {}),
        "telemetry": ctx.telemetry.snapshot() if hasattr(ctx, "telemetry") else {},
    }


def restore_context_state(ctx, state: dict):
    """Hydrate a fresh ScanContext from a previously saved checkpoint state dict."""
    if not isinstance(state, dict):
        return
    correlated = state.get("correlated") or {}
    for field in _CORRELATED_FIELDS:
        if field in correlated and hasattr(ctx, field):
            setattr(ctx, field, correlated[field])
    for mod_name, mod_data in (state.get("report_modules") or {}).items():
        ctx.reporter.add_result(mod_name, mod_data)
    if state.get("telemetry"):
        ctx.reporter.set_telemetry(state["telemetry"])


def save_scan_checkpoint(
    store: SentinelStore,
    scan_id: str,
    target_raw: str,
    ctx,
    planned_modules: list,
    completed_modules: list,
):
    """Persist current scan progress into SQLite."""
    if store is None or not scan_id:
        return
    store.save_checkpoint(
        scan_id=scan_id,
        target=target_raw,
        domain=ctx.domain,
        url=ctx.url,
        planned_modules=list(planned_modules),
        completed_modules=list(completed_modules),
        state=serialize_context_state(ctx),
    )


def clear_scan_checkpoint(store: SentinelStore, scan_id: str):
    """Remove checkpoint once a scan completes cleanly."""
    if store is None or not scan_id:
        return
    store.delete_checkpoint(scan_id)
