"""
Compare two Web-Sentinel scans and classify findings as new, fixed, or unchanged.

Works on the aggregated-findings lists (as produced by Reporter.extract_security_findings
or stored in a .json report's summary.aggregated_findings). Pure logic, no I/O.
"""


def finding_key(f: dict) -> tuple:
    """Stable identity for a finding across scans (ignores volatile detail text)."""
    return (
        str(f.get("module", "")).strip().lower(),
        str(f.get("title", "")).strip().lower(),
        str(f.get("location", "")).strip().lower(),
    )


def _index(findings):
    idx = {}
    for f in findings or []:
        idx.setdefault(finding_key(f), f)
    return idx


def diff_findings(previous: list, current: list) -> dict:
    """Return {'new', 'fixed', 'unchanged', 'regressed', 'summary'}.

    - new: in current but not previous
    - fixed: in previous but not current
    - unchanged: in both (severity unchanged)
    - regressed: in both but severity got worse in current
    """
    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    prev_idx = _index(previous)
    curr_idx = _index(current)

    new, fixed, unchanged, regressed = [], [], [], []

    for key, f in curr_idx.items():
        if key not in prev_idx:
            new.append(f)
        else:
            old = prev_idx[key]
            old_rank = sev_rank.get(str(old.get("severity", "INFO")).upper(), 5)
            new_rank = sev_rank.get(str(f.get("severity", "INFO")).upper(), 5)
            if new_rank < old_rank:  # smaller rank = higher severity
                regressed.append({**f, "previous_severity": old.get("severity")})
            else:
                unchanged.append(f)

    for key, f in prev_idx.items():
        if key not in curr_idx:
            fixed.append(f)

    order = lambda f: sev_rank.get(str(f.get("severity", "INFO")).upper(), 5)
    for lst in (new, fixed, unchanged, regressed):
        lst.sort(key=order)

    return {
        "new": new,
        "fixed": fixed,
        "unchanged": unchanged,
        "regressed": regressed,
        "summary": {
            "new": len(new),
            "fixed": len(fixed),
            "unchanged": len(unchanged),
            "regressed": len(regressed),
        },
    }
