"""Offline aggregate evidence adapter for operator-normalized ARTEX reports.

This is NightShield's own schema, not a native ARTEX export or integration.
No target, endpoint, finding text, payload, command or credential is accepted.
No upstream code, process, network request or model is invoked.
"""
import json
from .storage import read_regular

SCHEMA = "nightshield-artex-evidence-v1"
LEVELS = ("info", "low", "medium", "high", "critical", "unknown")
MAX_BYTES = 16 * 1024
MAX_TOTAL = 1_000_000

def _unique(pairs):
    output = {}
    for key, value in pairs:
        if key in output:
            raise ValueError("Duplicate aggregate evidence key.")
        output[key] = value
    return output

def review(path):
    """Validate exact aggregate schema and keep reported severity counts only."""
    raw = read_regular(path, MAX_BYTES)
    try:
        report = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError("Invalid aggregate evidence JSON.") from None
    if (not isinstance(report, dict) or set(report) != {"schema", "counts"}
            or report.get("schema") != SCHEMA):
        raise ValueError("Expected NightShield normalized aggregate evidence schema.")
    counts = report["counts"]
    if not isinstance(counts, dict) or set(counts) - set(LEVELS):
        raise ValueError("Unsupported severity field; raw evidence is not accepted.")
    if any(type(value) is not int or not 0 <= value <= MAX_TOTAL for value in counts.values()):
        raise ValueError("Severity counts must be bounded nonnegative integers.")
    total = sum(counts.values())
    if total > MAX_TOTAL:
        raise ValueError("Aggregate total exceeds limit.")
    return {
        "kind": "external",
        "format": "artex-evidence-json",
        "entries": total,
        "processed": total,
        "counts": {"artex.evidence.severity." + level: counts.get(level, 0) for level in LEVELS},
        "scope_verified": False,
        "status": "UNVERIFIED",
        "note": "Normalized operator-reported counts only. ARTEX provenance, scope, findings and native export compatibility are unverified. No external execution.",
    }
