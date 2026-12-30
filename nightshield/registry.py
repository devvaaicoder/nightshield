"""Read-only capability inventory and bounded defensive configuration review.

This module never installs, starts, or updates third-party tools. A detected
executable or recorded hash is NOT verification of publisher/dependencies.
Offline reports are observations, not validation of exploitable endpoints.
"""
import pathlib
import re
import shutil
from . import __version__, har, importers, storage, tools, web

IMPORT_FORMATS = tuple(importers.FORMATS)
ENVIRONMENTS = ("PROD", "STG", "DEV", "LAB", "SRC", "OFF")
NETWORK_ENVIRONMENTS = ("PROD", "STG", "DEV", "LAB")
MAX_SOURCE_REVIEW_BYTES = 512 * 1024


def _native(name, mode="native-offline", output="aggregate-json",
            dependencies=("Python 3.9+ standard library",), note=None,
            environments=ENVIRONMENTS, timeout=None):
    return {
        "name": name, "modes": [mode], "mission_modes": [mode], "manual_modes": [], "version": __version__,
        "installation_status": "bundled", "platform_compatibility":
        "Python 3.9+; Linux x86_64 tested; Termux/ARM64 not physically verified",
        "dependencies": list(dependencies), "upstream": "NIGHTSHIELD own implementation",
        "environment_compatibility": list(environments), "output_format": output,
        "risk_classification": "single-authorized-read" if mode == "one-head" else "offline",
        "timeout_seconds": timeout, "request_budget": 1 if mode == "one-head" else 0,
        "report_parser": "native", "note": note or "No network or external execution."
    }


def _external(name, upstream, modes, parsers=(), dependencies=(), note=None,
              timeout=None, artifact=False):
    return {
        "name": name, "modes": list(modes), "version": None,
        "mission_modes": [m for m in modes if m in ("offline-import", "native-fingerprint")],
        "manual_modes": [m for m in modes if m in ("approved-gui", "approved-local-source")],
        "upstream": upstream, "platform_compatibility":
        "Offline parser: Python 3.9+; installed tool compatibility not verified",
        "dependencies": list(dependencies),
        "environment_compatibility": list(ENVIRONMENTS) if parsers or artifact else [],
        "output_format": "aggregate-json" if parsers or artifact else None,
        "risk_classification": "manual-external-trust-boundary" if
        set(modes) & {"approved-gui", "approved-local-source"} else "offline",
        "timeout_seconds": timeout, "request_budget": 0,
        "report_parser": list(parsers), "external_artifact_fingerprint": artifact,
        "note": note or "Existing reports only; no network or automatic scan."
    }


def _definitions():
    # Public upstream references identify products and supported export formats;
    # they do not attest any locally installed binary or promise format parity.
    out = {
        "web": _native("HTTP/TLS/header and cookie observations", "one-head",
                        environments=NETWORK_ENVIRONMENTS, timeout=10,
                        note="One explicitly authorized HEAD; no redirects, body or credentials. Socket timeout, not a wall-clock guarantee."),
        "har": _native("HAR response-header/cookie summary"),
        "session-review": _native("Session security HAR review",
                                  note="Own sanitized HAR; no session extraction or live validation."),
        "session-checklist": _native("Manual session control checklist"),
        "source-review": _native("Local defensive configuration indicators",
                                 note="One bounded source/configuration file; review indicators, not confirmed findings."),
        "resilience-review": _native("Offline service resilience observations",
                                    note="Operator-supplied aggregate telemetry; no requests, stress tests or WAF changes. Stop signal is advisory."),
        "php-audit": _native("Laravel/PHP local source and Composer lock review",
                            note="Bounded local project fixtures; no .env, vendor execution, PHP runtime or network. Heuristic only."),
        "composer-audit": _native("Existing Composer audit JSON aggregate",
                                 note="Offline owner-provided report; no live advisory fetch or Composer execution."),
        "sql-check": _native("Synthetic SQL regression",
                             dependencies=("Python 3.9+ standard library", "sqlite3"),
                             note="Reviewed query snapshots and optional local source drift; synthetic in-memory SQLite only."),
        "dependency": _native("Local dependency inventory",
                              note="Lockfile metadata inventory; no package installation or live CVE queries."),
        "archive": _native("Quarantine ZIP review",
                           note="Bounded archive inventory; never executes or unpacks upstream code."),
        "artifact": _native("Local artifact fingerprint",
                            note="Hash/file signature only; no binary execution or reverse engineering."),
        "burp": _external("Burp Suite",
                          "https://portswigger.net/burp/documentation/desktop/running-scans/reporting/report-settings",
                          ("approved-gui", "offline-import"), ("burp-xml",),
                          ("Independently installed GUI", "graphical display"),
                          note="Manual GUI launches without target/flags; existing XML only."),
        "caido": _external("Caido", "https://docs.caido.io/app/guides/exports_requests.html",
                           ("approved-gui", "offline-import"), ("caido-csv",),
                           ("Independently installed GUI", "graphical display"),
                           note="Manual GUI launches without target; CSV status summary only."),
        "subfinder": _external("Subfinder", "https://docs.projectdiscovery.io/opensource/subfinder/overview",
                               ("offline-import",), ("subfinder-jsonl", "subfinder-text"),
                               note="Scope-filtered existing inventory; no DNS or external active discovery."),
        "nuclei": _external("Nuclei", "https://github.com/projectdiscovery/nuclei",
                           ("offline-import",), ("nuclei-jsonl",)),
        "ghidra": _external("Ghidra", "https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GettingStarted.md",
                            ("approved-gui", "native-fingerprint"),
                            dependencies=("Independently installed GUI", "graphical display"),
                            artifact=True, note="Manual GUI launches without arguments; local fingerprint is not reverse engineering."),
        "ida": _external("IDA", "https://hex-rays.com/ida-pro/",
                         ("approved-gui", "native-fingerprint"),
                         dependencies=("Independently installed GUI", "graphical display", "appropriate license"),
                         artifact=True, note="Manual GUI launches without arguments; local fingerprint is not reverse engineering."),
        "wireshark": _external("Wireshark", "https://www.wireshark.org/docs/man-pages/tshark",
                               ("approved-gui", "offline-import"), ("wireshark-json",),
                               ("Independently installed GUI", "graphical display"),
                               note="Manual GUI without capture parameters; offline packet layer summary."),
        "nmap": _external("Nmap", "https://nmap.org/book/output-formats-xml-output.html",
                         ("offline-import",), ("nmap-xml",)),
        "zap": _external("OWASP ZAP", "https://www.zaproxy.org/docs/desktop/addons/report-generation/",
                        ("offline-import",), ("zap-json",)),
        "semgrep": _external("Semgrep CE", "https://docs.semgrep.dev/customize-semgrep-ce",
                             ("approved-local-source", "offline-import"), ("semgrep-json",),
                             ("Independently installed executable",), timeout=90,
                             note="Existing fixed local rules/manual authorized adapter; no remote rules or arbitrary flags. No OS network sandbox."),
        "gitleaks": _external("Gitleaks", "https://github.com/gitleaks/gitleaks",
                              ("approved-local-source", "offline-import"), ("gitleaks-json",),
                              ("Independently installed executable",), timeout=90,
                              note="Existing fixed local snapshot/manual authorized adapter; full redaction requested. No OS network sandbox."),
        "trivy": _external("Trivy", "https://trivy.dev/docs/latest/guide/configuration/reporting/",
                          ("offline-import",), ("trivy-json",)),
        "osv-scanner": _external("OSV Scanner", "https://google.github.io/osv-scanner/output/",
                                ("offline-import",), ("osv-json",)),
        "artex-evidence": _external("ARTEX normalized evidence review", "NIGHTSHIELD own aggregate schema",
                                    ("offline-import",), ("artex-evidence-json",),
                                    note="Operator-normalized counts only; no native ARTEX export, binary or upstream execution."),
        "sarif": _external("SARIF 2.x summary", "https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html",
                          ("offline-import",), ("sarif",)),
    }
    for key, upstream, license_note in (
        ("artex-baarai", "https://github.com/BaaRai/ARTEX", "Upstream describes AGPL-3.0. Commit, provenance, dependencies and rights not verified; no imported or copied code."),
        ("artex-hylix", "https://github.com/hylix2233/artex", "Quarantined fork; provenance, licence and security review not verified.")
    ):
        out[key] = {
            "name": "ARTEX candidate " + key.split("-", 1)[1], "modes": ["unavailable"], "mission_modes": [], "manual_modes": [],
            "version": None, "upstream": upstream, "platform_compatibility": "not evaluated",
            "dependencies": [], "environment_compatibility": [],
            "output_format": None, "risk_classification": "quarantined",
            "timeout_seconds": None, "request_budget": 0, "report_parser": [],
            "installation_status": "quarantined", "note": license_note + " No installation or execution."
        }
    return out


def get_engine(engine_id):
    engines = _definitions()
    if not isinstance(engine_id, str) or engine_id not in engines:
        raise ValueError("Unknown registry engine.")
    return dict(engines[engine_id], id=engine_id)


def _approval_snapshot(root):
    """No directory creation, permission changes, or hash recomputation."""
    path = pathlib.Path(storage.ROOT if root is None else root)
    if any(x.is_symlink() for x in (path, *path.parents)):
        return {}, "unreadable"
    f = path / "approved-tools.json"
    if f.is_symlink():
        return {}, "unreadable"
    if not f.exists():
        return {}, "absent"
    try:
        records = storage.load_json(f, 1024 * 1024)
        return (records, "read") if isinstance(records, dict) else ({}, "unreadable")
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        return {}, "unreadable"


def catalog(root=None):
    records, approval_state = _approval_snapshot(root)
    result = []
    for key, static in _definitions().items():
        item = dict(static, id=key, last_verification=None, binary_verified=False,
                    version_verified=False, executable_sha256=None,
                    approval_recorded=False, detected_on_path=False,
                    provenance="not verified")
        if key in tools.EXECUTABLES:
            item["detected_on_path"] = any(shutil.which(n) for n in tools.EXECUTABLES[key])
            record = records.get(key)
            digest = record.get("sha256") if isinstance(record, dict) else None
            if isinstance(digest, str) and re.fullmatch("[0-9a-fA-F]{64}", digest):
                item["executable_sha256"] = digest.lower()
                item["approval_recorded"] = True
                item["provenance"] = "operator-recorded hash only; not reverified"
            item["installation_status"] = ("approval-recorded-unverified" if item["approval_recorded"]
                                           else "detected-unapproved" if item["detected_on_path"]
                                           else "not-detected")
        elif item.get("installation_status") == "bundled":
            item["version_verified"] = True  # Own imported package version, not an external binary.
            item["provenance"] = "native application code; runtime not attested"
        elif "unavailable" not in item["modes"]:
            item["installation_status"] = "not-required-for-import"
        result.append(item)
    return {"kind": "engine-registry", "engines": result,
            "approval_file_state": approval_state,
            "note": "Capability inventory only. No executables run, hashes rechecked, or remote targets contacted. External adapters require their existing explicit gates."}


def session_checklist():
    """Manual verification prompts only, not findings or executable tests."""
    entries = (
        ("redirect", "Review exact allowed destinations; reject arbitrary external redirects on the server."),
        ("oauth", "Verify exact callback registration, state validation, and PKCE where applicable."),
        ("cookie", "Inspect session cookie Secure, HttpOnly, appropriate SameSite and scoped Path/Domain."),
        ("lifecycle", "Verify session rotation on sign-in and privilege changes, expiry and server-side logout revocation."),
        ("recovery", "Review recovery flow identity checks, expiry, one-time tokens and rate limits."),
        ("host", "Review accepted hosts and trusted proxy forwarding configuration."),
        ("tenant", "Use the normal UI with two synthetic accounts to verify tenant and object authorization."),
        ("dns", "Review owned DNS records against active service ownership and remove stale bindings.")
    )
    return {"kind": "session-checklist", "checks": [
        {"id": key, "requirement": requirement, "status": "NOT_TESTED"} for key, requirement in entries],
        "note": "Perform any behavior validation in explicitly authorized isolated lab using synthetic accounts. No live tests or exploit validation performed."}


def session_review(path, target=None):
    """Only fixed aggregate HAR indicators; never returns request/response data."""
    f = pathlib.Path(path)
    if any(x.is_symlink() for x in (f, *f.parents)):
        raise ValueError("Symbolic link HAR input refused.")
    if target:
        target = web.target_url(target)
    result = har.audit_har(f, target)
    result["kind"] = "session-review"
    result["validation"] = "SUSPECTED" if result.get("counts") else "NOT_TESTED"
    result["checklist"] = session_checklist()["checks"]
    result["note"] = "Existing sanitized HAR response-header/cookie observations only. No network; endpoint reachability, session behavior and vulnerabilities are not confirmed."
    return result


# Conservative source patterns: only explicit false settings and presence of
# control-related terms. Never output source lines, values, endpoint paths,
# filenames, or infer missing controls from an incomplete source file.
_RULES = (
    ("source.cookie_secure_false_review", r'\b(?:session_cookie_secure|cookie_secure|secure)\b[\s\x22\x27]*[:=]\s*(?:false|0)\b'),
    ("source.cookie_httponly_false_review", r'\b(?:session_cookie_httponly|cookie_httponly|httponly)\b[\s\x22\x27]*[:=]\s*(?:false|0)\b'),
    ("source.cookie_samesite_none_review", r'\b(?:session_cookie_samesite|cookie_samesite|samesite)\b[\s\x22\x27]*[:=]\s*[\x22\x27]none[\x22\x27]'),
    ("source.oauth_callback_reference", r'\b(?:redirect_uri|redirecturi|callback_url|callbackurl)\b'),
    ("source.session_control_reference", r'\b(?:session_cookie|sessioncookie|session_expiry|sessionexpiry|session_timeout|sessiontimeout)\b'),
    ("source.host_control_reference", r'\b(?:allowed_hosts|allowedhosts|trusted_proxies|trustedproxies)\b'),
)


def source_review(path):
    """Inspect one explicitly supplied regular UTF-8 source/configuration file."""
    f = pathlib.Path(path)
    # Do not inspect .env or key/certificate material; this is not a secret scan.
    suffixes = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".go",
                ".rb", ".php", ".java", ".rs", ".json", ".toml", ".yaml", ".yml",
                ".ini", ".cfg", ".conf"}
    if f.name.lower().startswith(".env") or f.suffix.lower() not in suffixes:
        raise ValueError("Select a supported local source/configuration file, not credential files.")
    if any(x.is_symlink() for x in (f, *f.parents)):
        raise ValueError("Symbolic link source input refused.")
    try:
        source = storage.read_regular(f, MAX_SOURCE_REVIEW_BYTES).decode("utf-8-sig")
    except UnicodeError:
        raise ValueError("Only UTF-8 source text is supported.") from None
    if "\x00" in source:
        raise ValueError("Binary source input refused.")
    counts = {}
    for label, expr in _RULES:
        n = sum(1 for _ in re.finditer(expr, source, re.I))
        if n:
            counts[label] = n
    return {"kind": "source-review", "counts": counts, "findings": sorted(counts),
            "validation": "SUSPECTED" if counts else "NOT_TESTED",
            "note": "Literal review indicators only; comments, tests and unrelated settings may match. Presence/absence does not establish control effectiveness or vulnerabilities. No source content or paths retained."}
