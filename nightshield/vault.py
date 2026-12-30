"""Private, bounded vault for sanitized aggregate observations.

No raw reports, request/response data, URLs, secrets, filenames, CVE IDs,
payloads or arbitrary report strings are persisted here. Aggregate counts
from different sources can overlap; they are not deduplicated vulnerabilities.
SHA-256 detects accidental corruption, not tampering by the account owner.
This is local owner-only storage, not encryption or an OS security sandbox.
"""
from datetime import datetime, timezone
import csv
import hashlib
import html
import io
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import uuid

LEVELS = ("S0", "S1", "S2", "S3", "S4", "S5")
LEVEL_NAMES = ("INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL", "SUPER CRITICAL")
ENVIRONMENTS = frozenset(("PROD", "STG", "DEV", "LAB", "SRC", "OFF"))
STATUSES = frozenset(("planned", "running", "complete", "stopped", "failed", "partial",
                      "completed", "cancelled", "error", "timed_out", "interrupted"))
MAX_RECORDS = 64
MAX_RECORD_BYTES = 32 * 1024
MAX_MISSION_BYTES = 2 * 1024 * 1024
MAX_COUNT = 1_000_000
_SCHEMA = 1
_PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}\Z")
_SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}\Z")
_SEVERITY_PREFIXES = (
    "burp.severity.", "zap.severity.", "nuclei.severity.", "semgrep.severity.",
    "trivy.vulnerabilities.", "trivy.misconfigurations.", "trivy.secrets.",
    "trivy.licenses.", "sarif.level.", "composer.severity.", "artex.evidence.severity.",
)
_SEVERITY = {"info": "S0", "informational": "S0", "note": "S0", "none": "S0",
             "low": "S1", "medium": "S2", "high": "S3", "critical": "S4",
             "unknown": "unknown", "error": "unknown", "warning": "unknown"}
# Exactly permit known fixed categories. Never use a generic string/prefix
# allowlist because untrusted input can hide a secret in an unknown key.
_HTTP = frozenset((
    "http.csp_missing", "http.nosniff_missing", "http.hsts_missing",
    "http.referrer_policy_missing", "http.unencrypted_local",
    "http.framing_policy_missing", "http.nosniff_review",
    "http.cors_wildcard_credentials_review", "cookie.unparsed",
    "cookie.missing_secure", "cookie.missing_httponly",
    "cookie.missing_samesite", "cookie.none_without_secure",
))
_REVIEW = frozenset((
    "source.dynamic_sql_review", "source.unsafe_html_review", "source.possible_credential",
    "source.cookie_secure_false_review", "source.cookie_httponly_false_review",
    "source.cookie_samesite_none_review",
    "supply.remote_script_shell", "supply.docker_socket", "supply.floating_docker_image",
    "supply.floating_npm", "supply.tls_verification_disabled", "supply.decode_exec_review",
    "supply.persistence_review", "supply.manifest_parse_error", "supply.go_replace_review",
    "supply.npm_install_hooks", "supply.npm_lifecycle", "supply.npm_lock_unsupported",
    "supply.npm_integrity_review", "supply.npm_registry_review",
    "archive.unsafe_path", "archive.duplicate_entry", "archive.symlink",
    "archive.encrypted", "archive.unsupported_compression", "archive.file_size_limit",
    "archive.read_error", "archive.binary_or_nested_archive_review", "archive.line_limit",
    "dependency.unresolved_or_nonstandard", "dependency.invalid_entry",
    "dependency.workspace_or_local_review", "dependency.unpinned_review",
    "dependency.install_hook_review", "dependency.integrity_review",
    "dependency.alternate_registry_review", "dependency.go_replace_review",
    "gitleaks.possible_secret", "osv.reported_vulnerability", "semgrep.scan_error",
    "php.debug_enabled_default_review", "php.session_secure_false_review",
    "php.session_httponly_false_review", "php.session_samesite_none_review",
    "php.csrf_exclusion_review", "php.middleware_disable_review",
    "php.raw_query_review", "php.upload_handling_review", "php.unescaped_blade_review",
    "php.unescaped_output_review", "php.composer_lock_missing_review",
    "php.composer_lock_invalid_review", "php.composer_nonstandard_version_review",
    "php.composer_duplicate_package_review", "php.composer_invalid_package_review",
    "composer.abandoned_review", "composer.ignored_advisory_review",
    "composer.unreachable_repository_review",
    "resilience.health_failed_review", "resilience.http_429_review", "resilience.http_5xx_review", "resilience.latency_review",
))
_INVENTORY = frozenset(
    ["nmap.host." + k for k in ("up", "down", "unknown")]
    + ["nmap.port." + k for k in ("open", "closed", "filtered", "unfiltered",
                                  "open_filtered", "closed_filtered", "unknown")]
    + ["caido.http." + k for k in ("1xx", "2xx", "3xx", "4xx", "5xx", "unknown")]
    + ["subfinder." + k for k in ("in_scope_unique", "out_of_scope", "invalid", "duplicate")]
    + ["wireshark.protocol." + k for k in ("eth", "ip", "ipv6", "tcp", "udp",
        "dns", "tls", "http", "http2", "http3", "quic", "arp", "icmp", "icmpv6", "websocket", "other")]
    + ["source.oauth_callback_reference", "source.session_control_reference",
       "source.host_control_reference", "NOT_TESTED", "session.NOT_TESTED",
       "php.route_reference", "php.auth_reference", "php.csrf_reference",
       "php.middleware_reference", "php.validation_reference", "php.pdo_prepared_reference",
       "php.composer_package_count", "php.composer_dev_package_count",
       "php.composer_laravel_framework_reference", "resilience.waf_blocked_observation"]
)
_KINDS = frozenset(("external", "web", "har", "archive", "dependency",
                    "dependency-drift", "sql-check", "doctor", "artifact",
                    "session-review", "session-assessment", "infrastructure",
                    "configuration-review", "manual-check", "retest", "source-review", "session-checklist", "php-audit", "composer-audit", "resilience-review"))
_FORMATS = frozenset(("burp-xml", "zap-json", "nmap-xml", "nuclei-jsonl",
                      "semgrep-json", "gitleaks-json", "trivy-json", "osv-json",
                      "sarif", "caido-csv", "subfinder-jsonl", "subfinder-text",
                      "wireshark-json", "artex-evidence-json", "npm", "go", "python"))
_METRICS = frozenset(("entries", "processed", "scope_filtered", "responses_with_headers",
                      "files_scanned", "files_skipped", "files", "expanded_bytes",
                      "total_components", "added_components", "removed_components",
                      "added_packages", "removed_packages", "version_changed_packages",
                      "checks", "queries", "failed", "requests", "out_of_scope", "not_tested", "NOT_TESTED", "bytes", "requests_observed", "duration_seconds", "status_429", "status_5xx", "p95_ms", "waf_blocked"))
_COOKIE_KEYS = frozenset(("parsed", "unparsed", "missing_secure", "missing_httponly",
                          "missing_samesite", "none_without_secure"))
_BOOL_KEYS = frozenset(("scope_verified", "incomplete", "findings_truncated",
                        "checksum_expected", "checksum_match", "termux", "health_ok"))
_STATUS_VALUES = frozenset(("PASS", "FAIL", "QUARANTINE", "UNVERIFIED", "STOP_RECOMMENDED", "OBSERVE"))


def _count(value):
    return type(value) is int and 0 <= value <= MAX_COUNT


def _metric(key, value):
    if key in ("bytes", "expanded_bytes"):
        return type(value) is int and 0 <= value <= (1 << 40)
    return _count(value)


def _severity_key(key):
    if not isinstance(key, str):
        return None
    for prefix in _SEVERITY_PREFIXES:
        if key.startswith(prefix) and key[len(prefix):] in _SEVERITY:
            # SARIF diagnostic levels do not imply security risk severity.
            return ("S0" if key[len(prefix):] == "note" else "unknown"
                    ) if prefix == "sarif.level." else _SEVERITY[key[len(prefix):]]
    return None


def _allowed_count(key):
    return isinstance(key, str) and (
        key in _HTTP or key in _REVIEW or key in _INVENTORY or
        _severity_key(key) is not None
    )


def sanitize(report):
    """Select only known aggregate categories and numeric or enum metadata."""
    if not isinstance(report, dict):
        raise ValueError("Evidence must be a report object.")
    kind = report.get("kind")
    out = {"kind": kind if isinstance(kind, str) and kind in _KINDS else "unclassified"}
    fmt = report.get("format")
    if isinstance(fmt, str) and fmt in _FORMATS:
        out["format"] = fmt
    metrics = {k: report[k] for k in _METRICS if _metric(k, report.get(k))}
    if out["kind"] in ("session-checklist", "session-review"):
        rows = report.get("checks" if out["kind"] == "session-checklist" else "checklist")
        if isinstance(rows, list):
            known = {"redirect", "oauth", "cookie", "lifecycle", "recovery", "host", "tenant", "dns"}
            tested = {row["id"] for row in rows[:32] if isinstance(row, dict) and
                      isinstance(row.get("id"), str) and row["id"] in known and
                      row.get("status") == "NOT_TESTED"}
            metrics["not_tested"] = len(tested)
    if out["kind"] == "web" and type(report.get("status")) is int and 100 <= report["status"] <= 599:
        metrics["http_status"] = report["status"]
    if metrics:
        out["metrics"] = metrics
    for key in _BOOL_KEYS:
        if type(report.get(key)) is bool:
            out[key] = report[key]
    for key in ("status", "integration_status"):
        value = report.get(key)
        if isinstance(value, str) and value in _STATUS_VALUES:
            out[key] = value
    counts = {}
    mapping = report.get("counts")
    if isinstance(mapping, dict):
        # Enumerate a finite set of permitted keys, not arbitrary identifiers.
        allowed = _HTTP | _REVIEW | _INVENTORY | {
            prefix + suffix for prefix in _SEVERITY_PREFIXES for suffix in _SEVERITY
        }
        counts = {k: mapping[k] for k in allowed if _count(mapping.get(k))}
    findings = report.get("findings")
    if out["kind"] == "web" and isinstance(findings, list):
        # Only known header or cookie observations; no raw finding objects.
        for k in findings[:256]:
            if isinstance(k, str) and k in _HTTP:
                counts.setdefault(k, 1)
    out["counts"] = dict(sorted(counts.items()))
    for src, dest in (("cookies", "cookie_totals"), ("cookie_totals", "cookie_totals")):
        value = report.get(src)
        if isinstance(value, dict):
            selected = {k: value[k] for k in _COOKIE_KEYS if _count(value.get(k))}
            if selected:
                out[dest] = selected
    status_counts = report.get("status_counts")
    if isinstance(status_counts, dict):
        result = {str(i): status_counts[str(i)] for i in range(100, 600)
                  if _count(status_counts.get(str(i)))}
        if result:
            out["status_counts"] = result
    return out


def _validate_sanitized(report):
    if not isinstance(report, dict):
        raise ValueError("Evidence report invalid.")
    expanded = dict(report)
    metrics = expanded.pop("metrics", {})
    if not isinstance(metrics, dict):
        raise ValueError("Evidence metrics invalid.")
    for key, value in metrics.items():
        if key == "http_status" and report.get("kind") == "web":
            expanded["status"] = value
        elif key in _METRICS and _metric(key, value):
            expanded[key] = value
        else:
            raise ValueError("Evidence metrics invalid.")
    if sanitize(expanded) != report:
        raise ValueError("Evidence contains non-aggregate or unsupported fields.")


def _classify_sanitized(report):
    levels = {k: 0 for k in (*LEVELS, "unknown")}
    for key, value in report.get("counts", {}).items():
        level = _severity_key(key)
        if level is None:
            # Header observations and static indicators are not verified
            # vulnerabilities. Pure Nmap inventory is not a finding.
            if key in _HTTP:
                level = "S0"
            elif key in _REVIEW:
                level = "unknown"
        if level is not None:
            levels[level] += value
    # A failed SQL regression is an unclassified review item, not a proven
    # injection or critical exploit. Never infer S5 from tool output.
    if report.get("kind") == "sql-check":
        levels["unknown"] += report.get("metrics", {}).get("failed", 0)
    return levels


def classify(report):
    """Return aggregate severity counts; S5 remains zero pending human review."""
    return _classify_sanitized(sanitize(report))


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _json_bytes(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _envelope(body):
    return {"body": body, "sha256": hashlib.sha256(_json_bytes(body)).hexdigest()}


def _private_dir(path):
    path = Path(path)
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    meta = path.lstat()
    if not stat.S_ISDIR(meta.st_mode) or stat.S_ISLNK(meta.st_mode):
        raise ValueError("Unsafe vault directory.")
    if os.name == "posix" and (meta.st_uid != os.getuid() or stat.S_IMODE(meta.st_mode) & 0o077):
        raise ValueError("Vault directory must be private and owned by this user.")
    return path


def _root_dir(root, create=True):
    root = Path(root).absolute()
    if ".." in root.parts or root == root.parent:
        raise ValueError("Invalid vault root.")
    # Do not silently traverse a symlink ancestor. System parent directories
    # need not be private; only newly opened mission hierarchy is private.
    for parent in reversed(root.parents):
        meta = parent.lstat()
        if not stat.S_ISDIR(meta.st_mode):
            raise ValueError("Unsafe vault root ancestor.")
    if not create and not root.exists():
        raise ValueError("Existing vault root not found.")
    return _private_dir(root)


def _same_identity(meta):
    if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
        raise ValueError("Expected private regular evidence file.")
    if os.name == "posix" and (meta.st_uid != os.getuid() or stat.S_IMODE(meta.st_mode) & 0o077):
        raise ValueError("Evidence file is not private.")


def _sync_dir(path):
    if os.name != "posix":
        return
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) |
                 getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_bytes(path, data, overwrite=True):
    path = Path(path)
    _private_dir(path.parent)
    if len(data) > MAX_RECORD_BYTES:
        raise ValueError("Evidence file size limit exceeded.")
    if path.is_symlink():
        raise ValueError("Evidence symbolic links are refused.")
    if path.exists():
        _same_identity(path.lstat())
    fd, temp = tempfile.mkstemp(prefix=".pending-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if overwrite:
            os.replace(temp, path)
        else:
            # Atomic exclusive publication. No overwrite of a completed step.
            os.link(temp, path)
            os.unlink(temp)
        _sync_dir(path.parent)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def _write(path, body, overwrite=True):
    _atomic_bytes(path, _json_bytes(_envelope(body)) + b"\n", overwrite)


def _read(path):
    path = Path(path)
    if path.is_symlink():
        raise ValueError("Evidence symbolic links are refused.")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                 getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(f.fileno())
        _same_identity(before)
        if before.st_size > MAX_RECORD_BYTES:
            raise ValueError("Evidence file size limit exceeded.")
        data = f.read(MAX_RECORD_BYTES + 1)
    if len(data) > MAX_RECORD_BYTES:
        raise ValueError("Evidence file size limit exceeded.")
    try:
        doc = json.loads(data)
        body = doc["body"]
        digest = doc["sha256"]
        if (not isinstance(body, dict) or isinstance(digest, bool) or
                digest != hashlib.sha256(_json_bytes(body)).hexdigest()):
            raise ValueError
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError):
        raise ValueError("Evidence checksum or format invalid.") from None
    return body


class Vault:
    """Store one mission's aggregate evidence; no automatic task replay."""
    def __init__(self, root, project, environment, mission_id=None, *, resume=False):
        if not isinstance(project, str) or not _PROJECT.fullmatch(project):
            raise ValueError("Invalid vault project.")
        if not isinstance(environment, str) or environment not in ENVIRONMENTS:
            raise ValueError("Invalid vault environment.")
        if resume and mission_id is None:
            raise ValueError("Resume requires an existing mission ID.")
        mission_id = mission_id if mission_id is not None else uuid.uuid4().hex
        if not isinstance(mission_id, str) or not _SEGMENT.fullmatch(mission_id):
            raise ValueError("Invalid mission ID.")
        self.root = _root_dir(root if root is not None else Path.home() / ".nightshield",
                              create=not resume)
        self.project, self.environment, self.mission_id = project, environment, mission_id
        self.path = self.root
        for part in ("vault", project, environment, mission_id):
            child = self.path / part
            if resume and not child.exists():
                raise ValueError("Existing mission not found.")
            self.path = _private_dir(child)
        if resume and (not (self.path / "evidence").exists() or
                       not (self.path / "reports").exists()):
            raise ValueError("Existing mission layout is incomplete.")
        self.evidence = _private_dir(self.path / "evidence")
        self.reports = _private_dir(self.path / "reports")
        if resume and self.load_checkpoint() is None:
            raise ValueError("Existing mission checkpoint not found.")

    def _identity(self):
        return {"schema": _SCHEMA, "project": self.project, "environment": self.environment,
                "mission_id": self.mission_id}

    def _check_identity(self, body):
        if any(body.get(k) != v for k, v in self._identity().items()):
            raise ValueError("Evidence belongs to another mission.")

    def _records(self):
        for d in (self.path, self.evidence, self.reports):
            _private_dir(d)
        records = []
        total_size = 0
        # Include all files in storage limits, including orphan pending files.
        # Never open or automatically remove partial evidence.
        for path in sorted(self.evidence.iterdir()):
            meta = path.lstat()
            _same_identity(meta)
            total_size += meta.st_size
            if total_size > MAX_MISSION_BYTES:
                raise ValueError("Mission evidence storage limit exceeded.")
            if path.name.startswith(".pending-") and path.suffix == ".tmp":
                continue
            if path.suffix != ".json" or not _SEGMENT.fullmatch(path.stem):
                raise ValueError("Unexpected evidence entry.")
            if len(records) >= MAX_RECORDS:
                raise ValueError("Mission evidence count limit exceeded.")
            body = _read(path)
            self._check_identity(body)
            if body.get("step_id") != path.stem:
                raise ValueError("Evidence step identity mismatch.")
            _validate_sanitized(body.get("report"))
            # Verify the stored classification against the sanitized content.
            if body.get("severity") != _classify_sanitized(body["report"]):
                raise ValueError("Evidence severity data invalid.")
            records.append(body)
        return records

    def recorded_steps(self):
        """Return only checksum-verified completed step IDs."""
        return tuple(x["step_id"] for x in self._records())

    def checkpoint(self, status, completed, total, plan_id=None):
        durable = self.recorded_steps()
        if type(completed) is int:
            steps = list(durable[:completed])
            if completed < 0 or completed != len(steps):
                raise ValueError("Checkpoint cannot exceed durable evidence.")
        elif isinstance(completed, (tuple, list)):
            steps = list(completed)
            if (any(not isinstance(x, str) or x not in durable for x in steps) or
                    len(set(steps)) != len(steps)):
                raise ValueError("Checkpoint contains missing or duplicate evidence.")
        else:
            raise ValueError("Invalid completed step list.")
        if (not isinstance(status, str) or status not in STATUSES or
                type(total) is not int or not 0 <= len(steps) <= total <= MAX_RECORDS):
            raise ValueError("Invalid mission checkpoint.")
        if status in ("complete", "completed") and len(steps) != total:
            raise ValueError("Incomplete mission cannot be marked complete.")
        previous = self.load_checkpoint()
        if previous is not None:
            if previous["total"] != total or not set(previous["completed_steps"]) <= set(steps):
                raise ValueError("Checkpoint cannot change total or forget durable evidence.")
            if plan_id is None:
                plan_id = previous.get("plan_id")
            if plan_id != previous.get("plan_id"):
                raise ValueError("Checkpoint plan identity mismatch.")
        if plan_id is not None and (not isinstance(plan_id, str) or
                                   not re.fullmatch(r"[a-f0-9]{64}", plan_id)):
            raise ValueError("Invalid checkpoint plan ID.")
        body = dict(self._identity(), status=status, completed=len(steps),
                    completed_steps=steps, total=total, plan_id=plan_id,
                    updated_utc=_now())
        _write(self.path / "mission.json", body)
        return body

    def load_checkpoint(self):
        path = self.path / "mission.json"
        if not path.exists() and not path.is_symlink():
            return None
        body = _read(path)
        self._check_identity(body)
        status = body.get("status")
        steps = body.get("completed_steps")
        plan_id = body.get("plan_id")
        if (not isinstance(status, str) or status not in STATUSES or
                type(body.get("completed")) is not int or type(body.get("total")) is not int or
                not 0 <= body["completed"] <= body["total"] <= MAX_RECORDS or
                not isinstance(steps, list) or any(not isinstance(x, str) for x in steps) or
                len(set(steps)) != len(steps) or body["completed"] != len(steps) or
                (plan_id is not None and (not isinstance(plan_id, str) or
                                          not re.fullmatch(r"[a-f0-9]{64}", plan_id)))):
            raise ValueError("Invalid mission checkpoint.")
        if status in ("complete", "completed") and len(steps) != body["total"]:
            raise ValueError("Incomplete mission cannot be marked complete.")
        if not set(steps) <= set(self.recorded_steps()):
            raise ValueError("Checkpoint exceeds durable evidence.")
        return body

    def record(self, step_id, report):
        if not isinstance(step_id, str) or not _SEGMENT.fullmatch(step_id):
            raise ValueError("Invalid evidence step ID.")
        safe = sanitize(report)
        severity = _classify_sanitized(safe)
        existing = self._records()
        for item in existing:
            if item["step_id"] == step_id:
                raise ValueError("Completed step already has evidence.")
        if len(existing) >= MAX_RECORDS:
            raise ValueError("Mission evidence count limit exceeded.")
        body = dict(self._identity(), step_id=step_id, created_utc=_now(),
                    report=safe, severity=severity,
                    validation="UNVERIFIED_AGGREGATE")
        data = _json_bytes(_envelope(body)) + b"\n"
        used = sum(p.lstat().st_size for p in self.evidence.iterdir())
        if used + len(data) > MAX_MISSION_BYTES:
            raise ValueError("Mission evidence storage limit exceeded.")
        _atomic_bytes(self.evidence / (step_id + ".json"), data, overwrite=False)
        return severity

    def summary(self, status=None):
        checkpoint = self.load_checkpoint()
        if status is None:
            status = checkpoint["status"] if checkpoint else "partial"
        if not isinstance(status, str) or status not in STATUSES:
            raise ValueError("Invalid mission status.")
        records = self._records()
        if status in ("complete", "completed") and (
                checkpoint is None or checkpoint["status"] not in ("complete", "completed") or
                len(records) != checkpoint["total"]):
            raise ValueError("Summary cannot claim completion without durable checkpoint evidence.")
        levels = {k: 0 for k in (*LEVELS, "unknown")}
        for record in records:
            for level, count in record["severity"].items():
                levels[level] += count
        body = dict(self._identity(), status=status, updated_utc=_now(),
                    evidence_count=len(records), severity=levels,
                    validation="UNVERIFIED_AGGREGATE",
                    note="Counts can overlap. S5 is reserved for human review and never inferred.")
        _write(self.path / "summary.json", body)
        return body

    def export(self, format="json"):
        if format not in ("json", "md", "csv", "jsonl", "html", "sarif"):
            raise ValueError("Supported export formats: json, md, csv, jsonl, html, sarif.")
        checkpoint = self.load_checkpoint()
        status = checkpoint["status"] if checkpoint else "partial"
        body = self.summary(status)
        output = self.reports / ("summary." + format)
        if format == "json":
            _write(output, body)
        elif format == "jsonl":
            records=self._records()
            _atomic_bytes(output, b"".join(_json_bytes(_envelope(r))+b"\n" for r in records))
        elif format == "html":
            rows="".join("<tr><th>"+html.escape(label)+"</th><td>"+str(body["severity"][key])+"</td></tr>"
                         for key,label in zip(LEVELS,LEVEL_NAMES))
            rows+="<tr><th>Unclassified</th><td>"+str(body["severity"]["unknown"])+"</td></tr>"
            page=("<!doctype html><html lang='en'><meta charset='utf-8'><title>Nightshield aggregate evidence</title>"
                  "<style>body{font:16px system-ui;max-width:760px;margin:3rem auto;padding:1rem}table{border-collapse:collapse;width:100%}th,td{padding:.6rem;text-align:left;border-bottom:1px solid #ccc}</style>"
                  "<h1>Nightshield aggregate evidence</h1><p>Status: "+html.escape(status)+"</p><p>Records: "+
                  str(body["evidence_count"])+"</p><table>"+rows+"</table><p>"+html.escape(body["note"])+"</p></html>")
            _atomic_bytes(output,page.encode("utf-8"))
        elif format == "sarif":
            # Aggregate-only SARIF metadata. No fake per-location findings or exploits.
            doc={"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json",
                 "runs":[{"tool":{"driver":{"name":"Nightshield"}},"results":[],
                          "properties":{"aggregateOnly":True,"severityCounts":body["severity"],
                                        "missionStatus":status,"evidenceCount":body["evidence_count"]}}]}
            _atomic_bytes(output,_json_bytes(doc)+b"\n")
        elif format == "md":
            lines = ["# NIGHTSHIELD aggregate evidence", "",
                     "Status: " + status,
                     "Completed evidence records: " + str(body["evidence_count"]), "",
                     "| Level | Count |", "| --- | ---: |"]
            for name, label in zip(LEVELS, LEVEL_NAMES):
                lines.append("| " + name + " - " + label + " | " +
                             str(body["severity"][name]) + " |")
            lines.extend(["| Unclassified | " + str(body["severity"]["unknown"]) + " |",
                          "", body["note"], ""])
            _atomic_bytes(output, "\n".join(lines).encode("utf-8"))
        else:
            buf = io.StringIO(newline="")
            writer = csv.writer(buf)
            writer.writerow(("level", "count", "validation"))
            for key in (*LEVELS, "unknown"):
                writer.writerow((key, body["severity"][key], body["validation"]))
            _atomic_bytes(output, buf.getvalue().encode("ascii"))
        return output
