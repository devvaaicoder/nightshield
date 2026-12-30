"""Read-only ZIP inventory, source heuristics and dependency metadata checks.
No extraction, imports, subprocesses, installation or network access.
"""
import collections
import hashlib
import io
from .storage import read_regular
import json
import pathlib
import re
import stat
import zipfile
from urllib.parse import urlsplit

MAX_ARCHIVE = 128 * 1024 * 1024
MAX_EXPANDED = 160 * 1024 * 1024
MAX_FILE = 8 * 1024 * 1024
MAX_ENTRIES = 12000
MAX_FINDINGS = 250
TEXT_SUFFIX = {".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".go", ".rs",
               ".sh", ".bat", ".ps1", ".yml", ".yaml", ".json", ".toml", ".sql",
               ".mod", ".sum", ".lock", ".ini", ".example", ".php", ".java"}
PATTERNS = {
    "supply.remote_script_shell": r"(?i)(?:curl|wget)[^\n|]{0,250}\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b",
    "supply.docker_socket": r"/var/run/docker\.sock\s*:",
    "supply.floating_docker_image": r"(?i)^\s*(?:image:\s*|FROM\s+)\S+:latest\b",
    "supply.floating_npm": r"(?i)\bnpm\s+(?:i|install)\b[^\n]*@latest\b",
    "supply.tls_verification_disabled": r"(?i)(?:InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|rejectUnauthorized\s*:\s*false)",
    "supply.decode_exec_review": r"(?i)\b(?:eval|exec)\s*\(\s*(?:atob|base64\.|Buffer\.from|marshal\.loads|zlib\.decompress)",
    "supply.persistence_review": r"(?i)(?:crontab\s+-|/etc/cron\.|/etc/systemd/system|\.config/autostart|systemctl\s+enable)",
    "source.dynamic_sql_review": r"(?i)\b(?:execute|query|prepare)\s*\(\s*(?:f['\"]|`[^`]*\$\{|['\"][^\n]*['\"]\s*\+)",
    "source.unsafe_html_review": r"\b(?:dangerouslySetInnerHTML|innerHTML\s*=|document\.write\s*\()",
    "source.possible_credential": r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:gh[pousr]_[A-Za-z0-9]{25,}|github_pat_[A-Za-z0-9_]{30,})\b|-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{30,}\b",
}
PATTERNS = {k: re.compile(v) for k,v in PATTERNS.items()}

def sha256(path):
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024*1024), b""):
            total += len(block)
            if total > MAX_ARCHIVE: raise ValueError("Archive exceeds compressed size limit.")
            h.update(block)
    return h.hexdigest()

def unsafe_name(name):
    p = pathlib.PurePosixPath(name)
    return (not name or name.startswith("/") or "\\" in name or ".." in p.parts
            or bool(re.match(r"^[A-Za-z]:", name)) or any(ord(c) < 32 or ord(c) == 127 for c in name))

def package_metadata(data, name):
    d = json.loads(data)
    if not isinstance(d, dict): raise ValueError("Manifest must be an object.")
    out = {"file": name}
    version = d.get("lockfileVersion")
    if not isinstance(version, int): version = None
    if name.endswith("package-lock.json"):
        packages = d.get("packages")
        if not isinstance(packages, dict):
            return dict(out, lockfile_version=version, unsupported_lock_structure=True)
        hooks, missing, host_counts, nonstandard = 0, 0, collections.Counter(), 0
        for k,v in packages.items():
            if not k or not isinstance(v, dict): continue
            if v.get("hasInstallScript"): hooks += 1
            if not v.get("integrity") and not v.get("link"): missing += 1
            resolved = v.get("resolved")
            if isinstance(resolved, str):
                try: host = urlsplit(resolved).hostname or "(non-URL)"
                except ValueError: host = "(invalid)"
                # Only return count of alternative hosts, not private registry names.
                if host != "registry.npmjs.org": nonstandard += 1
                host_counts["npmjs" if host == "registry.npmjs.org" else "other"] += 1
        return dict(out, lockfile_version=version, package_entries=max(0,len(packages)-(1 if "" in packages else 0)),
                    install_hooks=hooks, missing_integrity=missing, nonstandard_resolved=nonstandard, resolved_counts=dict(host_counts))
    scripts = d.get("scripts", {})
    lifecycle = set(("preinstall","install","postinstall","prepare"))
    return dict(out, dependencies=len(d.get("dependencies", {})) if isinstance(d.get("dependencies", {}), dict) else 0,
                lifecycle_hooks=sorted(lifecycle.intersection(scripts)) if isinstance(scripts, dict) else [])

def audit_archive(path, expected_sha256=None):
    path = pathlib.Path(path)
    if not path.is_file() or path.is_symlink(): raise ValueError("Select a regular ZIP file.")
    snapshot = read_regular(path, MAX_ARCHIVE)
    digest = hashlib.sha256(snapshot).hexdigest()
    if expected_sha256 is not None:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha256): raise ValueError("Invalid SHA-256.")
        if digest != expected_sha256.lower(): raise ValueError("SHA-256 mismatch; archive not read.")
    report = {"kind":"archive", "sha256":digest, "checksum_expected":expected_sha256 is not None,
              "findings":[], "counts":{}, "manifests":[], "files_scanned":0, "files_skipped":0,
              "note":"Static heuristic inventory only; does not establish malware clearance or CVE status. No code executed."}
    counts = collections.Counter()
    def add(rule, path, line=None):
        counts[rule] += 1
        if len(report["findings"]) < MAX_FINDINGS:
            row = {"rule":rule, "file":path}
            if line is not None: row["line"] = line
            report["findings"].append(row)
    with zipfile.ZipFile(io.BytesIO(snapshot)) as z:
        entries = z.infolist()
        if len(entries)>MAX_ENTRIES or sum(i.file_size for i in entries)>MAX_EXPANDED:
            raise ValueError("Archive exceeds inventory size limits.")
        seen = set()
        usable = []
        for i in entries:
            n=i.filename
            if unsafe_name(n):
                add("archive.unsafe_path", "(name withheld)"); continue
            if n in seen:
                add("archive.duplicate_entry", n); continue
            seen.add(n)
            if stat.S_ISLNK(i.external_attr>>16):
                add("archive.symlink", n); continue
            if i.flag_bits&1:
                add("archive.encrypted", n); continue
            if i.compress_type not in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED):
                add("archive.unsupported_compression", n); continue
            if not i.is_dir(): usable.append(i)
        report["entries"] = len(entries)
        report["files"] = sum(not i.is_dir() for i in entries)
        report["files_skipped"] = report["files"] - len(usable)
        report["expanded_bytes"] = sum(i.file_size for i in entries)
        for i in usable:
            n=i.filename
            if i.file_size > MAX_FILE:
                add("archive.file_size_limit", n); report["files_skipped"]+=1; continue
            try:
                with z.open(i) as f:
                    raw = f.read(MAX_FILE+1)
                if len(raw)>MAX_FILE: raise ValueError("Member exceeds limit.")
            except (zipfile.BadZipFile, RuntimeError, OSError, ValueError, NotImplementedError):
                add("archive.read_error", n); report["files_skipped"]+=1; continue
            report["files_scanned"] += 1
            if raw.startswith((b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"PK\x03\x04")):
                add("archive.binary_or_nested_archive_review",n)
            base=pathlib.PurePosixPath(n).name
            if base in ("package.json","package-lock.json"):
                try:
                    m=package_metadata(raw,n)
                    report["manifests"].append(m)
                    for key,rule in [
                        ("install_hooks","supply.npm_install_hooks"),("lifecycle_hooks","supply.npm_lifecycle"),
                        ("missing_integrity","supply.npm_integrity_review"),("nonstandard_resolved","supply.npm_registry_review"),
                        ("unsupported_lock_structure","supply.npm_lock_unsupported")]:
                        if m.get(key): add(rule,n)
                except (ValueError, TypeError, UnicodeError, RecursionError): add("supply.manifest_parse_error",n)
            if base=="go.mod":
                for line,l in enumerate(raw.decode("utf-8",errors="replace").splitlines(),1):
                    if re.match(r"^\s*replace\b",l): add("supply.go_replace_review",n,line)
            if base.endswith(".lock") and "requirements" in base:
                s=raw.decode("utf-8",errors="replace")
                report["manifests"].append({"file":n,"pinned_lines":len(re.findall(r"(?m)^\w[\w.-]*==",s)),
                                            "sha256_hash_markers":s.count("--hash=sha256:")})
            if base in ("package-lock.json","go.sum") or base.endswith(".lock"): continue
            if not (pathlib.PurePosixPath(n).suffix.lower() in TEXT_SUFFIX or base.startswith("Dockerfile") or base==".env"): continue
            for number,line in enumerate(raw.decode("utf-8",errors="replace").splitlines(),1):
                if len(line)>8192:
                    add("archive.line_limit",n,number); continue
                for rule,regex in PATTERNS.items():
                    if regex.search(line): add(rule,n,number)
        report["counts"] = dict(sorted(counts.items()))
        report["findings_truncated"] = sum(counts.values()) > len(report["findings"])
        # ZIP integrity may pass yet malicious content still be present. Fail closed.
        report["integration_status"]="QUARANTINE" if counts else "UNVERIFIED"
        return report
