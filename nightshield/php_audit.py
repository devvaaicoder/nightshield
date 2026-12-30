"""Bounded local PHP/Laravel source/configuration and Composer metadata review.

Only owner-selected local source is inspected; no PHP/Composer execution,
dependencies, network, secrets files, vendor, cache, uploads, or live checks.
Counts identify review indicators, not proven security vulnerabilities.
"""
from collections import Counter
import json
import os
from pathlib import Path
import re
import stat

MAX_FILES = 1000
MAX_FILE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 16 * 1024 * 1024
MAX_LOCK_BYTES = 4 * 1024 * 1024
MAX_DIR_ENTRIES = 12000
MAX_DEPTH = 12
MAX_PACKAGES = 10000
MAX_AUDIT_ROWS = 10000

REFERENCES = (
    "https://laravel.com/docs/12.x/deployment#debug-mode",
    "https://laravel.com/docs/12.x/csrf",
    "https://laravel.com/docs/12.x/queries",
    "https://laravel.com/docs/12.x/blade",
    "https://laravel.com/docs/12.x/validation",
    "https://laravel.com/docs/12.x/session",
    "https://www.php.net/manual/en/pdo.prepared-statements.php",
    "https://getcomposer.org/doc/01-basic-usage.md",
)
COMPOSER_REFERENCES = (
    "https://getcomposer.org/doc/03-cli.md#audit",
    "https://github.com/composer/composer/blob/main/src/Composer/Advisory/Auditor.php",
)
_SKIP_DIRS = {"vendor", "node_modules", "storage", "cache", "uploads", "upload",
              "logs", "dist", "build", "secrets", "credentials", "keys"}
_SENSITIVE = re.compile(r"(?:secret|credential|password|passwd|private|token|certificate|database|api[_-]?key|signing[_-]?key|(?:^|[._-])keys?(?:[._-]|$))", re.I)
_Q = r"""["']"""
# Literal markers. They can appear in comments, fixtures, or harmless uses.
_RULES = (
    ("php.debug_enabled_default_review", r"""(?:\bAPP_DEBUG\b["']\s*,\s*true\b|["']debug["']\s*=>\s*true\b)"""),
    ("php.session_secure_false_review", r"""(?:\bSESSION_SECURE_COOKIE\b["']\s*,\s*false\b)"""),
    ("php.session_httponly_false_review", r"""(?:\bSESSION_HTTP_ONLY\b["']\s*,\s*false\b)"""),
    ("php.session_samesite_none_review", r"""\bSESSION_SAME_SITE\b["']\s*,\s*["']none["']"""),
    ("php.csrf_exclusion_review", r"""\bvalidateCsrfTokens\s*\(\s*except\s*:"""),
    ("php.middleware_disable_review", r"""\bwithoutMiddleware\s*\("""),
    ("php.raw_query_review", r"""(?:\bDB\s*::\s*(?:raw|statement|unprepared|select|insert|update|delete)\s*\(|->\s*(?:whereRaw|orWhereRaw|selectRaw|orderByRaw|havingRaw|groupByRaw|unprepared)\s*\()"""),
    ("php.upload_handling_review", r"""(?:\bUploadedFile\b|->\s*(?:hasFile|file|storeAs|storePubliclyAs)\s*\(|\bmove_uploaded_file\s*\()"""),
    ("php.unescaped_blade_review", r"""\{!!"""),
    ("php.unescaped_output_review", r"""(?:\b(?:echo|print)\s+\$|<\?=\s*\$)"""),
    ("php.route_reference", r"""\bRoute\s*::\s*(?:get|post|put|patch|delete|match|any|resource|apiResource|middleware|group)\s*\("""),
    ("php.auth_reference", r"""(?:\bAuth\s*::|\bauth\s*\(|\bauthorize\s*\(|\bGate\s*::|["']auth(?::[^"'\r\n]{1,32})?["'])"""),
    ("php.csrf_reference", r"""(?:@csrf\b|\bcsrf_token\s*\(|\bVerifyCsrfToken\b|\bValidateCsrfToken\b|\bvalidateCsrfTokens\s*\()"""),
    ("php.middleware_reference", r"""(?:\bmiddleware\s*\(|\bwithMiddleware\s*\(|\bMiddleware\b)"""),
    ("php.validation_reference", r"""(?:->\s*validate\s*\(|\bValidator\s*::|\bFormRequest\b|\bRule\s*::)"""),
    ("php.pdo_prepared_reference", r"""(?:->\s*prepare\s*\(|->\s*bind(?:Value|Param)\s*\()"""),
)
_SESSION_RULES = (
    ("php.session_secure_false_review", r"""["']secure["']\s*=>\s*false\b"""),
    ("php.session_httponly_false_review", r"""["']http_only["']\s*=>\s*false\b"""),
    ("php.session_samesite_none_review", r"""["']same_site["']\s*=>\s*["']none["']"""),
)
_REVIEW = frozenset(k for k, _ in _RULES if k.endswith("_review")) | frozenset((
    "php.composer_lock_missing_review", "php.composer_lock_invalid_review",
    "php.composer_nonstandard_version_review", "php.composer_duplicate_package_review",
    "php.composer_invalid_package_review",
))
INVENTORY_LABELS = frozenset(k for k, _ in _RULES if k.endswith("_reference")) | frozenset((
    "php.composer_package_count", "php.composer_dev_package_count",
    "php.composer_laravel_framework_reference",
))
REVIEW_LABELS = _REVIEW


def _anchor(path, directory=True):
    """Open path components from root with O_NOFOLLOW. No filesystem traversal by links."""
    if os.name != "posix" or not all(hasattr(os, x) for x in ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK")):
        raise ValueError("Safe POSIX file-descriptor traversal is required.")
    p = Path(path).expanduser().absolute()
    if ".." in p.parts or p == Path(p.anchor) or p == Path.home().absolute():
        raise ValueError("Select an individual local project or report.")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    fd = os.open(p.anchor, flags)
    try:
        for part in p.parts[1:] if directory else p.parts[1:-1]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd if directory else (fd, p.name)
    except BaseException:
        os.close(fd)
        raise


def _read(fd, name, limit, dev):
    """Read a single regular, single-link entry within a directory descriptor."""
    try:
        before = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_dev != dev or before.st_size > limit:
            return None
        child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(child, "rb") as f:
            info = os.fstat(f.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_dev != dev
                    or info.st_ino != before.st_ino or info.st_size > limit):
                return None
            raw = f.read(limit + 1)
            if len(raw) > limit:
                return None
            return raw
    except OSError:
        return None


def _open_dir(fd, name, dev):
    try:
        child = os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY, dir_fd=fd)
        if os.fstat(child).st_dev != dev:
            os.close(child)
            return None
        return child
    except OSError:
        return None


def _safe_name(name):
    return (not name.startswith(".") and name.lower() not in _SKIP_DIRS
            and (not _SENSITIVE.search(name) or name.lower() in ("verifycsrftoken.php", "validatecsrftoken.php"))
            and not any(ord(c) < 32 or ord(c) == 127 for c in name))


def _source_counts(raw, section, name, counts):
    try:
        src = raw.decode("utf-8-sig")
    except UnicodeError:
        return False
    if "\x00" in src:
        return False
    for label, pattern in _RULES:
        n = sum(1 for _ in re.finditer(pattern, src, re.I))
        if n:
            counts[label] += n
    if section == "config" and name.lower() == "session.php":
        for label, pattern in _SESSION_RULES:
            n = sum(1 for _ in re.finditer(pattern, src, re.I))
            if n:
                counts[label] += n
    # The legacy CSRF middleware exclusion array, only with class context.
    if re.search(r"\bextends\s+(?:\\?[\w\\]+\\)?VerifyCsrfToken\b", src, re.I):
        if re.search(r"\$except\s*=\s*\[\s*[^\]\s]", src):
            counts["php.csrf_exclusion_review"] += 1
    return True


def _lock(fd, dev, counts, limits):
    try:
        os.stat("composer.lock", dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        counts["php.composer_lock_missing_review"] += 1
        return
    except OSError:
        counts["php.composer_lock_invalid_review"] += 1
        limits["incomplete"] = True
        return
    raw = _read(fd, "composer.lock", min(MAX_LOCK_BYTES, MAX_TOTAL_BYTES - limits["bytes"]), dev)
    if raw is None:
        counts["php.composer_lock_invalid_review"] += 1
        limits["incomplete"] = True
        limits["files_skipped"] += 1
        return
    limits["bytes"] += len(raw)
    try:
        obj = json.loads(raw)
        if not isinstance(obj, dict):
            raise ValueError
        groups = (obj.get("packages"), obj.get("packages-dev", []))
        if any(not isinstance(g, list) for g in groups) or sum(map(len, groups)) > MAX_PACKAGES:
            raise ValueError
    except (ValueError, UnicodeError, RecursionError):
        counts["php.composer_lock_invalid_review"] += 1
        limits["incomplete"] = True
        limits["files_skipped"] += 1
        return
    limits["files_scanned"] += 1
    seen = set()
    for label, group in zip(("php.composer_package_count", "php.composer_dev_package_count"), groups):
        counts[label] += len(group)
        for package in group:
            if not isinstance(package, dict):
                counts["php.composer_invalid_package_review"] += 1
                continue
            name, version = package.get("name"), package.get("version")
            if (not isinstance(name, str) or len(name) > 256
                    or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", name)
                    or not isinstance(version, str) or not version or len(version) > 128):
                counts["php.composer_invalid_package_review"] += 1
                continue
            name = name.lower()
            if name in seen:
                counts["php.composer_duplicate_package_review"] += 1
            seen.add(name)
            if name == "laravel/framework":
                counts["php.composer_laravel_framework_reference"] += 1
            # Composer supports dev branches/aliases legitimately; review only.
            if not re.fullmatch(r"v?\d+(?:\.\d+){1,3}(?:[-+][\w.-]+)?", version):
                counts["php.composer_nonstandard_version_review"] += 1
    limits["total_components"] = sum(map(len, groups))


def audit(path):
    """Review fixed PHP/Laravel source roots; return aggregate observations only."""
    try:
        root = _anchor(path)
    except OSError:
        raise ValueError("Project directory unavailable or linked.") from None
    counts = Counter()
    limits = {"files_scanned": 0, "files_skipped": 0, "bytes": 0,
              "total_components": 0, "incomplete": False}
    visited = 0
    halted = False
    try:
        dev = os.fstat(root).st_dev
        _lock(root, dev, counts, limits)

        def single(fd, name, section):
            nonlocal halted
            if limits["files_scanned"] >= MAX_FILES or limits["bytes"] >= MAX_TOTAL_BYTES:
                halted = limits["incomplete"] = True
                return
            raw = _read(fd, name, min(MAX_FILE_BYTES, MAX_TOTAL_BYTES-limits["bytes"]), dev)
            if raw is None:
                limits["files_skipped"] += 1
                limits["incomplete"] = True
                return
            limits["bytes"] += len(raw)
            if not _source_counts(raw, section, name, counts):
                limits["files_skipped"] += 1
                limits["incomplete"] = True
                return
            limits["files_scanned"] += 1

        def walk(fd, section, depth):
            nonlocal visited, halted
            if depth > MAX_DEPTH:
                limits["incomplete"] = True
                return
            try:
                with os.scandir(fd) as entries:
                    for entry in entries:
                        visited += 1
                        if visited > MAX_DIR_ENTRIES:
                            halted = limits["incomplete"] = True
                            return
                        if halted:
                            return
                        name = entry.name
                        if not _safe_name(name):
                            continue
                        if entry.is_symlink():
                            limits["files_skipped"] += 1
                            limits["incomplete"] = True
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            child = _open_dir(fd, name, dev)
                            if child is None:
                                limits["incomplete"] = True
                                continue
                            try:
                                walk(child, section, depth+1)
                            finally:
                                os.close(child)
                        elif name.lower().endswith(".php"):
                            single(fd, name, section)
            except OSError:
                limits["incomplete"] = True

        for section in ("app", "src", "config", "routes", "resources"):
            if halted:
                break
            child = _open_dir(root, section, dev)
            if child is None:
                # A missing optional directory is normal; links/inaccessible roots
                # are not evidence of clean coverage.
                try:
                    os.stat(section, dir_fd=root, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                except OSError:
                    limits["incomplete"] = True
                else:
                    limits["incomplete"] = True
                continue
            try:
                if section == "resources":
                    views = _open_dir(child, "views", dev)
                    if views is not None:
                        try:
                            walk(views, "views", 0)
                        finally:
                            os.close(views)
                    else:
                        try:
                            os.stat("views", dir_fd=child, follow_symlinks=False)
                        except FileNotFoundError:
                            pass
                        except OSError:
                            limits["incomplete"] = True
                        else:
                            limits["incomplete"] = True
                else:
                    walk(child, section, 0)
            finally:
                os.close(child)
        # Never recurse bootstrap/cache or public/uploads.
        for section, names in (("", ("index.php",)), ("bootstrap", ("app.php", "providers.php")),
                               ("public", ("index.php",))):
            if halted:
                break
            child = root if not section else _open_dir(root, section, dev)
            if child is None:
                continue
            try:
                for name in names:
                    try:
                        os.stat(name, dir_fd=child, follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    except OSError:
                        limits["incomplete"] = True
                        continue
                    single(child, name, section)
            finally:
                if child != root:
                    os.close(child)
    finally:
        os.close(root)
    return dict(limits, kind="php-audit", counts=dict(counts),
                validation="SUSPECTED" if set(counts) & REVIEW_LABELS else "NOT_TESTED",
                references=list(REFERENCES),
                note="Static literal review markers in selected local files and Composer lock metadata. No effective runtime settings, endpoints, auth bypasses or vulnerabilities confirmed. Excluded .env, credential-named files, vendor, cache, storage and uploads; no execution or network.")


_COMPOSER_SEVERITY = frozenset(("info", "low", "medium", "high", "critical", "unknown"))
COMPOSER_LABELS = frozenset("composer.severity." + s for s in _COMPOSER_SEVERITY) | frozenset((
    "composer.abandoned_review", "composer.ignored_advisory_review", "composer.unreachable_repository_review",
))


def composer_audit_report(path):
    """Read existing Composer audit JSON without package names, identifiers or links."""
    try:
        fd, name = _anchor(path, directory=False)
    except OSError:
        raise ValueError("Composer report unavailable or linked.") from None
    try:
        if (not _safe_name(name) or not name.lower().endswith(".json")
                or name.lower() in ("auth.json", "composer-auth.json")):
            raise ValueError("Select a local JSON report, not a credential file.")
        raw = _read(fd, name, MAX_LOCK_BYTES, os.fstat(fd).st_dev)
    finally:
        os.close(fd)
    if raw is None:
        raise ValueError("Composer report must be bounded regular single-link input.")
    try:
        data = json.loads(raw)
        if not isinstance(data, dict) or "advisories" not in data:
            raise ValueError
        rows = data["advisories"]
        ignored = data.get("ignored-advisories", data.get("ignoredAdvisories", []))
        abandoned = data.get("abandoned", {})
        unreachable = data.get("unreachable-repositories", data.get("unreachableRepos", data.get("unreachable-repos", [])))
        # Empty PHP arrays serialize as [] even when the non-empty representation
        # is an object. Do not guess incompatible non-empty layouts.
        def group(value):
            if value == []:
                return []
            if not isinstance(value, dict) or len(value) > MAX_AUDIT_ROWS:
                raise ValueError
            if any(not isinstance(v, list) for v in value.values()):
                raise ValueError
            if sum(map(len, value.values())) > MAX_AUDIT_ROWS:
                raise ValueError
            return [item for children in value.values() for item in children]
        advisory_rows = group(rows)
        ignored_rows = group(ignored)
        if any(not isinstance(item, dict) for item in advisory_rows + ignored_rows):
            raise ValueError
        if not isinstance(abandoned, (dict, list)) or len(abandoned) > MAX_AUDIT_ROWS:
            raise ValueError
        if not isinstance(unreachable, (dict, list)) or len(unreachable) > MAX_AUDIT_ROWS:
            raise ValueError
    except (ValueError, UnicodeError, RecursionError, TypeError):
        raise ValueError("Invalid or unsupported Composer audit JSON schema.") from None
    counts = Counter()
    for item in advisory_rows:
        severity = item.get("severity")
        severity = severity.strip().lower() if isinstance(severity, str) else "unknown"
        if severity not in _COMPOSER_SEVERITY:
            severity = "unknown"
        counts["composer.severity." + severity] += 1
    if abandoned:
        counts["composer.abandoned_review"] = len(abandoned)
    if ignored_rows:
        counts["composer.ignored_advisory_review"] = len(ignored_rows)
    if unreachable:
        counts["composer.unreachable_repository_review"] = len(unreachable)
    return {"kind": "composer-audit", "counts": dict(counts), "entries": len(advisory_rows),
            "scope_verified": False, "incomplete": True,
            "validation": "SUSPECTED" if counts else "NOT_TESTED",
            "references": list(COMPOSER_REFERENCES),
            "note": "Offline aggregate of supplied report; freshness and source scope unverified. No package identifiers, advisory IDs, links or live audit queries retained."}
