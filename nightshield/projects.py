"""Isolated project/environment registry for bounded defensive missions.

V0.8 profiles are deliberately not imported: environments and exact targets
must be explicitly selected by the operator.  Local state is not a credential
store.  Never infer the intended environment from a hostname.
"""
import fcntl
import ipaddress
import json
import os
import pathlib
import secrets
import socket
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from urllib.parse import urlsplit

from . import storage
from .web import target_url

ENVIRONMENTS = ("PROD", "STG", "DEV", "LAB", "SRC", "OFF")
NETWORK_ENVIRONMENTS = ("PROD", "STG", "DEV", "LAB")
DEFAULT_PROJECTS = ("clubsnight", "swink", "monarchybali", "project-04", "project-05")
MAX_PROJECTS = 100
MAX_RETIRED = 2000
MAX_REGISTRY_BYTES = 2 * 1024 * 1024
REGISTRY_FILE = "registry.json"
LOCK_FILE = "registry.lock"


def _name(name):
    if not isinstance(name, str):
        raise ValueError("Invalid project identifier.")
    return storage.profile_name(name)


def _environment(value):
    if not isinstance(value, str) or value not in ENVIRONMENTS:
        raise ValueError("Explicit environment required: PROD, STG, DEV, LAB, SRC or OFF.")
    return value


def normalize_environment_target(environment, url):
    """Validate one explicit URL. Empty clears a scope; no auto-expansion.

    Non-LAB network environments require HTTPS and reject non-public literal
    IPs/local hostname forms. LAB is literal loopback only (HTTP localhost is
    normalized by web.target_url). No DNS probe or redirects are performed.
    An accepted target is not proof of authorization; the mission additionally
    requires operator confirmation.
    """
    environment = _environment(environment)
    if not isinstance(url, str):
        raise ValueError("Target must be a URL string or empty.")
    if url == "":
        return ""
    if environment not in NETWORK_ENVIRONMENTS:
        raise ValueError("SRC and OFF environments cannot contain a network target.")
    normalized = target_url(url)
    parsed = urlsplit(normalized)
    try:
        address = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        address = None
        # Reject legacy/noncanonical numeric forms (e.g. 127.1 or 0x7f.1).
        # inet_aton parses numeric address text only; it does not resolve DNS.
        try:
            socket.inet_aton(parsed.hostname)
        except OSError:
            pass
        else:
            raise ValueError("Use a canonical IP address or an explicit hostname.")
    if environment == "LAB":
        if address is None or not address.is_loopback:
            raise ValueError("LAB is restricted to literal loopback.")
    else:
        if parsed.scheme != "https":
            raise ValueError("PROD, STG and DEV require HTTPS.")
        hostname = parsed.hostname.rstrip(".").lower()
        if address is not None and (not address.is_global or address.is_multicast or address.is_reserved):
            raise ValueError("Use a public HTTPS target or an isolated LAB scope.")
        if (hostname == "localhost" or hostname.endswith((".localhost", ".local", ".internal", ".home.arpa"))
                or ("." not in hostname and address is None)):
            raise ValueError("Local hostname is not a public HTTPS target.")
    return normalized


def _blank():
    return {environment: "" for environment in ENVIRONMENTS}


def _default_state():
    return {
        "version": 1,
        "selected": None,
        "projects": {name: _blank() for name in DEFAULT_PROJECTS},
        "retired": [],
    }


def _owned_dir(fd):
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise ValueError("Project registry storage must be an owned directory.")
    os.fchmod(fd, 0o700)


@contextmanager
def _projects_dir(root):
    """Walk without following symlinks; pin every opened directory by fd."""
    if not all(hasattr(os, k) for k in ("O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC")):
        raise ValueError("Secure project storage requires POSIX directory support.")
    base = pathlib.Path(storage.ROOT if root is None else root).expanduser()
    if ".." in base.parts:
        raise ValueError("Project storage parent traversal refused.")
    base = base.absolute()
    if base == pathlib.Path("/"):
        raise ValueError("Project storage cannot use filesystem root.")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in base.parts[1:]:
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        _owned_dir(fd)
        try:
            os.mkdir("projects", 0o700, dir_fd=fd)
        except FileExistsError:
            pass
        child = os.open("projects", flags, dir_fd=fd)
        os.close(fd)
        fd = child
        _owned_dir(fd)
        yield fd
    finally:
        os.close(fd)


def _owned_file(fd):
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
        raise ValueError("Project registry requires a regular, single-link owned file.")
    os.fchmod(fd, 0o600)
    return info


def _validate_state(data):
    if not isinstance(data, dict) or set(data) != {"version", "selected", "projects", "retired"} or type(data["version"]) is not int or data["version"] != 1:
        raise ValueError("Invalid project registry schema.")
    active = data["projects"]
    retired = data["retired"]
    if not isinstance(active, dict) or len(active) > MAX_PROJECTS or not isinstance(retired, list) or len(retired) > MAX_RETIRED:
        raise ValueError("Invalid project registry size or shape.")
    for project, environments in active.items():
        _name(project)
        if not isinstance(environments, dict) or set(environments) != set(ENVIRONMENTS):
            raise ValueError("Invalid environment table.")
        for environment, target in environments.items():
            if normalize_environment_target(environment, target) != target:
                raise ValueError("Project registry contains a noncanonical target.")
    names = [_name(name) for name in retired]
    if len(set(names)) != len(names) or set(names).intersection(active):
        raise ValueError("Invalid retired project identifiers.")
    selected = data["selected"]
    if selected is not None and _name(selected) not in active:
        raise ValueError("Selected project is absent.")
    return data


def _unique_json_object(items):
    obj = {}
    for key, value in items:
        if key in obj:
            raise ValueError("Duplicate project registry field.")
        obj[key] = value
    return obj


def _read_state(directory):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        fd = os.open(REGISTRY_FILE, flags, dir_fd=directory)
    except FileNotFoundError:
        return _default_state()
    with os.fdopen(fd, "rb") as stream:
        info = _owned_file(stream.fileno())
        if info.st_size > MAX_REGISTRY_BYTES:
            raise ValueError("Project registry exceeds its size limit.")
        raw = stream.read(MAX_REGISTRY_BYTES + 1)
    if len(raw) > MAX_REGISTRY_BYTES:
        raise ValueError("Project registry exceeds its size limit.")
    try:
        data = json.loads(raw, object_pairs_hook=_unique_json_object)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError("Malformed project registry.") from None
    return _validate_state(data)


def _write_state(directory, data):
    _validate_state(data)
    raw = (json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("utf-8")
    if len(raw) > MAX_REGISTRY_BYTES:
        raise ValueError("Project registry exceeds its size limit.")
    temporary = ".pending-" + secrets.token_hex(16)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(temporary, flags, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, REGISTRY_FILE, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


@contextmanager
def _transaction(root, change=False):
    with _projects_dir(root) as directory:
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        fd = os.open(LOCK_FILE, flags, 0o600, dir_fd=directory)
        try:
            _owned_file(fd)
            fcntl.flock(fd, fcntl.LOCK_EX)
            data = _read_state(directory)
            yield data
            if change:
                _write_state(directory, data)
        finally:
            os.close(fd)


def list_projects(root=None):
    """Return a new mapping of project identifiers to environment URLs."""
    with _transaction(root) as data:
        return {project: dict(environments) for project, environments in data["projects"].items()}


def selected_project(root=None):
    with _transaction(root) as data:
        return data["selected"]


def add_project(name, root=None):
    name = _name(name)
    with _transaction(root, change=True) as data:
        if name in data["projects"] or name in data["retired"]:
            raise ValueError("Active or retired project identifier already exists.")
        if len(data["projects"]) >= MAX_PROJECTS:
            raise ValueError("Project limit reached.")
        data["projects"][name] = _blank()
    return name


def delete_project(name, root=None):
    """Remove configuration, not evidence. Retire the ID to avoid vault aliasing."""
    name = _name(name)
    with _transaction(root, change=True) as data:
        if name not in data["projects"]:
            raise ValueError("Unknown project.")
        if len(data["retired"]) >= MAX_RETIRED:
            raise ValueError("Retired project identifier limit reached.")
        del data["projects"][name]
        data["retired"].append(name)
        if data["selected"] == name:
            data["selected"] = None
    return name


def select_project(name, root=None):
    name = _name(name)
    with _transaction(root, change=True) as data:
        if name not in data["projects"]:
            raise ValueError("Unknown project.")
        data["selected"] = name
    return name


def set_environment(project, environment, url, root=None):
    project = _name(project)
    environment = _environment(environment)
    target = normalize_environment_target(environment, url)
    with _transaction(root, change=True) as data:
        if project not in data["projects"]:
            raise ValueError("Unknown project.")
        data["projects"][project][environment] = target
    return target


@dataclass(frozen=True)
class Policy:
    project: str
    environment: str
    target: str

    def __post_init__(self):
        _name(self.project)
        if normalize_environment_target(self.environment, self.target) != self.target:
            raise ValueError("Policy target must be canonical.")

    @property
    def network_allowed(self):
        return self.environment in NETWORK_ENVIRONMENTS and bool(self.target)

    @property
    def request_budget(self):
        return int(self.network_allowed)

    @property
    def timeout_seconds(self):
        return 10

    def as_dict(self):
        return {
            "project": self.project,
            "environment": self.environment,
            "target": self.target,
            "network_allowed": self.network_allowed,
            "request_budget": self.request_budget,
            "timeout_seconds": self.timeout_seconds,
            "method": "HEAD" if self.network_allowed else None,
            "redirects": False,
            "credentials": False,
        }

    def confirm_target(self, confirmed):
        """Require the exact canonical URL displayed in the mission plan."""
        if not self.network_allowed:
            raise ValueError("Network checks disabled for this environment or unset target.")
        if not isinstance(confirmed, str) or confirmed != self.target:
            raise ValueError("Exact target confirmation did not match.")
        return self.target

    def assert_current(self, root=None):
        """Fail closed if the saved project/environment changed after planning."""
        if snapshot(self.project, self.environment, root=root) != self:
            raise ValueError("Project scope changed; preview and confirm a new mission.")
        return self


def snapshot(project, environment, root=None):
    """Create an immutable policy for an explicitly named project/environment."""
    project = _name(project)
    environment = _environment(environment)
    with _transaction(root) as data:
        if project not in data["projects"]:
            raise ValueError("Unknown project.")
        return Policy(project, environment, data["projects"][project][environment])
