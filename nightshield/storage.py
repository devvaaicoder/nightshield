"""Private profile and report storage. No tokens or credentials are accepted."""
import json
import os
import pathlib
import re
import tempfile
import stat
from datetime import datetime, timezone
from .web import target_url
ROOT = pathlib.Path.home() / ".nightshield"
MAX_JSON = 32 * 1024 * 1024

def read_regular(path,limit):
    path=pathlib.Path(path)
    if path.is_symlink():raise ValueError("Symbolic link input refused.")
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0))
    with os.fdopen(fd,"rb") as f:
        meta=os.fstat(f.fileno())
        if not stat.S_ISREG(meta.st_mode):raise ValueError("Expected a regular file.")
        if meta.st_size>limit:raise ValueError("Input exceeds size limit.")
        data=f.read(limit+1)
    if len(data)>limit:raise ValueError("Input exceeds size limit.")
    return data

def load_json(path, limit=MAX_JSON):
    return json.loads(read_regular(path,limit))

def private_dir(path):
    path = pathlib.Path(path)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise ValueError("Unsafe storage directory.")
    if os.name == "posix":
        path.chmod(0o700)
    return path

def write_json(path, data):
    path = pathlib.Path(path)
    private_dir(path.parent)
    fd, temp = tempfile.mkstemp(prefix=".nightshield-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=True, sort_keys=True)
            f.write("\n")
        os.replace(temp, path)
    finally:
        if os.path.exists(temp): os.unlink(temp)

def profile_name(name):
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,39}", name):
        raise ValueError("Profile: lowercase letters, digits, underscore or dash, max 40.")
    return name

def profiles(root=None):
    root=ROOT if root is None else root
    p = private_dir(root) / "profiles.json"
    if not p.exists():
        return {"clubsnight": "", "swink": "", "custom": ""}
    d = load_json(p, 1024*1024)
    if not isinstance(d, dict): raise ValueError("Invalid profile file.")
    for k, v in d.items():
        profile_name(k)
        if not isinstance(v, str): raise ValueError("Invalid profile target.")
        if v: d[k]=target_url(v)
    return d

def set_profile(name, url, root=None):
    root=ROOT if root is None else root
    name = profile_name(name)
    d = profiles(root)
    d[name] = target_url(url) if url else ""
    write_json(pathlib.Path(root) / "profiles.json", d)
    return name

def save(report, root=None):
    root=ROOT if root is None else root
    d = private_dir(private_dir(root) / "reports")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    report = dict(report, created_utc=stamp)
    # Only expose complete report files after successful serialization.
    fd, path = tempfile.mkstemp(prefix=".pending-" + stamp + "-", suffix=".tmp", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=True, sort_keys=True)
            f.write("\n")
        final=d / ("report-" + pathlib.Path(path).stem[len(".pending-"):] + ".json")
        os.replace(path,final)
    except BaseException:
        os.unlink(path)
        raise
    return final
