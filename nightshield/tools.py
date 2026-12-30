"""Explicit trust gate and fixed local scanner adapters. No automatic downloads,
shell, remote target forwarding, or arbitrary flags. External executables remain
a separate trust boundary; a launcher hash does not verify its dependencies.
"""
import hashlib
import os
import pathlib
import re
import shutil
import stat
import subprocess
import tempfile
from . import storage, importers
from .supply import TEXT_SUFFIX

EXECUTABLES={"burp":("burpsuite","BurpSuite","BurpSuiteCommunity","BurpSuitePro"),
             "semgrep":("semgrep",),"gitleaks":("gitleaks",),
             "caido":("caido","Caido"),"ghidra":("ghidraRun","ghidra"),
             "ida":("ida","ida64"),"wireshark":("wireshark",)}
GUI_TOOLS=("burp","caido","ghidra","ida","wireshark")
IMPORT_ONLY={"zap":"zap-json","nmap":"nmap-xml","nuclei":"nuclei-jsonl",
             "trivy":"trivy-json","osv-scanner":"osv-json","sarif":"sarif","subfinder":"subfinder-jsonl"}
LOCAL_TOOLS=("semgrep","gitleaks")
MAX_BIN=512*1024*1024
MAX_SOURCE=32*1024*1024
MAX_FILES=4000
MAX_FILE=512*1024
SKIP_DIR={"node_modules","vendor","dist","build",".git",".hg",".svn",".venv","venv","__pycache__",
          ".next",".cache","target","coverage"}
RULES="""rules:
  - id: ns-python-insecure-tls
    languages: [python]
    message: Review disabled TLS verification
    severity: WARNING
    pattern: requests.$METHOD(..., verify=False, ...)
  - id: ns-js-unsafe-html
    languages: [javascript, typescript]
    message: Review untrusted HTML assignment
    severity: WARNING
    pattern: $NODE.innerHTML = $VALUE
"""

def executable_digest(path):
    p=pathlib.Path(path).expanduser().resolve(strict=True)
    if not p.is_file() or not os.access(p,os.X_OK):raise ValueError("Select an installed executable, not an installer or directory.")
    if p.stat().st_mode&0o022:raise ValueError("Executable is writable by group/others.")
    h=hashlib.sha256();n=0
    with p.open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""):
            n+=len(block)
            if n>MAX_BIN:raise ValueError("Executable exceeds hash size limit.")
            h.update(block)
    return str(p),h.hexdigest()

def approvals(root=None):
    root=storage.ROOT if root is None else root
    p=storage.private_dir(root)/"approved-tools.json"
    if not p.exists():return {}
    if p.is_symlink():raise ValueError("Unsafe approval file.")
    d=storage.load_json(p,1024*1024)
    if not isinstance(d,dict):raise ValueError("Invalid approval file.")
    return d

def approve(tool,path,expected_sha256,root=None):
    root=storage.ROOT if root is None else root
    if tool not in EXECUTABLES:raise ValueError("Tool is not an executable adapter.")
    if not isinstance(expected_sha256,str) or not re.fullmatch("[a-fA-F0-9]{64}",expected_sha256):
        raise ValueError("Provide independently verified SHA-256 of installed executable.")
    p,digest=executable_digest(path)
    if digest!=expected_sha256.lower():raise ValueError("Executable SHA-256 mismatch.")
    if tool in GUI_TOOLS and pathlib.Path(p).suffix.lower() in (".jar",".deb",".rpm",".zip"):
        raise ValueError("Approve an installed GUI executable/launcher, not an archive.")
    d=approvals(root);d[tool]={"path":p,"sha256":digest}
    storage.write_json(pathlib.Path(root)/"approved-tools.json",d)
    return {"tool":tool,"approved":True,"sha256":digest,"note":"Hash pin protects against unnoticed changes, not malicious publishers or dependencies."}

def revoke(tool,root=None):
    root=storage.ROOT if root is None else root
    if tool not in EXECUTABLES:raise ValueError("Unknown executable adapter.")
    d=approvals(root);d.pop(tool,None)
    storage.write_json(pathlib.Path(root)/"approved-tools.json",d)

def trusted(tool,root=None):
    r=approvals(root).get(tool)
    if not isinstance(r,dict) or not isinstance(r.get("path"),str) or not isinstance(r.get("sha256"),str):
        raise ValueError("Approve this installed tool before launch.")
    p,digest=executable_digest(r["path"])
    if p!=r["path"] or digest!=r["sha256"]:raise ValueError("Approved executable changed. Re-verify before approval.")
    return p

def status(root=None):
    d=approvals(root)
    result={}
    for tool,names in EXECUTABLES.items():
        candidate=next((shutil.which(n) for n in names if shutil.which(n)),None)
        result[tool]={"mode":"gui-launch-and-offline-import" if tool in GUI_TOOLS else "local-source-and-offline-import",
                      "detected_path":candidate,"approval_recorded":tool in d}
    for tool,fmt in IMPORT_ONLY.items():
        result[tool]={"mode":"offline-report-import","format":fmt}
    return result

def no_root():
    if hasattr(os,"geteuid") and os.geteuid()==0:raise ValueError("External tool execution as root is disabled.")

def launch_gui(tool,authorized=False,root=None):
    if tool not in GUI_TOOLS:raise ValueError("Unknown GUI tool.")
    if not authorized:raise ValueError("Explicit approval to launch installed GUI is required.")
    no_root()
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        raise ValueError("No graphical display detected. Use offline evidence import.")
    exe=trusted(tool,root)
    allowed={"HOME","PATH","LANG","DISPLAY","WAYLAND_DISPLAY","XAUTHORITY","XDG_RUNTIME_DIR",
             "XDG_CONFIG_HOME","XDG_DATA_HOME","XDG_CACHE_HOME","DBUS_SESSION_BUS_ADDRESS",
             "JAVA_HOME","DESKTOP_SESSION","XDG_SESSION_TYPE","USER","LOGNAME","TERM","TMPDIR"}
    env={k:v for k,v in os.environ.items() if k in allowed or k.startswith("LC_")}
    p=subprocess.Popen([exe],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                       start_new_session=True,shell=False,env=env)
    return {"tool":tool,"launch_requested":True,"pid":p.pid,
            "note":"GUI launch only. No target, capture, binary, proxy configuration, scripts or scanner options forwarded."}

def launch_burp(authorized=False,root=None):
    return launch_gui("burp",authorized,root)

def snapshot(source,dest,include_env=False):
    if pathlib.Path(source).expanduser().is_symlink(): raise ValueError("Source directory link refused.")
    p=pathlib.Path(source).expanduser().resolve(strict=True)
    if not p.is_dir() or p==pathlib.Path.home().resolve() or p==pathlib.Path(p.anchor):
        raise ValueError("Select a project source directory, not an entire home or filesystem.")
    if p==dest or p in dest.parents:raise ValueError("Snapshot cannot be nested inside the selected source.")
    count=total=skipped=0
    for base,dirs,files,dirfd in os.fwalk(p,follow_symlinks=False):
        dirs[:]=sorted(x for x in dirs if not x.startswith(".") and x not in SKIP_DIR and not (pathlib.Path(base)/x).is_symlink())
        for name in sorted(files):
            src=pathlib.Path(base)/name
            if any(ord(c)<32 or ord(c)==127 for c in name):skipped+=1;continue
            if name.startswith(".") and not (include_env and (name==".env" or name.startswith(".env."))):
                skipped+=1;continue
            if src.suffix.lower() not in TEXT_SUFFIX and name not in (".env","Dockerfile","Makefile") and not name.startswith((".env.","Dockerfile.")):
                skipped+=1;continue
            try:
                fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=dirfd)
            except OSError:skipped+=1;continue
            try:
                with os.fdopen(fd,"rb") as f:
                    st=os.fstat(f.fileno())
                    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size>MAX_FILE:
                        skipped+=1;continue
                    data=f.read(MAX_FILE+1)
            except OSError:skipped+=1;continue
            if len(data)>MAX_FILE:skipped+=1;continue
            if count>=MAX_FILES or total+len(data)>MAX_SOURCE:
                raise ValueError("Source snapshot exceeds local scan limits; select a smaller project subtree.")
            # Preserve relative names/extensions but no symlinks or permissions.
            dst=dest/src.relative_to(p)
            dst.parent.mkdir(parents=True,exist_ok=True)
            with dst.open("wb") as f:f.write(data)
            dst.chmod(0o600)
            count+=1;total+=len(data)
    if not count:raise ValueError("No supported local source files selected.")
    return {"files":count,"bytes":total,"skipped_files":skipped,"file_limit":MAX_FILE,
            "note":"Selected source snapshot only; hidden directories, build/vendor trees, binaries, links and oversized files are excluded."}

def local_scan(tool,source,authorized=False,root=None):
    if tool not in LOCAL_TOOLS:raise ValueError("Only Semgrep/Gitleaks have local execution adapters.")
    if not authorized:raise ValueError("Explicit authorization of local source scan required.")
    no_root()
    exe=trusted(tool,root)
    with tempfile.TemporaryDirectory(prefix="nightshield-scan-") as tmp:
        t=pathlib.Path(tmp);src=t/"source";src.mkdir();home=t/"home";home.mkdir()
        snap=snapshot(source,src,include_env=(tool=="gitleaks"))
        output=t/"results.json"
        if tool=="gitleaks":
            config=t/"rules.toml";config.write_text("[extend]\nuseDefault = true\n",encoding="utf-8")
            argv=[exe,"dir",str(src),"--config",str(config),"--redact=100","--no-banner","--no-color",
                  "--report-format","json","--report-path",str(output),"--exit-code","9","--timeout","60"]
            allowed_codes=(0,9)
        else:
            config=t/"rules.yml";config.write_text(RULES,encoding="utf-8")
            argv=[exe,"scan","--config",str(config),"--metrics=off","--disable-version-check",
                  "--json","--output",str(output),"--jobs","1",str(src)]
            allowed_codes=(0,)
        # No inherited production API keys, proxy settings or project config.
        # This is environment minimization, not an OS sandbox/network firewall.
        env={"HOME":str(home),"XDG_CONFIG_HOME":str(home),"XDG_CACHE_HOME":str(home),
             "PATH":os.defpath+":"+str(pathlib.Path(exe).parent),"LANG":"C.UTF-8",
             "SEMGREP_SEND_METRICS":"off","TMPDIR":str(t)}
        try:
            proc=subprocess.run(argv,cwd=t,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,timeout=90,check=False,shell=False)
        except subprocess.TimeoutExpired:raise ValueError("Local tool timed out; no report accepted.") from None
        if proc.returncode not in allowed_codes or not output.is_file():
            raise ValueError("Local tool failed or did not produce a supported report. Verify installed version.")
        r=importers.import_report(tool+"-json",output)
        r.update({"execution":"local-source","source_snapshot":snap,"return_code":proc.returncode,
                  "note":"Local tool output aggregated; temporary raw report removed. No source excerpts or credential values retained. External tool trust and OS-level isolation are operator responsibilities."})
        return r
