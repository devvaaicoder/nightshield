"""Dependency inventory and drift; reads a lockfile only, never installs packages.
Results are local and do not assert current CVE status or executable safety.
"""
import collections
import json
import pathlib
import re
from urllib.parse import urlsplit
from .importers import read_bytes
MAX_COMPONENTS=20000
PACKAGE=re.compile(r"^[A-Za-z0-9@][A-Za-z0-9@._/+~-]{0,255}$")
VERSION=re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~-]{0,127}$")
PINNED_NPM=re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)*$")
PINNED_GO=re.compile(r"^v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)*$")
PY_PIN=re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9,._-]+\])?\s*==\s*([A-Za-z0-9][A-Za-z0-9._+~-]*)")

def inventory(path,format):
    raw=read_bytes(path)
    c=collections.Counter()
    components=set()
    def add(package,version):
        if not isinstance(package,str) or not isinstance(version,str) or not PACKAGE.fullmatch(package) or not VERSION.fullmatch(version):
            c["dependency.unresolved_or_nonstandard"]+=1
            return
        if len(components)>=MAX_COMPONENTS and (package,version) not in components:
            raise ValueError("Dependency component limit exceeded.")
        components.add((package,version))
    if format=="npm":
        try:d=json.loads(raw)
        except (ValueError,UnicodeError,RecursionError):raise ValueError("Invalid npm lock JSON.") from None
        if not isinstance(d,dict) or not isinstance(d.get("packages"),dict):
            raise ValueError("Expected npm lockfile v2/v3 with packages map.")
        for key,v in d["packages"].items():
            if not key:continue
            if not isinstance(v,dict):c["dependency.invalid_entry"]+=1;continue
            # package path under node_modules; package 'name' supplied by some entries.
            if not isinstance(key,str) or "node_modules/" not in key:
                c["dependency.workspace_or_local_review"]+=1;continue
            name=key.rsplit("node_modules/",1)[-1]
            version=v.get("version")
            if not isinstance(version,str) or not PINNED_NPM.fullmatch(version):
                c["dependency.unpinned_review"]+=1;continue
            add(name,version)
            if v.get("hasInstallScript"):c["dependency.install_hook_review"]+=1
            if not v.get("integrity") and not v.get("link"):c["dependency.integrity_review"]+=1
            resolved=v.get("resolved")
            if isinstance(resolved,str):
                try:host=urlsplit(resolved).hostname
                except ValueError:host=None
                if host!="registry.npmjs.org":c["dependency.alternate_registry_review"]+=1
    elif format=="go":
        # go.mod require directives, not a resolver. Includes indirect modules.
        try:s=raw.decode("utf-8-sig")
        except UnicodeError:raise ValueError("Expected UTF-8 go.mod.") from None
        block=False;seen_require=False
        for line in s.splitlines():
            line=line.split("//",1)[0].strip()
            if line=="require (":block=True;seen_require=True;continue
            if line==")":block=False;continue
            if line.startswith("replace "):c["dependency.go_replace_review"]+=1;continue
            if line.startswith("require "):
                seen_require=True;line=line[len("require "):]
            elif not block:continue
            fields=line.split()
            if not fields:continue
            if len(fields)!=2 or not PINNED_GO.fullmatch(fields[1]):
                c["dependency.unpinned_review"]+=1;continue
            add(fields[0],fields[1])
        if not seen_require and not re.search(r"(?m)^module\s+\S+",s):raise ValueError("Expected go.mod.")
    elif format=="python":
        try:s=raw.decode("utf-8-sig")
        except UnicodeError:raise ValueError("Expected UTF-8 requirements file.") from None
        for line in s.splitlines():
            line=line.strip()
            if not line or line.startswith(("#","--hash=")):continue
            m=PY_PIN.match(line)
            if m:
                # No raw URLs/markers are retained.
                tail=line[m.end():]
                if tail and not re.match(r"^\s*(?:;|#|\\|--hash=)",tail):
                    c["dependency.unpinned_review"]+=1;continue
                add(re.sub(r"[-_.]+","-",m.group(1).lower()),m.group(2))
            else:c["dependency.unpinned_review"]+=1
    else:raise ValueError("Unsupported dependency format.")
    return {"kind":"dependency","format":format,"components":[{"name":p,"version":v} for p,v in sorted(components)],
            "total_components":len(components),"counts":dict(sorted(c.items())),
            "note":"Inventory only, not an SBOM attestation or CVE scan. Package names and versions may contain private metadata; keep reports local."}

def validated_components(report):
    a=report.get("components")
    if not isinstance(a,list) or len(a)>MAX_COMPONENTS:raise ValueError("Invalid dependency report.")
    out=set()
    for item in a:
        if not isinstance(item,dict):raise ValueError("Invalid component.")
        n,v=item.get("name"),item.get("version")
        if not isinstance(n,str) or not isinstance(v,str) or not PACKAGE.fullmatch(n) or not VERSION.fullmatch(v):
            raise ValueError("Invalid component identity.")
        out.add((n,v))
    return out

def drift(old,new):
    if not isinstance(old,dict) or not isinstance(new,dict) or old.get("kind")!="dependency" or new.get("kind")!="dependency":
        raise ValueError("Expected two dependency reports.")
    if old.get("format") not in ("npm","go","python") or old.get("format")!=new.get("format") or old.get("profile")!=new.get("profile"):
        raise ValueError("Different dependency formats or project profiles.")
    a,b=validated_components(old),validated_components(new)
    av=collections.defaultdict(set);bv=collections.defaultdict(set)
    for n,v in a:av[n].add(v)
    for n,v in b:bv[n].add(v)
    oldnames=set(av);newnames=set(bv)
    changed=[n for n in oldnames&newnames if av[n]!=bv[n]]
    return {"kind":"dependency-drift","format":old["format"],"added_components":len(b-a),"removed_components":len(a-b),
            "added_packages":len(newnames-oldnames),"removed_packages":len(oldnames-newnames),
            "version_changed_packages":len(changed),
            "note":"Version set changes only; no security conclusion. Compare equivalent lockfiles and scopes."}
