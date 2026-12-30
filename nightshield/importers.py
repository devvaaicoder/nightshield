"""Bounded offline import of existing reports. No commands or network.
Output deliberately keeps only allowlisted aggregate categories, never evidence,
request/response content, URLs, paths, payloads or credential values.
"""
import base64
import binascii
import collections
import json
import hashlib
import pathlib
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit
from .web import observations
from .storage import read_regular

FORMATS = ("burp-xml", "zap-json", "nmap-xml", "nuclei-jsonl", "semgrep-json", "gitleaks-json",
           "trivy-json", "osv-json", "sarif", "caido-csv", "subfinder-jsonl", "subfinder-text", "wireshark-json", "artex-evidence-json")
MAX_BYTES = 32 * 1024 * 1024
MAX_ROWS = 100000
SEVERITIES = {"critical","high","medium","low","info","informational","unknown",
              "error","warning","note","none"}

def read_bytes(path):
    return read_regular(path,MAX_BYTES)

def xml_root(path):
    raw=read_bytes(path)
    # Burp traditionally includes a harmless inline DTD. Rather than trusting
    # declarations, remove a DTD only when it has a known simple internal subset
    # and no external/entity declarations. No entities or external DTD are accepted.
    try: text=raw.decode("utf-8-sig")
    except UnicodeError: raise ValueError("Only UTF-8 XML is supported.") from None
    if chr(0) in text: raise ValueError("Invalid XML encoding.")
    if re.search(r"<!\s*ENTITY\b",text,re.I): raise ValueError("XML entities are not accepted.")
    if re.search(r"<!\s*DOCTYPE\b",text,re.I):
        m=re.match(r'\s*(?:<\?xml[^?]*\?>\s*)?<!DOCTYPE\s+(items|issues|nmaprun)\s*(\[[\s\S]*?\]\s*)?>',text,re.I)
        if not m or (m.group(2) and re.search(r"\b(?:SYSTEM|PUBLIC)\b",m.group(2),re.I)):
            raise ValueError("External or unsupported XML DTD.")
        text=text[m.end():]
        if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b",text,re.I): raise ValueError("Unexpected XML declaration.")
    try: return ET.fromstring(text)
    except ET.ParseError: raise ValueError("Invalid XML report.") from None

def rows(v):
    if v is None: return []
    if not isinstance(v,list): raise ValueError("Unexpected report array.")
    if len(v)>MAX_ROWS: raise ValueError("Report row limit exceeded.")
    return [x for x in v if isinstance(x,dict)]

def severity(value):
    if isinstance(value,str):
        value=value.strip().lower()
        if value in SEVERITIES:
            return "info" if value=="informational" else value
    return "unknown"

def origin(url):
    try:
        p=urlsplit(url)
        if p.scheme not in ("http","https") or not p.hostname or p.username or p.password: return None
        return (p.scheme,p.hostname.lower(),p.port or (443 if p.scheme=="https" else 80))
    except (ValueError,TypeError,AttributeError):return None

def parse_response(element):
    if element is None or not element.text: return []
    raw=element.text
    if len(raw)>2*1024*1024: return []
    if element.get("base64","false").lower()=="true":
        try: b=base64.b64decode(raw,validate=False)
        except (ValueError,binascii.Error): return []
        raw=b[:65536].decode("iso-8859-1",errors="replace")
    else: raw=raw[:65536]
    head=re.split(r"\r?\n\r?\n",raw,maxsplit=1)
    if len(head)!=2: return []
    lines=head[0].splitlines()
    if not lines or not lines[0].startswith("HTTP/"):return []
    out=[]
    for line in lines[1:]:
        if ":" in line:
            k,v=line.split(":",1)
            if re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+",k):
                out.append((k,v.strip()))
    return out

def burp(root, scope=None):
    if root.tag not in ("items","issues"): raise ValueError("Expected Burp items or issues XML.")
    counts=collections.Counter(); status=collections.Counter(); cookies=collections.Counter()
    total=processed=with_headers=0
    if root.tag=="issues":
        if scope is not None: raise ValueError("Burp issue XML cannot be scope-verified safely; use items XML or import without a profile target.")
        for e in root.findall("issue"):
            total+=1
            if total>MAX_ROWS:raise ValueError("Row limit exceeded.")
            counts["burp.severity."+severity(e.findtext("severity"))]+=1
            processed+=1
    else:
        for e in root.findall("item"):
            total+=1
            if total>MAX_ROWS:raise ValueError("Row limit exceeded.")
            o=origin(e.findtext("url"))
            if scope is not None and o!=scope:continue
            if o is None: continue
            processed+=1
            st=e.findtext("status")
            if st and re.fullmatch(r"[1-5][0-9]{2}",st):status[st]+=1
            headers=parse_response(e.find("response"))
            if headers:
                with_headers+=1
                obs=observations(headers,o[0]);counts.update(obs["findings"]);cookies.update(obs["cookies"])
    return {"counts":dict(counts),"entries":total,"processed":processed,"scope_filtered":total-processed,
            "scope_verified":scope is not None,"status_counts":dict(status),"cookie_totals":dict(cookies),"responses_with_headers":with_headers}

def nmap(root):
    if root.tag!="nmaprun":raise ValueError("Expected Nmap XML.")
    counts=collections.Counter(); hosts=0
    for host in root.findall("host"):
        hosts+=1
        if hosts>MAX_ROWS:raise ValueError("Row limit exceeded.")
        state=host.find("status")
        value=state.get("state") if state is not None else ""
        counts["nmap.host."+ (value if value in ("up","down") else "unknown")]+=1
        for port in host.findall("./ports/port"):
            s=port.find("state")
            val=s.get("state") if s is not None else ""
            counts["nmap.port."+(val if val in ("open","closed","filtered","unfiltered","open|filtered","closed|filtered") else "unknown").replace("|","_")]+=1
    return {"counts":dict(counts),"entries":hosts,"processed":hosts}

def parse_json(format,d):
    c=collections.Counter(); total=0; incomplete=False
    if format=="gitleaks-json":
        if not isinstance(d,list):raise ValueError("Expected Gitleaks JSON array.")
        for v in rows(d):c["gitleaks.possible_secret"]+=1;total+=1
    else:
        if not isinstance(d,dict):raise ValueError("Expected JSON object.")
        if format=="zap-json":
            if "site" not in d:raise ValueError("Expected ZAP traditional JSON report.")
            for site in rows(d.get("site")):
                for v in rows(site.get("alerts")):
                    risk=v.get("riskcode")
                    if isinstance(risk,int):risk=str(risk)
                    c["zap.severity."+{"0":"info","1":"low","2":"medium","3":"high"}.get(risk if isinstance(risk,str) else "","unknown")]+=1
                    total+=1
        elif format=="semgrep-json":
            if "results" not in d:raise ValueError("Expected Semgrep JSON.")
            for v in rows(d["results"]):
                e=v.get("extra");e=e if isinstance(e,dict) else {}
                c["semgrep.severity."+severity(e.get("severity"))]+=1;total+=1
            errors=rows(d.get("errors"));incomplete=bool(errors)
            if errors:c["semgrep.scan_error"]+=len(errors)
        elif format=="trivy-json":
            if "Results" not in d:raise ValueError("Expected Trivy JSON.")
            for r in rows(d["Results"]):
                for field in ("Vulnerabilities","Misconfigurations","Secrets"):
                    for v in rows(r.get(field)):
                        c["trivy."+field.lower()+"."+severity(v.get("Severity"))]+=1;total+=1
        elif format=="osv-json":
            if "results" not in d:raise ValueError("Expected OSV-Scanner JSON.")
            for r in rows(d["results"]):
                for p in rows(r.get("packages")):
                    for _ in rows(p.get("vulnerabilities")):
                        c["osv.reported_vulnerability"]+=1;total+=1
        elif format=="sarif":
            if "runs" not in d:raise ValueError("Expected SARIF.")
            for r in rows(d["runs"]):
                for v in rows(r.get("results")):
                    c["sarif.level."+severity(v.get("level","warning"))]+=1;total+=1
        else: raise ValueError("Unsupported report format.")
    return {"counts":dict(c),"entries":total,"processed":total,"incomplete":incomplete}

def nuclei(path):
    c=collections.Counter();count=0
    for line in read_bytes(path).splitlines():
        if not line.strip():continue
        count+=1
        if count>MAX_ROWS or len(line)>1024*1024:raise ValueError("JSONL limit exceeded.")
        try: v=json.loads(line)
        except (ValueError,UnicodeError):raise ValueError("Invalid JSONL.") from None
        if not isinstance(v,dict):raise ValueError("Invalid JSONL row.")
        info=v.get("info");info=info if isinstance(info,dict) else {}
        c["nuclei.severity."+severity(info.get("severity"))]+=1
    return {"counts":dict(c),"entries":count,"processed":count}

def import_report(format,path,target=None):
    if format not in FORMATS:raise ValueError("Unsupported report format.")
    if format == "artex-evidence-json":
        if target is not None: raise ValueError("Aggregate scope cannot be independently verified.")
        from . import artex_evidence
        return artex_evidence.review(path)
    from . import research
    if format in ("caido-csv","subfinder-jsonl","subfinder-text","wireshark-json"):
        if format=="caido-csv":r=research.caido_csv(path)
        elif format=="wireshark-json":r=research.wireshark_json(path)
        else:r=research.subfinder_inventory(path,target,format)
        r.update({"kind":"external","format":format})
        return r
    if target and format!="burp-xml":raise ValueError("Scope verification is only supported for Burp items XML.")
    scope=origin(target) if target else None
    if target and scope is None:raise ValueError("Invalid scope.")
    if format=="burp-xml":r=burp(xml_root(path),scope)
    elif format=="nmap-xml":r=nmap(xml_root(path))
    elif format=="nuclei-jsonl":r=nuclei(path)
    else:
        try:d=json.loads(read_bytes(path))
        except (ValueError,UnicodeError,RecursionError):raise ValueError("Invalid JSON report.") from None
        r=parse_json(format,d)
    if scope is not None:r["scope_sha256"]=hashlib.sha256(repr(scope).encode("utf-8")).hexdigest()
    r.update({"kind":"external","format":format,"scope_verified":r.get("scope_verified",False),
              "note":"Offline aggregate of an existing report. Scanner claims are unverified; no payloads, credentials, hostnames, URLs or source snippets retained."})
    return r
