"""Offline review of own sanitized HTTP response headers in HAR.
Never writes any input URLs, request headers, header values or response bodies.
"""
from urllib.parse import urlsplit
import hashlib
from .importers import origin
from collections import Counter
from .storage import load_json
from .web import observations

def audit_har(path,target=None):
    scope=origin(target) if target else None
    if target and scope is None:raise ValueError("Invalid HAR scope.")
    data=load_json(path)
    if not isinstance(data,dict) or not isinstance(data.get("log"),dict):
        raise ValueError("Invalid HAR.")
    entries=data["log"].get("entries")
    if not isinstance(entries,list) or len(entries)>10000: raise ValueError("Invalid HAR entries or too many entries.")
    findings, status, cookies = Counter(), Counter(), Counter()
    processed=0
    outside=0
    for e in entries:
        if not isinstance(e,dict): continue
        req=e.get("request"); resp=e.get("response")
        if not isinstance(req,dict) or not isinstance(resp,dict): continue
        try: scheme=urlsplit(req.get("url","")).scheme
        except (ValueError,TypeError,AttributeError): continue
        if scheme not in ("https","http"): continue
        if scope is not None and origin(req.get("url",""))!=scope:
            outside+=1;continue
        headers=resp.get("headers", [])
        if not isinstance(headers,list): continue
        values=[(x.get("name"),x.get("value")) for x in headers if isinstance(x,dict)]
        r=observations(values,scheme)
        findings.update(r["findings"])
        cookies.update(r["cookies"])
        if isinstance(resp.get("status"),int) and 100<=resp["status"]<=599: status[str(resp["status"])]+=1
        processed+=1
    return {"kind":"har","entries":len(entries),"processed":processed,"counts":dict(findings),
            "scope_verified":scope is not None,"scope_sha256":hashlib.sha256(repr(scope).encode()).hexdigest() if scope else None,
            "out_of_scope":outside,
            "status_counts":dict(status),"cookie_totals":dict(cookies),
            "note":"Offline aggregate of supplied own-session capture; no URL, cookie/token value, request or response body retained. No network."}
