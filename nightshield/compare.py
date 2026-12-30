from .storage import load_json
from collections import Counter
import re

def counts(r):
    if isinstance(r.get("counts"),dict):
        items=r["counts"].items()
    else:
        items=Counter(x for x in r.get("findings",[]) if isinstance(x,str)).items()
    return {k:v for k,v in items if isinstance(k,str) and re.fullmatch(r"[a-z0-9_.]{1,100}",k) and isinstance(v,int) and 0<=v<=100000000}

def compare(old,new):
    a,b=load_json(old),load_json(new)
    if not isinstance(a,dict) or not isinstance(b,dict) or a.get("kind") not in ("web","archive","har","external") or a.get("kind")!=b.get("kind"):
        raise ValueError("Compare reports of the same supported kind.")
    if a["kind"]=="web" and a.get("origin")!=b.get("origin"): raise ValueError("Different web origins.")
    if a.get("profile")!=b.get("profile"):raise ValueError("Different profile labels.")
    if a["kind"]=="har" and (a.get("scope_verified",False)!=b.get("scope_verified",False) or a.get("scope_sha256")!=b.get("scope_sha256")):
        raise ValueError("Different HAR scopes.")
    if a["kind"]=="external" and (a.get("format")!=b.get("format") or a.get("scope_verified")!=b.get("scope_verified") or a.get("scope_sha256")!=b.get("scope_sha256")):
        raise ValueError("Different external report format or scope verification.")
    x,y=counts(a),counts(b)
    return {"kind":"comparison","source_kind":a["kind"],
            "more":{k:y.get(k,0)-x.get(k,0) for k in sorted(x.keys()|y.keys()) if y.get(k,0)>x.get(k,0)},
            "fewer":{k:x.get(k,0)-y.get(k,0) for k in sorted(x.keys()|y.keys()) if x.get(k,0)>y.get(k,0)},
            "note":"Count delta only, not proof of remediation. Compare equivalent scope and methods."}
