"""Offline resilience decision from operator-provided aggregate telemetry.

No traffic generation, requests, stress tests, firewall mutation or live
monitoring. The thresholds below are a conservative example, not an SLA.
A stop signal blocks later tasks in the same mission if evaluated first.
"""
import math
from pathlib import Path
from . import storage

MAX_INPUT=64*1024
MAX_COUNT=1_000_000
REVIEW_LABELS=frozenset(("resilience.health_failed_review","resilience.http_429_review",
    "resilience.http_5xx_review","resilience.latency_review"))
INVENTORY_LABELS=frozenset(("resilience.waf_blocked_observation",))
KEYS={"requests","duration_seconds","status_429","status_5xx","p95_ms","health_ok","waf_blocked"}

def _count(data,key,limit=MAX_COUNT):
    v=data.get(key)
    if type(v) is not int or not 0<=v<=limit:raise ValueError("Invalid aggregate count: "+key)
    return v

def assess(data):
    if not isinstance(data,dict) or set(data)-KEYS:raise ValueError("Use only documented aggregate telemetry fields.")
    total=_count(data,"requests")
    seconds=_count(data,"duration_seconds",86400)
    throttled=_count(data,"status_429")
    server_errors=_count(data,"status_5xx")
    p95=data.get("p95_ms")
    healthy=data.get("health_ok")
    waf=data.get("waf_blocked",0)
    if seconds<1 or throttled+server_errors>total or type(healthy) is not bool:
        raise ValueError("Inconsistent aggregate telemetry.")
    if type(p95) not in (int,float) or not 0<=p95<=600000 or not math.isfinite(p95):
        raise ValueError("Invalid p95 latency.")
    if type(waf) is not int or not 0<=waf<=MAX_COUNT:raise ValueError("Invalid WAF count.")
    counts={}
    if not healthy:counts["resilience.health_failed_review"]=1
    if throttled:counts["resilience.http_429_review"]=throttled
    # A conservative stop recommendation: any 5xx in small samples or >=1% at scale.
    if server_errors and (total<100 or server_errors*100>=total):
        counts["resilience.http_5xx_review"]=server_errors
    if p95>=1000:counts["resilience.latency_review"]=1
    if waf:counts["resilience.waf_blocked_observation"]=waf
    stop=bool(REVIEW_LABELS & set(counts))
    return {"kind":"resilience-review","counts":counts,"requests_observed":total,
            "duration_seconds":seconds,"status_429":throttled,"status_5xx":server_errors,
            "p95_ms":int(round(p95)),"waf_blocked":waf,
            "status":"STOP_RECOMMENDED" if stop else "OBSERVE",
            "validation":"SUSPECTED" if stop else "NOT_TESTED",
            "scope_verified":False,"health_ok":healthy,
            "note":"Offline aggregation. 429/WAF signals do not prove DDoS protection. Thresholds are conservative review defaults, not production load authorization."}

def import_summary(path):
    path=Path(path).expanduser().absolute()
    if any(p.is_symlink() for p in (path,*path.parents)):raise ValueError("Symlink input refused.")
    return assess(storage.load_json(path,MAX_INPUT))

