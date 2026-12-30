"""Nightshield mission planning and bounded, sequential defensive execution.

No auto-discovery, attack payloads, remote scans, credential handling, shell
commands, or third-party installation. Existing explicit adapters are unchanged.
"""
import hashlib
import json
import pathlib
import time

from . import storage, projects, vault, registry, web, har, supply, dependency, projectsql, importers, research, php_audit, resilience

MAX_STEPS = 16
MAX_PLAN = 64 * 1024
MAX_SECONDS = 300
PATH_KINDS = {"har", "archive", "dependency", "import-report", "artifact",
              "source-review", "session-review", "php-audit", "composer-audit", "resilience-review"}
KINDS = PATH_KINDS | {"head", "sql-check", "session-checklist"}
PURPOSES = {
    "fullstack": KINDS,
    "website": {"head", "har", "session-review", "session-checklist", "import-report"},
    "api-auth": {"har", "source-review", "session-review", "session-checklist", "sql-check", "php-audit"},
    "sql": {"sql-check", "source-review", "dependency"},
    "session": {"session-review", "session-checklist", "source-review", "har"},
    "source": {"archive", "dependency", "source-review", "sql-check", "php-audit", "composer-audit"},
    "infrastructure": {"head", "import-report", "source-review", "resilience-review"},
    "artifact": {"archive", "artifact", "import-report"},
    "custom": KINDS,
    "retest": KINDS,
}
LABELS = {
    "fullstack": "Automatic Fullstack Security Audit",
    "website": "Website Security Assessment",
    "api-auth": "API & Authentication Assessment",
    "sql": "SQL & Database Security Review",
    "session": "Session Security Risk Assessment",
    "source": "Source Code & Supply Chain Audit",
    "infrastructure": "Infrastructure Configuration Review",
    "artifact": "Binary & Network Artifact Analysis",
    "custom": "Custom Mission",
    "retest": "Retest Previous Observations",
}
STEP_KEYS = {
    "head": {"kind"}, "sql-check": {"kind", "suite", "source_root"},
    "session-checklist": {"kind"},
    "har": {"kind", "path"}, "archive": {"kind", "path", "sha256"},
    "dependency": {"kind", "path", "format"},
    "import-report": {"kind", "path", "format"}, "artifact": {"kind", "path"},
    "source-review": {"kind", "path"}, "session-review": {"kind", "path"},
    "php-audit": {"kind","path"}, "composer-audit": {"kind","path"}, "resilience-review":{"kind","path"},
}

def _canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")

def load_plan(path):
    return storage.load_json(path, MAX_PLAN)

def _step(value):
    if not isinstance(value, dict) or not isinstance(value.get("kind"), str):
        raise ValueError("Invalid mission step.")
    kind = value["kind"]
    if kind not in STEP_KEYS or set(value) - STEP_KEYS[kind]:
        raise ValueError("Unknown task or options; arbitrary commands are not supported.")
    step = dict(value)
    if kind in PATH_KINDS:
        path = value.get("path")
        if not isinstance(path, str) or not path or len(path) > 4096 or any(ord(c)<32 for c in path):
            raise ValueError("A valid local input path is required.")
        step["path"] = str(pathlib.Path(path).expanduser().absolute())
    if kind == "dependency" and value.get("format") not in ("npm", "go", "python"):
        raise ValueError("Choose npm, go or python dependency inventory.")
    if kind == "import-report" and value.get("format") not in importers.FORMATS:
        raise ValueError("Select a supported offline report format.")
    if kind == "sql-check" and value.get("suite", "all") not in projectsql.CHOICES:
        raise ValueError("Invalid SQL regression suite.")
    if kind == "sql-check":
        step["suite"] = value.get("suite", "demo")
        if "source_root" in value:
            root=value["source_root"]
            if step["suite"] not in ("clubsnight","swink") or not isinstance(root,str) or not root or len(root)>4096 or any(ord(c)<32 for c in root):
                raise ValueError("Source root is only supported for matching project snapshots.")
            step["source_root"]=str(pathlib.Path(root).expanduser().absolute())
    if kind == "archive" and "sha256" in value:
        digest = value["sha256"]
        if not isinstance(digest,str) or len(digest)!=64 or any(c not in "0123456789abcdefABCDEF" for c in digest):
            raise ValueError("Invalid archive SHA-256.")
        step["sha256"] = digest.lower()
    return step

def prepare(spec, root=None):
    if not isinstance(spec, dict) or set(spec) - {"project", "environment", "purpose", "steps", "max_seconds"}:
        raise ValueError("Invalid mission document.")
    project, environment = spec.get("project"), spec.get("environment")
    if not isinstance(project, str) or not isinstance(environment, str): raise ValueError("Project and environment are required.")
    policy = projects.snapshot(project, environment, root=root)
    purpose = spec.get("purpose", "custom")
    if not isinstance(purpose, str) or purpose not in PURPOSES: raise ValueError("Unknown mission purpose.")
    requested = spec.get("steps")
    if not isinstance(requested, list) or not 1 <= len(requested) <= MAX_STEPS:
        raise ValueError("Mission must contain 1–16 explicit steps.")
    seconds = spec.get("max_seconds", 180)
    if type(seconds) is not int or not 10 <= seconds <= MAX_SECONDS: raise ValueError("Time budget 10–300 seconds.")
    steps, seen = [], set()
    for value in requested:
        step = _step(value)
        if step["kind"] not in PURPOSES[purpose]: raise ValueError("Task is not compatible with the selected purpose.")
        if policy.environment=="SRC" and step["kind"] not in {"archive","dependency","source-review","sql-check","session-checklist","artifact","php-audit","composer-audit"}:
            raise ValueError("SRC is restricted to local source and artifact review; use OFF for report imports.")
        if step["kind"]=="sql-check" and step["suite"] not in {"demo",policy.project}:
            raise ValueError("SQL snapshots must match the selected project; use a separate mission per suite.")
        fingerprint = _canonical(step)
        if fingerprint in seen: continue
        seen.add(fingerprint); steps.append(step)
    # Always evaluate passive health evidence before any optional network action.
    steps.sort(key=lambda step: 0 if step["kind"]=="resilience-review" else 1)
    if any(s["kind"] == "head" for s in steps):
        if not policy.network_allowed or not policy.target or policy.request_budget != 1:
            raise ValueError("Network check requires an explicitly configured permitted environment.")
    # HEAD is the sole optional network action. All other tasks are offline.
    if sum(s["kind"] == "head" for s in steps) > 1: raise ValueError("HEAD request budget exceeded.")
    # Limit output and preserve deterministic order. The authorization includes
    # the exact target, environment, tasks, local input paths and time budget.
    normalized = {"project":policy.project, "environment":policy.environment,
                  "purpose":purpose, "target":policy.target, "steps":steps, "max_seconds":seconds}
    plan_id = hashlib.sha256(_canonical(normalized)).hexdigest()
    public = {"plan_id":plan_id, "project":policy.project, "environment":policy.environment,
              "purpose":LABELS[purpose], "target":policy.target or None,
              "steps":[{"id": "step-%02d" % (i+1), "kind":s["kind"],
                        "mode":"one HEAD" if s["kind"]=="head" else "offline"} for i,s in enumerate(steps)],
              "request_budget":sum(s["kind"]=="head" for s in steps),
              "max_seconds_between_tasks":seconds, "parallelism":1,
              "note":"No credentials, redirects, payload testing, live scanner runs or automatic escalation."}
    return normalized, public

def plan(spec, root=None):
    return prepare(spec,root)[1]

def _run_step(step, target):
    k=step["kind"]
    p=step.get("path")
    if p is not None:
        file=pathlib.Path(p)
        if any(part.is_symlink() for part in (file,*file.parents)):
            raise ValueError("Symbolic link input refused.")
    if k=="head": return web.audit(target)
    if k=="har": return har.audit_har(p,target or None)
    if k=="archive": return supply.audit_archive(p,step.get("sha256"))
    if k=="dependency": return dependency.inventory(p,step["format"])
    if k=="sql-check":
        source=step.get("source_root")
        if source is not None:
            path=pathlib.Path(source)
            if not path.is_dir() or any(part.is_symlink() for part in (path,*path.parents)):
                raise ValueError("Select a real local project directory.")
        return projectsql.check(step["suite"],source if step["suite"]=="clubsnight" else None,source if step["suite"]=="swink" else None)
    if k=="artifact": return research.artifact(p)
    if k=="resilience-review":return resilience.import_summary(p)
    if k=="php-audit":return php_audit.audit(p)
    if k=="composer-audit":return php_audit.composer_audit_report(p)
    if k=="source-review": return registry.source_review(p)
    if k=="session-review": return registry.session_review(p,target or None)
    if k=="session-checklist": return registry.session_checklist()
    if k=="import-report":
        fmt=step["format"]
        exact_scope=target if fmt in ("burp-xml","subfinder-jsonl","subfinder-text") else None
        return importers.import_report(fmt,p,exact_scope)
    raise ValueError("Unsupported task.")

def run(spec, plan_id, authorized=False, confirmed_target=None, root=None,
        progress=lambda *args: None, mission_id=None):
    root = storage.ROOT if root is None else pathlib.Path(root)
    normalized, public = prepare(spec,root)
    if not authorized or plan_id!=public["plan_id"]:
        raise ValueError("Review this exact plan and explicitly authorize it.")
    target=normalized["target"]
    if public["request_budget"]:
        if mission_id is not None: raise ValueError("Network missions cannot resume; review a fresh plan.")
        policy = projects.snapshot(public["project"], public["environment"],root=root)
        policy.confirm_target(confirmed_target)
    v = vault.Vault(root,public["project"],public["environment"],mission_id, resume=mission_id is not None)
    total=len(public["steps"])
    completed=[]
    if mission_id is not None:
        state=v.load_checkpoint()
        if state.get("plan_id")!=plan_id or state.get("total")!=total:
            raise ValueError("Checkpoint does not match the authorized plan.")
        if state.get("status")=="complete": raise ValueError("Mission already complete; create a new retest plan.")
        completed=list(state.get("completed_steps",[]))
        if any(r["report"].get("kind")=="resilience-review" and r["report"].get("status")=="STOP_RECOMMENDED" for r in v._records()):
            raise ValueError("Health stop recorded. Review fresh telemetry and a new mission.")
        recorded=list(v.recorded_steps())
        expected=[x["id"] for x in public["steps"]]
        if expected[:len(completed)]!=completed or expected[:len(recorded)]!=recorded or recorded[:len(completed)]!=completed:
            raise ValueError("Checkpoint or evidence is inconsistent.")
        completed=recorded
    v.checkpoint("running",completed,total,plan_id=plan_id)
    status="complete";reason=None
    start=time.monotonic()
    try:
        for i, step in enumerate(normalized["steps"]):
            sid=public["steps"][i]["id"]
            if sid in completed:
                progress(i+1,total,step["kind"],"RESUMED")
                continue
            if time.monotonic()-start >= normalized["max_seconds"]:
                status="partial";reason="time-budget";break
            # Detect configuration drift before taking any further action.
            if prepare(spec,root)[1]["plan_id"] != plan_id:
                status="partial";reason="scope-changed";break
            progress(i+1,total,step["kind"],"RUNNING")
            report=_run_step(step,target)
            v.record(sid,report)
            completed.append(sid)
            v.checkpoint("running",completed,total,plan_id=plan_id)
            progress(i+1,total,step["kind"],"SAVED")
            if (step["kind"]=="resilience-review" and report.get("status")=="STOP_RECOMMENDED"):
                status="partial";reason="resilience-stop";break
            if (step["kind"]=="head" and (report.get("status",500)>=500 or report.get("status")==429)) or (step["kind"]=="sql-check" and report.get("failed",0)):
                status="partial";reason="health-limit" if step["kind"]=="head" else "sql-failed";break
    except KeyboardInterrupt:
        status="stopped";reason="cancelled"
    except Exception:
        # Never print or persist an exception containing an input path or raw content.
        status="failed";reason="task-failed"
        progress(len(completed)+1,total,"task","FAILED")
    v.checkpoint(status,completed,total,plan_id=plan_id)
    summary=v.summary(status)
    return {"mission_id":v.mission_id,"vault":str(v.path),
            "status":status,"reason":reason,"completed":len(completed),"total":total,
            "severity":summary.get("severity",{})}

def compare_missions(project, environment, baseline, current, root=None):
    """Compare aggregate counts in one confirmed project/environment only.
    This cannot prove a vulnerability was fixed or match individual findings.
    """
    if baseline==current: raise ValueError("Select two different missions.")
    root=storage.ROOT if root is None else pathlib.Path(root)
    projects.snapshot(project,environment,root=root)
    a=vault.Vault(root,project,environment,baseline,resume=True)
    b=vault.Vault(root,project,environment,current,resume=True)
    sa,sb=a.summary(),b.summary()
    if sa["status"]!="complete" or sb["status"]!="complete":
        raise ValueError("Compare completed missions only.")
    ca, cb=sa["severity"],sb["severity"]
    return {"kind":"aggregate-retest","project":project,"environment":environment,
            "baseline":baseline,"current":current,
            "delta":{k:cb.get(k,0)-ca.get(k,0) for k in ("S0","S1","S2","S3","S4","S5","unknown")},
            "validation":"NOT_CONFIRMED","note":"Aggregate changes only; compare equivalent inputs and review individual controls independently."}

