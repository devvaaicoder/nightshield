"""Interactive mission and project entry points. No engine runs before approval."""
import json
import sys
from . import missions, projects, registry, storage, vault, statement

def show(value):
    print(json.dumps(value,ensure_ascii=True,indent=2,sort_keys=True))

def progress(i,total,kind,status):
    print("[%02d/%02d] %-20s %s" % (i,total,kind,status),flush=True)

def report(value):
    print("Mission: " + value["status"].upper())
    print("Completed: %d/%d" % (value["completed"],value["total"]))
    for level in ("S5","S4","S3","S2","S1","S0","unknown"):
        print("%-8s : %s" % (level,value["severity"].get(level,0)))
    print("Evidence Vault: "+value["vault"].encode("unicode_escape").decode("ascii"))

def project_menu():
    while True:
        print("\nPROJECTS & ENVIRONMENTS")
        print("[1] List projects\n[2] Add project\n[3] Select project\n[4] Set/clear environment URL\n[5] Remove project configuration (evidence retained)\n[0] Back")
        choice=input("Select: ").strip()
        if choice=="0":return
        if choice=="1":show({"selected":projects.selected_project(),"projects":projects.list_projects()})
        elif choice=="2":projects.add_project(input("Project ID: ").strip())
        elif choice=="3":projects.select_project(input("Project ID: ").strip())
        elif choice=="4":
            pid=input("Project ID: ").strip()
            env=input("Environment PROD/STG/DEV/LAB/SRC/OFF: ").strip().upper()
            url=input("Exact owned/authorized URL (blank clears): ").strip()
            projects.set_environment(pid,env,url)
        elif choice=="5":
            pid=input("Project ID: ").strip()
            if input("Remove only project configuration? YES: ").strip()=="YES":projects.delete_project(pid)

def _ask_path(label,kind,steps):
    path=input(label+" (blank skips): ").strip()
    if path:steps.append({"kind":kind,"path":path})

def _dependency(steps):
    p=input("Local dependency lockfile (blank skips): ").strip()
    if p:
        fmt=input("Format npm/go/python: ").strip()
        steps.append({"kind":"dependency","path":p,"format":fmt})

def _import(steps,fmt=None):
    p=input("Existing sanitized offline report (blank skips): ").strip()
    if p:
        if fmt is None:
            print("Supported formats:",", ".join(registry.IMPORT_FORMATS))
            fmt=input("Format: ").strip()
        steps.append({"kind":"import-report","path":p,"format":fmt})

def _sql(steps,project):
    default=project if project in ("clubsnight","swink") else "demo"
    suite=input("Synthetic SQL suite [this project/demo] (%s): " % default).strip() or default
    step={"kind":"sql-check","suite":suite}
    if suite in ("clubsnight","swink"):
        source=input("Matching local source root for query drift check (blank uses reviewed snapshot): ").strip()
        if source:step["source_root"]=source
    steps.append(step)

def _head(steps,policy):
    if policy.network_allowed and policy.target:
        if input("Include exactly one authorized public HEAD request? YES: ").strip()=="YES":
            steps.append({"kind":"head"})
    else: print("Head check unavailable in this environment; offline work only.")

def build_interactive():
    current=projects.selected_project()
    print("Projects:",", ".join(projects.list_projects()))
    pid=input("Project ID"+(" ("+current+")" if current else "")+": ").strip() or current
    environment=input("Environment PROD/STG/DEV/LAB/SRC/OFF: ").strip().upper()
    policy=projects.snapshot(pid,environment)
    print("Target:",policy.target or "(offline / not set)")
    print("Apa yang ingin Anda lakukan terhadap target ini?")
    items=list(missions.LABELS)
    for i,key in enumerate(items,1): print("[%02d] %s" % (i,missions.LABELS[key]))
    selected=input("Mission [0 back]: ").strip()
    if selected=="0":return None
    if not selected.isdigit() or not 1<=int(selected)<=len(items):raise ValueError("Invalid mission choice.")
    purpose=items[int(selected)-1]
    steps=[]
    if purpose in ("fullstack","website","infrastructure"):_head(steps,policy)
    if purpose in ("fullstack","api-auth","session","source","infrastructure"):
        _ask_path("Local source/config file","source-review",steps)
    if purpose in ("fullstack","source"):
        _dependency(steps)
        _ask_path("Laravel/PHP local project directory","php-audit",steps)
        _ask_path("Existing Composer audit JSON","composer-audit",steps)
    if purpose in ("fullstack","website","api-auth","session"):
        _ask_path("Sanitized own-session HAR","session-review",steps)
        steps.append({"kind":"session-checklist"})
    if purpose in ("fullstack","sql") or (purpose=="api-auth" and input("Include synthetic SQL regression? YES: ").strip()=="YES"):
        _sql(steps,pid)
    if purpose in ("source","artifact"):_ask_path("Local ZIP archive","archive",steps)
    if purpose=="infrastructure":_import(steps,"nmap-xml")
    if purpose=="artifact":
        _ask_path("Local build artifact","artifact",steps)
        _import(steps)
    if purpose in ("custom","retest"):
        print("Retest builds a new authorized plan; earlier evidence is not replayed automatically." if purpose=="retest" else "Select only the tasks needed.")
        keys=sorted(missions.PURPOSES[purpose])
        while len(steps)<missions.MAX_STEPS:
            for i,key in enumerate(keys,1): print("[%02d] %s" % (i,key))
            choice=input("Task [0 finish]: ").strip()
            if choice=="0":break
            if not choice.isdigit() or not 1<=int(choice)<=len(keys):raise ValueError("Invalid task.")
            k=keys[int(choice)-1]
            if k=="head":_head(steps,policy)
            elif k=="sql-check":_sql(steps,pid)
            elif k=="dependency":_dependency(steps)
            elif k=="import-report":_import(steps)
            elif k=="session-checklist":steps.append({"kind":k})
            else:_ask_path("Local input",k,steps)
    if not steps:raise ValueError("No tasks selected.")
    return {"project":pid,"environment":environment,"purpose":purpose,"steps":steps}

def mission_menu():
    print("\nMISSION CONTROL")
    print("[1] Build mission\n[2] Load explicit local JSON plan\n[3] Engine registry\n[4] Generate private security statement\n[0] Back")
    choice=input("Select: ").strip()
    if choice=="0":return
    if choice=="3":show(registry.catalog());return
    if choice=="4":
        pid=input("Project ID: ").strip()
        env=input("Environment: ").strip().upper()
        mid=input("Completed or partial mission ID: ").strip()
        print("Controls:",", ".join(statement.CONTROLS))
        control=input("Control (general): ").strip() or "general"
        affected=input("Affected commit (optional): ").strip() or None
        baseline=input("Baseline commit (optional): ").strip() or None
        prior=input("Baseline mission ID (optional): ").strip() or None
        v=vault.Vault(storage.ROOT,pid,env,mid,resume=True)
        path,text=statement.create(v,control,affected,baseline,prior)
        print("Statement saved:",str(path).encode("unicode_escape").decode("ascii"))
        if input("Display copy-ready text now? YES: ").strip()=="YES":print(text)
        return
    if choice=="1":spec=build_interactive()
    elif choice=="2":spec=missions.load_plan(input("Local JSON plan: ").strip())
    else:raise ValueError("Invalid choice.")
    if spec is None:return
    prepared=missions.plan(spec)
    show(prepared)
    if input("Review and authorize only this mission? YES: ").strip()!="YES":return
    confirm=None
    if prepared["request_budget"]:
        confirm=input("Type exact confirmed target URL: ").strip()
    value=missions.run(spec,prepared["plan_id"],authorized=True,confirmed_target=confirm,progress=progress)
    report(value)

