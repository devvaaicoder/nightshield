import argparse
import json
import platform
import shutil
import sys
import os
from . import __version__
from . import web, storage, supply, har, compare, tools, importers, research, dependency, projectsql, projects, missions, mission_ui, registry, vault, statement, php_audit

TOOLS = ("java", "burpsuite", "zap.sh", "semgrep", "gitleaks", "trivy", "osv-scanner", "ssh")

def doctor():
    return {"kind":"doctor","version":__version__,"architecture":platform.machine(),
            "os":platform.system(),"python":platform.python_version(),
            "termux":bool(os.environ.get("TERMUX_VERSION")),
            "external_tools_on_path":{x:bool(shutil.which(x)) for x in TOOLS},
            "note":"PATH detection only. No external program is executed."}

def print_json(d):
    print(json.dumps(d,indent=2,ensure_ascii=True,sort_keys=True))

def result(report):
    path=storage.save(report)
    print_json(report)
    print("Report saved:",str(path),file=sys.stderr)

def run_web(profile, authorized, confirmed=None):
    name=storage.profile_name(profile)
    url=storage.profiles().get(name)
    if not url: raise ValueError("Set this profile's target first.")
    if not authorized: raise ValueError("Explicit authorization required for this one HEAD request.")
    if confirmed is not None and url != confirmed: raise ValueError("Target changed. Confirm again.")
    r=web.audit(url)
    r["profile"]=name
    result(r)

def import_selected(fmt, path, profile=None):
    name=storage.profile_name(profile) if profile else None
    target=None
    if name:
        profiles=storage.profiles()
        if name not in profiles:raise ValueError("Unknown profile.")
        if fmt in ("burp-xml","subfinder-jsonl","subfinder-text"):target=profiles[name] or None
    r=importers.import_report(fmt,path,target)
    if name:r["profile"]=name
    result(r)

def run_local_selected(tool,path,authorized,profile=None):
    if profile:
        profile=storage.profile_name(profile)
        if profile not in storage.profiles():raise ValueError("Unknown profile.")
    r=tools.local_scan(tool,path,authorized)
    if profile:r["profile"]=profile
    result(r)

def integrations(selected):
    while True:
        print("\nEXTERNAL TOOL INTEGRATIONS | profile: " + selected)
        print("[1] Tool status / installed paths\n[2] Approve installed executable (hash pin)\n[3] Revoke approval"
              "\n[4] Launch Burp Suite GUI\n[5] Import Burp HTTP history or issue XML"
              "\n[6] Semgrep local source review\n[7] Gitleaks local source review"
              "\n[8] Import ZAP JSON\n[9] Import Nmap XML\n[10] Import Nuclei JSONL"
              "\n[11] Import Trivy JSON\n[12] Import OSV JSON\n[13] Import Semgrep JSON"
              "\n[14] Import Gitleaks JSON\n[15] Import SARIF\n[0] Back")
        choice=input("Select: ").strip()
        formats={"5":"burp-xml","8":"zap-json","9":"nmap-xml","10":"nuclei-jsonl","11":"trivy-json",
                 "12":"osv-json","13":"semgrep-json","14":"gitleaks-json","15":"sarif"}
        try:
            if choice=="0":return
            if choice=="1":print_json(tools.status())
            elif choice=="2":
                key=input("Tool (burp / caido / ghidra / ida / wireshark / semgrep / gitleaks): ").strip()
                path=input("Trusted installed executable path: ").strip()
                expected=input("Independently verified SHA-256: ").strip()
                if input("Confirm publisher and dependencies reviewed? Type YES: ").strip()=="YES":
                    print_json(tools.approve(key,path,expected))
            elif choice=="3":tools.revoke(input("Tool: ").strip());print("Revoked.")
            elif choice=="4":
                print("Burp GUI only. No target is forwarded, no proxy or scan configured.")
                if input("Launch trusted installed application? Type YES: ").strip()=="YES":print_json(tools.launch_burp(True))
            elif choice in ("6","7"):
                print("Local source snapshot only. External binary must be trusted; no OS network sandbox provided.")
                path=input("Authorized local project directory: ").strip()
                if input("Authorize local source review? Type YES: ").strip()=="YES":
                    run_local_selected("semgrep" if choice=="6" else "gitleaks",path,True,
                                       selected if selected in storage.profiles() else None)
            elif choice in formats:
                print("Use only your own sanitized report. Import does not run the scanner.")
                path=input("Report path: ").strip()
                # Profile label is not proof of scope; Burp item XML can additionally filter exact origin.
                link=selected if selected in storage.profiles() else None
                import_selected(formats[choice],path,link)
            else:print("Choose an available module.")
        except (ValueError,OSError) as e:print("Error:",str(e).encode("unicode_escape").decode("ascii"))
        except Exception as e:print("Module failed:",type(e).__name__)

def research_menu(selected):
    while True:
        print("\nYESWEHACK TOOLKIT | profile: "+selected)
        print("[1] Burp Suite (GUI / XML)\n[2] Caido (GUI / traffic CSV)\n[3] Subfinder (existing inventory)"
              "\n[4] Nuclei (existing JSONL report)\n[5] Ghidra (GUI / artifact fingerprint)"
              "\n[6] IDA (GUI / artifact fingerprint)\n[7] Wireshark (GUI / packet JSON)"
              "\n[8] Tool status\n[9] Approve installed GUI executable\n[0] Back")
        choice=input("Select: ").strip()
        try:
            if choice=="0":return
            if choice=="8":print_json(tools.status());continue
            if choice=="9":
                tool=input("GUI tool name: ").strip()
                if tool not in tools.GUI_TOOLS:raise ValueError("Unknown GUI tool.")
                path=input("Trusted installed executable path: ").strip()
                sha=input("Independently verified SHA-256: ").strip()
                if input("Publisher and dependencies reviewed? YES: ").strip()=="YES":print_json(tools.approve(tool,path,sha))
                continue
            link=selected if selected in storage.profiles() else None
            if choice=="3":
                fmt=input("Inventory format [1] JSONL [2] plain text: ").strip()
                if fmt not in ("1","2"):continue
                import_selected("subfinder-jsonl" if fmt=="1" else "subfinder-text",input("Existing inventory file: ").strip(),link)
            elif choice=="4":
                import_selected("nuclei-jsonl",input("Existing report file: ").strip(),link)
            elif choice in ("1","2","5","6","7"):
                tool={"1":"burp","2":"caido","5":"ghidra","6":"ida","7":"wireshark"}[choice]
                print("[1] Launch approved GUI (no target forwarded)")
                print("[2] "+("Fingerprint local artifact" if tool in ("ghidra","ida") else "Import own offline export"))
                action=input("Select action: ").strip()
                if action=="1":
                    if input("Launch installed GUI? YES: ").strip()=="YES":print_json(tools.launch_gui(tool,True))
                elif action=="2":
                    path=input("Local file: ").strip()
                    if tool in ("ghidra","ida"):
                        r=research.artifact(path)
                        if link:r["profile"]=link
                        result(r)
                    else:import_selected({"burp":"burp-xml","caido":"caido-csv","wireshark":"wireshark-json"}[tool],path,link)
            else:print("Choose an available module.")
        except (ValueError,OSError) as e:print("Error:",str(e).encode("unicode_escape").decode("ascii"))
        except Exception as e:print("Module failed:",type(e).__name__)

def profile_link(profile):
    if not profile:return None
    name=storage.profile_name(profile)
    if name not in storage.profiles():raise ValueError("Unknown profile.")
    return name

def run_har(path,profile=None):
    name=profile_link(profile)
    target=storage.profiles()[name] if name else None
    r=har.audit_har(path,target or None)
    if name:r["profile"]=name
    result(r)

def run_dependency(fmt,path,profile=None):
    name=profile_link(profile)
    r=dependency.inventory(path,fmt)
    if name:r["profile"]=name
    result(r)

def dependency_menu(selected):
    while True:
        print("\nDEPENDENCY INTELLIGENCE | profile: "+selected)
        print("[1] npm package-lock inventory\n[2] Go module inventory\n[3] Python requirements inventory\n[4] Compare dependency versions\n[0] Back")
        choice=input("Select: ").strip()
        if choice=="0":return
        if choice in ("1","2","3"):
            run_dependency({"1":"npm","2":"go","3":"python"}[choice],input("Local manifest/lockfile: ").strip(),
                           selected if selected in storage.profiles() else None)
        elif choice=="4":
            result(dependency.drift(storage.load_json(input("Baseline report: ").strip()),storage.load_json(input("Current report: ").strip())))
        else:print("Choose an available module.")

def print_banner():
    banner = "   _  _____________ __ ________\n  / |/ /  _/ ___/ // /_  __/ __/\n /    // // (_ / _  / / / _\\ \\\n/_/|_/___/\\___/_//_/ /_/ /___/\n       ____ __ _________   ___\n      / __// // /  _/ _/  / _ \\\n     _\\ \\ / _  // // _/__/ // /\n    /___//_//_/___/___/____/___/"
    color = sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"
    if shutil.get_terminal_size((80,24)).columns < 40: banner = "NIGHTSHIELD // NS"
    print(("\033[92m" if color else "") + banner + ("\033[0m" if color else ""))
    print("N I G H T S H I E L D | " + __version__)
    print("Private Security Framework")

def menu():
    print_banner()
    selected="custom"
    while True:
        print("\nNIGHTSHIELD " + __version__ + " | profile: " + selected)
        print("[1] Profiles / targets\n[2] Select profile\n[3] Set or clear selected URL\n[4] HTTP / cookie / TLS audit"
              "\n[5] Quarantine ZIP / dependency review\n[6] Offline HAR review\n[7] Compare reports"
              "\n[8] Environment doctor\n[9] Two-account testing checklist\n[10] External tool integrations\n[11] YesWeHack seven-tool toolkit\n[12] Dependency inventory / drift\n[13] SQL checks (ClubsNight, Swink, demo)\n[14] Mission Control\n[15] Projects & environments\n[16] Engine registry\n[0] Exit")
        try:
            choice=input("Select: ").strip()
            if choice=="0": return
            if choice=="1": print_json(storage.profiles())
            elif choice=="2":
                selected=storage.profile_name(input("Profile name (existing or new): ").strip())
            elif choice=="3":
                storage.set_profile(selected,input("Authorized URL (blank clears): ").strip())
                print("Saved profile.")
            elif choice=="4":
                target=storage.profiles().get(selected)
                if not target: print("Set target first."); continue
                print("Target:",target)
                if input("Authorize exactly one HEAD request? Type YES: ").strip()=="YES":
                    run_web(selected,True,confirmed=target)
            elif choice=="5":
                path=input("ZIP path: ").strip()
                sha=input("Expected SHA-256 (optional): ").strip() or None
                result(supply.audit_archive(path,sha))
            elif choice=="6":
                print("Use a sanitized HAR from only your own synthetic test account.")
                run_har(input("HAR path: ").strip(),selected if selected in storage.profiles() else None)
            elif choice=="7": result(compare.compare(input("Baseline JSON: ").strip(),input("New JSON: ").strip()))
            elif choice=="8": print_json(doctor())
            elif choice=="9": print_checklist()
            elif choice=="10": integrations(selected)
            elif choice=="11": research_menu(selected)
            elif choice=="12":dependency_menu(selected)
            elif choice=="13":
                project = input("Project [all/clubsnight/swink/demo] (all): ").strip().lower()
                result(projectsql.check(project or "all"))
            elif choice=="14": mission_ui.mission_menu()
            elif choice=="15": mission_ui.project_menu()
            elif choice=="16": print_json(registry.catalog())
            else: print("Choose an available module.")
        except (EOFError,KeyboardInterrupt):
            print(); return
        except Exception as e:
            if isinstance(e,(ValueError,OSError)):
                print("Error:",str(e).encode("unicode_escape").decode("ascii"))
            else:
                print("Module failed:",type(e).__name__)

def print_checklist():
    print("Use two designated test accounts. Via the normal user interface, verify A's own test object is not visible to B, "
          "logout terminates the test session, and login/recovery flows work as intended. "
          "Record expected vs observed without capturing real user data. For HTTP inspection, export a sanitized own-session HAR "
          "from browser DevTools or a supported proxy and use offline HAR review. Burp Suite is not bundled; approved installed GUI and offline imports are available in the integrations menu.")

def main(argv=None):
    p=argparse.ArgumentParser(description="NIGHTSHIELD defensive security CLI")
    p.add_argument("--version",action="version",version=__version__)
    sub=p.add_subparsers(dest="command")
    sub.add_parser("menu"); sub.add_parser("doctor"); sub.add_parser("checklist")
    sub.add_parser("profiles")
    s=sub.add_parser("set-profile"); s.add_argument("name"); s.add_argument("url",nargs="?",default="")
    w=sub.add_parser("web"); w.add_argument("profile"); w.add_argument("--authorized",action="store_true")
    a=sub.add_parser("archive"); a.add_argument("path"); a.add_argument("--sha256")
    h=sub.add_parser("har"); h.add_argument("path");h.add_argument("--profile")
    c=sub.add_parser("compare"); c.add_argument("baseline"); c.add_argument("current")
    sub.add_parser("tools")
    t=sub.add_parser("approve-tool");t.add_argument("tool",choices=tuple(tools.EXECUTABLES));t.add_argument("path");t.add_argument("--sha256",required=True)
    t=sub.add_parser("revoke-tool");t.add_argument("tool",choices=tuple(tools.EXECUTABLES))
    t=sub.add_parser("launch-burp");t.add_argument("--authorized",action="store_true")
    t=sub.add_parser("local-scan");t.add_argument("tool",choices=tools.LOCAL_TOOLS);t.add_argument("path");t.add_argument("--authorized",action="store_true");t.add_argument("--profile")
    t=sub.add_parser("import-report");t.add_argument("format",choices=importers.FORMATS);t.add_argument("path");t.add_argument("--profile")
    t=sub.add_parser("launch-gui");t.add_argument("tool",choices=tools.GUI_TOOLS);t.add_argument("--authorized",action="store_true")
    t=sub.add_parser("artifact");t.add_argument("path")
    t=sub.add_parser("dependency");t.add_argument("format",choices=("npm","go","python"));t.add_argument("path");t.add_argument("--profile")
    t=sub.add_parser("dependency-drift");t.add_argument("baseline");t.add_argument("current")
    sql = sub.add_parser("sql-check")
    sql.add_argument("--project", choices=projectsql.CHOICES, default="all")
    sql.add_argument("--clubsnight-root", help="Verify calls against local clubsnight-fullstack")
    sql.add_argument("--swink-root", help="Verify calls against local swink.my.id")
    sub.add_parser("project-list"); sub.add_parser("engine-registry")
    for action in ("project-add","project-select","project-delete"):
        t=sub.add_parser(action);t.add_argument("project")
    t=sub.add_parser("environment-set");t.add_argument("project");t.add_argument("environment",choices=projects.ENVIRONMENTS);t.add_argument("url",nargs="?",default="")
    t=sub.add_parser("mission-plan");t.add_argument("plan")
    t=sub.add_parser("mission-run");t.add_argument("plan");t.add_argument("--plan-id",required=True);t.add_argument("--authorized",action="store_true");t.add_argument("--confirm-target");t.add_argument("--resume")
    t=sub.add_parser("vault-report");t.add_argument("project");t.add_argument("environment",choices=projects.ENVIRONMENTS);t.add_argument("mission_id");t.add_argument("--format",choices=("json","md","csv","jsonl","html","sarif"),default="json")
    t=sub.add_parser("mission-compare");t.add_argument("project");t.add_argument("environment",choices=projects.ENVIRONMENTS);t.add_argument("baseline");t.add_argument("current")
    t=sub.add_parser("vault-statement");t.add_argument("project");t.add_argument("environment",choices=projects.ENVIRONMENTS);t.add_argument("mission_id");t.add_argument("--control",choices=statement.CONTROLS,default="general");t.add_argument("--affected-commit");t.add_argument("--baseline-commit");t.add_argument("--baseline-mission");t.add_argument("--stdout",action="store_true")
    t=sub.add_parser("php-audit");t.add_argument("path");t.add_argument("--profile")
    t=sub.add_parser("composer-audit-import");t.add_argument("path");t.add_argument("--profile")
    a=p.parse_args(argv)
    try:
        if a.command in (None,"menu"): menu()
        elif a.command=="sql-check":
            report=projectsql.check(a.project, a.clubsnight_root, a.swink_root)
            result(report)
            return 2 if report["failed"] else 0
        elif a.command=="project-list": print_json({"selected":projects.selected_project(),"projects":projects.list_projects()})
        elif a.command=="project-add":projects.add_project(a.project);print("Project added.")
        elif a.command=="project-select":projects.select_project(a.project);print("Project selected.")
        elif a.command=="project-delete":projects.delete_project(a.project);print("Project configuration removed; vault retained.")
        elif a.command=="environment-set":projects.set_environment(a.project,a.environment,a.url);print("Environment saved.")
        elif a.command=="engine-registry": print_json(registry.catalog())
        elif a.command=="mission-plan":print_json(missions.plan(missions.load_plan(a.plan)))
        elif a.command=="mission-run":
            value=missions.run(missions.load_plan(a.plan),a.plan_id,authorized=a.authorized,confirmed_target=a.confirm_target,progress=mission_ui.progress,mission_id=a.resume)
            mission_ui.report(value)
            return 0 if value["status"]=="complete" else 130 if value["status"]=="stopped" else 2
        elif a.command=="mission-compare":print_json(missions.compare_missions(a.project,a.environment,a.baseline,a.current))
        elif a.command in ("php-audit","composer-audit-import"):
            r=php_audit.audit(a.path) if a.command=="php-audit" else php_audit.composer_audit_report(a.path)
            name=profile_link(a.profile)
            if name:r["profile"]=name
            path=storage.save(r);print("Report saved:",str(path));print_json({"kind":r["kind"],"counts":r.get("counts",{}),"validation":r.get("validation","NOT_TESTED")})
        elif a.command=="vault-statement":
            v=vault.Vault(storage.ROOT,a.project,a.environment,a.mission_id,resume=True)
            path,text=statement.create(v,a.control,a.affected_commit,a.baseline_commit,a.baseline_mission)
            if a.stdout:print(text)
            else:print("Statement saved:",str(path))
        elif a.command=="vault-report":
            v=vault.Vault(storage.ROOT,a.project,a.environment,a.mission_id,resume=True)
            print("Report saved:",str(v.export(a.format)))
        elif a.command=="doctor": print_json(doctor())
        elif a.command=="checklist": print_checklist()
        elif a.command=="profiles": print_json(storage.profiles())
        elif a.command=="set-profile": print("Saved:",storage.set_profile(a.name,a.url))
        elif a.command=="web": run_web(a.profile,a.authorized)
        elif a.command=="archive": result(supply.audit_archive(a.path,a.sha256))
        elif a.command=="har":run_har(a.path,a.profile)
        elif a.command=="dependency":run_dependency(a.format,a.path,a.profile)
        elif a.command=="dependency-drift":result(dependency.drift(storage.load_json(a.baseline),storage.load_json(a.current)))
        elif a.command=="compare": result(compare.compare(a.baseline,a.current))
        elif a.command=="tools":print_json(tools.status())
        elif a.command=="approve-tool":print_json(tools.approve(a.tool,a.path,a.sha256))
        elif a.command=="revoke-tool":tools.revoke(a.tool);print("Revoked.")
        elif a.command=="launch-burp":print_json(tools.launch_burp(a.authorized))
        elif a.command=="launch-gui":print_json(tools.launch_gui(a.tool,a.authorized))
        elif a.command=="artifact":result(research.artifact(a.path))
        elif a.command=="local-scan":run_local_selected(a.tool,a.path,a.authorized,a.profile)
        elif a.command=="import-report":import_selected(a.format,a.path,a.profile)
        return 0
    except KeyboardInterrupt:
        print("Stopped.",file=sys.stderr);return 130
    except Exception as e:
        # Do not print untrusted data or network error bodies.
        print("Error:", str(e).encode("unicode_escape").decode("ascii") if isinstance(e,(ValueError,OSError))
              else type(e).__name__, file=sys.stderr)
        return 1

