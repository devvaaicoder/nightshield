import argparse
import json
import platform
import shutil
import sys
import os
from . import __version__, terminal_ui, ui_text
from .terminal_ui import choose, Cancelled
from .mission_ui import BACK
from . import web, storage, supply, har, compare, tools, importers, research, dependency, projectsql, projects, missions, mission_ui, registry, vault, statement, php_audit, resilience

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
        choice=choose("INTEGRASI ALAT | Profil lama: "+selected,ui_text.INTEGRATIONS)
        formats={"5":"burp-xml","8":"zap-json","9":"nmap-xml","10":"nuclei-jsonl","11":"trivy-json",
                 "12":"osv-json","13":"semgrep-json","14":"gitleaks-json","15":"sarif"}
        try:
            if choice=="0":return
            if choice=="1":print_json(tools.status())
            elif choice=="2":
                key=choose("Pilih alat untuk izin executable",tuple((k,k,"Hanya executable yang sudah diperiksa dari sumber tepercaya.") for k in tools.EXECUTABLES)+(BACK,))
                if key=="0":continue
                path=input("Jalur executable terpasang tepercaya: ").strip()
                expected=input("SHA-256 yang telah diverifikasi: ").strip()
                if input("Penerbit dan dependensi telah diperiksa? Ketik YES: ").strip()=="YES":
                    print_json(tools.approve(key,path,expected))
            elif choice=="3":
                key=choose("Pilih izin alat yang akan dicabut",tuple((k,k,"Cabut catatan persetujuan lokal; tidak menghapus aplikasi.") for k in tools.EXECUTABLES)+(BACK,))
                if key!="0":tools.revoke(key);print("Izin dicabut.")
            elif choice=="4":
                print("Hanya GUI Burp. Tidak meneruskan target, mengatur proxy atau memulai scan.")
                if input("Buka aplikasi terpasang? Ketik YES: ").strip()=="YES":print_json(tools.launch_burp(True))
            elif choice in ("6","7"):
                print("Snapshot source lokal saja. Binary eksternal harus tepercaya; bukan sandbox jaringan OS.")
                path=input("Folder proyek lokal berizin: ").strip()
                if input("Izinkan audit source lokal? Ketik YES: ").strip()=="YES":
                    run_local_selected("semgrep" if choice=="6" else "gitleaks",path,True,
                                       selected if selected in storage.profiles() else None)
            elif choice in formats:
                print("Gunakan laporan sendiri yang disanitasi. Impor tidak menjalankan scanner.")
                path=input("Lokasi file laporan: ").strip()
                # Profile label is not proof of scope; Burp item XML can additionally filter exact origin.
                link=selected if selected in storage.profiles() else None
                import_selected(formats[choice],path,link)
            else:print("Pilih modul yang tersedia.")
        except Cancelled:print("Pilihan dibatalkan.")
        except (ValueError,OSError) as e:print("Kesalahan:",str(e).encode("unicode_escape").decode("ascii"))
        except Exception as e:print("Modul gagal:",type(e).__name__)

def show_research_plan(choice, action=None):
    for line in ui_text.yeswehack_plan(choice, action):
        print(line)


def research_menu(selected):
    while True:
        choice=choose("TOOLKIT YESWEHACK | Profil lama: "+selected,ui_text.YESWEHACK)
        try:
            if choice=="0":return
            if choice in ui_text.YESWEHACK_DETAILS:
                show_research_plan(choice)
            if choice=="8":
                show_research_plan(choice, "status")
                print_json(tools.status());continue
            if choice=="9":
                show_research_plan(choice, "approval")
                tool=choose("Pilih alat GUI",tuple((k,k,"Buka GUI terpasang tanpa meneruskan target.") for k in tools.GUI_TOOLS)+(BACK,))
                if tool=="0":continue
                if tool not in tools.GUI_TOOLS:raise ValueError("Unknown GUI tool.")
                path=input("Jalur executable terpasang tepercaya: ").strip()
                sha=input("SHA-256 yang telah diverifikasi: ").strip()
                if input("Penerbit/dependensi telah ditinjau? Ketik YES: ").strip()=="YES":print_json(tools.approve(tool,path,sha))
                continue
            link=selected if selected in storage.profiles() else None
            if choice=="3":
                fmt=choose("Format inventaris Subfinder",(("1","JSONL","Impor daftar host JSON Lines yang sudah ada."),("2","Teks biasa","Impor daftar host teks yang sudah ada."),BACK))
                if fmt not in ("1","2"):continue
                show_research_plan(choice, "import")
                import_selected("subfinder-jsonl" if fmt=="1" else "subfinder-text",input("File inventaris offline: ").strip(),link)
            elif choice=="4":
                show_research_plan(choice, "import")
                import_selected("nuclei-jsonl",input("File laporan offline: ").strip(),link)
            elif choice in ("1","2","5","6","7"):
                tool={"1":"burp","2":"caido","5":"ghidra","6":"ida","7":"wireshark"}[choice]
                action=choose("Aksi "+tool,(("1","Buka GUI berizin","Tidak meneruskan target, proxy atau memulai scan."),("2","Fingerprint artefak" if tool in ("ghidra","ida") else "Impor ekspor offline","Baca file lokal milik sendiri; tanpa request baru."),BACK))
                if action=="1":
                    show_research_plan(choice, "gui")
                    if input("Buka GUI terpasang? Ketik YES: ").strip()=="YES":print_json(tools.launch_gui(tool,True))
                elif action=="2":
                    show_research_plan(choice, "artifact" if tool in ("ghidra","ida") else "import")
                    path=input("File lokal: ").strip()
                    if tool in ("ghidra","ida"):
                        r=research.artifact(path)
                        if link:r["profile"]=link
                        result(r)
                    else:import_selected({"burp":"burp-xml","caido":"caido-csv","wireshark":"wireshark-json"}[tool],path,link)
            else:print("Pilih modul yang tersedia.")
        except Cancelled:print("Pilihan dibatalkan.")
        except (ValueError,OSError) as e:print("Kesalahan:",str(e).encode("unicode_escape").decode("ascii"))
        except Exception as e:print("Modul gagal:",type(e).__name__)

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
        choice=choose("INVENTARIS DEPENDENSI | Profil lama: "+selected,ui_text.DEPENDENCIES)
        if choice=="0":return
        if choice in ("1","2","3"):
            run_dependency({"1":"npm","2":"go","3":"python"}[choice],input("File manifest/lock lokal: ").strip(),
                           selected if selected in storage.profiles() else None)
        elif choice=="4":
            result(dependency.drift(storage.load_json(input("File laporan baseline: ").strip()),storage.load_json(input("File laporan terbaru: ").strip())))
        else:print("Pilih modul yang tersedia.")

def print_banner():
    banner = "   _  _____________ __ ________\n  / |/ /  _/ ___/ // /_  __/ __/\n /    // // (_ / _  / / / _\\ \\\n/_/|_/___/\\___/_//_/ /_/ /___/\n       ____ __ _________   ___\n      / __// // /  _/ _/  / _ \\\n     _\\ \\ / _  // // _/__/ // /\n    /___//_//_/___/___/____/___/"
    color = sys.stdout.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"
    if shutil.get_terminal_size((80,24)).columns < 40: banner = "NIGHTSHIELD // NS"
    print(("\033[92m" if color else "") + banner + ("\033[0m" if color else ""))
    print("N I G H T S H I E L D | " + __version__)
    print("Framework Audit Keamanan Privat")

def menu():
    print_banner()
    selected="custom"
    while True:
        try:
            try: current=projects.selected_project() or "belum dipilih"
            except (ValueError,OSError):current="registry belum tersedia"
            choice=choose("NIGHTSHIELD "+__version__+" | Proyek misi: "+current+" | Profil lama: "+selected,ui_text.MAIN,default="14")
            if choice=="0": return
            if choice=="1": print_json(storage.profiles())
            elif choice=="2":
                rows=tuple((k,k,"Profil URL tunggal untuk menu lama.") for k in storage.profiles())
                picked=choose("Pilih profil lama",rows+(("new","Buat nama profil baru","Isi nama, lalu set URL pada menu 3."),BACK),default=selected)
                if picked=="new":selected=storage.profile_name(input("Nama profil baru: ").strip())
                elif picked!="0":selected=picked
            elif choice=="3":
                storage.set_profile(selected,input("URL milik sendiri/berizin (Enter menghapus URL): ").strip())
                print("Profil disimpan.")
            elif choice=="4":
                target=storage.profiles().get(selected)
                if not target: print("Atur URL profil lama pada menu 3 terlebih dahulu."); continue
                print("Target:",target)
                if input("Izinkan tepat satu HEAD publik? Ketik YES: ").strip()=="YES":
                    run_web(selected,True,confirmed=target)
            elif choice=="5":
                path=mission_ui._path("File ZIP lokal",False)
                sha=input("SHA-256 yang diharapkan (opsional): ").strip() or None
                result(supply.audit_archive(path,sha))
            elif choice=="6":
                print("Gunakan HAR sintetis milik sendiri yang sudah disanitasi.")
                run_har(mission_ui._path("File HAR",False),selected if selected in storage.profiles() else None)
            elif choice=="7": result(compare.compare(mission_ui._path("File JSON baseline",False),mission_ui._path("File JSON baru",False)))
            elif choice=="8": print_json(doctor())
            elif choice=="9": print_checklist()
            elif choice=="10": integrations(selected)
            elif choice=="11": research_menu(selected)
            elif choice=="12":dependency_menu(selected)
            elif choice=="13":
                suite=choose("Regresi SQL sintetis",ui_text.SQL+(BACK,),default="all")
                if suite!="0":result(projectsql.check(suite))
            elif choice=="14": mission_ui.mission_menu()
            elif choice=="15": mission_ui.project_menu()
            elif choice=="16": mission_ui.show_registry()
            elif choice=="17":ui_text.show_help()
            elif choice=="18":
                opt=choose("Pemeriksaan Laravel/PHP",(("1","Audit source PHP/Laravel","Baca konfigurasi, routing, middleware dan lockfile lokal; tanpa eksekusi PHP."),("2","Impor audit Composer","Ringkas JSON advisori offline yang sudah tersedia."),BACK))
                if opt=="1":result(php_audit.audit(mission_ui._path("Folder proyek lokal",False)))
                elif opt=="2":result(php_audit.composer_audit_report(mission_ui._path("File JSON Composer audit",False)))
            elif choice=="19":result(resilience.import_summary(mission_ui._path("File JSON agregat health/traffic",False)))
        except Cancelled:
            print("Pilihan dibatalkan.")
        except (EOFError,KeyboardInterrupt):
            print(); return
        except Exception as e:
            if isinstance(e,(ValueError,OSError)):
                print("Kesalahan:",str(e).encode("unicode_escape").decode("ascii"))
            else:
                print("Modul gagal:",type(e).__name__)

def print_checklist():
    print("Gunakan dua akun QA sintetis yang diotorisasi. Melalui antarmuka biasa, periksa bahwa objek uji milik akun A tidak terlihat oleh B, logout mengakhiri sesi, dan login/pemulihan berfungsi. Catat ekspektasi dan hasil tanpa mengumpulkan data pengguna asli. Ekspor HAR yang sudah disanitasi untuk analisis header offline.")

def main(argv=None):
    p=argparse.ArgumentParser(description="NIGHTSHIELD — Audit keamanan defensif. Jalankan menu atau help untuk panduan Bahasa Indonesia.")
    p.add_argument("--version",action="version",version=__version__)
    p.add_argument("--numeric",action="store_true",help="Gunakan menu angka, tanpa kontrol panah.")
    sub=p.add_subparsers(dest="command")
    sub.add_parser("menu",help="Menu interaktif"); sub.add_parser("doctor",help="Diagnostik lingkungan"); sub.add_parser("checklist",help="Panduan uji dua akun");sub.add_parser("help",help="Panduan dan kamus Bahasa Indonesia");sub.add_parser("kamus",help="Panduan dan kamus istilah keamanan")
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
    t=sub.add_parser("resilience-review",help="Analisis ringkasan health/traffic offline, tanpa network");t.add_argument("path")
    a=p.parse_args(argv)
    terminal_ui.NUMERIC_ONLY=a.numeric
    try:
        if a.command in (None,"menu"): menu()
        elif a.command in ("help","kamus"):ui_text.show_help()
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
        elif a.command=="resilience-review":result(resilience.import_summary(a.path))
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
        print("Kesalahan:", str(e).encode("unicode_escape").decode("ascii") if isinstance(e,(ValueError,OSError))
              else type(e).__name__, file=sys.stderr)
        return 1


