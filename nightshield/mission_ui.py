"""Menu interaktif Indonesia. Otorisasi akhir tetap harus diketik."""
import json
import pathlib
import re
from . import missions, projects, registry, storage, vault, statement, ui_text
from .terminal_ui import choose, Cancelled, confirm_question

BACK=("0","Kembali","Batalkan pilihan ini tanpa menjalankan tugas.")

def show(value):
    print(json.dumps(value,ensure_ascii=True,indent=2,sort_keys=True))

def _catalog_row(catalog,key):
    return next((row for row in catalog if row[0]==key),(key,key,"Tugas defensif yang dipilih."))

def _select_project():
    current=projects.selected_project()
    rows=[(k,k,"Proyek lokal; target setiap lingkungan dikonfigurasi terpisah.") for k in projects.list_projects()]
    picked=choose("Pilih proyek",(tuple(rows)+(BACK,)),default=current)
    if picked=="0":raise Cancelled()
    return picked

def _select_environment():
    picked=choose("Pilih lingkungan audit",ui_text.ENVIRONMENTS+(BACK,),default="OFF")
    if picked=="0":raise Cancelled()
    return picked

def _path(label,optional=True):
    value=input(label+(" (Enter untuk lewati): " if optional else ": ")).strip()
    if len(value)>=2 and value[0]==value[-1] and value[0] in ("'",'"'):
        value=value[1:-1]
    return value

def _known_missions(pid,env,exclude=None):
    parent=pathlib.Path(storage.ROOT)/"vault"/pid/env
    if any(p.is_symlink() for p in (parent,*parent.parents)) or not parent.is_dir():return []
    available=[]
    try:
        entries=sorted((p for p in parent.iterdir() if re.fullmatch(r"[a-f0-9]{32}",p.name) and not p.is_symlink()),
                       key=lambda p:p.stat().st_mtime,reverse=True)[:30]
    except OSError:return []
    for p in entries:
        if p.name==exclude:continue
        try:
            checkpoint=vault.Vault(storage.ROOT,pid,env,p.name,resume=True).load_checkpoint()
            available.append((p.name,p.name[:12]+"… | "+checkpoint["updated_utc"][:19],
                              "Status "+checkpoint["status"]+"; tahap "+str(checkpoint["completed"])+"/"+str(checkpoint["total"])))
        except (OSError,ValueError):continue
    return available

def _select_mission_id(pid,env,optional=False,exclude=None):
    rows=_known_missions(pid,env,exclude)
    rows.append(("manual","Masukkan Mission ID","Gunakan ID yang tampil pada laporan sebelumnya."))
    if optional:rows.insert(0,("none","Tanpa baseline","Lewati perbandingan, surat tetap dibuat."))
    rows.append(BACK)
    key=choose("Pilih misi lokal",rows,default="none" if optional else None)
    if key=="0":raise Cancelled()
    if key=="none":return None
    if key=="manual":return input("Mission ID: ").strip() or None
    return key

def progress(i,total,kind,status):
    label=_catalog_row(ui_text.TASKS,kind)[1]
    names={"RUNNING":"BERJALAN","SAVED":"TERSIMPAN","RESUMED":"SUDAH SELESAI","FAILED":"GAGAL"}
    print("[%02d/%02d] %-26s %s" % (i,total,label,names.get(status,status)),flush=True)

def report(value):
    names={"complete":"SELESAI","partial":"SEBAGIAN","failed":"GAGAL","stopped":"DIHENTIKAN"}
    print("\nMisi: "+names.get(value["status"],value["status"]))
    print("Tahap selesai: %d/%d" % (value["completed"],value["total"]))
    reason={"resilience-stop":"Telemetri menunjukkan indikasi gangguan; langkah berikutnya dibatalkan. Tidak ada trafik uji tambahan.",
            "health-limit":"Respons 429/5xx; langkah berikutnya dibatalkan.",
            "sql-failed":"Regresi SQL sintetis gagal; periksa laporan.",
            "time-budget":"Batas waktu antar-tugas tercapai.","scope-changed":"Scope berubah; susun rencana baru.",
            "cancelled":"Dibatalkan operator.","task-failed":"Satu langkah gagal; periksa format dan lokasi input."}.get(value.get("reason"))
    if reason:print("Alasan berhenti: "+reason)
    labels={"S5":"Super kritis","S4":"Kritis","S3":"Tinggi","S2":"Sedang","S1":"Rendah","S0":"Informasional","unknown":"Belum terklasifikasi"}
    for level in labels:
        print("%-24s : %s" % (level+" "+labels[level],value["severity"].get(level,0)))
    print("Evidence Vault: "+value["vault"].encode("unicode_escape").decode("ascii"))
    print("Catatan: skor observasi bukan bukti otomatis suatu kerentanan terkonfirmasi.")

def show_registry():
    data=registry.catalog()
    modes={"native-offline":"native offline","offline-import":"impor laporan","one-head":"satu HEAD",
           "approved-gui":"GUI manual","approved-local-source":"audit lokal berizin",
           "native-fingerprint":"fingerprint offline","unavailable":"karantina/belum tersedia"}
    print("\nREGISTRY ENGINE — tidak menjalankan alat")
    for item in data["engines"]:
        print("- "+item["name"]+" | "+", ".join(modes.get(m,m) for m in item["modes"]))
    print("Detail teknis lengkap: python3 nightshield.py engine-registry")

def project_menu():
    while True:
        choice=choose("PROYEK & LINGKUNGAN",ui_text.PROJECT)
        if choice=="0":return
        if choice=="1":
            selected=projects.selected_project()
            print("\nProyek terpilih:",selected or "belum dipilih")
            for pid,envs in projects.list_projects().items():
                print("- "+pid+": "+", ".join(k+"="+v for k,v in envs.items() if v) if any(envs.values()) else "- "+pid+": target belum diatur")
        elif choice=="2":projects.add_project(input("ID proyek baru (huruf kecil/angka): ").strip());print("Proyek ditambahkan.")
        elif choice=="3":projects.select_project(_select_project());print("Proyek dipilih.")
        elif choice=="4":
            pid=_select_project()
            env=_select_environment()
            url=input("URL tepat milik sendiri/berizin (Enter menghapus URL): ").strip()
            projects.set_environment(pid,env,url);print("Lingkungan disimpan.")
        elif choice=="5":
            pid=_select_project()
            if input("Hapus konfigurasi proyek saja? Evidence tetap ada. Ketik YES: ").strip()=="YES":projects.delete_project(pid)

def _ask_path(label,kind,steps):
    print(_catalog_row(ui_text.TASKS,kind)[2])
    path=_path(label)
    if path:steps.append({"kind":kind,"path":path})

def _dependency(steps):
    print(_catalog_row(ui_text.TASKS,"dependency")[2])
    p=_path("File lock dependensi lokal")
    if p:
        fmt=choose("Format dependensi",(("npm","npm package-lock.json","JavaScript; versi dan metadata paket."),
                ("go","Go go.mod","Modul dan versi Go; tanpa unduhan."),
                ("python","Python requirements","Paket Python; tanpa instalasi."),BACK))
        if fmt!="0":steps.append({"kind":"dependency","path":p,"format":fmt})

def _import(steps,fmt=None):
    print(_catalog_row(ui_text.TASKS,"import-report")[2])
    p=_path("Laporan offline sendiri yang telah disanitasi")
    if p:
        if fmt is None:fmt=choose("Pilih format laporan",ui_text.FORMATS+(BACK,))
        if fmt!="0":steps.append({"kind":"import-report","path":p,"format":fmt})

def _sql(steps,project):
    default=project if project in ("clubsnight","swink") else "demo"
    suite=choose("Suite SQL sintetis",tuple(x for x in ui_text.SQL if x[0] in (default,"demo"))+(BACK,),default=default)
    if suite=="0":return
    step={"kind":"sql-check","suite":suite}
    if suite in ("clubsnight","swink"):
        print("Source root opsional untuk mencocokkan SQL dan binding. Tanpa source, pakai snapshot yang sudah ditinjau.")
        source=_path("Folder repo lokal yang sesuai")
        if source:step["source_root"]=source
    steps.append(step)

def _head(steps,policy):
    if policy.network_allowed and policy.target:
        if confirm_question("Sertakan tepat satu HEAD publik berizin?",
                "Baca status HTTP, TLS dan header dari URL yang ditampilkan. Tidak mengikuti redirect.",
                "Tidak melakukan request; lanjutkan tugas offline."):
            steps.append({"kind":"head"})
    else: print("HEAD tidak tersedia; pemeriksaan offline saja.")

def build_interactive():
    pid=_select_project()
    environment=_select_environment()
    policy=projects.snapshot(pid,environment)
    print("Target:",policy.target or "(offline / belum diatur)")
    purpose=choose("Apa yang ingin Anda periksa?",ui_text.PURPOSES)
    if purpose=="0":return None
    steps=[]
    if purpose in ("fullstack","infrastructure") and environment!="SRC":
        _ask_path("File ringkasan health/traffic lokal (JSON agregat; tanpa request baru)","resilience-review",steps)
    if purpose in ("fullstack","website","infrastructure"):_head(steps,policy)
    if purpose in ("fullstack","api-auth","session","source","infrastructure"):
        _ask_path("File source/konfigurasi lokal","source-review",steps)
    if purpose in ("fullstack","source"):
        _dependency(steps)
        _ask_path("Folder proyek Laravel/PHP lokal","php-audit",steps)
        _ask_path("File JSON hasil Composer audit","composer-audit",steps)
    if purpose in ("fullstack","website","api-auth","session"):
        _ask_path("File HAR sesi QA sendiri yang disanitasi","session-review",steps)
        steps.append({"kind":"session-checklist"})
    if purpose in ("fullstack","sql") or (purpose=="api-auth" and confirm_question("Sertakan regresi SQL sintetis?","Uji query fixture secara lokal.")):
        _sql(steps,pid)
    if purpose in ("source","artifact"):_ask_path("File ZIP lokal","archive",steps)
    if purpose=="infrastructure":_import(steps,"nmap-xml")
    if purpose=="artifact":
        _ask_path("File artefak build lokal","artifact",steps)
        _import(steps)
    if purpose in ("custom","retest"):
        if purpose=="retest":print("Retest membuat rencana baru; evidence lama tidak diputar ulang.")
        keys=missions.PURPOSES[purpose]
        rows=tuple(x for x in ui_text.TASKS if x[0] in keys and (x[0]!="head" or policy.network_allowed))
        while len(steps)<missions.MAX_STEPS:
            k=choose("Tambah tugas ("+str(len(steps))+" dipilih)",rows+(("0","Selesai memilih","Tinjau rencana sebelum memberi izin."),))
            if k=="0":break
            if k=="head":_head(steps,policy)
            elif k=="sql-check":_sql(steps,pid)
            elif k=="dependency":_dependency(steps)
            elif k=="import-report":_import(steps)
            elif k=="session-checklist":steps.append({"kind":k})
            else:_ask_path("File/folder lokal",k,steps)
    if not steps:raise ValueError("Tidak ada tugas dipilih.")
    return {"project":pid,"environment":environment,"purpose":purpose,"steps":steps}

def show_plan(prepared):
    print("\nTINJAU RENCANA — belum ada tugas dijalankan")
    print("Proyek:",prepared["project"],"| Lingkungan:",prepared["environment"])
    print("Target:",prepared["target"] or "(offline)")
    for i,step in enumerate(prepared["steps"],1):
        row=_catalog_row(ui_text.TASKS,step["kind"])
        print("%02d. %s — %s"%(i,row[1],step["mode"]))
        print("    "+row[2])
    print("Batas request:",prepared["request_budget"],"| Waktu antar-tugas:",prepared["max_seconds_between_tasks"],"detik")
    print("Plan ID:",prepared["plan_id"])

def mission_menu():
    choice=choose("MISSION CONTROL",ui_text.MISSION)
    if choice=="0":return
    if choice=="3":show_registry();return
    if choice=="4":
        pid=_select_project()
        env=_select_environment()
        mid=_select_mission_id(pid,env)
        control=choose("Kontrol yang ditinjau",ui_text.CONTROLS+(BACK,),default="general")
        if control=="0":return
        affected=input("Commit terdampak (opsional, Enter lewati): ").strip() or None
        baseline=input("Commit baseline (opsional, Enter lewati): ").strip() or None
        prior=_select_mission_id(pid,env,optional=True,exclude=mid)
        v=vault.Vault(storage.ROOT,pid,env,mid,resume=True)
        path,text=statement.create(v,control,affected,baseline,prior)
        print("Surat tersimpan:",str(path).encode("unicode_escape").decode("ascii"))
        if confirm_question("Tampilkan teks surat sekarang?","Tampilkan surat agar mudah disalin."):print(text)
        return
    if choice=="1":spec=build_interactive()
    elif choice=="2":spec=missions.load_plan(_path("File rencana JSON lokal",False))
    else:raise ValueError("Pilihan tidak valid.")
    if spec is None:return
    prepared=missions.plan(spec)
    show_plan(prepared)
    # Deliberately not an arrow default: authorization is a separate typed act.
    if input("Setujui hanya misi ini? Ketik YES: ").strip()!="YES":return
    confirm=None
    if prepared["request_budget"]:
        confirm=input("Ketik URL target persis untuk konfirmasi: ").strip()
    value=missions.run(spec,prepared["plan_id"],authorized=True,confirmed_target=confirm,progress=progress)
    report(value)

