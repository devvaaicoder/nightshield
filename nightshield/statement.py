"""Generate a private, copy-ready Indonesian security observation statement.

Letters never assert who introduced a weakness. The commit references are
operator-supplied unless independently reviewed; the local evidence checksum
does not establish causation or independently authenticate a person.
"""
import re
from . import vault

CONTROLS=("general","routing","authorization","session","sql","oauth","cookie","dependency","source","infrastructure")

def _commit(value):
    if value is None: return None
    if not isinstance(value,str) or not re.fullmatch(r"[0-9a-fA-F]{7,64}",value):
        raise ValueError("Commit reference must be a hexadecimal revision ID.")
    return value.lower()

def create(v, control="general", affected_commit=None, baseline_commit=None, baseline=None):
    if control not in CONTROLS: raise ValueError("Unknown control.")
    affected_commit=_commit(affected_commit)
    baseline_commit=_commit(baseline_commit)
    status=v.load_checkpoint()
    records=v._records()
    summary=v.summary()
    if baseline is not None:
        if baseline==v.mission_id: raise ValueError("Baseline must be a different mission.")
        other=vault.Vault(v.root,v.project,v.environment,baseline,resume=True)
        previous=other.summary()
        delta={key:summary["severity"].get(key,0)-previous["severity"].get(key,0)
               for key in (*vault.LEVELS,"unknown")}
    else: previous=delta=None
    sql_checks=sum(r["report"].get("metrics",{}).get("checks",0) for r in records if r["report"]["kind"]=="sql-check")
    sql_failed=sum(r["report"].get("metrics",{}).get("failed",0) for r in records if r["report"]["kind"]=="sql-check")
    reported=sum(summary["severity"].get(k,0) for k in ("S1","S2","S3","S4","S5","unknown"))
    lines=[
        "Subjek: Pernyataan hasil pemeriksaan keamanan – "+v.project,
        "",
        "Yth. Pemilik/Penanggung Jawab Sistem,",
        "",
        "Saya menyampaikan hasil pemeriksaan keamanan terdokumentasi untuk ditinjau dan direproduksi secara independen oleh tim pengembang.",
        "",
        "## Identitas pemeriksaan",
        "- Proyek: "+v.project,
        "- Lingkungan: "+v.environment,
        "- Kontrol yang ditinjau: "+control,
        "- ID misi: "+v.mission_id,
        "- Waktu checkpoint (UTC): "+status["updated_utc"],
        "- Status pelaksanaan: "+status["status"]+" ("+str(status["completed"])+"/"+str(status["total"])+" tahap selesai)",
        "- Commit baseline yang dicatat operator: "+(baseline_commit or "belum dicatat"),
        "- Commit terdampak yang dicatat operator: "+(affected_commit or "belum dicatat"),
        "",
        "## Hasil dan batas validasi",
        "- Jumlah rekaman evidence yang lolos pemeriksaan checksum: "+str(len(records)),
        "- Klasifikasi laporan: "+", ".join(k+"="+str(summary["severity"].get(k,0)) for k in (*vault.LEVELS,"unknown")),
        "- Regresi SQL sintetis: "+str(sql_checks)+" assertion, "+str(sql_failed)+" gagal.",
        "- Status: "+("REGRESSION FAILED (fixture lokal); perlu reproduksi terkontrol." if sql_failed else
                       "SUSPECTED / perlu validasi independen." if reported else "Belum ada kelemahan terkonfirmasi dari hasil ini."),
        "",
        "Angka di atas adalah observasi agregat dan dapat tumpang tindih. Kegagalan fixture membuktikan kegagalan ekspektasi dalam fixture, bukan dengan sendirinya kerentanan di produksi. Pemeriksaan tidak mengumpulkan data pengguna, kredensial, payload, atau URL eksploitasi. Referensi commit yang dicatat operator bukan bukti bahwa pihak tertentu menyebabkan perubahan.",
    ]
    if previous is not None:
        lines.extend(["","## Perbandingan baseline",
                      "- ID misi baseline: "+baseline,
                      "- Status baseline: "+previous["status"],
                      "- Selisih agregat saat ini - baseline: "+", ".join(k+"="+str(n) for k,n in delta.items()),
                      "Perbandingan hanya layak diinterpretasikan jika cakupan dan metode pemeriksaan setara; tidak mengatribusikan sebab."])
    lines.extend(["","## Bukti lokal (referensi checksum)"])
    if not records: lines.append("- Belum ada rekaman evidence yang selesai.")
    for record in records:
        evidence=record["report"]
        lines.append("- "+record["step_id"]+" | "+evidence["kind"]+" | SHA-256: "+vault._envelope(record)["sha256"])
        observed=[(key,n) for key,n in sorted(evidence.get("counts",{}).items()) if n]
        if observed:
            lines.append("  Kategori observasi (bukan kerentanan terkonfirmasi): "+", ".join(k+"="+str(n) for k,n in observed[:10]))
            if len(observed)>10:lines.append("  Kategori tambahan tersimpan di evidence lokal.")
        metrics=evidence.get("metrics",{})
        if metrics:
            lines.append("  Metrik: "+", ".join(k+"="+str(n) for k,n in sorted(metrics.items())))
    lines.extend(["","## Permintaan tindak lanjut",
                  "Mohon cocokkan revisi kode dan konfigurasi terkait, reproduksi dengan akun QA dan data sintetis, lalu lakukan perbaikan jika kontrol terbukti gagal. Catat commit perbaikan, hasil regression test dan retest setara.",
                  "Atribusi penyebab perubahan sebaiknya didasarkan pada diff/riwayat commit yang ditinjau dan hasil sebelum/sesudah, bukan pada dugaan atau skor scanner.",
                  "",
                  "Laporan dibuat oleh Nightshield sebagai catatan teknis; kesimpulan final memerlukan peninjauan manusia.",
                  "",
                  "Hormat saya,",
                  "Tim pengembang / pemeriksa keamanan",
                  ""])
    text="\n".join(lines)
    path=v.reports/"statement.md"
    vault._atomic_bytes(path,text.encode("utf-8"))
    return path,text

