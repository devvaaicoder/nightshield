"""Katalog teks menu Nightshield; ID mesin tetap kompatibel dengan CLI lama.

Tidak berisi logika eksekusi ataupun data pengguna. Deskripsi membedakan
pemeriksaan native, impor offline, dan alat eksternal yang dibuka manual.
"""

MAIN = (
    ("1", "Profil dan target lama", "Lihat daftar profil URL tunggal dari v0.8. Berbeda dari registry proyek pada menu 15."),
    ("2", "Pilih profil lama", "Pilih nama profil yang dipakai menu audit langsung, impor, dan inventaris lama."),
    ("3", "Atur URL profil lama", "Simpan URL tepat milik sendiri atau yang diizinkan. Masukan kosong menghapus URL; tidak menjalankan request."),
    ("4", "Audit HTTP, cookie dan TLS", "Satu HEAD terotorisasi ke URL profil. Periksa status, header, cookie flags, dan TLS; tanpa redirect atau payload."),
    ("5", "Audit arsip ZIP", "Tinjau struktur ZIP lokal, SHA-256, indikator sumber dan dependensi. Tidak mengeksekusi atau memasang isi arsip."),
    ("6", "Audit HAR offline", "Baca ekspor traffic akun QA sendiri dan rangkum status, header serta cookie flags tanpa mengirim request."),
    ("7", "Bandingkan laporan", "Bandingkan dua JSON laporan lokal sejenis. Perubahan angka tidak membuktikan sebab atau kerentanan produksi."),
    ("8", "Diagnostik lingkungan", "Tampilkan OS, arsitektur, Python dan alat yang terdeteksi di PATH; tanpa menjalankan alat eksternal."),
    ("9", "Panduan uji dua akun", "Daftar langkah manual untuk memeriksa batas akses dan logout dengan dua akun sintetis; bukan eksekusi otomatis."),
    ("10", "Integrasi alat eksternal", "Kelola izin alat terpasang, buka GUI tertentu, jalankan pemeriksaan lokal terbatas, atau impor laporan offline."),
    ("11", "Toolkit YesWeHack", "Menu tujuh alat terdokumentasi untuk GUI manual, inventaris offline, dan fingerprint artefak."),
    ("12", "Inventaris dependensi", "Baca lockfile npm, Go, atau requirements Python dan bandingkan perubahan komponen lokal."),
    ("13", "Regresi SQL sintetis", "Uji query fixture ClubsNight, Swink atau demo memakai SQLite in-memory, bukan database produksi."),
    ("14", "Mission Control", "Susun misi defensif, tinjau rencana dan jalankan langkah yang disetujui. Ringkasan evidence masuk vault lokal."),
    ("15", "Proyek dan lingkungan", "Kelola proyek dinamis dan URL per PROD/STG/DEV/LAB/SRC/OFF; konfigurasi terpisah dari profil lama."),
    ("16", "Registry engine", "Lihat mode asli, parser, referensi upstream, dan status izin lokal; tidak menjalankan atau memverifikasi binary."),
    ("17", "Bantuan dan glosarium", "Panduan memilih menu, alur misi, istilah keamanan, serta batas validasinya."),
    ("18", "Audit Laravel/PHP", "Audit source dan Composer lock lokal, atau impor JSON Composer audit. Tidak menjalankan PHP/Composer."),
    ("19", "Ketahanan layanan (offline)", "Analisis ringkasan health, latency, 429/5xx dan pemblokiran WAF. Tidak menghasilkan traffic atau mengubah proteksi."),
    ("0", "Keluar", "Akhiri menu Nightshield."),
)

INTEGRATIONS = (
    ("1", "Status alat terpasang", "Lihat alat terdeteksi dan izin yang tercatat; bukan bukti keaslian binary."),
    ("2", "Setujui executable terpasang", "Catat jalur dan SHA-256 yang telah diverifikasi sendiri. Ini bukan pemasangan atau audit publisher."),
    ("3", "Cabut izin executable", "Hapus catatan persetujuan lokal sehingga alat tidak dapat dibuka lewat adapter hingga disetujui kembali."),
    ("4", "Buka Burp Suite GUI", "Buka aplikasi yang disetujui tanpa meneruskan target, proxy, konfigurasi, atau memulai scan."),
    ("5", "Impor Burp XML", "Ringkas file issue atau riwayat HTTP XML yang sudah diekspor dan disanitasi; tanpa request baru."),
    ("6", "Semgrep lokal", "Jalankan executable yang disetujui pada snapshot sumber terbatas dengan aturan tetap. Bukan remote scan atau OS sandbox."),
    ("7", "Gitleaks lokal", "Jalankan executable yang disetujui pada snapshot sumber lokal; ringkasan temuan tanpa nilai secret."),
    ("8", "Impor ZAP JSON", "Ringkas jumlah alert dari laporan OWASP ZAP yang sudah ada; tidak menjalankan ZAP."),
    ("9", "Impor Nmap XML", "Ringkas status host dan port dari laporan milik sendiri; tidak mengirim probe jaringan."),
    ("10", "Impor Nuclei JSONL", "Ringkas kategori severity dari laporan yang sudah ada; tidak menjalankan template atau scan."),
    ("11", "Impor Trivy JSON", "Ringkas severity vulnerability dan kategori hasil yang didukung dari laporan offline."),
    ("12", "Impor OSV JSON", "Ringkas advisori dari laporan OSV yang telah dibuat; tidak mengambil daftar CVE terbaru."),
    ("13", "Impor Semgrep JSON", "Ringkas kategori temuan/kesalahan dari laporan lokal yang telah diekspor."),
    ("14", "Impor Gitleaks JSON", "Ringkas jumlah indikasi secret dari laporan lokal tanpa menyimpan nilainya."),
    ("15", "Impor SARIF", "Ringkas level diagnostik hasil alat analisis statis, bukan otomatis severity kerentanan."),
    ("0", "Kembali", "Kembali ke menu utama tanpa menjalankan alat."),
)

YESWEHACK = (
    ("1", "Burp Suite", "Buka GUI yang disetujui tanpa target atau impor hasil XML milik sendiri."),
    ("2", "Caido", "Buka GUI manual tanpa target atau ringkas status HTTP dari CSV ekspor milik sendiri."),
    ("3", "Subfinder", "Impor inventaris host JSONL atau teks yang sudah ada dan filter terhadap scope; tanpa DNS lookup."),
    ("4", "Nuclei", "Impor laporan JSONL yang sudah dihasilkan di luar Nightshield; tidak mengeksekusi Nuclei."),
    ("5", "Ghidra", "Buka GUI manual atau hitung fingerprint file lokal. Tidak menganalisis atau mengeksekusi binary secara otomatis."),
    ("6", "IDA", "Buka GUI berlisensi/terpasang yang disetujui atau hitung fingerprint artefak lokal."),
    ("7", "Wireshark", "Buka GUI tanpa memulai capture atau ringkas protokol dari ekspor packet JSON offline."),
    ("8", "Status alat", "Periksa deteksi alat dan catatan izin tanpa menjalankan executable."),
    ("9", "Setujui alat GUI", "Catat persetujuan setelah memeriksa penerbit dan SHA-256 sendiri."),
    ("0", "Kembali", "Kembali ke menu utama."),
)

# Informasi edukatif dan rencana offline; bukan pengganti dokumentasi upstream.
YESWEHACK_DETAILS = {
    "1": ("Burp Suite", "Proxy dan audit keamanan HTTP.", "Memahami pola respons HTTP dari ekspor audit milik sendiri.", "Impor XML yang sudah ada dan rangkum temuan; jangan anggap label vendor sebagai bukti produksi.", "Format XML yang valid dan profil yang sesuai; tidak ada request baru."),
    "2": ("Caido", "Lingkungan audit HTTP dan inspeksi traffic.", "Mengamati distribusi status HTTP dari data ekspor yang sah.", "Ringkasan status dari CSV; status saja tidak membuktikan celah.", "CSV dengan kolom status yang didukung; tidak ada traffic baru."),
    "3": ("Subfinder", "Inventaris nama host untuk pengelolaan aset.", "Meninjau cakupan inventaris milik sendiri dan perubahan aset.", "Impor daftar JSONL atau teks yang sudah ada; ringkasan bukan bukti host aktif atau rentan.", "Format inventaris valid dan scope profil tepat; tidak ada kueri DNS."),
    "4": ("Nuclei", "Pemindai berbasis template; modul ini hanya membaca laporan yang sudah ada.", "Membantu triase temuan dari laporan audit yang diotorisasi.", "Ringkas hasil dan tingkat keparahan yang dilaporkan; validasi terpisah diperlukan sebelum disebut terkonfirmasi.", "JSONL valid; tidak menjalankan pemindai atau mengambil template."),
    "5": ("Ghidra", "Lingkungan analisis artefak perangkat lunak.", "Mengenali file build milik sendiri sebelum review manual.", "Fingerprint SHA-256 dan jenis berkas; bukan hasil reverse engineering atau bukti celah.", "File lokal yang sah; tidak menjalankan binary."),
    "6": ("IDA", "Lingkungan disassembly yang membutuhkan instalasi dan lisensi yang sah.", "Mencatat identitas artefak build sebelum pemeriksaan manual.", "Fingerprint SHA-256 dan jenis berkas; tidak menyimpulkan kerentanan binary.", "File lokal yang sah; tidak menjalankan binary."),
    "7": ("Wireshark", "Penganalisis protokol jaringan.", "Memahami komposisi protokol dari ekspor paket yang sudah tersedia.", "Ringkasan protokol tanpa menyimpan payload; tidak membuktikan kompromi.", "Ekspor JSON dengan struktur yang didukung; tidak memulai capture."),
    "8": ("Status alat", "Pemeriksaan ketersediaan dan izin executable.", "Membedakan alat terdeteksi dari alat yang telah disetujui.", "Daftar status lokal; deteksi bukan bukti alat sudah siap atau aman.", "Tidak meluncurkan executable."),
    "9": ("Setujui alat GUI", "Pencatatan izin executable lokal.", "Mencegah peluncuran program yang belum diperiksa.", "Status persetujuan lokal; bukan sertifikasi vendor.", "Penerbit dan SHA-256 harus diperiksa operator."),
}

def yeswehack_plan(choice, action=None):
    """Return fixed educational plan lines (no file data, network or execution)."""
    name, description, purpose, impact, verify = YESWEHACK_DETAILS[choice]
    mode = {
        "gui": "Buka aplikasi terpasang yang sudah disetujui; tidak meneruskan target atau memulai audit.",
        "import": "Baca ekspor lokal yang sah, validasi format, lalu simpan ringkasan hasil.",
        "artifact": "Baca artefak lokal, hitung digest dan identifikasi signature, lalu simpan ringkasan.",
        "status": "Baca status alat lokal; tampilkan hasil tanpa meluncurkan executable.",
        "approval": "Periksa identitas executable dan catat persetujuan setelah konfirmasi operator.",
    }.get(action, "Pilih aksi yang tersedia dan tinjau rencana sebelum melanjutkan.")
    return (
        "MODUL: " + name,
        "DESKRIPSI: " + description,
        "KEGUNAAN: " + purpose,
        "IMPACT / OUTPUT: " + impact,
        "LANGKAH: " + mode,
        "VERIFIKASI / BATAS KESIMPULAN: " + verify,
    )


DEPENDENCIES = (
    ("1", "npm package-lock", "Inventaris komponen dari package-lock JSON lokal; tidak menjalankan npm atau mengunduh paket."),
    ("2", "Go modules", "Inventaris dependensi dari go.mod lokal; tidak menjalankan Go atau mengunduh modul."),
    ("3", "Python requirements", "Inventaris dari requirements lokal, termasuk pin versi yang perlu ditinjau; tidak menjalankan pip."),
    ("4", "Bandingkan versi dependensi", "Bandingkan dua JSON hasil inventaris sejenis untuk komponen/versi yang berubah."),
    ("0", "Kembali", "Kembali ke menu utama."),
)

PROJECT = (
    ("1", "Daftar proyek", "Lihat proyek aktif, proyek terpilih dan konfigurasi per lingkungan."),
    ("2", "Tambah proyek", "Buat ID proyek baru dengan URL kosong pada tiap lingkungan; tidak menjalankan audit."),
    ("3", "Pilih proyek", "Tentukan proyek aktif untuk alur Mission Control."),
    ("4", "Atur URL lingkungan", "Simpan atau kosongkan URL tepat milik sendiri/terotorisasi untuk proyek dan lingkungan yang dipilih."),
    ("5", "Hapus konfigurasi proyek", "Hapus hanya konfigurasi dari daftar aktif setelah konfirmasi; evidence vault tetap tersimpan."),
    ("0", "Kembali", "Kembali ke menu utama."),
)

MISSION = (
    ("1", "Bangun misi baru", "Pilih proyek, lingkungan, tujuan dan input lokal. Tinjau anggaran request sebelum autorizasi."),
    ("2", "Muat rencana JSON", "Muat rencana lokal dengan langkah yang sudah ditentukan; rencana tetap harus diperiksa dan disetujui."),
    ("3", "Registry engine", "Lihat engine native, mode impor, mode manual dan batasnya tanpa memulai pemeriksaan."),
    ("4", "Buat pernyataan keamanan privat", "Buat teks Markdown dari evidence/checksum misi; bukan sertifikasi keamanan atau atribusi penyebab."),
    ("0", "Kembali", "Kembali ke menu utama tanpa menjalankan misi."),
)

PURPOSES = (
    ("fullstack", "Audit keamanan fullstack", "Susun review konfigurasi, dependensi, PHP, HAR dan regresi SQL yang sesuai. HEAD tunggal opsional bila diizinkan."),
    ("website", "Audit website", "Periksa header/cookie dari satu HEAD yang disetujui dan review HAR atau laporan yang telah diekspor."),
    ("api-auth", "API dan autentikasi", "Review sumber dan PHP, HAR milik QA, daftar kontrol autentikasi dan regresi SQL sintetis opsional."),
    ("sql", "SQL dan database", "Uji query dan batas akses dari fixture sintetis serta review referensi sumber/dependensi secara offline."),
    ("session", "Risiko sesi", "Review HAR dan konfigurasi lokal serta checklist kontrol sesi, cookie, OAuth dan logout; tanpa mengambil alih sesi."),
    ("source", "Source code dan supply chain", "Review sumber, ZIP, inventaris dependensi, PHP/Composer atau fixture SQL lokal yang dipilih."),
    ("infrastructure", "Konfigurasi infrastruktur", "Review konfigurasi lokal, laporan Nmap offline dan HEAD tunggal opsional; tanpa port scan."),
    ("artifact", "Analisis artefak binary dan jaringan", "Fingerprint artefak lokal, audit ZIP atau impor laporan jaringan yang sudah ada; tidak mengeksekusi binary."),
    ("custom", "Misi khusus", "Pilih sendiri langkah native/impor yang didukung dan setujui rencana sebelum eksekusi."),
    ("retest", "Uji ulang observasi", "Susun rencana baru yang sebanding dengan pemeriksaan lama; tidak memutar ulang serangan atau evidence mentah."),
    ("0", "Kembali", "Batalkan pemilihan tujuan."),
)

ENVIRONMENTS = (
    ("PROD", "Produksi", "Sistem live. URL HTTPS publik tepat; paling banyak satu HEAD terotorisasi, selebihnya offline."),
    ("STG", "Staging", "Lingkungan pra-produksi. URL HTTPS publik tepat jika digunakan; tetap pemeriksaan terbatas."),
    ("DEV", "Pengembangan", "Lingkungan pengembangan. Review sumber/fixture offline; HEAD HTTPS publik hanya setelah izin."),
    ("LAB", "Lab terisolasi", "Target lokal loopback literal dengan data sintetis. Maksimal satu HEAD yang disetujui."),
    ("SRC", "Sumber lokal", "Review kode, lockfile, ZIP atau laporan pada mesin lokal. Tidak menerima URL jaringan."),
    ("OFF", "Offline", "Analisis file laporan atau artefak lokal tanpa URL dan tanpa request jaringan."),
)

TASKS = (
    ("resilience-review", "Review ketahanan offline", "Baca ringkasan health/traffic agregat; hentikan langkah lanjutan pada tanda gangguan. Tidak mengirim request."),
    ("head", "HEAD publik terbatas", "Satu request tanpa isi ke URL tepat yang disetujui; rangkum status, header, cookie flags dan TLS."),
    ("har", "Review HAR offline", "Ringkas response header/cookie dari file traffic QA lokal; no raw values."),
    ("session-review", "Review sesi HAR", "Ringkasan HAR dan checklist sesi manual; tidak memvalidasi perilaku login atau mengeksploitasi sesi."),
    ("session-checklist", "Checklist kontrol sesi", "Daftar pemeriksaan manual; seluruh langkah belum diuji oleh engine."),
    ("source-review", "Review konfigurasi sumber", "Baca satu file UTF-8 sumber/config lokal yang didukung; indikator literal memerlukan review."),
    ("php-audit", "Audit PHP/Laravel lokal", "Review direktori sumber yang dibatasi, konfigurasi keamanan, referensi query dan Composer lock; tanpa menjalankan PHP."),
    ("composer-audit", "Impor Composer audit JSON", "Ringkas advisory/abandoned pada laporan lokal yang sudah ada; cakupan dan freshness belum diverifikasi."),
    ("dependency", "Inventaris dependensi", "Baca lockfile/manifest npm, Go atau Python lokal; tidak memasang komponen."),
    ("archive", "Audit ZIP", "Tinjau arsip lokal dan metadata sumber/dependensi tanpa ekstraksi atau eksekusi isi."),
    ("artifact", "Fingerprint artefak", "Identifikasi hash dan jenis/signature file lokal; bukan reverse engineering."),
    ("sql-check", "Regresi SQL sintetis", "Jalankan suite fixture in-memory. Tidak membaca database, akun atau data produksi."),
    ("import-report", "Impor laporan offline", "Baca format laporan yang didukung dari pemeriksaan terotorisasi; tidak menjalankan scanner."),
)

CONTROLS = (
    ("general", "Umum", "Ringkasan evidence seluruh kontrol yang tercatat pada misi."),
    ("routing", "Routing", "Fokus tindak lanjut pada penerimaan rute/redirect dan alur navigasi server."),
    ("authorization", "Otorisasi", "Fokus pada pemeriksaan hak akses dan pemisahan peran/akun."),
    ("session", "Sesi", "Fokus pada rotasi, kadaluarsa, cookie dan logout."),
    ("sql", "SQL", "Fokus pada parameterisasi query dan hasil regresi fixture."),
    ("oauth", "OAuth", "Fokus pada callback, state dan validasi konfigurasi OAuth."),
    ("cookie", "Cookie", "Fokus pada atribut Secure, HttpOnly, SameSite dan scope cookie."),
    ("dependency", "Dependensi", "Fokus pada inventaris komponen dan perubahan versi."),
    ("source", "Source code", "Fokus pada indikator konfigurasi atau sumber lokal yang ditinjau."),
    ("infrastructure", "Infrastruktur", "Fokus pada header/TLS, konfigurasi server dan laporan inventaris offline."),
)

FORMATS = (
    ("burp-xml", "Burp XML", "File issue/history XML milik sendiri; ringkasan offline."),
    ("zap-json", "OWASP ZAP JSON", "File JSON alert ZAP yang telah dibuat."),
    ("nmap-xml", "Nmap XML", "File XML hasil inventaris host/port yang telah dibuat."),
    ("nuclei-jsonl", "Nuclei JSONL", "Satu objek JSON per baris dari hasil Nuclei yang telah diekspor."),
    ("semgrep-json", "Semgrep JSON", "File JSON aturan dan hasil review Semgrep."),
    ("gitleaks-json", "Gitleaks JSON", "File JSON hasil pemeriksaan secret; ringkasan tanpa nilai rahasia."),
    ("trivy-json", "Trivy JSON", "File JSON kategori hasil dan severity Trivy."),
    ("osv-json", "OSV Scanner JSON", "File JSON advisori dependensi dari OSV yang telah dibuat."),
    ("sarif", "SARIF", "File format pertukaran hasil analisis statis; level diagnostik bukan skor CVSS."),
    ("caido-csv", "Caido CSV", "Ekspor CSV traffic yang sudah disanitasi; ringkasan status HTTP."),
    ("subfinder-jsonl", "Subfinder JSONL", "Ekspor inventaris hostname JSON per baris; tidak melakukan lookup."),
    ("subfinder-text", "Subfinder teks", "Daftar hostname hasil inventaris; tidak melakukan lookup."),
    ("wireshark-json", "Wireshark JSON", "Ekspor packet/layer JSON yang sudah ada; tidak merekam traffic baru."),
    ("artex-evidence-json", "ARTEX evidence agregat", "Impor JSON hitungan severity yang dinormalisasi operator; tanpa eksekusi ARTEX. Temuan dan scope belum terverifikasi."),
)

SQL = (
    ("all", "Semua suite fixture", "Regresi offline untuk ClubsNight, Swink, dan demo. Tidak menggabungkan database produksi."),
    ("clubsnight", "Fixture ClubsNight", "Query snapshot yang ditinjau untuk regresi ClubsNight; opsional cek drift sumber lokal yang cocok."),
    ("swink", "Fixture Swink", "Query snapshot yang ditinjau untuk regresi Swink; opsional cek drift sumber lokal yang cocok."),
    ("demo", "Fixture demo sintetis", "Contoh query dan batas akses pada data dummy; bukan tes terhadap proyek nyata."),
)

GLOSSARY = {
    "Scope": "Batas proyek, lingkungan, dan URL tepat yang diizinkan untuk diperiksa.",
    "Profil lama / proyek": "Profil v0.8 menyimpan URL tunggal; proyek Mission Control memiliki URL terpisah per lingkungan.",
    "Misi / task": "Rencana berisi langkah pemeriksaan yang telah dipilih; task adalah satu langkah dalam rencana.",
    "Plan ID": "Digest rencana yang disetujui; perubahan rencana memerlukan tinjauan ulang.",
    "HEAD": "Request HTTP untuk memperoleh metadata/header tanpa meminta body. Nightshield membatasi satu request terotorisasi per misi.",
    "TLS / HTTPS": "Proteksi transport antara client dan server; tidak membuktikan aplikasi bebas kelemahan.",
    "Header / cookie": "Metadata response HTTP dan atribut sesi seperti Secure, HttpOnly, serta SameSite.",
    "HAR": "Ekspor traffic browser. Gunakan file milik akun QA yang telah disanitasi karena dapat berisi data sensitif.",
    "JSON / JSONL / SARIF": "Format laporan terstruktur; JSONL berisi satu objek per baris, SARIF untuk hasil analisis statis.",
    "SHA-256 / fingerprint": "Digest file untuk pemeriksaan konsistensi. Hash tidak membuktikan publisher, keamanan, atau identitas pembuat.",
    "Executable / GUI": "Program terpasang dan jendela aplikasi. Adapter GUI tidak meneruskan target atau memulai scan.",
    "Adapter / importer": "Adapter manual membuka atau menjalankan alat tertentu; importer hanya membaca laporan yang sudah tersedia.",
    "Dependency / lockfile": "Paket yang dibutuhkan proyek dan daftar versi terkunci. Inventaris bukan audit CVE terbaru.",
    "Supply chain": "Risiko dari paket, build, dan komponen yang menjadi bagian proyek.",
    "SQL injection": "Risiko input pengguna ikut membentuk perintah SQL. Fixture Nightshield menguji parameterisasi dan regresi lokal, bukan injeksi produksi.",
    "Fixture / regresi": "Data dan query uji sintetis untuk memeriksa ulang ekspektasi yang telah ditentukan.",
    "OAuth / CSRF": "OAuth mengatur delegasi akses; CSRF adalah risiko request tidak diinginkan melalui sesi yang sah.",
    "Autentikasi / otorisasi": "Autentikasi mengenali pengguna; otorisasi memeriksa apakah akses terhadap tindakan/objek diizinkan.",
    "Sesi / logout": "Keadaan login dan akhir aksesnya. Gunakan akun QA manual untuk validasi, bukan token pengguna nyata.",
    "S0-S5 / unknown": "Tingkat laporan agregat: S0 informasi, S1 rendah, S2 sedang, S3 tinggi, S4 kritis, S5 super kritis dicadangkan; unknown belum diklasifikasi. Tidak otomatis membuktikan kerentanan.",
    "CVE / CVSS": "CVE adalah identifikasi kelemahan yang dipublikasikan; CVSS metode penilaian severity. Kategori Nightshield bukan perhitungan CVSS.",
    "SUSPECTED / NOT_TESTED": "Observasi yang perlu peninjauan atau belum diuji. Tidak sama dengan eksploitasi berhasil ataupun sistem aman.",
    "Evidence Vault": "Lokasi privat lokal untuk hasil agregat, checksum dan ringkasan misi; bukan tempat menyimpan payload atau kredensial.",
    "Baseline / retest": "Hasil pembanding dan pemeriksaan ulang yang sebanding. Perubahan angka tidak membuktikan penyebabnya.",
    "Quarantine": "Arsip/upstream belum dipercaya. Nightshield tidak menginstal atau menjalankannya.",
}


def show_help():
    """Print short Indonesian instructions without reading project data."""
    print("\nBANTUAN NIGHTSHIELD")
    print("Gunakan panah atas/bawah dan Enter. Esc kembali; nomor lama tetap bisa diketik. Untuk mode angka: python3 nightshield.py --numeric")
    print("1. Menu 15: pilih proyek dan lingkungan; atur URL tepat bila diperlukan.")
    print("2. Menu 14: bangun misi, pilih tujuan dan file lokal yang sudah disanitasi.")
    print("3. Periksa cakupan, daftar langkah dan anggaran request sebelum konfirmasi.")
    print("4. Jalankan misi yang disetujui. Hasil ringkas tersimpan di Evidence Vault.")
    print("5. Tinjau indikator secara manual pada sumber/akun QA; bandingkan dengan retest setara.")
    print("Batas: tidak ada auto exploit, port scan, pengambilalihan sesi, brute force, injeksi atau DDoS. PROD hanya HEAD tunggal terotorisasi.")
    print("Menu 19 membaca laporan ketahanan offline, bukan menghasilkan beban/traffic.")
    print("Impor membaca laporan offline. GUI hanya dibuka manual tanpa target. Alat eksternal lokal perlu persetujuan dan bukan OS sandbox.")
    print("\nGLOSARIUM")
    for key, description in GLOSSARY.items():
        print(f"- {key}: {description}")
