# Backlog implementasi HeemalScan

> **Bahasa Indonesia** | [English](en/IMPLEMENTATION-BACKLOG.md)

> Catatan: dokumen ini adalah catatan historis implementasi dan roadmap pengembangan (HS001–HS036), bukan panduan operator. Untuk dokumentasi penggunaan, mulai dari [indeks dokumentasi](README.md); untuk menjalankan pengujian, lihat [indeks suite pengujian](../tests/README.md).

Backlog ini menerjemahkan [spesifikasi MVP](MVP-SPEC.md) dan [arsitektur](ARCHITECTURE.md) menjadi pekerjaan yang dapat diverifikasi. HS001 sampai HS012 menyediakan fondasi, PostgreSQL, API, autentikasi, konfigurasi, audit, identitas agent, antrean persisten, isolasi worker, pipeline file serta arsip, mesin aturan dasar, autoscan Linux, upload privat, dan transaksi karantina lokal. Bukti dan batas validasi tercatat pada [catatan validasi](VALIDATION.md).

P0 berarti diperlukan untuk rilis MVP. Setiap item selesai setelah implementasi, pengujian relevan, dokumentasi operator, serta pemeriksaan secret/lisensi dependensi terkait. Tidak ada estimasi kalender sebelum fondasi dan benchmark pertama tersedia.

## Tahap 1 Fondasi dan kontrak

### HS001 Struktur repository dan build

Prioritas P0. Dependensi: tidak ada.

Status: implementasi tersedia. Dashboard terhubung ke API status, enam entrypoint dipisahkan, formatter/lint/test/build disediakan, dan workflow CI ditulis. Worker/agent/helper/layanan lisensi hanya mendukung metadata versi dan menolak operasi lain. Pengujian runtime Ubuntu 26.04 dan CI remote tidak diklaim selesai pada tahap ini.

- Buat Go module, React/TypeScript/Vite, struktur package modular, formatter, lint, dan pipeline build.
- Pisahkan executable server, worker, agent/helper, dan alat penerbit.
- Kriteria penerimaan: backend dan frontend dapat dibangun dari checkout bersih; artefak agent ditargetkan Ubuntu 26.04 amd64; frontend statis dapat dilayani backend; tidak ada credential atau signing key dalam repository/artefak.

### HS002 Skema data dan kontrak API

Prioritas P0. Dependensi: HS001.

Status: tersedia. Lihat [migrasi dan kontrak API](DATABASE-API.md) untuk penggunaan serta cakupan validasinya.

- Buat migrasi PostgreSQL serta OpenAPI untuk endpoint rencana, schema error, pagination, enum status, dan idempotency.
- Buat model configuration versioning, role/capability, job, finding, inventory, quarantine, dan lisensi.
- Kriteria penerimaan: migrasi pada database kosong berhasil; kompatibilitas migrasi dan restore diuji; request invalid ditolak; frontend dan backend menggunakan kontrak yang sama.

### HS003 Autentikasi dan pembatasan akses

Prioritas P0. Dependensi: HS002.

Status: tersedia. [Panduan autentikasi](AUTHENTICATION.md) mencakup bootstrap, login MFA, sesi, dan izin.

- Implementasikan bootstrap admin, password hashing, login, MFA TOTP, recovery code, sesi, CSRF, dan rate limit.
- Implementasikan role admin/operator/viewer beserta capability pemulihan, whitelist, dan delete per target.
- Kriteria penerimaan: akun tanpa scope tidak dapat membaca/mengubah target lain; login belum MFA tidak memperoleh sesi penuh; recovery code tidak dapat digunakan dua kali; sesi dapat dicabut; secret tidak muncul pada log.

### HS004 Konfigurasi dan audit

Prioritas P0. Dependensi: HS002, HS003.

Status: tersedia melalui [halaman pengaturan dan API](CONFIGURATION.md).

- Jadikan [default](../config/defaults.example.json) sebagai dasar schema runtime, memisahkan konstanta keamanan, konfigurasi admin, dan entitlement penerbit.
- Implementasikan global default, override agent/target, validasi batas, revision, serta audit perubahan.
- Kriteria penerimaan: konfigurasi invalid ditolak tanpa merusak versi aktif; perubahan memiliki actor dan diff aman; admin tidak bisa mengubah quota lisensi; backup belum berstatus aktif tanpa destination teruji.

## Tahap 2 Komunikasi dan pekerjaan agent

### HS005 Enrollment dan siklus sertifikat

Prioritas P0. Dependensi: HS003, HS004.

Status: tersedia melalui [listener agent dan dashboard](AGENT-ENROLLMENT.md). Pengujian akses lintas agent mencakup metadata target dan pekerjaan.

- Buat token enrollment sekali pakai default 15 menit, CSR, CA instalasi, identitas unik, mTLS, renewal, dan revocation.
- Kriteria penerimaan: replay token ditolak; agent tidak mengirim token ke pusat tanpa verifikasi TLS; sertifikat agent A tidak dapat mengambil job agent B; sertifikat dicabut/kedaluwarsa ditolak; rotasi berhasil tanpa kehilangan state lokal.

### HS006 Antrean persisten dan protokol hasil

Prioritas P0. Dependensi: HS002, HS005.

Status: tersedia melalui [antrean pekerjaan dan sinkronisasi agent](JOB-QUEUE.md).

- Buat antrean PostgreSQL dengan lease dan retry; antrean SQLite agent, event ID/sequence, acknowledgement durable, dan dedup.
- Implementasikan jobs claim/progress/cancel serta jadwal lokal untuk offline.
- Kriteria penerimaan: kill/restart pusat/agent, lease habis, retry hasil, dan urutan hasil berubah tidak menggandakan tindakan; cancel terlihat sebagai permintaan sampai dikonfirmasi; data tidak dihapus dari spool sebelum durable ack.

### HS007 Target dan batas proses

Prioritas P0. Dependensi: HS004, HS006.

Status tersedia melalui [target dan sandbox Linux](TARGET-SANDBOX.md). Pengujian runtime dilakukan pada kernel Linux WSL. Ubuntu Server 26.04 tetap menjadi gate rilis.

- Implementasikan allowlist root, validasi path, pembatasan UID/ACL, worker terpisah, dan IPC helper terbatas.
- Terapkan CPU/RAM pada grup worker beserta anak proses, timeout, dan batas disk.
- Kriteria penerimaan: worker tidak keluar root melalui symlink/traversal atau mengakses jaringan tanpa izin; kehabisan memori worker tidak mematikan controller; helper menolak operasi/path yang tidak terotorisasi.

## Tahap 3 Mesin file dan autoscan

### HS008 Pipeline file dan arsip

Prioritas P0. Dependensi: HS007.

Status tersedia melalui [inspeksi satu file di sandbox](TARGET-SANDBOX.md#inspeksi-satu-file) dan dipakai oleh pemindaian direktori.

- Implementasikan identifikasi tipe, hash, staging, streaming, pembatasan ukuran, dan ekstraksi aman.
- Kriteria penerimaan: file 100 MiB dan batas ekstraksi diuji pada sisi bawah/atas batas; depth/entry/size dihitung kumulatif; arsip terenkripsi, traversal, special file, dan timeout menghasilkan status yang benar; target tidak dieksekusi.

### HS009 Mesin aturan dan deteksi dasar

Prioritas P0. Dependensi: HS008.

Status tersedia melalui [aturan deteksi pada CLI agent](TARGET-SANDBOX.md#aturan-deteksi). Temuan mengikuti cakupan dan batas sandbox yang sama dengan pipeline file.

- Buat schema aturan berversi, rule compiler/validator, detektor signature/pola, indikator obfuscation, dan secret masking.
- Siapkan rule awal PHP, JS/TS, Python, dan lintas bahasa dengan evidence, severity, confidence, kategori tindakan, serta fixture positif/negatif.
- Kriteria penerimaan: pola lemah/obfuscation tunggal tidak memicu auto-quarantine; output deterministik pada input/version sama; secret disamarkan; format/bahasa yang belum didukung ditandai tanpa klaim aman.

### HS010 Watcher dan rekonsiliasi

Prioritas P0. Dependensi: HS006, HS008, HS009.

Status tersedia melalui [autoscan Linux dan scan manual](TARGET-SANDBOX.md#autoscan-dan-scan-manual). Temuan disimpan lokal dalam mode observasi.

- Implementasikan initial scan, recursive watch, pembuatan direktori baru, close-write/rename, debounce, hash cache, periodic reconciliation, dan manual rescan.
- Kriteria penerimaan: upload bertahap, atomic rename, file berubah saat scan, delete, restart, event overflow, dan burst menghasilkan scan/rekonsiliasi yang benar; rule baru membatalkan cache terkait; scan awal menggunakan mode observasi.

### HS011 Upload pemeriksaan melalui dashboard

Prioritas P0. Dependensi: HS003, HS006, HS008, HS009.

Status tersedia melalui [upload privat lewat dashboard](TARGET-SANDBOX.md#upload-privat-lewat-dashboard). Worker pusat memeriksa upload dalam mode observasi.

- Tambahkan upload streaming ke staging privat dan target scan upload milik pengguna berscope.
- Kriteria penerimaan: akses staging publik ditolak; batas ukuran enforced saat streaming; pengguna lain tidak dapat mengunduh hasil/blob tanpa scope; upload dibatalkan tidak meninggalkan blob tak terlacak; preview di-escape.

## Tahap 4 Karantina dan dashboard operasional

### HS012 Transaksi karantina

Prioritas P0. Dependensi: HS007, HS009, HS010.

Status tersedia melalui [karantina target agent Linux](TARGET-SANDBOX.md#karantina-target-agent-linux). Mode awal tetap observasi.

- Implementasikan keputusan tindakan per policy, helper karantina, identitas/hash guard, metadata, dan jurnal pemulihan.
- Kriteria penerimaan: same-filesystem move, lintas filesystem, race, hard link, permission denied, disk/quota penuh, dan crash setiap langkah diuji; sukses hanya dilaporkan setelah sumber dinonaktifkan; kondisi parsial tidak diklaim contained penuh.

### HS013 Pemulihan dan whitelist

Prioritas P0. Dependensi: HS003, HS012.

Status tersedia di halaman **Karantina** untuk target agent Linux. Tindakan dicatat di PostgreSQL dan dikerjakan helper lokal melalui agent yang terautentikasi mTLS. [Panduan pemulihan](TARGET-SANDBOX.md#pemulihan-dan-whitelist)

- Implementasikan restore once, restore_with_whitelist, permanent delete, pencabutan whitelist, expiry, dan audit.
- Kriteria penerimaan: konflik nama tidak ditimpa; symlink tujuan ditolak; konten dipulihkan sesuai hash; metadata privileged tidak kembali otomatis; hash berubah tidak lolos whitelist lama; restore sekali dapat terdeteksi kembali.

### HS014 Dashboard temuan dan kesehatan

Prioritas P0. Dependensi: HS003, HS006, HS010, HS011, HS012, HS013.

Status tersedia untuk target agent Linux. Halaman Temuan menampilkan cakupan per file dan tingkat keyakinan. Halaman Server & agent menampilkan metrik heartbeat serta antrean. [Panduan dasbor operasional](TARGET-SANDBOX.md#temuan-dan-kesehatan-agent)

- Buat halaman onboarding, ringkasan, agent, target, job, finding, quarantine, pengecualian, dan settings.
- Kriteria penerimaan: cakupan partial/skipped/error tampil; admin mengaktifkan perlindungan setelah observasi; CPU/RAM/backlog/disk/agent stale terlihat; role diberlakukan API; severity dan confidence ditampilkan terpisah; zona waktu konsisten.

## Tahap 5 Kerentanan dan tindak lanjut

### HS015 Inventaris proyek dan runtime

Prioritas P0. Dependensi: HS007, HS010.

Status tersedia pada halaman Target untuk inventaris PHP, npm, Python, dan Go. Agent menyimpan bukti deklaratif, paket terpasang, dan versi CLI host secara terpisah. [Panduan inventaris](TARGET-SANDBOX.md#inventaris-dependency-dan-runtime)

- Parse composer.lock, package-lock.json, requirements ber-versi tepat, dan metadata terpasang sesuai spesifikasi.
- Tambahkan adapter runtime tepercaya, freshness, inventaris incomplete, serta asal bukti.
- Kriteria penerimaan: dependency transitif tercatat bila tersedia; constraint/format unsupported tidak diterjemahkan menjadi versi tebakan; binary proyek dan install hook tidak dijalankan; versi deklaratif dibedakan dari versi runtime teramati.

### HS016 Ingest advisory dan paket offline

Prioritas P0. Dependensi: HS002, HS004.

Status tersedia untuk OSV Packagist, PyPI, npm, dan Go. Pusat mendukung update otomatis per sumber, paket offline Ed25519, dan rollback dari halaman **Advisori**. [Panduan pembaruan](DATABASE-API.md#pembaruan-data-advisori)

- Evaluasi lisensi/provenance sumber; implementasikan adapter pertama, staging, normalisasi, alias, checkpoint, retry/rate limit, versioned promotion, dan offline package verification.
- Kriteria penerimaan: advisory berubah/ditarik, feed sebagian gagal, signature invalid, payload rusak/besar, dan rollback dataset diuji; dataset terakhir valid tetap tersedia; umur data dan kegagalan per sumber terlihat.

### HS017 Pencocokan kerentanan

Prioritas P0. Dependensi: HS015, HS016.

Status tersedia untuk OSV Packagist, PyPI, npm, dan Go. Pusat mencocokkan ulang inventaris setelah pergantian dataset, menggabungkan alias per paket dan target, serta menampilkan jadwal dukungan upstream runtime. Paket vendor tanpa bukti backport ditandai perlu verifikasi. [Panduan pencocokan](TARGET-SANDBOX.md#pencocokan-kerentanan)

- Implementasikan pencocokan package/ecosystem/version, semantik rentang versi sesuai ekosistem, dedup aset, EOL terpisah, dan matching ulang setelah feed berubah.
- Kriteria penerimaan: batas introduced/fixed, prerelease jika relevan, alias paket/advisory, inventaris stale, dan bukti vendor backport diuji; unsupported tidak dianggap tidak rentan; tanpa perubahan file advisory baru tetap menghasilkan temuan.

### HS018 Panduan dan pelacakan perbaikan

Prioritas P0. Dependensi: HS014, HS017.

Status tersedia. Halaman kerentanan menautkan panduan advisori, rencana per temuan, penerimaan risiko dengan tanggal kedaluwarsa, bukti verifikasi inventaris, dan notifikasi dashboard. [Panduan perbaikan](TARGET-SANDBOX.md#panduan-dan-rencana-perbaikan)

- Buat panduan terstruktur berbasis advisory/context, rencana perbaikan, owner, deadline, mitigasi, accepted risk expiry, verifikasi, dan notifikasi dedup.
- Kriteria penerimaan: tidak ada versi/perintah yang ditebak ketika konteks kurang; tidak ada upgrade otomatis; mitigasi/accepted risk tidak mengubah status menjadi aman; agent offline bukan bukti resolved; perubahan risiko/tenggat memicu notifikasi yang relevan.

## Tahap 6 Lisensi

### HS019 Verifier dan CLI penerbit

Prioritas P0. Dependensi: HS001, HS002.

Status tersedia. Pusat menyediakan ekspor fingerprint dan pemeriksaan lisensi offline, sedangkan build penerbit menyediakan issue, renew, revoke, transfer, export, dan history pada registri privat. [Operasi lisensi offline](DATABASE-API.md#penerbitan-dan-verifikasi-lisensi-offline)

- Implementasikan payload kanonis, Ed25519, binding instalasi, trial/subscription/perpetual, quota, fitur, updates_until, serta CLI issue/renew/revoke/transfer.
- Kriteria penerimaan: payload berubah, signature salah, key_id tak dikenal, binding berbeda, tanggal invalid, dan trial lebih dari batas ditolak; public key saja berada di build pelanggan; test key tidak dipakai produksi.

### HS020 Aktivasi dan enforcement

Prioritas P0. Dependensi: HS005, HS014, HS019.

Status tersedia untuk aktivasi offline dan online, dashboard lisensi, pemeriksaan revokasi dan masa berlaku, serta kuota pendaftaran atomik. Agent memverifikasi penugasan yang bertanda tangan. Pemeriksaan entitlement paket berbayar tersedia sebagai fungsi untuk alur instalasi HS021. [Aktivasi dan kuota](DATABASE-API.md#aktivasi-lisensi-dan-kuota-agent)

- Buat activation service minimal terpisah, kode sekali pakai, aktivasi offline, dashboard lisensi, status check, pengingat, dan entitlement agent.
- Kriteria penerimaan: offline activation bekerja tanpa callback wajib; aktivasi ulang kode tidak menggandakan lisensi; expiry/revocation memblokir tambahan agent/pembaruan berbayar tetapi tidak scan lokal atau pemulihan; outage tidak mencabut lisensi valid; penurunan quota tidak menghapus agent.
- Uji restart saat expired, clock mundur, data invalid setelah pernah aktif, cloning/binding mismatch, dan transfer; dokumentasikan batas anti-tamper/offline sesuai spesifikasi.

### HS021 Pembaruan aturan dan entitlement paket

Prioritas P0. Dependensi: HS009, HS016, HS019, HS020.

Status tersedia untuk impor, verifikasi, dan pemilihan ulang paket bertanda tangan. Aturan dipakai worker dan didistribusikan ke agent. Data memakai promosi dataset, sedangkan software disiapkan sebagai artefak terverifikasi untuk tahap instalasi dan upgrade. [Operasi pembaruan](DATABASE-API.md#paket-pembaruan-bertanda-tangan)

- Buat manifest software/rule/data bertanda tangan, key terpisah dari license key, minimum engine version, entitlement check, rollback, serta retensi versi terakhir valid.
- Kriteria penerimaan: paket rusak/tidak berhak/tidak kompatibel tidak mengganti versi aktif; paket lama yang masih berhak dapat dipasang; key rotation diuji; tidak ada executable rule bebas yang dijalankan dari paket.

## Tahap 7 Distribusi dan pemulihan

### HS022 Installer Ubuntu dan uninstall

Prioritas P0. Dependensi: HS007, HS014, HS020, HS021.

Status selesai. Paket `.deb` pusat dan agent menyediakan akun serta unit systemd, penyiapan TLS dan PKI, preflight, dan siklus remove/purge. Admin menyiapkan database, menerapkan migrasi, dan memulai unit setelah verifikasi. [Panduan instalasi](INSTALLATION.md) · [Validasi Ubuntu 26.04](VALIDATION.md#validasi-installer-ubuntu-hs022)

- Buat .deb pusat/agent, unit systemd, preflight OS/disk/port, akun layanan, permission, TLS bootstrap, dan runbook standalone/multi-server.
- Kriteria penerimaan: clean install dan reinstall idempoten pada Ubuntu 26.04 amd64; data/PostgreSQL yang ada tidak ditimpa; tidak ada default password/skip-TLS produksi; uninstall menyimpan data; purge eksplisit dan teruji.

### HS023 Backup dan restore

Prioritas P0. Dependensi: HS012, HS013, HS019, HS022.

Status selesai. Paket pusat dan agent mendukung snapshot age, pemeriksaan checksum dan cakupan, timer harian, retensi per identitas, serta restore ke paket dan database baru. [Panduan backup dan restore](BACKUP-RESTORE.md) · [Validasi pemulihan](VALIDATION.md#validasi-backup-dan-restore-hs023)

- Buat backup database/config/key material serta manifest dan blob agent, enkripsi, checksum, jadwal setelah setup, retensi snapshot sukses, dan restore runbook.
- Kriteria penerimaan: restore pada host bersih memulihkan metadata beserta file karantina dan akses lisensi; backup gagal tidak menghapus snapshot valid terakhir; partial agent backup dilaporkan; key hilang/rotasi memiliki prosedur yang diuji.

### HS024 Upgrade dan rollback

Prioritas P0. Dependensi: HS021, HS022, HS023.

Status selesai. Upgrade paket memverifikasi rilis dan hak lisensi, menunggu pekerjaan aktif, menyimpan backup serta jurnal, dan memeriksa kandidat sebelum commit. Alur melanjutkan interupsi, mengembalikan paket yang masih kompatibel dengan skema, dan menahan pusat untuk restore ketika skema sudah berubah. [Panduan upgrade](UPGRADE.md) · [Hasil uji](VALIDATION.md#validasi-upgrade-dan-rollback-hs024)

- Implementasikan preflight, backup, drain jobs, migration compatibility, health check, versi protokol pusat/agent, dan rollback/restore bila migrasi tidak kompatibel.
- Kriteria penerimaan: failure injection sebelum/sesudah migrasi diuji; upgrade interrupted dapat dipulihkan; pending job tidak hilang; agent versi tidak kompatibel ditolak dengan alasan tanpa menghentikan scan lokal.

## Tahap 8 Validasi rilis

### HS025 Corpus dan pengujian deteksi

Prioritas P0. Dependensi: HS009, HS012, HS013, HS017.

Status selesai. Corpus sintetis memisahkan fixture tuning, evaluasi baseline, dan pengujian kelayakan karantina. Pengujian memeriksa hasil lewat stream, file agent, dan upload sandbox. [Corpus dan cara mengulang](../tests/corpus/README.md) · [Hasil uji](VALIDATION.md#validasi-corpus-deteksi-hs025)

- Siapkan corpus berizin dengan sumber/provenance, label, fixture bersih dan berbahaya, serta pemisahan tuning/evaluasi. Sampel berbahaya ditangani terisolasi dan tidak dieksekusi.
- Kriteria penerimaan: fixture perilaku yang didukung terdeteksi sesuai rule; corpus bersih rilis tidak mengalami karantina keliru oleh aturan auto-quarantine; precision/recall, false positive, false negative, dan cakupan dilaporkan tanpa menggeneralisasi di luar dataset.

### HS026 Uji kegagalan dan keamanan

Prioritas P0. Dependensi: HS018, HS020, HS024, HS025.

Status selesai. Kelima suite HTTPS dan sepuluh suite Linux/Go lulus dengan database, cgroup, dan filesystem fixture di Ubuntu 26.04 WSL serta VM Ubuntu 26.04.1 amd64. [Runner dan cara mengulang](../tests/security/README.md) · [Hasil uji](VALIDATION.md#validasi-kegagalan-dan-keamanan-hs026)

- Jalankan end-to-end RBAC, CSRF/session, mTLS/revocation, path/race/archive, quota/disk, event overflow, offline/reconnect, retry, masking, dan key handling.
- Kriteria penerimaan: tidak ada pelanggaran isolasi/akses atau kehilangan tindakan yang tidak dilaporkan pada skenario wajib; temuan kegagalan kritis diselesaikan; restore dan quarantine tidak merusak file lain.

### HS027 Benchmark dan gate rilis

Prioritas P0. Dependensi: HS026.

Status selesai. Lab Ubuntu 26.04.1 memverifikasi scan lima agent, scan 100.000 file pada satu agent, cache, burst, pemulihan koneksi, dan batas resource. P95 karantina lokal saat antrean kosong tercatat 2,714 detik untuk 41 B dan 2,749 detik untuk 1 MiB. [Benchmark dan batas dukungan](BENCHMARK.md)

- Ukur instalasi nyata Ubuntu 26.04 amd64. Profil benchmark awal: pusat 2 vCPU/4 GiB RAM, lima agent uji 2 vCPU/2 GiB RAM masing-masing; gunakan lisensi pengujian yang sesuai. Angka ini profil pengujian, bukan minimum produksi atau quota pelanggan.
- Dataset awal: 10.000 file per agent, campuran PHP/JS/Python/aset, distribusi ukuran tercatat; skenario tambahan 100.000 file pada satu agent dan burst 100 upload file kecil. Catat storage, CPU, ukuran file, hit ratio cache, serta versi engine/rules.
- Laporkan p50/p95/p99 upload-selesai-ke-karantina, durasi scan awal, throughput, CPU/RAM, backlog, dan waktu pulih. Target eksperimen awal p95 maksimal 5 detik untuk signature berkeyakinan tinggi pada file <=1 MiB, antrean kosong, profil uji yang dicatat; bukan SLA untuk semua scan.
- Kriteria penerimaan: batas resource ditegakkan; semua P0 lulus; benchmark dan batas dukungan dipublikasikan. Jika target eksperimen tidak tercapai, perbaiki atau revisi target/default secara eksplisit sebelum rilis; jangan mengubah hasil menjadi klaim performa yang belum terbukti.

## Urutan pelaksanaan dan demonstrasi

Urutan utama: HS001 sampai HS018, lalu HS019 sampai HS027. Definisikan interface lisensi pada HS002 sehingga enrollment/job service tidak memerlukan rewrite ketika HS020 diterapkan. HS019 dapat dikerjakan lebih awal setelah HS002, tetapi tidak perlu menghambat pengembangan lokal yang memakai fixture entitlement terisolasi dari build produksi.

| Milestone | Bukti yang harus dapat ditunjukkan |
| --- | --- |
| Fondasi | Login MFA, target berscope, enrollment mTLS, heartbeat dan job durable |
| Perlindungan file | Upload/perubahan terdeteksi, scan observasi, karantina, restore, whitelist |
| Kerentanan | Advisory baru memicu temuan pada inventaris lama; rencana perbaikan dan verifikasi |
| Distribusi | Aktivasi online/offline, instalasi Ubuntu, upgrade, backup/restore |
| Rilis MVP | Corpus, failure tests, benchmark, runbook, dan batas cakupan yang terdokumentasi |

## Setelah MVP

### HS028 Inspeksi arsip image Docker

Status selesai untuk TAR ekspor `docker image save` dengan `manifest.json`, termasuk ekspor yang memakai blob SHA-256. Upload privat dan inspeksi file agent menampilkan identitas image serta menerapkan aturan yang sudah ada pada isi layer. [Panduan arsip Docker](TARGET-SANDBOX.md#arsip-image-docker) · [Hasil uji](VALIDATION.md#validasi-arsip-image-docker-hs028)

### HS029 Inspeksi arsip image OCI

Status selesai. Upload privat dan CLI agent mengenali OCI layout dari `oci-layout` dan `index.json`. Pemindaian berjalan pada blob lokal yang dirujuk manifest, mendukung indeks lintas platform, dan memeriksa ukuran serta digest sebelum memproses konten layer. [Panduan arsip OCI](TARGET-SANDBOX.md#arsip-image-oci) · [Hasil uji](VALIDATION.md#validasi-arsip-image-oci-hs029)

### HS030 Paket aplikasi dan advisori arsip Docker serta OCI

Status selesai. Inventaris paket terpasang per image Linux dari metadata Composer, npm, dan Python. Upload privat memakai dataset advisori Packagist dan PyPI yang aktif saat dipindai dan menunjukkan status katalog serta versi perbaikan yang relevan. [Panduan paket dan advisori image](TARGET-SANDBOX.md#paket-dan-advisori-image) · [Hasil uji](VALIDATION.md#validasi-paket-dan-advisori-image-hs030)

### HS031 Katalog advisori npm

Status selesai. Sumber `osv-npm` mendukung pembaruan daring, impor arsip bertanda tangan, rollback, dan pencocokan rentang SemVer untuk paket npm pada target dan arsip image. [Panduan pembaruan data advisori](DATABASE-API.md#pembaruan-data-advisori) · [Hasil uji](VALIDATION.md#validasi-katalog-advisori-npm-hs031)

### HS032 Paket sistem Ubuntu 26.04 dalam arsip image

Status selesai. Inventaris dpkg dari layer akhir Docker dan OCI, pembaruan OVAL Canonical khusus image, serta laporan USN dengan CVE terkait dan versi perbaikan vendor. [Panduan paket sistem Ubuntu](TARGET-SANDBOX.md#paket-sistem-ubuntu-2604) · [Hasil uji](VALIDATION.md#validasi-paket-sistem-ubuntu-image-hs032)

### HS033 Perluasan aturan deteksi baseline 1.1.0

Status selesai. Baseline tumbuh dari 8 menjadi 46 aturan: heuristik backdoor, reverse shell, obfuscation, dan token rahasia dengan format jelas. Aturan `generic.encoded-literal` dipersempit agar tidak menandai aset Base64 yang sah. Corpus bertambah menjadi 77 fixture evaluasi dan 7 fixture tuning. Signature malware nyata belum termasuk dan dipasang melalui paket pembaruan. [Hasil uji](VALIDATION.md#validasi-aturan-deteksi-baseline-110-hs033)

### HS034 Katalog signature hash

Status mekanisme selesai. Format katalog `HSSIG1` (250.000 entri, 24 MiB), paket bertanda tangan `signatures`, impor dan rollback di pusat, pengiriman ke agent lewat mTLS, pencocokan pada upload dan pemindaian agent, serta kontrol di **Pembaruan** tersedia dan teruji. Sumber dapat berupa hash kasus yang diverifikasi sendiri lewat registri `catalog add`/`catalog build` atau feed gratis Aprensec berlisensi CC0-1.0 lewat `catalog fetch`; langganan komersial dapat ditambahkan sebagai registri terpisah. Repository tidak membundel hash nyata; operator mengisi registri di luar repository lalu menandatangani katalog. [Panduan katalog](SIGNATURES.md#katalog-hash-signatures) · [Hasil uji](VALIDATION.md#validasi-katalog-signature-hash-hs034)

### HS035 Deteksi lintas baris

Status selesai. Aturan pola dapat memakai jendela 2–8 baris berurutan. Baseline `1.2.0` memasang jendela tiga baris pada lima belas aturan berkeyakinan sedang atau rendah dan memisahkan `assert` ke aturan satu baris. [Hasil uji](VALIDATION.md#validasi-deteksi-lintas-baris-hs035)

### HS036 Notifikasi keluar

Status selesai. Admin mengatur saluran webhook HTTPS bertanda tangan HMAC-SHA256 dan email SMTP dengan TLS wajib di halaman **Notifikasi**. Peristiwa temuan agent, karantina, agent terlambat, kerentanan, rencana perbaikan, dan lisensi diantrekan per saluran dengan dedup dan percobaan ulang bertahap. [Panduan](NOTIFICATIONS.md) · [Hasil uji](VALIDATION.md#validasi-notifikasi-keluar-hs036)

## Di luar gate MVP

Analisis AST/aliran data mendalam, parser bahasa tambahan, semua format lockfile, analisis umum filesystem gabungan, advisori paket OS image untuk distro lain, scan container yang sedang berjalan, audit OS penuh, website aktif, multi-tenant SaaS, distribusi Linux di luar Ubuntu 26.04/Debian 13, analisis PR real-time penuh, SSO, billing, dan remediasi otomatis menjadi backlog lanjutan. Integrasi repositori Git tahap 1-5 (kredensial terenkripsi, validasi URL, allowlist host, API, UI `/git`, edit repo/uji koneksi, penjadwal scan, clone terisolasi, scan pohon terkini, riwayat hingga 100 commit, diff PR base-head, laporan status/komentar GitHub, inventaris lockfile dan pencocokan advisori, cache blob pusat, temuan stabil/triase/rencana perbaikan di `/perbaikan`, metrik/notifikasi, retensi, log/retry webhook, dan webhook PR bertanda tangan) tersedia di [GIT-INTEGRATION.md](GIT-INTEGRATION.md).

## Checklist sebelum kode fitur pertama

- [x] Tetapkan versi toolchain/dependensi yang didukung dan catat lisensinya pada HS001.
- [x] Siapkan lingkungan uji Ubuntu 26.04 amd64 (WSL dan VM KVM Ubuntu 26.04.1; dipakai HS022–HS032); jangan mengklaim tes Linux berdasarkan hasil Windows saja.
- [x] Terbitkan schema/API dan migrasi pertama pada HS002.
- [x] Siapkan fixture lisensi/rules untuk pengujian, terpisah dari kunci produksi.
- [x] Mulai HS001; tidak perlu membuka kembali keputusan produk yang sudah tercatat kecuali ditemukan konflik implementasi nyata.
