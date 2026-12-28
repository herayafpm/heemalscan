# Arsitektur teknis HeemalScan

> **Bahasa Indonesia** | [English](en/ARCHITECTURE.md)

Arsitektur MVP menggunakan backend modular Go, proses worker terpisah, PostgreSQL, dan dashboard TypeScript/React/Vite. Agent Linux menghubungi pusat melalui koneksi keluar. Perilaku produk mengikuti [spesifikasi MVP](MVP-SPEC.md).

## Komponen dan deployment

| Komponen | Tanggung jawab | Batas akses |
| --- | --- | --- |
| API pusat | Login, RBAC, konfigurasi, hasil, lisensi, audit | Tidak membaca filesystem agent secara langsung |
| Scheduler | Jadwal, antrean, lease, retry, rekonsiliasi inventaris | Tidak menjalankan shell target |
| Worker pusat | Ingest advisory, pencocokan inventaris, scan upload dashboard | Proses terisolasi dengan resource limit |
| Agent controller | Watcher, antrean persisten, komunikasi, policy cache | Target allowlist; tidak memuat executable rule bebas |
| Worker agent | Pemeriksaan konten, arsip, metadata | Input dibatasi, tanpa akses jaringan secara default |
| Helper karantina | Memindahkan/memulihkan file yang tervalidasi | Operasi sempit lewat IPC lokal; tidak menjalankan shell |
| PostgreSQL | Sumber data pusat dan antrean durable | Tidak diekspos ke internet secara default |
| Penerbit lisensi | Signing, renewal, transfer, revocation | Lingkungan penjual terpisah; private key tidak masuk build pelanggan |

Standalone menjalankan komponen pusat dan agent pada satu host. Mode terpusat memisahkan agent ke VPS lain. Source code tetap dipindai pada host target; bukti yang disinkronkan hanya data minimum yang diizinkan kebijakan.

Dashboard dibangun menjadi aset statis dan dilayani API; Node.js hanya diperlukan pada tahap build frontend. Engine merupakan library Go yang dipakai worker pusat dan agent, tetapi tetap dijalankan dalam proses terpisah dari API/controller. Integrasi parser native dapat menambah dependensi build; artefak harus diuji pada Ubuntu target, bukan diasumsikan selalu binary statis murni.

## Struktur repositori

Tata letak repositori pada tahap MVP saat ini:

```text
cmd/
  server/          API pusat, scheduler, dan host dasbor
  worker/          Executable worker pusat
  agent/           Controller agent Linux dan mode worker
  quarantine/      Helper karantina terbatas
  advisory/        Tooling dataset advisori
  backup/          Helper backup dan restore
  upgrade/         Helper upgrade dan rollback
  license-issuer/  CLI lisensi sisi penerbit
  license-service/ Layanan aktivasi lisensi online
  update-package/  Tooling paket pembaruan bertanda tangan
internal/          Paket domain (auth, agents, targets, jobs, detect, filepipe, uploads, ...)
web/               Dasbor React dan TypeScript
migrations/        Migrasi PostgreSQL
packaging/         Paket Ubuntu dan unit systemd
tests/             Suite integrasi, keamanan, packaging, corpus, dan benchmark
docs/              Dokumentasi (Bahasa Indonesia di docs/, Bahasa Inggris di docs/en/)
api/               Kontrak OpenAPI
config/            Baseline konfigurasi bawaan
scripts/           Helper build, migrasi, tipe API, dan pengujian
```

## Model data pusat

Gunakan ID opaque, foreign key, timestamp UTC, dan versi skema. Payload bukti terstruktur dapat memakai JSONB; kolom identitas, status, dan relasi tetap eksplisit. Password, token, dan credential tidak disimpan sebagai plaintext.

| Entitas | Isi penting |
| --- | --- |
| installations | ID, kunci publik instalasi, konfigurasi, versi |
| users, roles, target_grants | Identitas, password hash, MFA terenkripsi, capability, cakupan target |
| agents, agent_certificates | Identitas agent, fingerprint, capabilities, versi, heartbeat, revocation |
| targets, policies, exclusions | Root kanonis, tipe, mode observasi/perlindungan, aturan tindakan, versi |
| jobs, job_attempts | Trigger, target, lease, deadline, retry, status, error, coverage |
| file_observations | Path relatif, identitas, hash, ukuran, waktu, scan/rule version |
| findings, finding_occurrences | Fingerprint stabil, kategori, severity, confidence, bukti tersamarkan, lokasi |
| quarantine_items, quarantine_actions | Hash, metadata asal, object ID agent, status, jurnal operasi, actor |
| whitelist_entries | Hash, target, scope, alasan, expiry, creator, revocation |
| component_snapshots, components | Ekosistem, paket, versi, sumber bukti, direct/transitive, kelengkapan |
| advisory_sources, advisory_revisions | Sumber, alias, affected/fixed, checksum, checkpoint, freshness |
| vulnerability_matches | Komponen, advisory revision, evidence, applicability, status |
| remediation_plans | Temuan, owner, alasan, deadline, mitigasi, expiry penerimaan risiko, verifikasi |
| rule_sets, rule_versions | Digest, signature, provenance, kompatibilitas, status promosi |
| licenses, license_events | Payload bertanda tangan, status, entitlement, perubahan |
| audit_events, notifications | Actor, aksi, objek, hasil, correlation ID; dedup notifikasi |

Temuan stabil memiliki banyak occurrence. Penghapusan detail job setelah retensi tidak boleh menghapus occurrence/bukti yang masih diperlukan temuan terbuka atau karantina. Dedup tidak boleh menyatukan temuan pada target berbeda.

## Penyimpanan lokal agent

Gunakan SQLite melalui driver Go yang dievaluasi saat implementasi untuk antrean, jurnal tindakan, policy cache, serta checkpoint sinkronisasi. Gunakan transaksi untuk status pekerjaan dan tindakan. File karantina disimpan terpisah di lokasi privat; blob tidak dimasukkan ke database pusat secara default.

Direktori target rencana: /var/lib/heemalscan untuk state, /etc/heemalscan untuk konfigurasi, dan /var/log/heemalscan atau journald untuk log terkelola. Quarantine root harus berada di luar target dan dapat dibuat per filesystem untuk memperkecil perpindahan lintas filesystem. Jalur aktual dipilih installer dan disimpan dalam konfigurasi tervalidasi.

## Kontrak API awal

Kontrak [OpenAPI](../api/openapi.json) mendokumentasikan skema request/response, enum, pagination, error, dan otorisasi. Status pusat serta health check melayani dashboard lokal. Konfigurasi HTTPS dan PostgreSQL mengaktifkan [autentikasi](AUTHENTICATION.md) serta pembacaan target sesuai izin. [Panduan migrasi dan kontrak API](DATABASE-API.md) menjelaskan cara memeriksa tipe klien dan skema database.

| Endpoint | Kontrak penting |
| --- | --- |
| POST /api/v1/auth/login | Rate limit; hasil sementara sebelum MFA, cookie sesi setelah selesai |
| POST /api/v1/auth/mfa/verify | Verifikasi tantangan login dan recovery code sekali pakai |
| POST /api/v1/agent-enrollment-tokens | Admin; token sekali pakai, expiry, instalasi dan batas penggunaan |
| POST /api/v1/agent-enrollments | TLS terverifikasi, token dan CSR; kunci privat tetap pada agent |
| POST /agent/v1/heartbeat | mTLS; versi, kesehatan, kapasitas, policy version, sequence |
| POST /agent/v1/jobs/claim | mTLS; lease hanya untuk agent pemilik target |
| POST /agent/v1/jobs/{id}/progress | mTLS; lease token dan attempt |
| POST /agent/v1/events:batch | mTLS; event ID unik, sequence, acknowledgement durable |
| GET /agent/v1/policy | mTLS; versi kebijakan serta entitlement yang dapat diverifikasi |
| POST /agent/v1/certificates/renew | Proof of possession; hanya identitas yang belum dicabut |
| POST /api/v1/targets | Admin; root/capability divalidasi agent sebelum aktif |
| POST /api/v1/scans | Operator berscope; target ID, profil, idempotency key |
| POST /api/v1/uploads | Role berscope; streaming, batas ukuran, staging privat |
| POST /api/v1/jobs/{id}/cancel | Permintaan pembatalan, bukan klaim langsung selesai |
| GET /api/v1/findings | Filter, pagination, scope target, status cakupan |
| POST /api/v1/quarantine/{id}/actions | Capability khusus; restore/delete/restore_with_whitelist, alasan, versi objek |
| POST /api/v1/whitelist | Capability khusus; SHA-256, target, alasan, expiry |
| POST /api/v1/remediation-plans | Owner, deadline, aksi manual, bukti |
| POST /api/v1/licenses/import | Admin; validasi signature/binding sebelum promosi |
| POST /api/v1/licenses/activate | Admin; aktivasi online tanpa mengekspos kode dalam log |
| POST /api/v1/update-packages/import | Admin; paket offline bertanda tangan dan validasi entitlement |

Mutasi penting memakai Idempotency-Key dan version guard. Retry request yang sama mengembalikan hasil yang sama; key sama dengan isi berbeda ditolak. Pusat menyimpan hasil sebelum acknowledgement. Agent menghapus event lokal hanya setelah acknowledgement durable; retry dan pengiriman duplikat tidak menggandakan temuan atau karantina.

## Pekerjaan dan operasi offline

Antrean awal memakai PostgreSQL dengan claim transaksional dan lease; belum memerlukan Redis. Worker melakukan heartbeat lease. Lease habis membuat job dapat direkonsiliasi/retry dengan attempt baru. Operasi file memakai ID tindakan stabil agar retry tidak memulihkan atau menghapus dua kali. Scan upload diprioritaskan di antara slot worker tanpa mengabaikan pekerjaan rutin selamanya.

Agent memiliki antrean lokal untuk event filesystem dan jadwal kebijakan terakhir. Ketika pusat terputus, pemindaian serta karantina berjalan lokal selama jurnal dapat dipersistenkan. Restore/delete yang membutuhkan instruksi pusat menunggu koneksi. Agent tidak mengeksekusi perintah pusat yang kedaluwarsa setelah reconnect tanpa evaluasi ulang.

Burst/overflow menggabungkan event menjadi penanda direktori perlu rekonsiliasi; jangan menganggap semua path tetap terpantau. Saat kuota spool penuh, gunakan ruang jurnal yang dicadangkan dalam kuota tersebut untuk insiden dan operasi kritis. Jika ruang itu juga habis, tandai degraded, hentikan tindakan yang tidak bisa dicatat, dan lakukan rekonsiliasi setelah pulih.

## Batas keamanan

UI memakai cookie HttpOnly, Secure, kebijakan SameSite, proteksi CSRF untuk mutasi, session expiry, serta revocation sesi. Password di-hash dengan algoritme password adaptif yang dievaluasi pada tahap fondasi; MFA TOTP dan recovery code termasuk MVP. API melakukan RBAC dan scope target di server, bukan hanya menyembunyikan tombol.

Agent memakai mTLS dengan CA instalasi dan identitas unik. Listener agent terpisah melayani enrollment serta endpoint yang terkait agent. Enrollment memverifikasi sertifikat pusat sebelum mengirim token. Rotasi mempertahankan identitas agent dan mengganti kunci lokal. Backend memeriksa fingerprint, kedaluwarsa, dan pencabutan pada setiap permintaan mTLS. Pendaftaran ulang memakai token admin dan identitas baru. Lihat [panduan enrollment](AGENT-ENROLLMENT.md) untuk konfigurasi dan pemulihan.

Controller, worker, dan helper dipisahkan berdasarkan UID/grup serta IPC terautentikasi. Akses baca target diberikan melalui grup/ACL yang dipilih admin. Tidak perlu root untuk seluruh proses agent. Jika helper membutuhkan privilege tinggi, antarmukanya hanya menerima operasi terhadap target terdaftar dengan bukti/version guard; helper tidak boleh mempercayai path bebas dari worker.

Penanganan file menggunakan path relatif terhadap root yang dibuka dan pemeriksaan identitas file yang aman terhadap race. Tolak keluar root, symlink lintas batas, device, dan special file. Ekstraksi arsip dilakukan pada staging terbatas. Noexec pada filesystem saja bukan batas yang cukup terhadap interpreter; worker tidak menjalankan file target dan dibatasi melalui sandbox/service hardening.

Rule update adalah data tervalidasi, bukan Go plugin atau script shell yang diunduh. Kunci penandatanganan rules/software dipisahkan dari kunci lisensi. Paket membawa versi, digest, key_id, kompatibilitas minimum, dan provenance. Rollback operasional menggunakan versi yang pernah valid dan dicatat; paket baru dari sumber tidak sah ditolak.

Advisory ingest memakai allowlist sumber dan batas ukuran/waktu; URL dalam advisory adalah referensi, bukan instruksi untuk di-fetch atau dieksekusi secara bebas. Installer/update tidak mengeksekusi command dari isi advisory.

Bukti default memuat path relatif, hash, rule/advisory ID, dan cuplikan minimum yang telah disamarkan. Preview konten di-escape. Download file karantina memerlukan izin tersendiri, attachment, audit, dan tidak terbuka untuk viewer. Secret lengkap tidak boleh masuk log, notifikasi, atau telemetry. Telemetry ke penjual nonaktif secara default.

## Lisensi dan batas kepercayaan

Penerbit menandatangani payload kanonis; API pelanggan memverifikasi signature, install binding, masa berlaku, fitur, dan quota. Authorization tidak boleh hanya memercayai flag di frontend. Entitlement agent dibuktikan oleh lisensi penerbit serta assignment pusat yang terikat instalasi; pusat tidak boleh mengubah max_agents/features tanpa signature penerbit.

Alat penerbit serta activation service terpisah dari instalasi pelanggan. Private key diambil dari secret storage penerbit dan tidak dicetak, dikomit, atau dimasukkan ke installer. Public key allowlist mendukung key_id/rotasi dengan rantai pembaruan kepercayaan yang terverifikasi.

Agent yang offline dapat melanjutkan pekerjaan yang sebelumnya diotorisasi. Pencabutan sertifikat merupakan pembatasan akses pusat, bukan kemampuan menjamin penghentian proses pada host offline. Lisensi offline/root-controlled host tidak menjamin anti-cloning mutlak. Perlindungan komersial tidak boleh menghapus data atau menghalangi pemulihan karantina.

## Operasi dan pengamatan

Health API memisahkan liveness dan readiness. Readiness memeriksa database serta kemampuan antrean; kesehatan sumber advisory dan agent ditampilkan terpisah agar outage satu sumber tidak menjatuhkan dashboard. Metrik: backlog, latency scan/karantina, CPU/RAM, error detektor, coverage, kegagalan quarantine, freshness advisory/inventaris, disk, dan umur event tertua.

Audit bersifat append-only dari akses aplikasi dengan izin database terpisah; admin database tetap dapat memodifikasi storage sehingga MVP tidak mengklaim audit kebal manipulasi. Log selalu membawa correlation/job/action ID dan masking. Perubahan kebijakan memuat actor, nilai lama/baru yang aman, waktu, serta acknowledgement agent.

Backup memerlukan konsistensi snapshot database dan manifest karantina. Agent menyimpan blob sesuai manifest; checksum diverifikasi saat restore. Kunci identitas/CA dan metadata lisensi memiliki prosedur restore serta rotasi apabila backup terpapar. Target RPO awal: 24 jam setelah backup harian aktif; target ini perlu diuji, bukan jaminan layanan. RTO ditetapkan dari hasil restore benchmark.

## Keputusan yang diperiksa saat implementasi

Pemilihan driver SQLite, pustaka watcher, parser grammar, hashing password, dan adapter advisory dicatat dalam decision log setelah pemeriksaan maintenance, lisensi, Ubuntu compatibility, dan pengujian. Tidak memerlukan perubahan lingkup produk selama kontrak/keamanan tetap dipenuhi. Harga komersial, branding, kanal email/webhook, ARM64, dan SLA dapat diputuskan setelah MVP berjalan.
