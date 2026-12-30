# Rancangan integrasi repositori Git dan riwayat commit

> **Bahasa Indonesia** | [English](en/GIT-INTEGRATION.md)

Status: **tahap 1-4 dan operasional lanjutan diimplementasikan**. Migrasi `0022_git_repositories.sql`, `0023_git_scans.sql`, `0024_git_operations.sql`, dan `0025_git_operations_2.sql`; kredensial terenkripsi AES-256-GCM (subkey turunan dari `HEEMALSCAN_AUTH_KEY`), validasi URL HTTPS/SSH, allowlist host per agent, API kredensial/repositori/allowlist, antrean scan, clone terisolasi di agent, pemindaian pohon terkini dan riwayat hingga 100 commit lewat pipeline worker, cache blob lintas scan di SQLite agent, temuan per commit, ringkasan metrik, notifikasi temuan dan kegagalan `git`, retensi riwayat scan/webhook delivery, pembatalan/retry/paginasi/filter scan, known_hosts SSH per agent via UI, serta webhook GitHub/GitLab/Bitbucket/generik dengan perlindungan replay tersedia.

![Halaman Repositori Git di dasbor](images/git.png)

## Tujuan

- Menghubungkan repositori Git HTTPS atau SSH dengan autentikasi opsional (token/SSH deploy key) dan menyimpan kredensial secara terenkripsi.
- Memilih branch, tag, atau commit tertentu serta memindai pohon berkas pada commit terpilih.
- Memindai riwayat commit secara bertahap untuk menemukan malware/backdoor, secret, dan manifest dependensi yang pernah masuk lalu dihapus.
- Menjaga isolasi clone dan objek Git: kode repositori tidak pernah dieksekusi, tidak dapat membaca kredensial lain, dan tidak dapat keluar dari direktori kerja.
- Mencatat cakupan, commit SHA, path, blob SHA-256, dan status parsial secara audit-able.

## Non-tujuan tahap awal

- Remediasi otomatis, force-push, atau penulisan ke repositori remote.
- Eksekusi build, hook, submodule, Git LFS, atau script proyek.
- Analisis pull request real-time penuh atau komentar otomatis di PR; webhook masuk hanya mengantrekan scan untuk ref PR/push yang ditandatangani.
- Klaim pemindaian semua commit tanpa batas; riwayat dibatasi dan cakupan parsial selalu terlihat.

## Model ancaman dan kendali

| Ancaman | Kendali wajib |
| --- | --- |
| URL berbahaya/SSRF ke metadata cloud atau jaringan internal | Hanya `https://` dan `ssh://`; tolak `file://`, path lokal, `ext::`, URL dengan kredensial tertanam. Blokir alamat loopback/link-local/metadata secara default; host privat hanya lewat allowlist admin eksplisit per agent. Resolusi DNS diperiksa ulang sebelum clone (mitigasi rebinding). |
| Kredensial bocor lewat API, log, audit, atau URL | Token/private key disimpan terenkripsi AES-256-GCM di pusat memakai subkey yang diturunkan dengan HMAC-SHA256 dari `HEEMALSCAN_AUTH_KEY` (domain `heemalscan/git-credentials/v1`); plaintext hanya ada selama operasi. API hanya mengembalikan metadata (`kind`, `username`, `last4`, `fingerprint`). Audit dan log tidak memuat header `Authorization`, URL berkredensial, atau isi key. |
| Eksekusi kode dari repositori | Clone dan pembacaan objek berjalan di agent/helper terpisah tanpa menjalankan hook, filter LFS, submodule, atau build. `core.hooksPath=/dev/null`, `protocol.file.allow=never`, `submodule.recurse=false`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`. |
| Escape filesystem (symlink, path traversal, nama aneh) | Clone di direktori sementara privat `0700` milik akun agent di bawah `TMPDIR`/state agent; tidak ada `setuid`; worker membaca file melalui file descriptor root dan path relatif tanpa mengikuti symlink keluar root. Symlink dan submodule dilewati; object Git diambil lewat `git cat-file`/`git ls-tree` dan divalidasi path relatifnya. |
| Kredensial Git agent dipakai untuk repositori lain | Satu proses clone per job dengan konfigurasi sementara dan `GIT_ASKPASS`/SSH key sementara `0600` yang dihapus setelah job. SSH memakai `known_hosts` terpin atau verifikasi host key yang dikonfigurasi; `StrictHostKeyChecking=yes`. Tidak ada kredensial di environment global agent. |
| Repositori raksasa atau riwayat tanpa batas | Batas clone (ukuran, kedalaman, jumlah commit), batas blob (sama dengan ukuran pemeriksaan file), batas total byte per job, timeout, dan prioritas rendah. Job dapat dibatalkan; cakupan parsial dicatat, bukan dinyatakan bersih. |
| Race ref/commit berubah saat dipindai | Resolve ref ke commit SHA di awal, pin SHA tersebut, dan catat SHA di hasil. Jika objek hilang atau SHA berubah, job gagal dengan status jelas. |
| Cache hasil mencampur commit berbeda | Cache content-addressed memakai SHA-256 isi blob + versi engine/aturan; temuan menyimpan commit SHA, path, dan blob OID sebagai bukti tambahan. |

## Model data dan API

Tabel yang tersedia:

- `git_credentials`: metadata kredensial (`kind`, `username`, `last4`, `fingerprint`, status rotasi/pencabutan) dan ciphertext AES-256-GCM; nonce disimpan bersama ciphertext.
- `git_repositories`: `agent_id`, `name`, `url`, `normalized_url`, `credential_id`, `default_branch`, status nonaktif, status webhook PR (`webhook_enabled`, ciphertext kunci webhook), audit.
- `git_agent_allowed_hosts`: allowlist host lokal/privat per agent.
- `git_agent_known_hosts`: baris `known_hosts` SSH per agent yang dikirim di lease mTLS (fallback env `HEEMALSCAN_GIT_KNOWN_HOSTS` bila kosong).
- `git_webhook_deliveries`: ID pengiriman webhook per repositori untuk perlindungan replay; dibersihkan retensi.
- `git_repository_scans`: antrean dan status scan (`queued`/`running`/`completed`/`partial`/`failed`/`canceled`), lease token hash, `ref`, `include_history`, `resolved_commit`, `coverage`, `files_processed`, `findings_count`, waktu mulai/selesai.
- `git_scan_findings`: temuan per scan dengan `commit_sha`, `path`, `blob_sha256`, `rule_id`, `rule_version`, `category`, `severity`, `confidence`, `line`, dan `ordinal` untuk urutan timeline.
- Cache SQLite agent `git_blob_cache`: hasil inspeksi blob per OID Git + ekstensi + hash aturan + versi/jumlah signature + versi build, dibatasi 10.000 entri.

Endpoint tahap 1 yang sudah tersedia (autentikasi sesi, CSRF untuk mutasi, admin untuk semua operasi Git; setiap aksi mutasi dibatasi 20 permintaan per 5 menit per IP):

- `POST/GET /api/v1/git/credentials`, `POST /api/v1/git/credentials/{id}/rotate`, `POST /api/v1/git/credentials/{id}/revoke` — secret tidak pernah dikembalikan.
- `POST/GET /api/v1/git/repositories`, `GET /api/v1/git/repositories/{id}`, `POST /api/v1/git/repositories/{id}/disable`.
- `GET/PUT /api/v1/git/agents/{agentId}/allowlist` — allowlist host lokal/privat per agent.

Endpoint tahap 2-4 yang ditambahkan:

- `POST /api/v1/git/repositories/{id}/scans` (`ref` opsional berupa branch, tag, atau commit SHA; `include_history` opsional untuk memindai hingga 100 commit), `GET /api/v1/git/repositories/{id}/scans?limit=&offset=&status=&include_history=`, `GET .../scans/{scanId}?limit=&offset=&severity=&category=&commit_sha=`.
- `POST .../scans/{scanId}/cancel` membatalkan scan `queued`/`running`; `POST .../scans/{scanId}/retry` mengantrikan ulang scan terminal dengan ref dan mode yang sama.
- Agent mTLS: `POST /agent/v1/git/scans/claim` (mengambil lease + metadata repo + kredensial terdekripsi + known_hosts) dan `POST /agent/v1/git/scans/{id}/result` (melaporkan status, commit, cakupan, statistik, temuan).
- `GET /api/v1/git/summary` - ringkasan jumlah scan per status, total temuan, dan kegagalan/parsial 24 jam terakhir.
- `GET/PUT /api/v1/git/agents/{agentId}/known-hosts` - known_hosts SSH per agent yang dikirim dalam lease; bila kosong agent memakai `HEEMALSCAN_GIT_KNOWN_HOSTS`.
- `POST/DELETE /api/v1/git/repositories/{id}/webhook` - aktifkan/rotasi atau nonaktifkan webhook; secret hanya dikembalikan sekali.
- `POST /api/v1/git/webhooks/{id}` - GitHub (`X-Hub-Signature-256`/`X-HeemalScan-Signature` + `X-GitHub-Delivery`), GitLab (`X-Gitlab-Token` + `X-Gitlab-Event-UUID`), Bitbucket (`X-Hub-Signature` + `X-Request-UUID`), atau generik (`X-HeemalScan-Signature` + `X-HeemalScan-Delivery`, `X-HeemalScan-Timestamp` opsional divalidasi ±5 menit). Event yang sama dengan ID pengiriman yang sudah tercatat mengembalikan `replay: true`; scan aktif untuk ref yang sama digabungkan (`duplicate: true`).

UI **Repositori Git** (`/git`) kini memiliki pilihan pohon terkini/riwayat commit, ref branch/tag/commit, filter status dan paginasi scan, pembatalan/retry, filter tingkat temuan, timeline temuan per commit, ringkasan metrik, pengelolaan webhook, serta editor known_hosts SSH per agent dengan teks dwibahasa tanpa CDN.

## Alur clone dan pemindaian

1. Admin membuat scan lewat `POST /api/v1/git/repositories/{id}/scans`; pusat memeriksa ulang allowlist host dan membuat baris antrean.
2. Agent mengambil lease lewat `/agent/v1/git/scans/claim` (mTLS) yang berisi URL, ref, dan kredensial terdekripsi. Lease memakai token acak yang di-hash di database, timeout 10 menit, dan lease 15 menit.
3. Agent melakukan clone di direktori sementara privat di bawah `TMPDIR` (state agent) dengan env bersih, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_LFS_SKIP_SMUDGE=1`, `core.hooksPath=/dev/null`, `protocol.file.allow=never`, `protocol.ext.allow=never`, `submodule.recurse=false`, `core.symlinks=false`, dan filter LFS dimatikan. Token memakai skrip `GIT_ASKPASS` sementara `0700`; SSH key sementara `0600` dengan `known_hosts` dari lease (atau env `HEEMALSCAN_GIT_KNOWN_HOSTS`); kedua direktori kredensial dihapus setelah clone. `--depth=1` untuk pohon terkini dan `--depth=101` untuk riwayat; ref commit SHA diambil dengan `git fetch --depth` lalu checkout detached.
4. Agent me-resolve `HEAD` ke commit SHA, mengubah izin pohon clone menjadi direktori `0755`/file `0644` agar worker dapat membaca lewat file descriptor root tanpa mengeksekusi kode. Untuk pohon terkini, file regular dipindai via `targetwatch.Walk` (mengecualikan `.git`) dan `workerbox.InspectFile` dengan aturan serta signature katalog agent. Untuk riwayat, `git rev-list --reverse --max-count=101 HEAD` dibatasi 100 commit; setiap pohon dibaca dengan `git ls-tree -r -l -z`, blob regular diekstrak via `git cat-file blob` ke direktori sementara, hasilnya disimpan/dipakai ulang dari cache SQLite agent per OID blob+ekstensi+aturan+signature+versi build, dan temuannya dilaporkan untuk setiap commit yang memuat blob tersebut. Symlink (`120000`) dan submodule (`160000`) dilewati tanpa dieksekusi; batas 20.000 entri, 5.000 blob unik, 5.000 temuan, ukuran blob sesuai batas file worker, dan timeout 10 menit menghasilkan status `partial`/`failed` yang terlihat.
5. Hasil (status, cakupan, jumlah file, temuan dengan commit/path/blob SHA-256/rule/severity/line) dikirim ke `/agent/v1/git/scans/{id}/result`; pusat memverifikasi token/attempt dan menyimpan temuan secara atomik beserta urutan timeline. Kode keluar `git` tidak pernah dieksekusi dan direktori sementara dihapus setelah scan.

## Tahapan implementasi

1. **Tahap 1 — fondasi aman (selesai)**: migrasi `0022_git_repositories.sql`, enkripsi kredensial, validasi URL/allowlist, API kredensial/repositori tanpa clone, UI `/git`, audit, uji unit, dan uji integrasi PostgreSQL.
2. **Tahap 2 - clone terisolasi dan scan pohon terkini (selesai)**: agent mengambil lease lewat mTLS, melakukan clone `--depth=1 --single-branch --no-tags --recurse-submodules=no` dengan konfigurasi Git diperkeras, menonaktifkan symlink/checkout symlink dan filter LFS, menggunakan `GIT_ASKPASS` sementara untuk token atau SSH key sementara dengan `StrictHostKeyChecking=yes` dan `known_hosts` dari lease/env, lalu memindai file regular lewat pipeline worker (batas 20.000 file, 5.000 temuan, timeout 10 menit) dan melaporkan temuan. Uji lokal HTTPS dan SSH dengan server Git dalam proses, repositori jahat sintetis (hook, submodule `file://`, symlink keluar root, `.git`), clone per commit, dan validasi VM paket penuh tersedia.
3. **Tahap 3 - riwayat commit (selesai)**: iterasi commit hingga 100 commit, blob unik dengan cache content-addressed persisten di SQLite agent, temuan per commit dengan ordinal timeline, batas ukuran/entri/blob/temuan, status parsial, dan UI timeline per commit.
4. **Tahap 4 - operasional (selesai)**: rotasi kredensial (tahap 1), retensi riwayat scan terminal dan delivery webhook mengikuti `storage.scan_detail_retention_days`, ringkasan metrik `GET /api/v1/git/summary`, notifikasi temuan Git (event `finding`) dan scan gagal/parsial (event `git`), pembatalan/retry/paginasi/filter scan dan temuan, known_hosts SSH per agent via UI, webhook GitHub/GitLab/Bitbucket/generik bertanda tangan HMAC/token dengan perlindungan replay, dan dokumentasi operator. Pemindaian PR real-time penuh tetap non-tujuan.

## Kriteria penerimaan sebelum fitur dianggap selesai

- Uji unit: enkripsi/rotasi kredensial, tidak ada secret di API/log/audit, validasi URL dan allowlist, penolakan `file://`/`ext::`/symlink/submodule.
- Uji integrasi VM: clone HTTPS dan SSH ke server Git lokal, pemindaian commit terpilih dan riwayat multi-commit, blob identik hanya dipindai sekali, batas ukuran/commit menghasilkan status parsial yang terlihat.
- Uji keamanan: repositori jahat dengan hook, submodule `file://`, symlink keluar root, nama berkas traversal, dan riwayat besar tidak menjalankan kode atau keluar dari sandbox.
- Validasi tahap 1-4 dicatat di [VALIDATION.md](VALIDATION.md). Uji lokal mencakup clone HTTPS/SSH dari server Git dalam proses, clone commit SHA, repositori jahat sintetis, parsing batas riwayat/pohon, cache blob, antrean/lease scan, known_hosts lease, webhook HMAC/token/dedup/replay, endpoint agent mTLS, retensi, dan notifikasi `finding`/`git`. Uji pekerja riwayat penuh (`TestGitHistoryScanWithWorker`) berjalan pada suite keamanan Linux dengan worker/cgroup, dan skenario Git diuji pada VM paket penuh dengan `HEEMALSCAN_TEST_GIT=1`.
