# Rancangan integrasi repositori Git dan riwayat commit

> **Bahasa Indonesia** | [English](en/GIT-INTEGRATION.md)

Status: **tahap 1 dan 2 diimplementasikan; tahap 3-4 belum**. Migrasi `0022_git_repositories.sql` dan `0023_git_scans.sql`, kredensial terenkripsi AES-256-GCM (subkey turunan dari `HEEMALSCAN_AUTH_KEY`), validasi URL HTTPS/SSH, allowlist host per agent, API kredensial/repositori/allowlist, antrean scan, clone terisolasi di agent, pemindaian pohon terkini lewat pipeline worker, laporan temuan, audit, dan halaman `/git` tersedia. Pemindaian riwayat commit (tahap 3) belum diimplementasikan; permintaan `include_history: true` ditolak.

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
- Pemindaian pull request real-time melalui webhook; dapat menjadi tahap lanjutan.
- Klaim pemindaian semua commit tanpa batas; riwayat dibatasi dan cakupan parsial selalu terlihat.

## Model ancaman dan kendali

| Ancaman | Kendali wajib |
| --- | --- |
| URL berbahaya/SSRF ke metadata cloud atau jaringan internal | Hanya `https://` dan `ssh://`; tolak `file://`, path lokal, `ext::`, URL dengan kredensial tertanam. Blokir alamat loopback/link-local/metadata secara default; host privat hanya lewat allowlist admin eksplisit per agent. Resolusi DNS diperiksa ulang sebelum clone (mitigasi rebinding). |
| Kredensial bocor lewat API, log, audit, atau URL | Token/private key disimpan terenkripsi AES-256-GCM di pusat memakai subkey yang diturunkan dengan HMAC-SHA256 dari `HEEMALSCAN_AUTH_KEY` (domain `heemalscan/git-credentials/v1`); plaintext hanya ada selama operasi. API hanya mengembalikan metadata (`kind`, `username`, `last4`, `fingerprint`). Audit dan log tidak memuat header `Authorization`, URL berkredensial, atau isi key. |
| Eksekusi kode dari repositori | Clone dan pembacaan objek berjalan di agent/helper terpisah tanpa menjalankan hook, filter LFS, submodule, atau build. `core.hooksPath=/dev/null`, `protocol.file.allow=never`, `submodule.recurse=false`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`. |
| Escape filesystem (symlink, path traversal, nama aneh) | Clone di direktori privat `0700` milik user khusus `heemalscan-git` di bawah parent milik root; tidak ada `setuid`; file dibaca sebagai regular file tanpa mengikuti symlink keluar root. Submodule dan symlink tidak di-checkout; object Git diambil lewat `git cat-file`/`git ls-tree` dan divalidasi path relatifnya. |
| Kredensial Git agent dipakai untuk repositori lain | Satu proses clone per job dengan konfigurasi sementara dan `GIT_ASKPASS`/SSH key sementara `0600` yang dihapus setelah job. SSH memakai `known_hosts` terpin atau verifikasi host key yang dikonfigurasi; `StrictHostKeyChecking=yes`. Tidak ada kredensial di environment global agent. |
| Repositori raksasa atau riwayat tanpa batas | Batas clone (ukuran, kedalaman, jumlah commit), batas blob (sama dengan ukuran pemeriksaan file), batas total byte per job, timeout, dan prioritas rendah. Job dapat dibatalkan; cakupan parsial dicatat, bukan dinyatakan bersih. |
| Race ref/commit berubah saat dipindai | Resolve ref ke commit SHA di awal, pin SHA tersebut, dan catat SHA di hasil. Jika objek hilang atau SHA berubah, job gagal dengan status jelas. |
| Cache hasil mencampur commit berbeda | Cache content-addressed memakai SHA-256 isi blob + versi engine/aturan; temuan menyimpan commit SHA, path, dan blob OID sebagai bukti tambahan. |

## Model data dan API

Tabel yang tersedia:

- `git_credentials`: metadata kredensial (`kind`, `username`, `last4`, `fingerprint`, status rotasi/pencabutan) dan ciphertext AES-256-GCM; nonce disimpan bersama ciphertext.
- `git_repositories`: `agent_id`, `name`, `url`, `normalized_url`, `credential_id`, `default_branch`, status nonaktif, audit.
- `git_agent_allowed_hosts`: allowlist host lokal/privat per agent.
- `git_repository_scans`: antrean dan status scan (`queued`/`running`/`completed`/`partial`/`failed`/`canceled`), lease token hash, `ref`, `resolved_commit`, `coverage`, `files_processed`, `findings_count`, waktu mulai/selesai.
- `git_scan_findings`: temuan per scan dengan `commit_sha`, `path`, `blob_sha256`, `rule_id`, `rule_version`, `category`, `severity`, `confidence`, dan `line`.

Endpoint tahap 1 yang sudah tersedia (autentikasi sesi, CSRF untuk mutasi, admin untuk semua operasi Git; setiap aksi mutasi dibatasi 20 permintaan per 5 menit per IP):

- `POST/GET /api/v1/git/credentials`, `POST /api/v1/git/credentials/{id}/rotate`, `POST /api/v1/git/credentials/{id}/revoke` — secret tidak pernah dikembalikan.
- `POST/GET /api/v1/git/repositories`, `GET /api/v1/git/repositories/{id}`, `POST /api/v1/git/repositories/{id}/disable`.
- `GET/PUT /api/v1/git/agents/{agentId}/allowlist` — allowlist host lokal/privat per agent.

Endpoint tahap 2 yang ditambahkan:

- `POST /api/v1/git/repositories/{id}/scans` (`ref` opsional, `include_history` harus `false`) dan `GET /api/v1/git/repositories/{id}/scans`, `GET /api/v1/git/repositories/{id}/scans/{scanId}`.
- Agent mTLS: `POST /agent/v1/git/scans/claim` (mengambil lease + metadata repo + kredensial terdekripsi) dan `POST /agent/v1/git/scans/{id}/result` (melaporkan status, commit, cakupan, statistik, temuan).

Endpoint tahap berikutnya: riwayat commit/`include_history`, `POST /api/v1/git/repositories/{id}/test`, dan timeline temuan per commit.

UI **Repositori Git** (`/git`) kini memiliki form scan `ref`, status scan terbaru, dan daftar temuan per scan dengan teks dwibahasa tanpa CDN.

## Alur clone dan pemindaian

1. Admin membuat scan lewat `POST /api/v1/git/repositories/{id}/scans`; pusat memeriksa ulang allowlist host dan membuat baris antrean.
2. Agent mengambil lease lewat `/agent/v1/git/scans/claim` (mTLS) yang berisi URL, ref, dan kredensial terdekripsi. Lease memakai token acak yang di-hash di database, timeout 10 menit, dan lease 15 menit.
3. Agent melakukan clone di direktori sementara privat di bawah `TMPDIR` (state agent) dengan env bersih, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_LFS_SKIP_SMUDGE=1`, `core.hooksPath=/dev/null`, `protocol.file.allow=never`, `protocol.ext.allow=never`, `submodule.recurse=false`, `core.symlinks=false`, dan filter LFS dimatikan. Token memakai skrip `GIT_ASKPASS` sementara `0700`; SSH key sementara `0600` dengan `known_hosts` terkonfigurasi; kedua direktori kredensial dihapus setelah clone.
4. Agent me-resolve `HEAD` ke commit SHA, mengubah izin pohon clone menjadi direktori `0755`/file `0644` agar worker dapat membaca lewat file descriptor root tanpa mengeksekusi kode, lalu memindai file regular via `targetwatch.Walk` (mengecualikan `.git`) dan `workerbox.InspectFile` dengan aturan serta signature katalog agent. Symlink dan submodule tidak dieksekusi.
5. Hasil (status, cakupan, jumlah file, temuan dengan commit/path/blob SHA-256/rule/severity/line) dikirim ke `/agent/v1/git/scans/{id}/result`; pusat memverifikasi token/attempt dan menyimpan temuan secara atomik. Kode keluar `git` tidak pernah dieksekusi dan direktori sementara dihapus setelah scan.

## Tahapan implementasi

1. **Tahap 1 — fondasi aman (selesai)**: migrasi `0022_git_repositories.sql`, enkripsi kredensial, validasi URL/allowlist, API kredensial/repositori tanpa clone, UI `/git`, audit, uji unit, dan uji integrasi PostgreSQL.
2. **Tahap 2 — clone terisolasi dan scan pohon terkini (diimplementasikan)**: agent mengambil lease lewat mTLS, melakukan clone `--depth=1 --single-branch --no-tags --recurse-submodules=no` dengan konfigurasi Git diperkeras, menonaktifkan symlink/checkout symlink dan filter LFS, menggunakan `GIT_ASKPASS` sementara untuk token atau SSH key sementara dengan `StrictHostKeyChecking=yes` dan `known_hosts` dari `HEEMALSCAN_GIT_KNOWN_HOSTS`, lalu memindai file regular lewat pipeline worker (batas 20.000 file, 5.000 temuan, timeout 10 menit) dan melaporkan temuan. Validasi VM dengan server Git lokal HTTPS/SSH dan repositori jahat sintetis belum dijalankan.
3. **Tahap 3 — riwayat commit**: iterasi commit/blob unik, batas kedalaman, cache content-addressed, temuan per commit, status parsial, dan UI timeline.
4. **Tahap 4 — operasional**: rotasi kredensial, retensi riwayat scan, metrik/notifikasi kegagalan clone, dukungan webhook PR (opsional), dan dokumentasi operator.

## Kriteria penerimaan sebelum fitur dianggap selesai

- Uji unit: enkripsi/rotasi kredensial, tidak ada secret di API/log/audit, validasi URL dan allowlist, penolakan `file://`/`ext::`/symlink/submodule.
- Uji integrasi VM: clone HTTPS dan SSH ke server Git lokal, pemindaian commit terpilih dan riwayat multi-commit, blob identik hanya dipindai sekali, batas ukuran/commit menghasilkan status parsial yang terlihat.
- Uji keamanan: repositori jahat dengan hook, submodule `file://`, symlink keluar root, nama berkas traversal, dan riwayat besar tidak menjalankan kode atau keluar dari sandbox.
- Validasi tahap 1 dicatat di [VALIDATION.md](VALIDATION.md); tahap 2 sudah diimplementasikan dengan uji unit clone/symlink dan uji integrasi API scan. Validasi VM dengan server Git lokal HTTPS/SSH dan repositori jahat sintetis serta kriteria tahap 3-4 di atas tetap wajib dipenuhi sebelum fitur riwayat diiklankan.
