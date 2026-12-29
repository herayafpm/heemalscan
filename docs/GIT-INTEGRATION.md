# Rancangan integrasi repositori Git dan riwayat commit

> **Bahasa Indonesia** | [English](en/GIT-INTEGRATION.md)

Status: **tahap 1 diimplementasikan; tahap 2-4 belum**. Migrasi `0022_git_repositories.sql`, kredensial terenkripsi AES-256-GCM (subkey turunan dari `HEEMALSCAN_AUTH_KEY`), validasi URL HTTPS/SSH, allowlist host per agent, API kredensial/repositori/allowlist, audit, dan halaman `/git` tersedia. Clone, pemindaian pohon terkini, dan riwayat commit belum diimplementasikan; tidak ada klaim fitur tersebut pada rilis.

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

Rancangan tabel baru (migrasi berikutnya, belum dibuat):

- `git_credentials`: `id`, `name`, `kind` (`token`/`ssh_key`), `username`, `secret_ciphertext`, `secret_nonce`, `key_id`, `created_by`, `created_at`, `rotated_at`, `revoked_at`.
- `git_repositories`: `id`, `agent_id`, `name`, `url`, `normalized_url`, `credential_id`, `default_branch`, `allowed_host`, `created_by`, `created_at`, `updated_at`, `disabled_at`.
- `git_repository_scans`: `id`, `repository_id`, `job_id`, `requested_ref`, `resolved_commit`, `from_commit`, `status`, `coverage`, `started_at`, `finished_at`.
- `git_commit_findings` (atau perluasan `finding_occurrences`): `scan_id`, `commit_sha`, `path`, `blob_oid`, `blob_sha256`, `finding_id`, `occurred_at`.

Endpoint tahap 1 yang sudah tersedia (autentikasi sesi, CSRF untuk mutasi, admin untuk semua operasi Git; setiap aksi mutasi dibatasi 20 permintaan per 5 menit per IP):

- `POST/GET /api/v1/git/credentials`, `POST /api/v1/git/credentials/{id}/rotate`, `POST /api/v1/git/credentials/{id}/revoke` — secret tidak pernah dikembalikan.
- `POST/GET /api/v1/git/repositories`, `GET /api/v1/git/repositories/{id}`, `POST /api/v1/git/repositories/{id}/disable`.
- `GET/PUT /api/v1/git/agents/{agentId}/allowlist` — allowlist host lokal/privat per agent.

Endpoint tahap berikutnya yang direncanakan: `POST /api/v1/git/repositories/{id}/test`, `POST /api/v1/git/repositories/{id}/scans` dengan `ref`, `depth`, `include_history`, `GET /api/v1/git/repositories/{id}/scans/{scan_id}`, dan `GET /api/v1/git/repositories/{id}/commits/{sha}/findings`.

UI tahap 1 menambahkan halaman **Repositori Git** (`/git`) untuk kredensial, repositori, dan allowlist dengan teks dwibahasa tanpa CDN. UI timeline temuan per commit menyusul pada tahap 3.

## Alur clone dan pemindaian

1. Pusat memvalidasi URL, allowlist host agent, dan kepemilikan kredensial; job dikirim ke agent lewat kanal mTLS yang ada.
2. Agent menjalankan helper clone dengan user `heemalscan-git` di direktori sementara `mktemp -d`, mengatur env bersih, dan menulis kredensial ke berkas sementara `0600` yang langsung dihapus setelah `git fetch`.
3. Agent me-resolve ref ke SHA, memverifikasi objek, lalu:
   - **pohon terkini**: menyerahkan daftar blob ke pipeline worker yang sudah ada (tanpa checkout) atau ke direktori `clone` read-only yang hanya berisi file regular;
   - **riwayat**: `git rev-list --topo-order --reverse --max-count N` lalu membaca setiap blob unik dengan `git cat-file --batch` ke spool sementara; blob yang sama hanya dipindai sekali dan hasilnya dipetakan ke semua `(commit, path)`.
4. Temuan, bukti yang disamarkan, cakupan, dan statistik ditulis ke antrean agent lalu dikirim ke pusat memakai protokol idempoten yang ada.
5. Direktori clone dan kredensial sementara dihapus di blok `finally`; kegagalan pembersihan dicatat sebagai peringatan operasional.

## Tahapan implementasi

1. **Tahap 1 — fondasi aman (selesai)**: migrasi `0022_git_repositories.sql`, enkripsi kredensial, validasi URL/allowlist, API kredensial/repositori tanpa clone, UI `/git`, audit, uji unit, dan uji integrasi PostgreSQL.
2. **Tahap 2 — clone terisolasi**: helper clone agent dengan batas resource dan pembacaan objek; scan pohon terkini memakai pipeline worker; uji VM dengan server Git lokal HTTPS/SSH dan repositori jahat sintetis.
3. **Tahap 3 — riwayat commit**: iterasi commit/blob unik, batas kedalaman, cache content-addressed, temuan per commit, status parsial, dan UI timeline.
4. **Tahap 4 — operasional**: rotasi kredensial, retensi riwayat scan, metrik/notifikasi kegagalan clone, dukungan webhook PR (opsional), dan dokumentasi operator.

## Kriteria penerimaan sebelum fitur dianggap selesai

- Uji unit: enkripsi/rotasi kredensial, tidak ada secret di API/log/audit, validasi URL dan allowlist, penolakan `file://`/`ext::`/symlink/submodule.
- Uji integrasi VM: clone HTTPS dan SSH ke server Git lokal, pemindaian commit terpilih dan riwayat multi-commit, blob identik hanya dipindai sekali, batas ukuran/commit menghasilkan status parsial yang terlihat.
- Uji keamanan: repositori jahat dengan hook, submodule `file://`, symlink keluar root, nama berkas traversal, dan riwayat besar tidak menjalankan kode atau keluar dari sandbox.
- Validasi tahap 1 dicatat di [VALIDATION.md](VALIDATION.md); kriteria tahap 2-4 di atas tetap wajib dipenuhi dan dicatat sebelum fitur clone/riwayat diiklankan di README atau rilis.
