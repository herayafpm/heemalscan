# Rancangan integrasi repositori Git dan riwayat commit

> **Bahasa Indonesia** | [English](en/GIT-INTEGRATION.md)

Status: **tahap 1-5 dan operasional lanjutan diimplementasikan**. Migrasi `0022_git_repositories.sql` sampai `0033_additional_ecosystems.sql`; kredensial terenkripsi AES-256-GCM, validasi URL HTTPS/SSH, allowlist host, API kredensial/repositori/allowlist, antrean scan, clone terisolasi, scan pohon terkini/riwayat hingga 100 commit/diff PR termasuk scan file terhapus, inventaris lockfile dan pencocokan advisori OSV (Packagist, PyPI, npm, Go, NuGet, crates.io, Maven, RubyGems, SwiftURL, Pub, Hex, Ubuntu), cache blob pusat, temuan Git stabil/triase/rencana perbaikan, notifikasi, retensi, edit repo/uji koneksi/penjadwal scan, known_hosts SSH, webhook GitHub/GitLab/Bitbucket/generik dengan replay/log/retry, laporan PR multi-provider (GitHub/GitLab/Bitbucket Cloud/Bitbucket Server self-hosted) dengan komentar inline dan deduplikasi lintas scan, grant operator per repo, riwayat occurrence, komentar inline hanya pada baris hunk diff, komentar inline Bitbucket Server ber-anchor, GitHub Checks API dengan anotasi, pembersihan komentar inline usang, metrik cache blob pada ringkasan, serta notifikasi kegagalan laporan PR tersedia; saran upgrade otomatis untuk temuan kerentanan juga disertakan pada komentar ringkasan, komentar inline, dan anotasi check run; bila baris lockfile yang rentan ada di hunk PR, komentar inline GitHub menyertakan blok suggested change yang bisa diterapkan.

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
- Menulis ke remote selain status commit dan komentar PR GitHub untuk repositori yang memakai kredensial token; force-push dan perubahan kode otomatis tetap di luar cakupan.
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
| Cache hasil mencampur commit berbeda | Cache content-addressed lokal dan pusat memakai OID blob Git + ekstensi + hash aturan + versi/jumlah signature + versi build; temuan menyimpan commit SHA, path, dan blob SHA-256 sebagai bukti tambahan. Cache pusat dibatasi per batch dan dibersihkan setelah 30 hari. |

## Model data dan API

Tabel yang tersedia:

- `git_credentials`: metadata kredensial (`kind`, `username`, `last4`, `fingerprint`, status rotasi/pencabutan) dan ciphertext AES-256-GCM; nonce disimpan bersama ciphertext.
- `git_repositories`: `agent_id`, `name`, `url`, `normalized_url`, `credential_id`, `default_branch`, status nonaktif, status webhook PR (`webhook_enabled`, ciphertext kunci webhook), interval scan otomatis (`scan_interval_minutes`), batas riwayat (`history_commit_limit`), override retensi (`scan_retention_days`), audit.
- `git_agent_allowed_hosts`: allowlist host lokal/privat per agent.
- `git_agent_known_hosts`: baris `known_hosts` SSH per agent yang dikirim di lease mTLS (fallback env `HEEMALSCAN_GIT_KNOWN_HOSTS` bila kosong).
- `git_webhook_deliveries`: ID pengiriman webhook per repositori untuk perlindungan replay, beserta `event`, `ref`, `outcome`, dan `scan_id` untuk log/retry; dibersihkan retensi.
- `git_repository_scans`: antrean dan status scan (`queued`/`running`/`completed`/`partial`/`failed`/`canceled`), lease token hash, `ref`, metadata PR (`base_ref`, `base_sha`, `head_sha`, `pull_request_number`), `include_history`, `resolved_commit`, `coverage`, `files_processed`, `findings_count`, waktu mulai/selesai.
- `git_scan_findings`: temuan per scan dengan `commit_sha`, `path`, `blob_sha256`, `rule_id`, `rule_version`, `category`, `severity`, `confidence`, `line`, dan `ordinal` untuk urutan timeline.
- `git_repository_findings` dan `git_finding_occurrences`: temuan Git stabil terdeduplikasi (fingerprint `sha256("gitfinding|repo|path|rule|category")`) dengan status triase `new`/`reviewed`/`ignored`, detail JSON (advisory/paket/versi/fixed version), dan occurrence per scan/commit/path.
- `git_remediation_plans`: status/owner/alasan/tenggat/penerimaan risiko/verifikasi rencana perbaikan per temuan Git.
- `git_scan_components`, `git_scan_vulnerabilities`: inventaris lockfile per scan dan hasil pencocokan advisori aktif (`affected`/`unknown`) beserta alias, ringkasan, severity, confidence, dan versi perbaikan.
- `git_pr_reports` dan `git_pr_inline_comments`: antrean laporan status/komentar PR GitHub/GitLab/Bitbucket/Bitbucket Server (attempt, error terakhir, comment ID) beserta ID komentar inline yang dideduplikasi per repositori+finding lintas scan.
- `git_repository_grants`: hak akses operator per repositori (`read`/`triage`); admin mengatur lewat `/api/v1/git/repositories/{id}/grants`.
- `git_repositories.pr_provider`: `auto`/`github`/`gitlab`/`bitbucket_cloud`/`bitbucket_server` untuk memilih API PR yang dipakai.
- `notifications.git_finding_id` dan `git_remediation_plans.verification_requested_at`: notifikasi rencana perbaikan Git dan penanda permintaan verifikasi otomatis (diverifikasi saat scan lengkap tidak lagi menemukan temuan; reopen saat muncul kembali).
- Cache blob bersama `git_blob_cache` di pusat dan cache SQLite agent `git_blob_cache`: hasil inspeksi blob per OID Git + ekstensi + hash aturan + versi/jumlah signature + versi build; agent memakai cache lokal lalu batch lookup/store ke pusat.

Endpoint tahap 1 yang sudah tersedia (autentikasi sesi, CSRF untuk mutasi, admin untuk semua operasi Git; setiap aksi mutasi dibatasi 20 permintaan per 5 menit per IP):

- `POST/GET /api/v1/git/credentials`, `POST /api/v1/git/credentials/{id}/rotate`, `POST /api/v1/git/credentials/{id}/revoke` — secret tidak pernah dikembalikan.
- `POST/GET /api/v1/git/repositories`, `GET/PUT /api/v1/git/repositories/{id}`, `POST /api/v1/git/repositories/{id}/disable`, `POST /api/v1/git/repositories/{id}/test` (scan uji koneksi).
- `GET/PUT /api/v1/git/agents/{agentId}/allowlist` — allowlist host lokal/privat per agent.

Endpoint tahap 2-4 yang ditambahkan:

- `POST /api/v1/git/repositories/{id}/scans` (`ref` opsional berupa branch, tag, atau commit SHA; `include_history` opsional untuk memindai hingga 100 commit), `GET /api/v1/git/repositories/{id}/scans?limit=&offset=&status=&include_history=`, `GET .../scans/{scanId}?limit=&offset=&severity=&category=&commit_sha=`.
- `POST .../scans/{scanId}/cancel` membatalkan scan `queued`/`running`; `POST .../scans/{scanId}/retry` mengantrikan ulang scan terminal dengan ref dan mode yang sama.
- Agent mTLS: `POST /agent/v1/git/scans/claim` (mengambil lease + metadata repo + kredensial terdekripsi + known_hosts + metadata PR/diff), `POST /agent/v1/git/scans/{id}/result` (melaporkan status, commit, cakupan, statistik, temuan, dan komponen inventaris), serta `POST /agent/v1/git/blobs/lookup` dan `POST /agent/v1/git/blobs/store` untuk cache blob pusat.
- `GET /api/v1/git/summary` - ringkasan jumlah scan per status, total temuan, dan kegagalan/parsial 24 jam terakhir.
- `GET/PUT /api/v1/git/agents/{agentId}/known-hosts` - known_hosts SSH per agent yang dikirim dalam lease; bila kosong agent memakai `HEEMALSCAN_GIT_KNOWN_HOSTS`.
- `POST/DELETE /api/v1/git/repositories/{id}/webhook` - aktifkan/rotasi atau nonaktifkan webhook; secret hanya dikembalikan sekali.
- `POST /api/v1/git/webhooks/{id}` - GitHub (`X-Hub-Signature-256`/`X-HeemalScan-Signature` + `X-GitHub-Delivery`), GitLab (`X-Gitlab-Token` + `X-Gitlab-Event-UUID`), Bitbucket (`X-Hub-Signature` + `X-Request-UUID`), atau generik (`X-HeemalScan-Signature` + `X-HeemalScan-Delivery`, `X-HeemalScan-Timestamp` opsional divalidasi ±5 menit; token PR GitHub/GitLab/Bitbucket juga mengirim status/komentar keluar dan komentar inline GitHub). Event yang sama dengan ID pengiriman yang sudah tercatat mengembalikan `replay: true`; scan aktif untuk ref yang sama digabungkan (`duplicate: true`). Webhook PR/MR/pullrequest menyimpan nomor PR, base ref/SHA, dan head SHA; scan PR memakai diff base-head.
- `GET /api/v1/git/repositories/{id}/webhooks?limit=` dan `POST /api/v1/git/repositories/{id}/webhooks/{deliveryId}/retry` - log pengiriman dan antre ulang scan.
- `GET /api/v1/git/findings?limit=&offset=&status=&severity=&repository_id=` (termasuk `owners`; operator hanya melihat repo yang diberi grant), `GET /api/v1/git/findings/{id}/occurrences?limit=&offset=`, `POST /api/v1/git/findings/{id}/status`, dan `PUT /api/v1/git/findings/{id}/plan` - triase, occurrence, dan rencana perbaikan temuan Git.
- `GET/PUT /api/v1/git/repositories/{id}/grants` - daftar dan pengaturan grant operator; `GET/PUT` memerlukan admin.
- `GET /api/v1/git/repositories/{id}/pr-reports?limit=` dan `POST .../pr-reports/{scanId}/retry` - log laporan PR dan retry manual; `GET /api/v1/git/notifications` dan `POST /api/v1/git/notifications/{id}/read` - notifikasi rencana Git.

UI **Repositori Git** (`/git`) memiliki form edit repositori lengkap, tombol uji koneksi, log/retry webhook, pilihan pohon terkini/riwayat commit, ref branch/tag/commit, filter status dan paginasi scan, pembatalan/retry, filter tingkat temuan, timeline temuan per commit, detail PR/diff, daftar komponen dan kerentanan lockfile, ringkasan metrik, pengelolaan webhook, serta editor known_hosts SSH per agent dengan teks dwibahasa tanpa CDN. UI **Temuan** (`/temuan`) menampilkan temuan repositori Git dengan triase, riwayat occurrence, dan tautan ke rencana perbaikan; **Perbaikan** (`/perbaikan`) menampilkan daftar dan formulir rencana perbaikan temuan Git untuk admin.

## Alur clone dan pemindaian

1. Admin membuat scan lewat `POST /api/v1/git/repositories/{id}/scans`; pusat memeriksa ulang allowlist host dan membuat baris antrean.
2. Agent mengambil lease lewat `/agent/v1/git/scans/claim` (mTLS) yang berisi URL, ref, dan kredensial terdekripsi. Lease memakai token acak yang di-hash di database, timeout 10 menit, dan lease 15 menit.
3. Agent melakukan clone di direktori sementara privat di bawah `TMPDIR` (state agent) dengan env bersih, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_TERMINAL_PROMPT=0`, `GIT_LFS_SKIP_SMUDGE=1`, `core.hooksPath=/dev/null`, `protocol.file.allow=never`, `protocol.ext.allow=never`, `submodule.recurse=false`, `core.symlinks=false`, dan filter LFS dimatikan. Token memakai skrip `GIT_ASKPASS` sementara `0700`; SSH key sementara `0600` dengan `known_hosts` dari lease (atau env `HEEMALSCAN_GIT_KNOWN_HOSTS`); kedua direktori kredensial dihapus setelah clone. `--depth=1` untuk pohon terkini dan `--depth=101` untuk riwayat; ref commit SHA diambil dengan `git fetch --depth` lalu checkout detached.
4. Agent me-resolve `HEAD` ke commit SHA, mengubah izin pohon clone menjadi direktori `0755`/file `0644` agar worker dapat membaca lewat file descriptor root tanpa mengeksekusi kode. Untuk PR, agent mengambil commit base (`git fetch --depth=1 origin <baseSHA>`) lalu hanya memindai path yang berubah dari `git diff --name-only -z --diff-filter=ACMR base head`. Untuk pohon terkini, file regular dipindai via `targetwatch.Walk` (mengecualikan `.git`) dan `workerbox.InspectFile` dengan aturan serta signature katalog agent. Untuk riwayat, `git rev-list --reverse --max-count=101 HEAD` dibatasi 100 commit; setiap pohon dibaca dengan `git ls-tree -r -l -z`, blob regular diekstrak via `git cat-file blob` ke direktori sementara, hasilnya dicari di cache pusat (batch `lookup`) lalu cache SQLite agent per OID blob+ekstensi+aturan+signature+versi build, hasil baru dikirim balik ke cache pusat (batch `store`), dan temuannya dilaporkan untuk setiap commit yang memuat blob tersebut. Agent juga mengumpulkan inventaris lockfile (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `Pipfile.lock`, `poetry.lock`, `pdm.lock`, `uv.lock`, `go.mod`, `requirements.txt`, `composer.lock`, dll.) dari pohon checkout dan melaporkan komponennya; cache blob pusat dipakai untuk pemindaian pohon terkini, riwayat, dan diff PR. Symlink (`120000`) dan submodule (`160000`) dilewati tanpa dieksekusi; batas 20.000 entri, 5.000 blob unik, 5.000 temuan, ukuran blob sesuai batas file worker, dan timeout 10 menit menghasilkan status `partial`/`failed` yang terlihat.
5. Hasil (status, cakupan, jumlah file, temuan dengan commit/path/blob SHA-256/rule/severity/line, komponen inventaris) dikirim ke `/agent/v1/git/scans/{id}/result`; pusat memverifikasi token/attempt, mencocokkan komponen lockfile dengan dataset advisori aktif, menyimpan temuan stabil/occurrence, komponen, kerentanan scan, dan urutan timeline secara atomik. Untuk scan PR dari repositori GitHub dengan kredensial token, pusat mengantrekan laporan lalu worker latar membuat commit status (`heemalscan/git-scan`) dan komentar ringkasan pada PR (komentar diperbarui pada retry). Kode keluar `git` tidak pernah dieksekusi dan direktori sementara dihapus setelah scan.

## Tahapan implementasi

1. **Tahap 1 — fondasi aman (selesai)**: migrasi `0022_git_repositories.sql`, enkripsi kredensial, validasi URL/allowlist, API kredensial/repositori tanpa clone, UI `/git`, audit, uji unit, dan uji integrasi PostgreSQL.
2. **Tahap 2 - clone terisolasi dan scan pohon terkini (selesai)**: agent mengambil lease lewat mTLS, melakukan clone `--depth=1 --single-branch --no-tags --recurse-submodules=no` dengan konfigurasi Git diperkeras, menonaktifkan symlink/checkout symlink dan filter LFS, menggunakan `GIT_ASKPASS` sementara untuk token atau SSH key sementara dengan `StrictHostKeyChecking=yes` dan `known_hosts` dari lease/env, lalu memindai file regular lewat pipeline worker (batas 20.000 file, 5.000 temuan, timeout 10 menit) dan melaporkan temuan. Uji lokal HTTPS dan SSH dengan server Git dalam proses, repositori jahat sintetis (hook, submodule `file://`, symlink keluar root, `.git`), clone per commit, dan validasi VM paket penuh tersedia.
3. **Tahap 3 - riwayat commit (selesai)**: iterasi commit hingga 100 commit, blob unik dengan cache content-addressed persisten di SQLite agent, temuan per commit dengan ordinal timeline, batas ukuran/entri/blob/temuan, status parsial, dan UI timeline per commit.
4. **Tahap 4 - operasional (selesai)**: rotasi kredensial (tahap 1), retensi riwayat scan terminal dan delivery webhook mengikuti `storage.scan_detail_retention_days` dengan override per repo, ringkasan metrik `GET /api/v1/git/summary`, notifikasi temuan Git stabil (event `finding.detected`) dan scan gagal/parsial (event `git`), pembatalan/retry/paginasi/filter scan dan temuan, known_hosts SSH per agent via UI, webhook GitHub/GitLab/Bitbucket/generik bertanda tangan HMAC/token dengan perlindungan replay, serta dokumentasi operator.
5. **Tahap 5 - integrasi lanjutan (selesai)**: edit repositori dan uji koneksi, penjadwal scan periodik, log/retry webhook, temuan Git stabil dan rencana perbaikan di `/perbaikan`, analisis diff PR base-head dengan status/komentar GitHub/GitLab/Bitbucket, komentar inline GitHub, log/retry laporan PR, notifikasi rencana Git + verifikasi/reopen otomatis, inventaris lockfile lebih luas dengan pencocokan advisori aktif, filter/paginasi temuan Git, cache blob bersama lintas agent/pusat untuk pohon terkini dan riwayat, provider PR per repo dan self-hosted, komentar inline GitLab/Bitbucket + deduplikasi lintas scan, notifikasi kegagalan laporan PR, grant operator per repo, dan riwayat occurrence temuan Git.

## Kriteria penerimaan sebelum fitur dianggap selesai

- Uji unit: enkripsi/rotasi kredensial, tidak ada secret di API/log/audit, validasi URL dan allowlist, penolakan `file://`/`ext::`/symlink/submodule.
- Uji integrasi VM: clone HTTPS dan SSH ke server Git lokal, pemindaian commit terpilih dan riwayat multi-commit, blob identik hanya dipindai sekali, batas ukuran/commit menghasilkan status parsial yang terlihat.
- Uji keamanan: repositori jahat dengan hook, submodule `file://`, symlink keluar root, nama berkas traversal, dan riwayat besar tidak menjalankan kode atau keluar dari sandbox.
- Validasi tahap 1-4 dicatat di [VALIDATION.md](VALIDATION.md). Uji integrasi lokal tahap 5 mencakup edit repo/uji koneksi, scan terjadwal, log/retry webhook, triase/rencana temuan Git, metadata/diff PR, laporan status/komentar GitHub terhadap server HTTP lokal, pencocokan advisori komponen Git, lookup/store cache blob pusat, dan verifikasi backup-restore baris Git. Pengiriman check/komentar GitHub diuji terhadap API tiruan, bukan akun GitHub live. Uji lokal lainnya mencakup clone HTTPS/SSH dari server Git dalam proses, clone commit SHA, repositori jahat sintetis, parsing batas riwayat/pohon, cache blob, antrean/lease scan, known_hosts lease, webhook HMAC/token/dedup/replay, endpoint agent mTLS, retensi, dan notifikasi `finding`/`git`. Uji pekerja riwayat penuh (`TestGitHistoryScanWithWorker`) berjalan pada suite keamanan Linux dengan worker/cgroup, dan skenario Git diuji pada VM paket penuh dengan `HEEMALSCAN_TEST_GIT=1`.

## Tahap 6 - kedalaman PR dan advisori tambahan

- Scan diff PR memakai `git diff --name-only -z --no-renames --diff-filter=ACMR` untuk file ditambah/diubah dan `--diff-filter=D` untuk file dihapus; blob file terhapus diambil dari commit base dan dipindai lewat worker.
- Kerentanan dependency lockfile mendapat komentar inline PR pada baris 1 file lockfile.
- Sumber advisori OSV baru: `osv-nuget`, `osv-crates`, `osv-maven`, `osv-rubygems`; parser lockfile/manifest `Cargo.lock`, `packages.lock.json`, `pom.xml`, `gradle.lockfile`, `Gemfile.lock`; komparator versi NuGet, Maven, dan RubyGems; fungsi SQL `inventory_package_key`/`advisory_lookup_keys` diperbarui di migrasi `0031_advisory_ecosystems.sql` dan `0032_rubygems_advisories.sql`.
- Komentar inline PR kini mengambil diff provider (GitHub, GitLab changes, Bitbucket Cloud, Bitbucket Server) dan hanya mencoba baris yang ada di hunk; temuan file terhapus memakai sisi lama (`LEFT`/`old_line`/`from`). Bitbucket Server memakai `anchor` dan `version` saat membuat/memperbarui komentar.
- Detektor menambahkan analisis aliran data identifier terbatas (assignment/alias input request/CLI ke sink berbahaya lintas baris, dengan pengabaian literal string/komentar inline dan pengenalan cast/sanitizer numerik) pada baseline aturan `1.3.0`; parser struktur ringan untuk PHP/JavaScript/TypeScript/Python melacak fungsi lokal, parameter/return, destructuring, dan assignment berantai. Ini belum merupakan parser AST penuh untuk semua bahasa.

## Tahap 7 - operasional PR, ekosistem tambahan, dan validasi nyata

- Sumber advisori OSV tambahan: `osv-swifturl`, `osv-pub`, `osv-hex`; parser `Package.resolved` (SwiftURL, URL dinormalisasi), `pubspec.lock` (Pub), `mix.lock` (Hex); komparator SemVer; migrasi `0033_additional_ecosystems.sql`.
- Laporan PR GitHub membuat/memperbarui check run Checks API dengan anotasi temuan pada baris hunk baru (best effort) di samping commit status, menyimpan `check_run_id` di `git_pr_reports`.
- Komentar inline usang pada PR yang sama ditandai dengan `pull_request_number` pada kunci `git_pr_inline_comments`; setelah scan `completed`/`complete`, komentar yang temuannya hilang dihapus dari provider (GitHub/GitLab/Bitbucket Cloud/Bitbucket Server) dan barisnya dibersihkan.
- `GET /api/v1/git/summary` melaporkan `cache_entries`, `cache_bytes`, dan `cache_stale_entries` untuk observabilitas retensi cache blob pusat (prune 30 hari tetap berjalan).
- Uji skala: halaman 1.000 temuan dan 60 lease scan bersamaan di PostgreSQL, 500 entri cache blob, serta uji riwayat 100 commit dengan worker (suite keamanan Linux).

## Tahap 8 - saran upgrade dan parser struktur

- Laporan PR menyertakan saran upgrade otomatis untuk temuan kerentanan lockfile pada komentar ringkasan, komentar inline, dan pesan anotasi check run GitHub, sesuai ekosistem (npm, PyPI, Packagist, Go, NuGet, crates.io, Maven, RubyGems, SwiftURL, Pub, Hex). Ini berupa panduan perintah/versi, bukan patch berkas otomatis.
- Pembersihan komentar inline usang diuji untuk keempat provider (GitHub, GitLab, Bitbucket Cloud, Bitbucket Server), termasuk penghapusan baris database.
- Parser struktur ringan PHP/JavaScript/TypeScript menganalisis fungsi lokal (parameter ke sink, parameter ke return), destructuring, assignment berantai, literal/komentar, dan sanitizer; Python tetap memakai analisis aliran data per baris.

## Tahap 9 - suggested change, Python struktural, dan lockfile tambahan

- Komentar inline kerentanan GitHub memakai blok `suggestion` berisi baris lockfile yang sudah diperbaiki bila baris paket rentan ditemukan pada hunk diff baru; jika tidak, tetap memakai panduan upgrade. GitLab/Bitbucket tetap memakai panduan teks.
- Parser struktur Python menangani `def`/parameter/return, blok indentasi, destructuring, literal/komentar, dan sanitizer `int/float/bool/str`; sink `subprocess.*` hanya ditandai bila memakai `shell=True`.
- Inventaris menambahkan `gradle/libs.versions.toml` (version catalog Gradle) dan dukungan Yarn Berry (`__metadata`, workspace `-use.local` dilewati).
- Uji robustnes/fuzz seed untuk lexer/parser aliran data ditambahkan agar input aneh tidak membuat panic.
