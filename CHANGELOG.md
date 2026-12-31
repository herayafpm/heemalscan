# Changelog

Notable changes to HeemalScan. Version numbers follow SemVer. This file may be bilingual: English entries are followed by a short Indonesian summary.

## [0.17.0] - 2026-12-31

### English

- GitHub vulnerability inline comments now emit an applicable `suggestion` block when the vulnerable lockfile line is present in the new PR diff hunk; otherwise upgrade guidance is shown. GitLab/Bitbucket keep text guidance.
- Structural data-flow parser extended to Python (`def`, parameters/returns, indentation blocks, destructuring, literals/comments, `int/float/bool/str` sanitizers); `subprocess.*` sinks require `shell=True`. Robustness and fuzz-seed tests added.
- Inventory adds Gradle version catalog (`libs.versions.toml`) and Yarn Berry (`__metadata`/workspace entries skipped) support.
- Validation includes real release upgrade `v0.15.0 → v0.16.0` in an Ubuntu 26.04 VM and Debian 13 Git VM with the new lockfiles (details in VALIDATION.md).
- Remaining: live provider account delivery, a full AST parser for all languages, and automatic patches for arbitrary lockfile formats not present in the PR hunk.

### Bahasa Indonesia

- Komentar inline kerentanan GitHub kini mengirim blok `suggestion` yang bisa diterapkan bila baris lockfile rentan ada di hunk diff PR baru; selain itu tetap menampilkan panduan upgrade. GitLab/Bitbucket tetap memakai panduan teks.
- Parser struktur aliran data diperluas ke Python (`def`, parameter/return, blok indentasi, destructuring, literal/komentar, sanitizer `int/float/bool/str`); sink `subprocess.*` mensyaratkan `shell=True`. Uji ketahanan dan fuzz seed ditambahkan.
- Inventaris menambahkan Gradle version catalog (`libs.versions.toml`) dan dukungan Yarn Berry (`__metadata`/entri workspace dilewati).
- Validasi mencakup upgrade rilis nyata `v0.15.0 → v0.16.0` di VM Ubuntu 26.04 dan VM Git Debian 13 dengan lockfile baru (detail di VALIDATION.md).
- Sisa: pengiriman ke akun provider live, parser AST penuh semua bahasa, dan patch otomatis untuk format lockfile yang tidak ada di hunk PR.

## [0.16.0] - 2026-12-31

### English

- PR reports now include per-ecosystem upgrade guidance for lockfile vulnerabilities in summary comments, inline comments, and GitHub check-run annotations (npm, PyPI, Packagist, Go, NuGet, crates.io, Maven, RubyGems, SwiftURL, Pub, Hex). This is guidance, not an automatic file patch.
- Stale inline comment cleanup is now covered for GitHub, GitLab, Bitbucket Cloud, and Bitbucket Server in integration tests.
- A lightweight structural parser/data-flow pass for PHP, JavaScript, and TypeScript tracks local function parameters and returns, destructuring, chained assignments, literals/comments, and sanitizers; Python remains line-oriented.
- Live provider account delivery, a full AST parser for all languages, and automatic patch generation remain open gaps.

### Bahasa Indonesia

- Laporan PR kini menyertakan saran upgrade per ekosistem untuk kerentanan lockfile pada komentar ringkasan, komentar inline, dan anotasi check run GitHub (npm, PyPI, Packagist, Go, NuGet, crates.io, Maven, RubyGems, SwiftURL, Pub, Hex). Ini panduan, bukan patch berkas otomatis.
- Pembersihan komentar inline usang kini diuji untuk GitHub, GitLab, Bitbucket Cloud, dan Bitbucket Server pada uji integrasi.
- Parser struktur/aliran data ringan untuk PHP, JavaScript, dan TypeScript melacak parameter/return fungsi lokal, destructuring, assignment berantai, literal/komentar, dan sanitizer; Python tetap per baris.
- Pengiriman ke akun provider live, parser AST penuh semua bahasa, dan pembuatan patch otomatis masih menjadi gap.

## [0.15.0] - 2026-12-30

### English

- Additional OSV ecosystems and lockfile parsers: SwiftURL (`Package.resolved`), Pub (`pubspec.lock`), and Hex (`mix.lock`), with SemVer comparators and migration `0033_additional_ecosystems.sql`.
- PR reporting: GitHub Checks API check runs with hunk line annotations (best effort, stored `check_run_id`); stale inline comments are removed after a complete scan for the same PR using the new `pull_request_number` inline-comment key.
- Bounded data-flow detection now strips string literals/inline comments and recognizes numeric casts/sanitizers.
- Git summary reports central blob cache entries, bytes, and stale entries; scale test covers 1,000 findings and 60 concurrent scan leases, plus a 100-commit worker history test.
- Real validation: published `v0.13.0` packages upgraded to `v0.14.0` through signed upgrade control in an Ubuntu 26.04 VM; browser E2E against a real server/PostgreSQL (admin grant → operator triage → Git remediation plan).
- Live provider account delivery remains unvalidated because disposable credentials/repositories were unavailable; full AST parsing is still not implemented (bounded token/data-flow only).

### Bahasa Indonesia

- Ekosistem OSV dan parser lockfile tambahan: SwiftURL (`Package.resolved`), Pub (`pubspec.lock`), dan Hex (`mix.lock`), dengan komparator SemVer dan migrasi `0033_additional_ecosystems.sql`.
- Pelaporan PR: check run GitHub Checks API dengan anotasi baris hunk (best effort, `check_run_id` disimpan); komentar inline usang dihapus setelah scan lengkap pada PR yang sama memakai kunci `pull_request_number` baru.
- Analisis aliran data terbatas kini mengabaikan literal string/komentar inline dan mengenali cast/sanitizer numerik.
- Ringkasan Git melaporkan entri, byte, dan entri kedaluwarsa cache blob pusat; uji skala mencakup 1.000 temuan dan 60 lease scan bersamaan, plus uji riwayat 100 commit dengan worker.
- Validasi nyata: paket rilis `v0.13.0` di-upgrade ke `v0.14.0` lewat jalur upgrade bertanda tangan di VM Ubuntu 26.04; E2E browser terhadap server/PostgreSQL nyata (grant admin → triase operator → rencana perbaikan Git).
- Pengiriman ke akun provider live masih belum tervalidasi karena kredensial/repo sekali pakai tidak tersedia; parser AST penuh belum ada (hanya token/aliran data terbatas).

## [0.14.0] - 2026-12-30

### English

- RubyGems advisory support: OSV source `osv-rubygems`, `Gemfile.lock` parser (platform suffixes stripped), RubyGems version comparator, and migration `0032_rubygems_advisories.sql`.
- PR inline comments now fetch the provider diff and only comment on lines present in a changed hunk; deleted-file findings use the old side. Bitbucket Server supports anchored inline comments and versioned comment updates.
- Bounded data-flow detection (request/CLI input assignments and aliases reaching dangerous sinks across lines) added to baseline rules `1.3.0`.
- Central Git blob cache load check (500 entries) and 30-day retention prune test; refreshed `/git` dashboard screenshot in documentation and landing page.
- Validation includes VM upgrade/rollback fixtures and migration `0032`. Live GitHub/GitLab/Bitbucket account delivery remains unvalidated because disposable credentials/repositories were unavailable.

### Bahasa Indonesia

- Dukungan advisori RubyGems: sumber OSV `osv-rubygems`, parser `Gemfile.lock` (akhiran platform dihapus), komparator versi RubyGems, dan migrasi `0032_rubygems_advisories.sql`.
- Komentar inline PR kini mengambil diff provider dan hanya berkomentar pada baris di hunk perubahan; temuan file terhapus memakai sisi lama. Bitbucket Server mendukung komentar inline ber-anchor dan pembaruan komentar berversi.
- Analisis aliran data identifier terbatas (assignment/alias input request/CLI ke sink berbahaya lintas baris) ditambahkan ke baseline aturan `1.3.0`.
- Uji beban cache blob Git pusat (500 entri) dan retensi prune 30 hari; screenshot dasbor `/git` diperbarui di dokumentasi dan landing page.
- Validasi mencakup fixture upgrade/rollback VM dan migrasi `0032`. Pengiriman ke akun live GitHub/GitLab/Bitbucket masih belum tervalidasi karena kredensial/repo sekali pakai tidak tersedia.

## [0.13.0] - 2026-12-30

### English

- PR diff scanning now also inspects files deleted from the base commit (with `--no-renames`), and dependency vulnerabilities receive inline PR comments at lockfile line 1.
- Advisory and inventory coverage expanded with OSV sources for NuGet, crates.io, and Maven, plus manifest/lockfile parsers for Cargo.lock, packages.lock.json, pom.xml, and gradle.lockfile, NuGet/Maven version comparators, and migration `0031_advisory_ecosystems.sql`.
- Added explicit outbound notification coverage for permanent PR report failures. Live provider validation, screenshot refresh, VM upgrade test, and full hunk/AST analysis remain pending.

### Bahasa Indonesia

- Scan diff PR kini juga memeriksa file yang dihapus dari commit base (dengan `--no-renames`), dan kerentanan dependency mendapat komentar inline PR pada baris 1 lockfile.
- Cakupan advisori dan inventaris diperluas dengan sumber OSV NuGet, crates.io, dan Maven, parser Cargo.lock, packages.lock.json, pom.xml, gradle.lockfile, komparator versi NuGet/Maven, dan migrasi `0031_advisory_ecosystems.sql`.
- Ditambahkan uji eksplisit notifikasi keluar untuk kegagalan permanen laporan PR. Validasi provider live, refresh screenshot, uji upgrade VM, dan analisis hunk/AST penuh masih tertunda.

## [0.12.0] - 2026-12-30

### English

- PR providers: per-repository choice of auto/GitHub/GitLab/Bitbucket Cloud/Bitbucket Server, self-hosted API base derivation, GitLab and Bitbucket inline comments, and inline comment deduplication across scans by repository+finding.
- Notifications: outbound `git` notification when PR reports fail permanently after five attempts.
- Access control and evidence: per-repository operator grants (`read`/`triage`) with admin API/UI, operator access to granted Git findings/plans/notifications, and Git finding occurrence history API/UI in `/temuan`.
- Migration `0030_git_pr_rbac.sql`; validation via local integration tests and VM Git/backup-restore checks. Remaining: live provider account delivery, refreshed `/git` screenshot, deleted-file PR diff scanning, and additional OSV ecosystems (NuGet/Cargo/Maven).

### Bahasa Indonesia

- Provider PR: pilihan per repositori auto/GitHub/GitLab/Bitbucket Cloud/Bitbucket Server, penurunan API base self-hosted, komentar inline GitLab/Bitbucket, dan deduplikasi komentar inline lintas scan berdasarkan repositori+temuan.
- Notifikasi: notifikasi keluar `git` saat laporan PR gagal permanen setelah lima percobaan.
- Kontrol akses dan bukti: grant operator per repositori (`read`/`triage`) lewat API/UI admin, akses operator ke temuan/rencana/notifikasi Git yang diberikan, serta API/UI riwayat occurrence temuan Git di `/temuan`.
- Migrasi `0030_git_pr_rbac.sql`; validasi lewat uji integrasi lokal dan pemeriksaan VM Git/backup-restore. Sisa: pengiriman ke akun provider live, refresh screenshot `/git`, scan file terhapus pada diff PR, dan ekosistem OSV tambahan (NuGet/Cargo/Maven).

## [0.11.0] - 2026-12-30

### English

- Git remediation plans now emit dashboard/outbound `remediation.*` notifications (deadline changed/reached, risk changed/expired, verified, reopened), expire risk acceptance automatically, auto-verify `awaiting_verification` plans on a complete later scan without the finding, and reopen `verified_fixed` plans when the finding reappears; `/perbaikan` lists Git plan notices with mark-read.
- PR reporting: GitHub inline comments per finding (updated on retry), GitLab MR status/notes, Bitbucket PR build status/comments, PR report log with manual retry in the API and `/git` UI. Migration `0029_git_plans_pr_reports.sql`.
- Lockfile inventory: added yarn.lock, pnpm-lock.yaml, Pipfile.lock, poetry.lock, pdm.lock, and uv.lock parsers (with local/editable dependency detection); central blob cache is now used for current-tree and PR diff scans as well as history.
- Findings UI: Git findings in `/temuan` have triage/severity filters, pagination, and OSV links for vulnerability details.
- Validation: VM Git and cross-host backup/restore tests with Git rows, local PostgreSQL/Go/API tests for plan verification/notifications, PR provider mocks, lockfile parsers, and central cache. Live GitHub PR check/comment delivery still uses a mock API in tests (no live-account run).

### Bahasa Indonesia

- Rencana perbaikan Git kini mengirim notifikasi `remediation.*` (tenggat berubah/tercapai, risiko berubah/berakhir, terverifikasi, reopen), mengakhiri penerimaan risiko otomatis, memverifikasi `awaiting_verification` pada scan lengkap berikutnya yang tidak lagi menemukan temuan, dan membuka kembali `verified_fixed` saat temuan muncul lagi; `/perbaikan` menampilkan notifikasi rencana Git dengan tandai dibaca.
- Pelaporan PR: komentar inline GitHub per temuan (diperbarui saat retry), status/catatan MR GitLab, status build/komentar PR Bitbucket, log laporan PR dengan retry manual di API dan UI `/git`. Migrasi `0029_git_plans_pr_reports.sql`.
- Inventaris lockfile: parser yarn.lock, pnpm-lock.yaml, Pipfile.lock, poetry.lock, pdm.lock, dan uv.lock (termasuk deteksi dependency lokal/editable); cache blob pusat kini dipakai untuk scan pohon terkini dan diff PR selain riwayat.
- UI temuan: temuan Git di `/temuan` memiliki filter triase/severity, paginasi, dan tautan OSV untuk detail kerentanan.
- Validasi: VM Git dan backup/restore lintas host dengan baris tabel Git, uji lokal PostgreSQL/Go/API untuk verifikasi/notifikasi rencana, mock provider PR, parser lockfile, dan cache pusat. Pengiriman check/komentar PR GitHub live masih memakai API tiruan di pengujian (belum dijalankan ke akun live).

## [0.10.0] - 2026-12-30

### English

- Git repositories: full edit endpoint/UI (name, URL, credential, branch, auto-scan interval, history limit, retention), connection test button/endpoint, periodic scan scheduler, and webhook delivery history with retry.
- Git findings and remediation: stable deduplicated findings/occurrences, triage status, Git remediation plans in the API and /perbaikan UI (owner, deadline, reason, risk acceptance, verification), and per-finding `finding.detected` notifications.
- Pull requests and compliance: GitHub/GitLab/Bitbucket PR metadata and base-head diff analysis, GitHub commit status and summary comment reporting for token-authenticated PRs (queued/retried), lockfile dependency inventory with active OSV advisory matching and vulnerability findings/details, plus a shared central blob cache across agents with 30-day cleanup. Migration `0028_git_pr_inventory_cache.sql`.
- Validation: Debian 13 VM coverage extended with PR diff scan and Git lockfile inventory; backup/restore verifies Git rows (repositories, scans, credentials, known_hosts, webhook deliveries, findings, plan); local integration tests cover edit/test, scheduled scans, webhook retry, triage/plan, GitHub status/comment API against a local fixture, advisory matching, and central blob cache endpoints. Remaining gap: GitHub PR status/comment delivery is tested against a mock API, not a live GitHub account; live provider checks use signed webhook requests.

### Bahasa Indonesia

- Repositori Git: endpoint/UI edit lengkap (nama, URL, kredensial, branch, interval scan otomatis, batas riwayat, retensi), tombol/endpoint uji koneksi, penjadwal scan periodik, serta riwayat pengiriman webhook dengan retry.
- Temuan dan perbaikan Git: temuan stabil terdeduplikasi beserta occurrence, triase, rencana perbaikan Git di API dan UI /perbaikan (owner, tenggat, alasan, penerimaan risiko, verifikasi), dan notifikasi `finding.detected` per temuan stabil.
- Pull request dan kepatuhan: metadata PR GitHub/GitLab/Bitbucket dan analisis diff base-head, laporan status commit dan komentar ringkasan GitHub untuk PR bertoken (antre/retry), inventaris dependency lockfile dengan pencocokan advisori OSV aktif dan temuan/detail kerentanan, serta cache blob pusat bersama lintas agent dengan pembersihan 30 hari. Migrasi `0028_git_pr_inventory_cache.sql`.
- Validasi: cakupan VM Debian 13 diperluas dengan scan diff PR dan inventaris lockfile Git; backup/restore memverifikasi baris Git (repositori, scan, kredensial, known_hosts, webhook delivery, temuan, rencana); uji integrasi lokal mencakup edit/uji koneksi, scan terjadwal, retry webhook, triase/rencana, API status/komentar GitHub terhadap fixture lokal, pencocokan advisori, dan endpoint cache blob pusat. Sisa celah: pengiriman status/komentar PR GitHub diuji terhadap API tiruan, bukan akun GitHub live; pemeriksaan provider live memakai request webhook bertanda tangan.

## [0.9.0] - 2026-12-30

### English

- Git UI: full repository edit form (name, URL, credential, branch, auto-scan interval, history limit, retention), connection test button, and webhook delivery history with retry.
- Findings UI: Git findings section now supports triage status updates; remaining gaps documented (Git remediation plans, live PR checks/comments, lockfile vulnerability matching).
- Validation 0.8.0 recorded; VM validation covered HTTPS token clone (`GIT_ASKPASS`), SSH known_hosts UI lease, GitHub/GitLab/Bitbucket webhook formats + replay, history/commit scans, and malicious repository checks.

### Bahasa Indonesia

- UI Git: form edit repositori lengkap (nama, URL, kredensial, branch, interval scan otomatis, batas riwayat, retensi), tombol uji koneksi, serta riwayat pengiriman webhook dengan retry.
- UI temuan: bagian temuan Git mendukung perubahan status triase; celah tersisa didokumentasikan (rencana perbaikan Git, check/komentar PR live, pencocokan kerentanan lockfile).
- Validasi 0.8.0 dicatat; validasi VM mencakup clone HTTPS token (`GIT_ASKPASS`), known_hosts SSH via UI lease, format webhook GitHub/GitLab/Bitbucket + replay, scan riwayat/commit, dan pemeriksaan repositori jahat.

## [0.8.0] - 2026-12-30

### English

- Git repositories are now editable (`PUT /api/v1/git/repositories/{id}`) with per-repository auto-scan interval, history commit limit (1-100), and scan retention override; added connection test endpoint (`POST .../test`) and UI fields/button.
- Added server-side periodic Git scan scheduler, webhook delivery history/retry API (`GET .../webhooks`, `POST .../webhooks/{deliveryId}/retry`), and migration `0026_git_operations_3.sql`.
- Added deduplicated stable Git findings and occurrences with triage status (`GET /api/v1/git/findings`, `POST .../{id}/status`) and a Git findings section in `/temuan`; notifications now emit one `finding.detected` per stable Git finding instead of a per-scan summary.
- Per-repository history limit is delivered in the agent lease and honored by clone depth/history traversal.
- Known remaining scope: full PR diff analysis/automatic GitHub checks/comments and lockfile vulnerability matching for Git contents are not implemented; Git findings triage is available in `/temuan` while remediation plans remain vulnerability-specific.

### Bahasa Indonesia

- Repositori Git kini dapat diubah (`PUT /api/v1/git/repositories/{id}`) dengan interval scan otomatis, batas riwayat commit (1-100), dan override retensi scan per repo; ditambahkan endpoint uji koneksi (`POST .../test`) serta field/tombol UI.
- Menambahkan penjadwal scan Git periodik di pusat, riwayat/retry pengiriman webhook (`GET .../webhooks`, `POST .../webhooks/{deliveryId}/retry`), dan migrasi `0026_git_operations_3.sql`.
- Menambahkan temuan Git stabil terdeduplikasi beserta occurrence dan status triase (`GET /api/v1/git/findings`, `POST .../{id}/status`) serta bagian temuan Git di `/temuan`; notifikasi kini mengirim satu `finding.detected` per temuan Git stabil alih-alih ringkasan per scan.
- Batas riwayat per repo dikirim dalam lease agent dan dipakai untuk kedalaman clone/penelusuran riwayat.
- Sisa cakupan: analisis diff PR penuh/check/komentar GitHub otomatis dan pencocokan kerentanan lockfile untuk isi Git belum diimplementasikan; triase temuan Git tersedia di `/temuan`, sedangkan rencana perbaikan masih khusus kerentanan.

## [0.7.0] - 2026-12-30

### English

- Git operations: added `POST .../scans/{scanId}/cancel` (queued/running, cancel-safe agent report handling), `POST .../scans/{scanId}/retry` (terminal scans re-queued with the same ref/history mode), paginated/filtered scan lists (`limit`, `offset`, `status`, `include_history`) and finding queries (`limit`, `offset`, `severity`, `category`, `commit_sha`), with UI status/severity filters, pagination, and cancel/retry controls.
- Notifications: completed/partial Git scans with medium+ findings emit a `finding.detected` summary to `finding` channels (aggregated per scan); failed/partial scans continue to emit `git.scan_failed`. Migration `0025_git_operations_2.sql`.
- SSH host verification: admins can store per-agent `known_hosts` through `GET/PUT /api/v1/git/agents/{agentId}/known-hosts` and the `/git` UI; the server delivers it inside the mTLS scan lease (env `HEEMALSCAN_GIT_KNOWN_HOSTS` remains the fallback).
- Cross-scan cache: agent SQLite schema v10 adds `git_blob_cache` keyed by Git blob OID, extension, rules hash, signature catalog version/count, and build version (capped at 10,000 entries, invalidated on rule/signature/build changes).
- Webhooks: GitHub, GitLab (`X-Gitlab-Token`), Bitbucket (`X-Hub-Signature`), and generic providers are supported; delivery IDs (`X-GitHub-Delivery`, `X-Gitlab-Event-UUID`, `X-Request-UUID`, `X-HeemalScan-Delivery`) provide replay protection (`replay: true`), optional `X-HeemalScan-Timestamp` is checked within ±5 minutes, and webhook delivery IDs are pruned by retention.
- Packaged VM validation: `tests/packaging/runtime.py` with `HEEMALSCAN_TEST_GIT=1` starts local HTTPS and SSH Git servers in a disposable VM, creates a synthetic malicious multi-commit repository, configures allowlist/known_hosts through the dashboard, scans history and a commit SHA, tests a signed GitHub webhook plus replay, and verifies hooks/submodules/symlink escapes are not executed. `vm-run.sh` forwards `HEEMALSCAN_TEST_GIT=1`.
- Refreshed the `/git` dashboard screenshot in docs and the landing page.

### Bahasa Indonesia

- Operasional Git: menambahkan `POST .../scans/{scanId}/cancel` (queued/running, laporan agent setelah cancel ditangani aman), `POST .../scans/{scanId}/retry` (scan terminal diantrikan ulang dengan ref/mode sama), daftar scan berpaginasi/filter (`limit`, `offset`, `status`, `include_history`) dan query temuan (`limit`, `offset`, `severity`, `category`, `commit_sha`), lengkap dengan filter status/severity, paginasi, serta tombol batal/ulangi di UI.
- Notifikasi: scan Git selesai/parsial dengan temuan medium+ mengirim ringkasan `finding.detected` ke saluran `finding` (digabung per scan); scan gagal/parsial tetap mengirim `git.scan_failed`. Migrasi `0025_git_operations_2.sql`.
- Verifikasi host SSH: admin dapat menyimpan `known_hosts` per agent lewat `GET/PUT /api/v1/git/agents/{agentId}/known-hosts` dan UI `/git`; pusat mengirimkannya di lease scan mTLS (env `HEEMALSCAN_GIT_KNOWN_HOSTS` tetap menjadi fallback).
- Cache lintas scan: skema SQLite agent v10 menambah `git_blob_cache` dengan kunci OID blob Git, ekstensi, hash aturan, versi/jumlah katalog signature, dan versi build (maksimal 10.000 entri, tidak berlaku saat aturan/signature/build berubah).
- Webhook: mendukung GitHub, GitLab (`X-Gitlab-Token`), Bitbucket (`X-Hub-Signature`), dan generik; ID pengiriman (`X-GitHub-Delivery`, `X-Gitlab-Event-UUID`, `X-Request-UUID`, `X-HeemalScan-Delivery`) memberi perlindungan replay (`replay: true`), `X-HeemalScan-Timestamp` opsional divalidasi ±5 menit, dan ID delivery dibersihkan retensi.
- Validasi VM paket penuh: `tests/packaging/runtime.py` dengan `HEEMALSCAN_TEST_GIT=1` menjalankan server Git HTTPS dan SSH lokal di VM disposable, membuat repositori jahat multi-commit sintetis, mengatur allowlist/known_hosts lewat dasbor, memindai riwayat dan commit SHA, menguji webhook GitHub bertanda tangan beserta replay, serta memverifikasi hook/submodule/symlink tidak dieksekusi. `vm-run.sh` meneruskan `HEEMALSCAN_TEST_GIT=1`.
- Screenshot dasbor `/git` di dokumentasi dan landing page diperbarui.

## [0.6.0] - 2026-12-30

### English

- Git integration stage 3: added commit-history scanning (`include_history: true`) for up to 100 commits with a `--depth=101` clone, bounded commit/tree/blob processing, content-addressed blob cache keyed by blob SHA and extension, per-commit findings with persisted timeline order, partial/failed coverage reporting, and a per-commit timeline in `/git`.
- Added branch/tag/commit SHA ref support (commit refs are fetched with bounded depth and checked out detached) and migration `0024_git_operations.sql`.
- Git integration stage 4: `GET /api/v1/git/summary` metrics, `git` outbound-notification event for failed/partial scans (with UI label), retention of terminal Git scan history using `storage.scan_detail_retention_days`, and HMAC-signed incoming PR/push webhooks (`POST/GET/DELETE` management, secret shown once, active-scan deduplication).
- Added local integration tests for HTTPS and SSH clones (in-process Git HTTP/SSH servers), commit SHA cloning, a synthetic malicious repository (hooks, `file://` submodule, escaping symlink, `.git`), tree/history parser limits, webhook HMAC/dedup and HTTP agent mTLS scan claim/result endpoints; the full worker history test runs in the Linux security suite. Full packaged-VM validation for these Git scenarios remains to be run.

### Bahasa Indonesia

- Integrasi Git tahap 3: menambahkan pemindaian riwayat commit (`include_history: true`) hingga 100 commit dengan clone `--depth=101`, pemrosesan commit/pohon/blob yang dibatasi, cache blob content-addressed berdasarkan SHA blob dan ekstensi, temuan per commit dengan urutan timeline tersimpan, status cakupan parsial/gagal, dan timeline per commit di `/git`.
- Menambahkan dukungan ref branch/tag/commit SHA (ref commit diambil dengan kedalaman terbatas lalu checkout detached) dan migrasi `0024_git_operations.sql`.
- Integrasi Git tahap 4: metrik `GET /api/v1/git/summary`, peristiwa notifikasi keluar `git` untuk scan gagal/parsial (dengan label UI), retensi riwayat scan Git terminal memakai `storage.scan_detail_retention_days`, dan webhook PR/push masuk bertanda tangan HMAC (manajemen `POST/GET/DELETE`, secret ditampilkan sekali, dedup scan aktif).
- Menambahkan uji integrasi lokal untuk clone HTTPS dan SSH (server Git HTTP/SSH dalam proses), clone commit SHA, repositori jahat sintetis (hook, submodule `file://`, symlink keluar root, `.git`), batas parser pohon/riwayat, HMAC/dedup webhook, dan endpoint agent mTLS klaim/hasil scan; uji riwayat dengan worker penuh berjalan di suite keamanan Linux. Validasi VM paket penuh untuk skenario Git ini masih perlu dijalankan.

## [0.5.0] - 2026-12-30

### English

- Implemented Git integration stage 2: migration `0023_git_scans.sql`, scan queue and lease API, agent mTLS endpoints, isolated `git clone` with hardened configuration and bounded size/timeouts, current-tree scanning through the existing worker sandbox (excluding `.git`, no hooks/submodules/LFS/symlink execution), finding reports, and `/git` UI scan status/findings.
- Agent packages now depend on `git` and OpenSSH client; HTTPS tokens use a temporary `GIT_ASKPASS`, SSH keys require a configured `known_hosts` file via `HEEMALSCAN_GIT_KNOWN_HOSTS`, and credentials/directories are removed after each scan.
- Commit-history scanning (`include_history: true`), per-commit timeline UI, and local Git server/malicious repository VM tests remain planned.

### Bahasa Indonesia

- Mengimplementasikan tahap 2 integrasi Git: migrasi `0023_git_scans.sql`, antrean scan dan API lease, endpoint mTLS agent, `git clone` terisolasi dengan konfigurasi diperkeras serta batas ukuran/timeout, pemindaian pohon terkini melalui sandbox worker yang ada (mengecualikan `.git`, tanpa eksekusi hook/submodule/LFS/symlink), laporan temuan, dan UI `/git` untuk status scan/temuan.
- Paket agent kini bergantung pada `git` dan klien OpenSSH; token HTTPS memakai `GIT_ASKPASS` sementara, kunci SSH memerlukan berkas `known_hosts` melalui `HEEMALSCAN_GIT_KNOWN_HOSTS`, dan kredensial/direktori dihapus setelah setiap scan.
- Pemindaian riwayat commit (`include_history: true`), timeline per commit, dan uji VM server Git lokal/repositori jahat masih direncanakan.

## [0.4.4] - 2026-12-29

### English

- Added an automated frontend test requiring placeholders on all text-like `<input>` and `<textarea>` form fields.
- Extended native ARM64 CI to verify `.deb` installation and purge in both Ubuntu 26.04 and Debian 13 containers, in addition to `.rpm` aarch64 and the full native Ubuntu lifecycle.
- Added the Git repositories page screenshot to the project landing page and refreshed the social preview with the current dashboard and release branding.

### Bahasa Indonesia

- Menambahkan uji frontend otomatis yang mewajibkan placeholder pada semua field formulir `<input>` dan `<textarea>` berbasis teks.
- Memperluas CI ARM64 native untuk memverifikasi instalasi dan purge `.deb` di container Ubuntu 26.04 dan Debian 13, selain `.rpm` aarch64 dan lifecycle native Ubuntu penuh.
- Menambahkan screenshot halaman repositori Git ke halaman proyek dan memperbarui social preview dengan dasbor serta branding rilis terbaru.

## [0.4.3] - 2026-12-29

### English

- Fixed the worker sandbox deadlock on Linux ABI 6 kernels such as Rocky Linux 10 (`6.12`): `Enter` now pins the inspecting goroutine to a Landlock-restricted thread instead of broadcasting `landlock_restrict_self` through `AllThreadsSyscall`, which made `LANDLOCK_SCOPE_SIGNAL` block Go runtime thread signals (`tgkill`/`EPERM` and `sched_yield` spin). Seccomp filtering still applies to every thread through `TSYNC`.
- Verified the fix with a manual worker inspection on Rocky Linux 10 and the full RPM VM lifecycle; added a CHANGELOG entry and updated the release version references.

### Bahasa Indonesia

- Memperbaiki deadlock sandbox worker pada kernel Linux ABI 6 seperti Rocky Linux 10 (`6.12`): `Enter` kini menyematkan goroutine pemeriksaan ke thread yang dibatasi Landlock alih-alih menyiarkan `landlock_restrict_self` lewat `AllThreadsSyscall`, yang membuat `LANDLOCK_SCOPE_SIGNAL` memblokir sinyal thread runtime Go (`tgkill`/`EPERM` dan putaran `sched_yield`). Filter seccomp tetap berlaku untuk semua thread melalui `TSYNC`.
- Memverifikasi perbaikan dengan inspeksi worker manual di Rocky Linux 10 dan lifecycle VM RPM penuh; menambahkan entri CHANGELOG dan memperbarui referensi versi rilis.

## [0.4.2] - 2026-12-29

### English

- Added per-IP rate limiting (20 requests per 5 minutes per action) to Git credential, repository, and allowlist mutations, with HTTP integration coverage for the 429 response.
- Corrected the upgrade fixture version layout so the bad-health candidate is version `0.4.4-dev` while normal candidates remain `0.4.3-dev`.
- Clarified the additional hash-source evaluation and Git mutation limits in documentation.

### Bahasa Indonesia

- Menambahkan rate limit per IP (20 permintaan per 5 menit per aksi) untuk mutasi kredensial, repositori, dan allowlist Git, lengkap dengan cakupan uji integrasi HTTP untuk respons 429.
- Memperbaiki susunan versi fixture upgrade sehingga kandidat bad-health berversi `0.4.4-dev` sementara kandidat normal tetap `0.4.3-dev`.
- Memperjelas dokumentasi evaluasi sumber hash tambahan dan batas mutasi Git.

## [0.4.1] - 2026-12-29

### English

- Fixed duplicate HTTP route registration for the Git allowlist `GET`/`PUT` endpoints that could panic server startup after migration `0022_git_repositories.sql` was present.
- Added an HTTP integration test covering `/api/v1/git/*` authentication, CSRF, credential encryption metadata, rotation, allowlist enforcement, repository conflicts, and revocation; CI now runs it in the database job.
- Extended native ARM64 CI to run the full `lifecycle.sh` package lifecycle (preflight, TLS, PostgreSQL, systemd, catalog E2E, upload, agent, parallel scans, reinstall, remove, purge) on `ubuntu-26.04-arm`.
- Added a scheduled `Catalog health check` workflow that verifies the published catalog checksum and Ed25519 signature with `update-1`.
- Increased packaging upload polling timeout for slow VMs and added a `/git` page screenshot for documentation.

### Bahasa Indonesia

- Memperbaiki registrasi rute HTTP ganda untuk endpoint allowlist Git `GET`/`PUT` yang dapat membuat server panic saat startup setelah migrasi `0022_git_repositories.sql` tersedia.
- Menambahkan uji integrasi HTTP untuk `/api/v1/git/*`: autentikasi, CSRF, metadata kredensial terenkripsi, rotasi, penegakan allowlist, konflik repositori, dan pencabutan; CI menjalankannya di job database.
- Memperluas CI ARM64 native untuk menjalankan lifecycle paket `lifecycle.sh` penuh (preflight, TLS, PostgreSQL, systemd, katalog E2E, upload, agent, scan paralel, reinstall, remove, purge) di `ubuntu-26.04-arm`.
- Menambahkan workflow terjadwal `Catalog health check` yang memverifikasi checksum dan tanda tangan Ed25519 katalog terbitan dengan `update-1`.
- Memperbesar batas waktu polling upload pada uji packaging untuk VM lambat dan menambahkan screenshot halaman `/git` untuk dokumentasi.

## [0.4.0] - 2026-12-29

### English

- Added SBOM validation against upstream CycloneDX 1.5 and SPDX 2.3 JSON schemas (`npm run sbom:validate`) and Go module license detection from local module caches.
- Added reproducible test scripts for `.deb` and RPM container install/verify/purge, Fedora VM RPM lifecycle, fresh-VM APT upgrade, and ARM64 QEMU smoke; added a native ARM64 CI job on `ubuntu-26.04-arm` running ARM64 `.deb`/`.rpm` container checks and the HS026 security suite, plus an RPM container check in the release gate.
- Added stage 1 of Git repository integration: migration `0022_git_repositories.sql`, AES-256-GCM encrypted credentials derived from the installation key, HTTPS/SSH URL validation with per-agent host allowlists, admin credential/repository/allowlist APIs, audit events, and a bilingual `/git` dashboard page. Clone and commit-history scanning remain planned.
- Added an encrypted signing-key backup script, a backup verification script, and a key backup/rotation/emergency runbook.
- Documented the Fedora 43 VM lifecycle validation under SELinux enforcing and the additional hash-source/false-positive evaluation.
- Recaptured dashboard, HTTPS login, and mobile screenshots for the project page and added placeholders to all text-like form inputs, with a larger login card.

### Bahasa Indonesia

- Menambahkan validasi SBOM terhadap skema JSON resmi CycloneDX 1.5 dan SPDX 2.3 (`npm run sbom:validate`) serta deteksi lisensi modul Go dari cache modul lokal.
- Menambahkan skrip uji reproducible untuk instalasi/verifikasi/purge `.deb` dan RPM di container, lifecycle RPM VM Fedora, upgrade APT VM baru, dan smoke ARM64 QEMU; menambahkan job CI ARM64 native pada `ubuntu-26.04-arm` yang menjalankan pemeriksaan container `.deb`/`.rpm` ARM64 dan suite keamanan HS026, serta pemeriksaan container RPM di release gate.
- Menambahkan tahap 1 integrasi repositori Git: migrasi `0022_git_repositories.sql`, kredensial terenkripsi AES-256-GCM dengan subkey turunan kunci instalasi, validasi URL HTTPS/SSH dengan allowlist host per agent, API kredensial/repositori/allowlist khusus admin, audit, dan halaman dasbor `/git` dwibahasa. Clone dan pemindaian riwayat commit tetap direncanakan.
- Menambahkan skrip backup kunci penandatanganan terenkripsi, skrip verifikasi backup, dan runbook backup/rotasi/darurat kunci.
- Mendokumentasikan validasi lifecycle VM Fedora 43 dengan SELinux enforcing serta evaluasi sumber hash tambahan/umpan balik false positive.
- Mengambil ulang screenshot dasbor, login HTTPS, dan mobile untuk halaman proyek serta menambahkan placeholder pada semua input formulir berbasis teks dengan kartu login yang lebih besar.

## [0.3.2] - 2026-12-28

### English

- Added the new HeemalScan brand icon (shield-H with scan frame) across the web dashboard, favicon, Apple touch icon, landing page, and documentation icon.
- Refreshed the GitHub Pages landing page with bilingual content, hero, screenshots, architecture, installation, live catalog metadata, and a new 1280×640 social preview image.
- Enriched release SBOMs with npm license metadata from installed package manifests while keeping Go module license fields as `NOASSERTION` unless declared by the source.
- Added Fedora/RHEL-compatible RPM packages for `x86_64` and `aarch64` with server/agent scriptlets, service units, and release assets; package installation tested in a Fedora 43 container.
- Published the latest signed Aprensec catalog and landing page together on GitHub Pages, with stable catalog URLs and SHA256SUMS.

### Bahasa Indonesia

- Menambahkan icon merek HeemalScan baru (perisai-H dengan bingkai pindai) di dasbor web, favicon, Apple touch icon, halaman landasan, dan icon dokumentasi.
- Memperbarui halaman landasan GitHub Pages dengan konten dwibahasa, hero, tangkapan layar, arsitektur, instalasi, metadata katalog live, dan gambar social preview 1280×640 baru.
- Memperkaya SBOM rilis dengan metadata lisensi npm dari manifest paket terpasang, sementara lisensi modul Go tetap `NOASSERTION` kecuali dinyatakan sumber.
- Menambahkan paket RPM kompatibel Fedora/RHEL untuk `x86_64` dan `aarch64` dengan scriptlet server/agent, unit layanan, dan aset rilis; instalasi paket diuji di container Fedora 43.
- Menerbitkan katalog Aprensec bertanda tangan terbaru dan halaman landasan bersama-sama di GitHub Pages, dengan URL katalog stabil dan SHA256SUMS.

## [0.3.1] - 2026-12-28

### English

- Fixed the release asset pipeline for the signed Aprensec hash catalog by tracking `packaging/update-trust/update-1.pem` and deriving the public key from the signing key during workflow runs.
- 0.3.1 supersedes 0.3.0, whose release asset workflow stopped before uploading assets.

### Bahasa Indonesia

- Memperbaiki pipeline aset rilis untuk katalog hash Aprensec bertanda tangan dengan melacak `packaging/update-trust/update-1.pem` dan menurunkan kunci publik dari kunci penandatangan saat workflow berjalan.
- 0.3.1 menggantikan 0.3.0 yang workflow aset rilisnya berhenti sebelum mengunggah aset.

## [0.3.0] - 2026-12-28

### English

- Added `heemalscan-update-package catalog fetch --feed aprensec` to import the free CC0-1.0 Aprensec malware hash CSV into a local signature registry, with strict validation, family normalization, provenance notes, and idempotent refresh.
- Added `scripts/refresh-aprensec.mjs` and the daily `Aprensec catalog refresh` workflow to fetch, build, sign, and verify the Aprensec hash catalog; releases attach a signed catalog, metadata, catalog text, and the `update-1` public key.
- Added native ARM64 support for Linux binaries and Ubuntu 26.04 `.deb` packages, including architecture-aware worker sandboxing, upgrade validation, and release assets alongside amd64.
- Added release SBOMs in CycloneDX 1.5 and SPDX 2.3 generated from linked Go modules and locked npm packages.
- Added a signed APT repository published from releases, with an archive keyring and per-architecture package indexes.
- Extended the VM packaging test to import a signed signature catalog, synchronize it to the agent, and verify an exact-hash finding during file inspection.
- Validated an online Aprensec import of 3,578 hashes (105 families) and built a parser-validated `HSSIG1` catalog; actual hashes and the catalog stay outside the repository.

### Bahasa Indonesia

- Menambahkan `heemalscan-update-package catalog fetch --feed aprensec` untuk mengimpor CSV hash malware Aprensec gratis berlisensi CC0-1.0 ke registri signature lokal, dengan validasi ketat, normalisasi keluarga, catatan provenance, dan penyegaran idempoten.
- Menambahkan `scripts/refresh-aprensec.mjs` dan workflow harian `Aprensec catalog refresh` untuk mengambil, membangun, menandatangani, dan memverifikasi katalog hash Aprensec; rilis melampirkan katalog bertanda tangan, metadata, teks katalog, dan kunci publik `update-1`.
- Menambahkan dukungan ARM64 native untuk binary Linux dan paket `.deb` Ubuntu 26.04, termasuk sandbox worker yang sadar arsitektur, validasi upgrade, dan aset rilis bersama amd64.
- Menambahkan SBOM rilis berformat CycloneDX 1.5 dan SPDX 2.3 yang dihasilkan dari modul Go tertaut dan paket npm terkunci.
- Menambahkan repositori APT bertanda tangan yang dipublikasikan dari rilis, dengan keyring arsip dan indeks paket per arsitektur.
- Memperluas uji packaging VM untuk mengimpor katalog signature bertanda tangan, menyinkronkannya ke agent, dan memverifikasi temuan exact-hash saat inspeksi file.
- Memvalidasi impor daring Aprensec sebanyak 3.578 hash (105 keluarga) dan membangun katalog `HSSIG1` yang lolos validasi parser; hash dan katalog nyata tetap di luar repository.

## [0.2.0] - 2026-12-28

### English

- Added Go module inventory from `go.mod`, including direct/transitive classification, remote replacements, and partial-coverage reporting for local replacements.
- Added `osv-go` advisory source for OSV Go vulnerability matching and dataset rollback.
- Added a bilingual dashboard UI (Indonesian/English) with a persistent language switch and English translations across admin pages and account flows.
- Added Sigstore keyless signing for `SHA256SUMS` and GitHub artifact provenance attestations to the release workflow.
- Documentation proofreading pass across English docs and fixes for stale dependency, baseline, and schema versions.
- Validated real external webhook delivery (webhook.site) and SMTP STARTTLS delivery (Ethereal) and recorded the evidence in `docs/VALIDATION.md`.

### Bahasa Indonesia

- Menambahkan inventaris modul Go dari `go.mod`, termasuk klasifikasi langsung/transitif, replace remote, dan cakupan sebagian untuk replace lokal.
- Menambahkan sumber advisori `osv-go` untuk pencocokan kerentanan modul Go dan rollback dataset.
- Menambahkan UI dasbor dwibahasa (Indonesia/Inggris) dengan tombol bahasa persisten serta terjemahan Inggris pada halaman admin dan alur akun.
- Menambahkan tanda tangan keyless Sigstore untuk `SHA256SUMS` dan attestation provenance GitHub pada workflow rilis.
- Proofreading dokumentasi Inggris dan perbaikan versi dependency, baseline, serta skema yang usang.
- Memvalidasi pengiriman webhook eksternal nyata (webhook.site) dan SMTP STARTTLS (Ethereal), lalu mencatat buktinya di `docs/VALIDATION.md`.

## [0.1.1] - 2026-12-28

### English

- Unified admin layout with shared sidebar, topbar, breadcrumb, and active navigation across all admin pages.
- Added Inventaris, Kerentanan, Perbaikan, and Pengaturan to the sidebar; wrapped NotFound in the admin layout.
- Changed the content background to white and removed green radial gradients and automatic dark mode overrides.
- Added `release.yml` to build and attach `.deb` packages, issuer binaries, notices, licenses, and `SHA256SUMS` to GitHub Releases.
- Added CodeQL analysis for Go and JavaScript/TypeScript, weekly grouped Dependabot updates, and tag protection for `v*`.
- Enabled GitHub Discussions and added a social preview image asset.
- Recorded the second-host restore validation for 0.1.0 and the 0.1.1 CI/release validation.

### Bahasa Indonesia

- Menyamakan layout admin dengan sidebar, topbar, breadcrumb, dan navigasi aktif yang sama di semua halaman admin.
- Menambahkan menu Inventaris, Kerentanan, Perbaikan, dan Pengaturan; membungkus halaman NotFound dengan layout admin.
- Mengubah latar konten menjadi putih, menghapus gradasi hijau, dan menghapus mode gelap otomatis.
- Menambahkan workflow `release.yml` untuk membangun dan melampirkan paket `.deb`, binary penerbit, notice, lisensi, dan `SHA256SUMS` ke GitHub Release.
- Menambahkan CodeQL untuk Go dan JavaScript/TypeScript, Dependabot mingguan terkelompok, dan proteksi tag `v*`.
- Mengaktifkan GitHub Discussions dan menambahkan aset social preview.
- Mencatat validasi restore host kedua untuk 0.1.0 serta validasi CI/rilis 0.1.1.

## [0.1.0] - 2026-12-28

### English

- First public release: self-hosted dashboard/API, Linux agent with mTLS and persistent queue, sandboxed worker, file/archive/image inspection, dependency inventory, advisories, vulnerability matching, quarantine, remediation plans, notifications, licenses, signed updates, encrypted backups, and native Ubuntu 26.04 `.deb` packages.
- Added Apache-2.0 license, bilingual documentation, contributing/security/conduct guides, issue templates, and a test suite index.

### Bahasa Indonesia

- Rilis publik pertama: dasbor/API self-hosted, agent Linux dengan mTLS dan antrean persisten, worker terisolasi, inspeksi file/arsip/image, inventaris dependency, advisori, pencocokan kerentanan, karantina, rencana perbaikan, notifikasi, lisensi, pembaruan bertanda tangan, backup terenkripsi, dan paket `.deb` Ubuntu 26.04.
- Menambahkan lisensi Apache-2.0, dokumentasi dwibahasa, panduan kontribusi/keamanan/etik, template issue, dan indeks suite pengujian.
