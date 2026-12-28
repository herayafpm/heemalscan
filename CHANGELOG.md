# Changelog

Notable changes to HeemalScan. Version numbers follow SemVer. This file may be bilingual: English entries are followed by a short Indonesian summary.

## [Unreleased]

### English

- Added `heemalscan-update-package catalog fetch --feed aprensec` to import the free CC0-1.0 Aprensec malware hash CSV into a local signature registry, with strict validation, family normalization, provenance notes, and idempotent refresh.
- Validated an online Aprensec import of 3,578 hashes (105 families) and built a parser-validated `HSSIG1` catalog; actual hashes and the catalog stay outside the repository.

### Bahasa Indonesia

- Menambahkan `heemalscan-update-package catalog fetch --feed aprensec` untuk mengimpor CSV hash malware Aprensec gratis berlisensi CC0-1.0 ke registri signature lokal, dengan validasi ketat, normalisasi keluarga, catatan provenance, dan penyegaran idempoten.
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
