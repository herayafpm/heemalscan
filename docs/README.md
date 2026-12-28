# HeemalScan Documentation / Dokumentasi HeemalScan

English documentation lives in [`docs/en/`](en/). Indonesian documentation lives in [`docs/`](.).
This page is the shared index for both languages. Start with the [project README](../README.md)
([Bahasa Indonesia](../README.id.md)) for an overview and quick start.

Dokumentasi Bahasa Inggris ada di [`docs/en/`](en/). Dokumentasi Bahasa Indonesia ada di
[`docs/`](.). Halaman ini adalah indeks bersama untuk kedua bahasa. Mulai dari
[README proyek](../README.id.md) ([English](../README.md)) untuk ringkasan dan mulai cepat.

## Operations / Operasional

| Topic / Topik | English | Bahasa Indonesia |
| --- | --- | --- |
| Native installation on Ubuntu 26.04 / Instalasi native di Ubuntu 26.04 | [INSTALLATION.md](en/INSTALLATION.md) | [INSTALLATION.md](INSTALLATION.md) |
| First admin, MFA, sessions, RBAC / Admin pertama, MFA, sesi, RBAC | [AUTHENTICATION.md](en/AUTHENTICATION.md) | [AUTHENTICATION.md](AUTHENTICATION.md) |
| Linux agent enrollment and certificates / Pendaftaran agent Linux dan sertifikat | [AGENT-ENROLLMENT.md](en/AGENT-ENROLLMENT.md) | [AGENT-ENROLLMENT.md](AGENT-ENROLLMENT.md) |
| Targets, worker sandbox, archives, quarantine, inventory, remediation / Target, sandbox worker, arsip, karantina, inventaris, perbaikan | [TARGET-SANDBOX.md](en/TARGET-SANDBOX.md) | [TARGET-SANDBOX.md](TARGET-SANDBOX.md) |
| Job queue and agent sync / Antrean job dan sinkronisasi agent | [JOB-QUEUE.md](en/JOB-QUEUE.md) | [JOB-QUEUE.md](JOB-QUEUE.md) |
| Settings, revisions, and audit / Pengaturan, revisi, dan audit | [CONFIGURATION.md](en/CONFIGURATION.md) | [CONFIGURATION.md](CONFIGURATION.md) |
| Encrypted backups, rotation, restore / Backup terenkripsi, rotasi, restore | [BACKUP-RESTORE.md](en/BACKUP-RESTORE.md) | [BACKUP-RESTORE.md](BACKUP-RESTORE.md) |
| Signed upgrades and rollback / Upgrade bertanda tangan dan rollback | [UPGRADE.md](en/UPGRADE.md) | [UPGRADE.md](UPGRADE.md) |
| Rule packages, signatures, hash catalogs / Paket aturan, signature, katalog hash | [SIGNATURES.md](en/SIGNATURES.md) | [SIGNATURES.md](SIGNATURES.md) |
| Outbound webhook and email notifications / Notifikasi webhook dan email keluar | [NOTIFICATIONS.md](en/NOTIFICATIONS.md) | [NOTIFICATIONS.md](NOTIFICATIONS.md) |
| Git repository integration design (RFC, not implemented) / Rancangan integrasi repositori Git (RFC, belum diimplementasikan) | [GIT-INTEGRATION.md](en/GIT-INTEGRATION.md) | [GIT-INTEGRATION.md](GIT-INTEGRATION.md) |

## Architecture and reference / Arsitektur dan referensi

| Topic / Topik | English | Bahasa Indonesia |
| --- | --- | --- |
| Components, data model, trust boundaries / Komponen, model data, batas kepercayaan | [ARCHITECTURE.md](en/ARCHITECTURE.md) | [ARCHITECTURE.md](ARCHITECTURE.md) |
| PostgreSQL migrations and OpenAPI contract / Migrasi PostgreSQL dan kontrak OpenAPI | [DATABASE-API.md](en/DATABASE-API.md) | [DATABASE-API.md](DATABASE-API.md) |
| MVP scope, policies, release criteria / Cakupan MVP, kebijakan, kriteria rilis | [MVP-SPEC.md](en/MVP-SPEC.md) | [MVP-SPEC.md](MVP-SPEC.md) |
| Runtime and tooling dependencies / Dependency runtime dan tooling | [DEPENDENCIES.md](en/DEPENDENCIES.md) | [DEPENDENCIES.md](DEPENDENCIES.md) |
| Benchmark results and support limits / Hasil benchmark dan batas dukungan | [BENCHMARK.md](en/BENCHMARK.md) | [BENCHMARK.md](BENCHMARK.md) |
| Validation evidence and remaining gaps / Bukti validasi dan celah yang tersisa | [VALIDATION.md](en/VALIDATION.md) | [VALIDATION.md](VALIDATION.md) |

## Development and project / Pengembangan dan proyek

| Topic / Topik | English | Bahasa Indonesia |
| --- | --- | --- |
| Local development, builds, maintenance / Pengembangan lokal, build, pemeliharaan | [DEVELOPMENT.md](en/DEVELOPMENT.md) | [DEVELOPMENT.md](DEVELOPMENT.md) |
| Changelog / Riwayat perubahan | [CHANGELOG.md](../CHANGELOG.md) | [CHANGELOG.md](../CHANGELOG.md) |
| Implementation backlog HS001–HS036 (historical/roadmap) / Backlog implementasi HS001–HS036 (historis/roadmap) | [IMPLEMENTATION-BACKLOG.md](en/IMPLEMENTATION-BACKLOG.md) | [IMPLEMENTATION-BACKLOG.md](IMPLEMENTATION-BACKLOG.md) |
| Contributing guide / Panduan kontribusi | [CONTRIBUTING.md](../CONTRIBUTING.md) | [CONTRIBUTING.md](../CONTRIBUTING.md#bahasa-indonesia) |
| Security policy / Kebijakan keamanan | [SECURITY.md](../SECURITY.md) | [SECURITY.md](../SECURITY.md#bahasa-indonesia) |
| Code of Conduct / Kode etik | [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) | [CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) (official translations linked) |
| Test suite index and runbooks / Indeks dan runbook suite pengujian | [tests/README.md](../tests/README.md) | [tests/README.md](../tests/README.md) |

## Documentation conventions / Konvensi dokumentasi

- English and Indonesian versions are maintained together. If you change one, update the other
  and keep the language switcher at the top of each page.
- Cross-document links in English pages use the English document in `docs/en/`; Indonesian pages
  link to the Indonesian document in `docs/`.
- Commands, environment variables, file paths, API endpoints, and status values stay identical in
  both languages.
- If the language versions differ, the [Indonesian MVP specification](MVP-SPEC.md)
  ([English](en/MVP-SPEC.md)) is the behavioral reference; please report discrepancies in an issue.
- Versi Bahasa Inggris dan Bahasa Indonesia dipelihara bersama. Jika mengubah salah satunya,
  perbarui versi lainnya dan pertahankan pemilih bahasa di bagian atas setiap halaman.
- Tautan antardokumen pada halaman Bahasa Inggris memakai dokumen Bahasa Inggris di `docs/en/`;
  halaman Bahasa Indonesia menautkan dokumen Bahasa Indonesia di `docs/`.
- Perintah, environment variable, path file, endpoint API, dan nilai status ditulis sama persis di
  kedua bahasa.
- Jika terdapat perbedaan antarversi bahasa, [spesifikasi MVP](MVP-SPEC.md)
  ([English](en/MVP-SPEC.md)) menjadi acuan perilaku produk; laporkan perbedaannya melalui issue.
