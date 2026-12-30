<p align="center">
  <img src="docs/images/icon.png" alt="Ikon HeemalScan" width="96" height="96">
</p>

# HeemalScan

[![Lisensi: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Foundation checks](https://github.com/herayafpm/heemalscan/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/herayafpm/heemalscan/actions/workflows/ci.yml)
[![Release gate Ubuntu 26.04](https://github.com/herayafpm/heemalscan/actions/workflows/release-gate.yml/badge.svg?branch=main)](https://github.com/herayafpm/heemalscan/actions/workflows/release-gate.yml)
[![Go 1.27](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)](go.mod)
[![Node.js 22](https://img.shields.io/badge/Node.js-22.22-5FA04E?logo=nodedotjs&logoColor=white)](.node-version)
[![Ubuntu 26.04](https://img.shields.io/badge/Ubuntu-26.04%20LTS-E95420?logo=ubuntu&logoColor=white)](docs/INSTALLATION.md)
[![PostgreSQL 15+](https://img.shields.io/badge/PostgreSQL-15%2B-4169E1?logo=postgresql&logoColor=white)](docs/DATABASE-API.md)

[English](README.md) | **Bahasa Indonesia**

HeemalScan adalah **platform keamanan self-hosted** untuk memindai file dan direktori proyek, memantau server Linux, mengarantina malware, serta mengelola kerentanan dari deteksi hingga perbaikan. Dirancang untuk tim yang membutuhkan ruang kerja keamanan yang tenang dan dapat diaudit, dengan source code serta bukti tetap berada di infrastruktur sendiri.

![Ringkasan dasbor HeemalScan](docs/images/dashboard.png)

> Bahasa antarmuka dasbor mendukung Bahasa Indonesia dan Bahasa Inggris. Gunakan tombol bahasa di sidebar atau halaman akun; dokumentasi teknis juga tersedia dalam kedua bahasa.

## Mengapa HeemalScan?

- **Local-first secara desain.** Agent memindai source code di host target dan hanya menyinkronkan bukti minimum yang dibutuhkan sesuai kebijakan. Pusat tidak membaca filesystem agent secara langsung.
- **Agent native Linux.** Koneksi keluar mTLS, spool SQLite persisten, operasi offline, beberapa job bersamaan, serta worker terisolasi dengan UID/GID khusus, cgroup v2, Landlock, dan seccomp.
- **Deteksi berlapis.** Heuristik aturan untuk PHP, JavaScript/TypeScript, dan Python; deteksi secret; inspeksi arsip (ZIP/TAR, `docker save`, layout OCI); katalog signature hash; serta aturan pola lintas baris.
- **Inventaris dan pengelolaan kerentanan.** Inventaris dependency dan runtime (termasuk modul Go), pencocokan advisori Packagist, PyPI, npm, dan Go, advisori paket OCI Ubuntu 26.04 (OVAL/USN), rencana perbaikan, tenggat, penerimaan risiko, dan verifikasi sesudah upgrade.
- **Respons yang tetap terkendali.** Karantina dengan pemulihan, whitelist, penghapusan, dan jejak audit; mode observasi sebelum karantina otomatis; RBAC dan MFA dengan cakupan target.
- **Siap dioperasikan.** Paket `.deb` native untuk Ubuntu Server 26.04 LTS dan Debian 13 pada amd64 dan arm64, paket `.rpm` untuk Fedora/RHEL-compatible `x86_64` dan `aarch64`, repositori APT bertanda tangan, SBOM rilis (CycloneDX dan SPDX), backup terenkripsi dengan restore, upgrade bertanda tangan dengan rollback, paket pembaruan dan katalog hash malware CC0 bertanda tangan, serta notifikasi email/webhook keluar.
- **Tanpa ketergantungan tersembunyi pada dasbor.** Tidak ada CDN, font jarak jauh, atau analytics di dasbor. Frontend statis disertakan ke dalam binary server Go.

## Tangkapan layar

| Masuk | Dasbor (ponsel) |
| --- | --- |
| ![Masuk](docs/images/login.png) | <img src="docs/images/dashboard-mobile.png" alt="Dasbor HeemalScan pada ponsel" width="240"> |

## Arsitektur

```mermaid
flowchart LR
    subgraph Hosts["Host Linux (Ubuntu 26.04)"]
        Agent["Agent HeemalScan<br/>mTLS · spool SQLite"]
        Worker["Worker terisolasi<br/>UID/GID · cgroup v2 · Landlock/seccomp"]
        QuarantineHelper["Helper karantina<br/>IPC lokal"]
        Agent --> Worker
        Agent --> QuarantineHelper
    end

    subgraph Central["Server pusat"]
        Dashboard["Dasbor dan API<br/>HTTPS · MFA · RBAC"]
        Scheduler["Scheduler dan antrean job"]
        UploadWorker["Worker upload"]
        DB[("PostgreSQL 15+")]
        Dashboard --> DB
        Scheduler --> DB
        UploadWorker --> DB
    end

    Browser["Browser admin / operator"] -->|HTTPS| Dashboard
    Agent <-->|"mTLS keluar"| Central
    Feeds["Feed OSV / OVAL Canonical"] -.->|"opsional, opt-in"| Central
```

| Komponen | Tanggung jawab |
| --- | --- |
| `heemalscan-server` | Dasbor, API, autentikasi, konfigurasi, scheduler, dan inspeksi upload |
| `heemalscan-agent` | Watcher target, antrean lokal, komunikasi mTLS keluar, dan orkestrasi worker |
| `heemalscan-worker` | Pemeriksaan file, arsip, dan aturan secara terisolasi dengan batas resource dan syscall |
| `heemalscan-quarantine` | Helper IPC lokal sempit untuk operasi karantina, pemulihan, dan penghapusan tervalidasi |
| `heemalscan-advisory` | Alat impor, pembaruan, dan pengemasan dataset advisori |
| `heemalscan-backup` / `heemalscan-upgrade` | Helper backup/restore terenkripsi dan upgrade/rollback bertanda tangan |
| Alat penerbit lisensi/pembaruan | CLI sisi penerbit untuk operasi lisensi dan paket pembaruan bertanda tangan |

Source code dipindai di host target. Server pusat menyimpan temuan, bukti minimum, metadata, inventaris, dan peristiwa audit; upload dasbor diperiksa di staging privat. Agent tidak menyalin source code lengkap ke server pusat.

## Mulai cepat (pengembangan)

Prasyarat:

- Node.js `22.22.1` dan npm `11.12.1` (lihat `.node-version`)
- Go `1.27.4` (toolchain Go diunduh otomatis bila diperlukan)
- Linux atau Windows untuk build pengembangan (matriks build yang tervalidasi menargetkan Linux dan Windows; lihat panduan pengembangan)

```sh
npm ci
npm run check
npm run dev:server
```

Buka <http://127.0.0.1:8080> untuk dasbor yang dilayani Go. Tanpa PostgreSQL, server berada dalam mode fondasi dan readiness mengembalikan `503`; konfigurasikan PostgreSQL dan HTTPS untuk memakai akun dan agent.

`npm run check` memvalidasi kontrak API, membangun frontend, memeriksa format, lint, dan tipe, menjalankan unit test Go dan frontend, membangun tujuh executable native, serta menjalankan smoke test HTTP. Untuk pengembangan frontend dengan hot reload, jalankan `npm run build:web` sekali, lalu gunakan `npm run dev` (Vite di <http://127.0.0.1:5173>) bersama `npm run dev:server`.

Lihat [panduan pengembangan](docs/DEVELOPMENT.md) untuk lokasi artefak build, cross-compile Linux, perintah pemeliharaan, dan batas keamanan pengembangan.

## Instalasi produksi

MVP menargetkan **Ubuntu Server 26.04 LTS amd64** dengan systemd, cgroup v2 (`cpu`, `memory`, `pids`), dan Landlock ABI 6. Server pusat membutuhkan **PostgreSQL 15 atau lebih baru**.

Paket dibangun di Linux dengan Node.js dan `dpkg-deb`:

```sh
npm ci
npm run build:linux
npm run package:deb
sha256sum -c --strict dist/deb/SHA256SUMS
```

File `.deb` yang dihasilkan dipasang terpisah untuk server pusat dan setiap agent. Alur umum:

1. Pasang `heemalscan-server`, buat role dan database PostgreSQL, lalu terapkan `/usr/share/heemalscan-server/migrate.sql`.
2. Jalankan `sudo heemalscan-server-admin init --local-tls` (atau siapkan sertifikat TLS sendiri), lalu jalankan `preflight` dan mulai `heemalscan-server.service`.
3. Terbitkan token bootstrap sekali pakai dengan `heemalscan-server-admin issue-bootstrap` dan buat akun admin pertama dengan TOTP di `/siapkan`.
4. Pasang `heemalscan-agent` di setiap host, daftarkan dengan token sekali pakai, setujui direktori target secara lokal, dan mulai `heemalscan-agent.service`.

Baca [panduan instalasi native](docs/INSTALLATION.md) · [English installation guide](docs/en/INSTALLATION.md) untuk perintah lengkap, penyiapan multi-VPS, izin, manifest karantina, perilaku remove/purge, dan pengujian paket.

## Dokumentasi

Indeks dokumentasi lengkap: [docs/README.md](docs/README.md) (Bahasa Inggris dan Indonesia).

| Topik | English | Bahasa Indonesia |
| --- | --- | --- |
| Instalasi native dan uji paket | [INSTALLATION.md](docs/en/INSTALLATION.md) | [INSTALLATION.md](docs/INSTALLATION.md) |
| Akun, MFA, sesi, dan RBAC | [AUTHENTICATION.md](docs/en/AUTHENTICATION.md) | [AUTHENTICATION.md](docs/AUTHENTICATION.md) |
| Pendaftaran agent Linux dan sertifikat | [AGENT-ENROLLMENT.md](docs/en/AGENT-ENROLLMENT.md) | [AGENT-ENROLLMENT.md](docs/AGENT-ENROLLMENT.md) |
| Target, sandbox Linux, arsip, scan, karantina, perbaikan | [TARGET-SANDBOX.md](docs/en/TARGET-SANDBOX.md) | [TARGET-SANDBOX.md](docs/TARGET-SANDBOX.md) |
| Antrean job dan sinkronisasi agent | [JOB-QUEUE.md](docs/en/JOB-QUEUE.md) | [JOB-QUEUE.md](docs/JOB-QUEUE.md) |
| Konfigurasi, revisi, dan audit | [CONFIGURATION.md](docs/en/CONFIGURATION.md) | [CONFIGURATION.md](docs/CONFIGURATION.md) |
| Migrasi PostgreSQL dan kontrak OpenAPI | [DATABASE-API.md](docs/en/DATABASE-API.md) | [DATABASE-API.md](docs/DATABASE-API.md) |
| Backup, verifikasi, rotasi, dan restore | [BACKUP-RESTORE.md](docs/en/BACKUP-RESTORE.md) | [BACKUP-RESTORE.md](docs/BACKUP-RESTORE.md) |
| Upgrade bertanda tangan dan rollback | [UPGRADE.md](docs/en/UPGRADE.md) | [UPGRADE.md](docs/UPGRADE.md) |
| Paket aturan, signature, dan katalog hash | [SIGNATURES.md](docs/en/SIGNATURES.md) | [SIGNATURES.md](docs/SIGNATURES.md) |
| Notifikasi webhook dan email keluar | [NOTIFICATIONS.md](docs/en/NOTIFICATIONS.md) | [NOTIFICATIONS.md](docs/NOTIFICATIONS.md) |
| Arsitektur dan batas keamanan | [ARCHITECTURE.md](docs/en/ARCHITECTURE.md) | [ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Cakupan MVP, kebijakan, dan kriteria rilis | [MVP-SPEC.md](docs/en/MVP-SPEC.md) | [MVP-SPEC.md](docs/MVP-SPEC.md) |
| Pengembangan, build, dan pemeliharaan | [DEVELOPMENT.md](docs/en/DEVELOPMENT.md) | [DEVELOPMENT.md](docs/DEVELOPMENT.md) |
| Dependency dan lisensi pihak ketiga | [DEPENDENCIES.md](docs/en/DEPENDENCIES.md) | [DEPENDENCIES.md](docs/DEPENDENCIES.md) |
| Benchmark dan batas dukungan | [BENCHMARK.md](docs/en/BENCHMARK.md) | [BENCHMARK.md](docs/BENCHMARK.md) |
| Bukti validasi dan runner pengujian | [VALIDATION.md](docs/en/VALIDATION.md) | [VALIDATION.md](docs/VALIDATION.md) |
| Backlog implementasi dan roadmap historis (HS001–HS036) | [IMPLEMENTATION-BACKLOG.md](docs/en/IMPLEMENTATION-BACKLOG.md) | [IMPLEMENTATION-BACKLOG.md](docs/IMPLEMENTATION-BACKLOG.md) |

## Struktur repositori

```text
cmd/            Executable: server, worker, agent, quarantine, advisory, backup, upgrade, alat penerbit
internal/       Paket domain dan infrastruktur (auth, agents, jobs, detection, uploads, licensing, ...)
web/            Dasbor React + TypeScript + Vite
migrations/     Migrasi PostgreSQL
packaging/      Paket Debian, unit systemd, dan helper
api/            Kontrak OpenAPI
config/         Baseline konfigurasi bawaan
scripts/        Helper build, migrasi, pembuatan tipe API, dan pengujian
tests/          Fixture integrasi, packaging, keamanan, corpus, benchmark, dan database
docs/           Dokumentasi Bahasa Inggris di docs/en/, dokumentasi Bahasa Indonesia di docs/
```

## Keamanan

HeemalScan adalah produk keamanan, sehingga batas kepercayaannya didokumentasikan secara eksplisit:

- **Dasbor dan API:** HTTPS, cookie `Secure`/`HttpOnly`/`SameSite`, perlindungan CSRF, hash kata sandi Argon2id, MFA TOTP dengan kode pemulihan sekali pakai, RBAC di sisi server, dan capability dengan cakupan target.
- **Komunikasi agent:** mTLS keluar dengan CA per instalasi, rotasi dan pencabutan sertifikat, serta allowlist target.
- **Isolasi:** worker berjalan dengan UID/GID khusus, batas cgroup v2, Landlock, dan seccomp; kode proyek tidak dieksekusi selama pemindaian.
- **Integritas:** paket aturan/pembaruan bertanda tangan, backup `age` terenkripsi dengan manifest SHA-256, upgrade bertanda tangan dengan snapshot pra-upgrade, dan kunci lisensi Ed25519 yang tetap di sisi penerbit.
- **Penanganan data:** nilai secret disamarkan pada bukti dan log; source code lengkap tetap di host agent dan hanya bukti minimum yang disinkronkan; upload dasbor memakai staging privat; dasbor tidak memuat analytics atau aset runtime pihak ketiga.

Beberapa batas memang dinyatakan terbuka: karantina tidak menghentikan proses yang sudah berjalan, audit tingkat aplikasi tidak kebal manipulasi oleh administrator database, dan katalog hash bawaan repository tidak berisi hash malware nyata; rilis melampirkan katalog bertanda tangan dari feed Aprensec gratis berlisensi CC0-1.0, dan operator dapat mengimpor sumber terverifikasi sendiri dengan `catalog add` atau `catalog fetch`. Lihat [panduan arsitektur](docs/ARCHITECTURE.md) dan [catatan validasi](docs/VALIDATION.md) untuk detailnya.

Untuk melaporkan kerentanan, ikuti [SECURITY.md](SECURITY.md) dan hindari membuka issue publik yang memuat detail eksploitasi.

## Status proyek

- **Versi:** `0.10.0` (implementasi MVP yang mencakup HS001–HS036).
- **Tervalidasi pada:** VM Ubuntu 26.04 LTS amd64 serta build amd64/arm64 (uji asap dasar arm64 via QEMU), dan VM Debian 13 amd64, mencakup lifecycle paket, backup/restore, upgrade/rollback, scan paralel, binary uji Go dengan race detector, suite keamanan HS026, dan pembaruan advisori OVAL daring. Lihat [docs/VALIDATION.md](docs/VALIDATION.md) untuk bukti dan celah yang tersisa.
- **Keterbatasan yang diketahui:**
  - Jalur impor/distribusi katalog signature hash sudah siap, termasuk `catalog fetch` dan katalog rilis bertanda tangan untuk feed Aprensec gratis berlisensi CC0-1.0, tetapi katalog bawaan di repository tidak berisi hash malware nyata; fixture memakai hash sintetis.
  - Pembaruan advisori daring bersifat opt-in dan membutuhkan akses jaringan; paket offline bertanda tangan juga didukung.
  - Satu instalasi pusat melayani satu organisasi; Ubuntu 26.04 (amd64/arm64) dan Debian 13 (amd64) menjadi target lifecycle tervalidasi. Paket RPM diuji untuk instalasi paket dan binary di container Fedora 43; validasi lifecycle systemd penuh di Fedora/RHEL serta distribusi Linux lain masih menjadi tindak lanjut.

## Berkontribusi

Kontribusi sangat diterima. Baca [CONTRIBUTING.md](CONTRIBUTING.md) dan [changelog](CHANGELOG.md) sebelum membuka pull request. Secara ringkas:

1. Buka issue untuk mendiskusikan perubahan besar terlebih dahulu.
2. Jaga perubahan agar konsisten dengan struktur paket dan model keamanan yang ada.
3. Jalankan `npm run check` dan pengujian Linux/VM yang relevan sebelum mengirim perubahan; lihat [indeks suite pengujian](tests/README.md) untuk daftar suite.
4. Jangan pernah meng-commit sampel malware nyata, private key, kredensial produksi, atau data pelanggan; gunakan fixture sintetis di `tests/`.

Dengan berkontribusi, Anda menyetujui bahwa kontribusi dilisensikan di bawah Apache License 2.0 sesuai [LICENSE](LICENSE). Partisipasi komunitas diatur oleh [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Lisensi

HeemalScan dilisensikan di bawah **Apache License 2.0**. Lihat [LICENSE](LICENSE) dan [NOTICE](NOTICE). Komponen pihak ketiga dan lisensinya tercantum di [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) dan [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).
