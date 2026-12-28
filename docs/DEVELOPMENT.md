# Pengembangan HeemalScan

> **Bahasa Indonesia** | [English](en/DEVELOPMENT.md)

Mode fondasi menyediakan dashboard lokal, API status, health endpoint, dan build native serta Linux amd64. Gunakan [panduan autentikasi](AUTHENTICATION.md) untuk menjalankan mode akun dengan PostgreSQL dan HTTPS. Tanpa PostgreSQL, status perlindungan bernilai `not_active`; setelah PostgreSQL, TLS, agent, dan target dikonfigurasi, status berubah menjadi `per_target` sesuai kebijakan tiap target.

## Toolchain

- Go 1.27 dengan toolchain proyek 1.27.4, diunduh otomatis oleh Go bila belum tersedia.
- Node.js 22.22.1, npm 11.12.1; versi Node dicatat di `.node-version`.
- React 19.3.1, TypeScript 7.1.2, dan Vite 8.4.6, dikunci melalui package-lock.json.
- Mode akun memakai pgx untuk PostgreSQL dan golang.org/x/crypto untuk Argon2id. Mode fondasi berjalan tanpa PostgreSQL.

Periksa kompatibilitas lint dan build sebelum menaikkan versi yang dikunci.

## Instalasi dependency dan pemeriksaan

Jalankan dari root proyek:

```sh
npm ci
npm run check
```

`check` membangun frontend, memeriksa format, menjalankan go vet/ESLint/TypeScript, menjalankan unit test Go, frontend, dan skrip Node (`sbom`, `refresh-aprensec`, `apt-repo`), membangun tujuh executable native (`server`, `worker`, `agent`, `quarantine`, `advisory`, `backup`, `upgrade`), dan melakukan smoke test HTTP pada port sementara. Smoke test menutup server miliknya setelah selesai. Tiga executable penerbit dibangun terpisah lewat `build:issuer` / `build:issuer:linux`.

Dashboard disertakan ke executable server dengan Go embed. Karena itu frontend harus dibangun sebelum menjalankan `go test`, `go run`, atau `go build` secara langsung pada checkout bersih. Perintah npm build/check/test sudah menangani prasyarat tersebut.

## Menjalankan lokal

Mode pengembangan dua terminal:

```sh
npm run build:web
npm run dev:server
```

Pada terminal kedua:

```sh
npm run dev
```

Buka http://127.0.0.1:5173. Vite memproksikan `/api` dan `/health` ke backend 127.0.0.1:8080. Frontend diperbarui otomatis; backend perlu dijalankan ulang setelah perubahan Go. Tidak ada kredensial yang diperlukan untuk mode pengembangan ini.

Untuk memeriksa hasil build yang benar-benar dilayani Go:

```sh
npm run build
```

Pada Windows:

```powershell
.\dist\win32-x64\heemalscan-server.exe
```

Pada Linux amd64 setelah build native:

```sh
./dist/linux-x64/heemalscan-server
```

Buka http://127.0.0.1:8080. Dashboard tertanam dalam executable. Gunakan `--listen 127.0.0.1:8090` untuk mengganti port dashboard dan Ctrl+C untuk menghentikannya. Gunakan [listener HTTPS agent](AGENT-ENROLLMENT.md) untuk komunikasi antarmesin.

## Build target Linux

```sh
npm run build:linux
```

Artefak berada di `dist/linux-amd64/` dan, untuk `npm run build:linux:arm64`, di `dist/linux-arm64/`. Go memakai GOOS=linux, GOARCH=amd64 atau arm64, CGO_ENABLED=0 hanya pada proses build; environment pengguna tidak diubah permanen. Artefak tidak diberi tanda tangan rilis pada HS001. SHA256SUMS hanya membantu memeriksa integritas lokal, bukan keaslian penerbit.

Build pelanggan memuat server, agent, worker, helper karantina, utilitas paket advisori, backup, dan upgrade. CLI lisensi, layanan aktivasi penerbit, dan `heemalscan-update-package` dibangun lewat `npm run build:issuer` untuk platform pengembangan, `npm run build:issuer:linux` untuk Linux amd64, atau `npm run build:issuer:linux:arm64` untuk Linux arm64. Build Linux penerbit tersimpan di `dist/issuer/linux-amd64/` atau `dist/issuer/linux-arm64/`. Distribusikan artefak dari daftar `SHA256SUMS` masing-masing build. `npm run sbom` membuat SBOM CycloneDX/SPDX dari binary yang dibangun, dan `npm run apt:repo -- --out DIR --gpg-home GNUPGHOME dist/deb dist/deb-arm64` membuat repositori APT bertanda tangan. [Pendaftaran agent](AGENT-ENROLLMENT.md) · [Paket pembaruan](DATABASE-API.md#paket-pembaruan-bertanda-tangan)

## Status dan kesehatan

| Endpoint | Perilaku fondasi |
| --- | --- |
| GET /health/live | 200 ketika proses melayani HTTP |
| GET /health/ready | 200 jika database dan antrean dapat diakses. Mode fondasi memberi 503. |
| GET /api/v1/system/status | Versi, komponen, waktu pemeriksaan, dan `protection` (`not_active` pada mode fondasi, `per_target` setelah agent dan target aktif) |
| GET / | Ringkasan dashboard |
| GET /setup | Kesiapan instalasi, tanpa mutasi konfigurasi |

Liveness memeriksa proses HTTP. Readiness memeriksa database dan antrean. Dashboard menampilkan status perlindungan secara terpisah.

## Perintah pemeliharaan

| Perintah | Tujuan |
| --- | --- |
| npm run format | gofmt dan Prettier pada source/config build |
| npm run format:check | Pemeriksaan format tanpa mengubah file |
| npm run lint | go vet, ESLint, dan pemeriksaan tipe |
| npm test | Unit test Go dan frontend (`node --test`), membangun frontend bila belum tersedia |
| npm run smoke | Smoke test binary native yang sudah dibangun |
| npm run check | Validasi menyeluruh: kontrak API, build frontend, format, lint, unit test Go/frontend, build native, smoke test |
| npm run build:linux | Build Linux amd64 |
| npm run build:linux:arm64 | Build Linux arm64 |
| npm run package:deb | Paket `.deb` amd64 dari `dist/linux-amd64` |
| npm run package:deb:arm64 | Paket `.deb` arm64 dari `dist/linux-arm64` |
| npm run package:rpm | Paket `.rpm` x86_64 dari `dist/linux-amd64` |
| npm run package:rpm:aarch64 | Paket `.rpm` aarch64 dari `dist/linux-arm64` |
| npm run sbom | SBOM CycloneDX/SPDX di `dist/sbom/` |
| npm run build:issuer:linux | Build Linux amd64 untuk CLI penerbit, layanan aktivasi, dan pengubah paket |
| npm run build:issuer:linux:arm64 | Build Linux arm64 untuk CLI penerbit, layanan aktivasi, dan pengubah paket |

CI push/PR (`.github/workflows/ci.yml`) berjalan di runner Ubuntu 24.04 dengan PostgreSQL 16 dan telah lulus sejak commit `151a2c8` (1 Desember 2026). CI tersebut memeriksa kontrak API, build frontend, format, lint, unit test, race detector, build Linux amd64, build penerbit, paket `.deb`, checksum, serta uji migrasi dan integrasi HTTPS. Runner 24.04 bukan pengganti gate rilis: workflow `Release gate Ubuntu 26.04` (`.github/workflows/release-gate.yml`) dijalankan manual (`workflow_dispatch`) atau lewat tag rilis pada runner Ubuntu 26.04 dengan PostgreSQL 18 untuk mengulang pemeriksaan yang sama sebagai gate sebelum distribusi. Suite `tests/security`, `tests/packaging` berbasis VM, corpus sandbox, dan benchmark tetap dijalankan manual pada VM/WSL Ubuntu 26.04 sesuai runbook masing-masing. Tag `v*` juga memicu `Release gate Ubuntu 26.04`, sedangkan publikasi GitHub Release memicu `.github/workflows/release.yml` untuk membangun, menandatangani `SHA256SUMS` dengan Sigstore, membuat attestation provenance, dan melampirkan paket `.deb`, binary penerbit, lisensi, serta `SHA256SUMS` ke rilis. Workflow `.github/workflows/codeql.yml` menjalankan pemindaian CodeQL untuk Go dan JavaScript/TypeScript.

## Batas dan keamanan development

Dashboard mendengarkan pada IP loopback. Listener agent yang terpisah memakai HTTPS dan dapat diaktifkan pada alamat yang dapat dijangkau VPS. Mode akun memerlukan HTTPS dan sertifikat yang cocok dengan alamat dashboard. File private key, identitas agent, binary build, dan node_modules diabaikan Git. Gunakan kunci khusus untuk fixture.

Default dari `config/defaults.example.json` disertakan pada saat build. Gunakan [halaman pengaturan atau API](CONFIGURATION.md) untuk mengubah override di PostgreSQL. Antrean agent, helper karantina, unit systemd, dan installer didokumentasikan pada panduan masing-masing.
