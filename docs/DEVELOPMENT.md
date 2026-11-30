# Pengembangan HeemalScan

Mode fondasi menyediakan dashboard lokal, API status, health endpoint, dan build native serta Linux amd64. Gunakan [panduan autentikasi](AUTHENTICATION.md) untuk menjalankan mode akun dengan PostgreSQL dan HTTPS. Status perlindungan tetap belum aktif.

## Toolchain

- Go 1.27 dengan toolchain proyek 1.27.4, diunduh otomatis oleh Go bila belum tersedia.
- Node.js 22.22.1, npm 11.12.1; versi Node dicatat di `.node-version`.
- React 19.3.1, TypeScript 6.0.3, dan Vite 8.4.0, dikunci melalui package-lock.json.
- Mode akun memakai pgx untuk PostgreSQL dan golang.org/x/crypto untuk Argon2id. Mode fondasi berjalan tanpa PostgreSQL.

TypeScript 6.0 dipilih karena rentang dukungan typescript-eslint yang digunakan belum mencakup TypeScript 7. Jangan menaikkan versi tanpa memeriksa kompatibilitas lint dan build.

## Instalasi dependency dan pemeriksaan

Jalankan dari root proyek:

```sh
npm ci
npm run check
```

`check` membangun frontend, memeriksa format, menjalankan go vet/ESLint/TypeScript, menjalankan unit test Go, membangun enam executable native, dan melakukan smoke test HTTP pada port sementara. Smoke test menutup server miliknya setelah selesai.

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

Buka http://127.0.0.1:5173. Vite memproksikan `/api` dan `/health` ke backend 127.0.0.1:8080. Frontend diperbarui otomatis; backend perlu dijalankan ulang setelah perubahan Go. Tidak ada credential untuk tahap ini.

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

Artefak berada di `dist/linux-amd64/`. Go memakai GOOS=linux, GOARCH=amd64, CGO_ENABLED=0 hanya pada proses build; environment pengguna tidak diubah permanen. Artefak tidak diberi tanda tangan rilis pada HS001. SHA256SUMS hanya membantu memeriksa integritas lokal, bukan keaslian penerbit.

Build pelanggan memuat server, agent, worker, helper karantina, dan utilitas paket advisori. CLI lisensi, layanan aktivasi penerbit, dan `heemalscan-update-package` dibangun lewat `npm run build:issuer` untuk platform pengembangan, atau `npm run build:issuer:linux` untuk Linux amd64. Build Linux penerbit tersimpan di `dist/issuer/linux-amd64/`. Distribusikan artefak dari daftar `SHA256SUMS` masing-masing build. [Pendaftaran agent](AGENT-ENROLLMENT.md) · [Paket pembaruan](DATABASE-API.md#paket-pembaruan-bertanda-tangan)

## Status dan kesehatan

| Endpoint | Perilaku fondasi |
| --- | --- |
| GET /health/live | 200 ketika proses melayani HTTP |
| GET /health/ready | 200 jika database dan antrean dapat diakses. Mode fondasi memberi 503. |
| GET /api/v1/system/status | Versi, komponen, waktu pemeriksaan, dan protection=not_active |
| GET / | Ringkasan dashboard |
| GET /setup | Kesiapan instalasi, tanpa mutasi konfigurasi |

Liveness memeriksa proses HTTP. Readiness memeriksa database dan antrean. Dashboard menampilkan status perlindungan secara terpisah.

## Perintah pemeliharaan

| Perintah | Tujuan |
| --- | --- |
| npm run format | gofmt dan Prettier pada source/config build |
| npm run format:check | Pemeriksaan format tanpa mengubah file |
| npm run lint | go vet, ESLint, dan pemeriksaan tipe |
| npm test | Unit test Go, membangun frontend bila belum tersedia |
| npm run smoke | Smoke test binary native yang sudah dibangun |
| npm run check | Validasi menyeluruh fondasi |
| npm run build:linux | Build Linux amd64 |

CI menggunakan runner Ubuntu 24.04 untuk validasi fondasi dan cross-build Linux. Tes Ubuntu Server 26.04 nyata tetap menjadi gate terpisah sebelum rilis; runner 24.04 tidak menggantikannya. Workflow belum berjalan sampai repository dihubungkan ke layanan CI dan didorong ke remote.

## Batas dan keamanan development

Dashboard mendengarkan pada IP loopback. Listener agent yang terpisah memakai HTTPS dan dapat diaktifkan pada alamat yang dapat dijangkau VPS. Mode akun memerlukan HTTPS dan sertifikat yang cocok dengan alamat dashboard. File private key, identitas agent, binary build, dan node_modules diabaikan Git. Gunakan kunci khusus untuk fixture.

Default dari `config/defaults.example.json` disertakan pada saat build. Gunakan [halaman pengaturan atau API](CONFIGURATION.md) untuk mengubah override di PostgreSQL. Antrean agent, helper karantina, unit systemd, dan installer mengikuti tahap masing-masing.
