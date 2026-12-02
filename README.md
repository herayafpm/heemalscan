# HeemalScan

HeemalScan adalah platform keamanan self-hosted untuk memindai file dan proyek, memantau perubahan pada server Linux, mengarantina malware, serta mengelola temuan kerentanan dan tindak lanjutnya.

Status implementasi mencakup PostgreSQL, autentikasi, pengaturan, audit, komunikasi agent mTLS, antrean persisten, sandbox worker Linux, serta inspeksi file dan arsip dengan aturan deteksi dasar. Dashboard HTTPS mengelola akun, agent, target, pekerjaan scan, dan upload privat. Agent Linux menjalankan autoscan direktori dan mengirim metadata temuan serta metrik kesehatan ke pusat. Halaman **Karantina** mengelola pemulihan, whitelist per target, dan penghapusan salinan karantina. [Panduan dashboard operasional](docs/TARGET-SANDBOX.md#temuan-dan-kesehatan-agent)

Upload privat dan CLI agent memeriksa layer serta menginventarisasi paket aplikasi dalam arsip Docker dan OCI. Dashboard mencocokkan paket arsip dengan katalog advisori lokal saat upload dipindai. [Panduan arsip Docker](docs/TARGET-SANDBOX.md#arsip-image-docker) · [Panduan arsip OCI](docs/TARGET-SANDBOX.md#arsip-image-oci) · [Paket dan advisori image](docs/TARGET-SANDBOX.md#paket-dan-advisori-image)

Halaman **Target** menampilkan inventaris dependency PHP, npm, dan Python, dengan bukti lockfile, metadata terpasang, dan runtime CLI host yang dipisahkan. [Panduan inventaris](docs/TARGET-SANDBOX.md#inventaris-dependency-dan-runtime)

Halaman **Advisori** menampilkan status OSV Packagist, PyPI, dan npm serta OVAL untuk image Ubuntu 26.04. Administrator dapat mengimpor paket offline dan mengganti dataset aktif melalui rollback. [Panduan pembaruan advisori](docs/DATABASE-API.md#pembaruan-data-advisori)

Dari **Target → Buka kerentanan**, lihat kecocokan advisori Packagist, PyPI, dan npm, bukti versi, serta akhir dukungan upstream untuk seri PHP, Node.js, dan Python yang tercakup. Pusat mencocokkan ulang target saat inventaris atau dataset aktif berubah. [Panduan pencocokan](docs/TARGET-SANDBOX.md#pencocokan-kerentanan)

Setiap temuan kerentanan dapat memiliki penanggung jawab, tenggat, tindakan mitigasi, penerimaan risiko sementara, dan verifikasi sesudah upgrade manual. [Panduan perbaikan](docs/TARGET-SANDBOX.md#panduan-dan-rencana-perbaikan)

Pusat dapat memeriksa lisensi Ed25519 yang terikat ke instalasi. CLI penerbit terpisah mengelola penerbitan, perpanjangan, transfer, dan pencabutan. [Operasi lisensi offline](docs/DATABASE-API.md#penerbitan-dan-verifikasi-lisensi-offline)

Halaman **Lisensi** mendukung impor offline dan aktivasi online. Pusat memeriksa masa berlaku dan kuota saat mendaftarkan agent. [Aktivasi dan kuota](docs/DATABASE-API.md#aktivasi-lisensi-dan-kuota-agent)

Halaman **Pembaruan** mengimpor paket aturan, advisori, dan software bertanda tangan berdasarkan hak lisensi. Aturan terpilih diterapkan pada pemindaian pusat dan dikirim ke agent. [Paket pembaruan](docs/DATABASE-API.md#paket-pembaruan-bertanda-tangan)

Pusat dan agent tersedia sebagai paket `.deb` terpisah untuk Ubuntu Server 26.04 LTS amd64. Gunakan panduan untuk penyiapan PostgreSQL, TLS, systemd, dan pendaftaran agent dalam mode standalone atau multi-VPS. [Instalasi native](docs/INSTALLATION.md)

Paket native mendukung backup terenkripsi pusat dan agent, timer harian setelah penyiapan, pemeriksaan cakupan per host, dan pemulihan ke instalasi bersih. [Backup dan restore](docs/BACKUP-RESTORE.md)

Upgrade paket native memverifikasi rilis bertanda tangan, menunggu pekerjaan aktif, merekam snapshot pra-upgrade, dan memeriksa kandidat sebelum membuka operasi. [Upgrade dan rollback](docs/UPGRADE.md)

## Menjalankan fondasi

```sh
npm ci
npm run check
npm run dev:server
```

Buka http://127.0.0.1:8080 untuk dashboard yang dilayani Go. Server fondasi hanya menerima binding loopback. Mode tanpa database menampilkan readiness 503. Readiness menjadi 200 saat PostgreSQL dan antrean terkonfigurasi dan dapat dihubungi.

Lihat [panduan pengembangan](docs/DEVELOPMENT.md) untuk mode hot reload, build Linux amd64, lokasi executable, dan batas keamanan tahap ini. Pengujian fungsi dan keamanan tercatat di [catatan validasi](docs/VALIDATION.md). Pengukuran pada lab Ubuntu 26.04 tercatat di [laporan benchmark](docs/BENCHMARK.md).

## Dokumentasi pengembangan

1. [Spesifikasi MVP](docs/MVP-SPEC.md) menjelaskan cakupan, alur pengguna, kebijakan, konfigurasi, dan lisensi.
2. [Arsitektur teknis](docs/ARCHITECTURE.md) menjelaskan komponen, data, komunikasi agent, serta batas keamanan.
3. [Backlog implementasi](docs/IMPLEMENTATION-BACKLOG.md) menetapkan urutan pengerjaan, dependensi, dan kriteria penerimaan.
4. [Konfigurasi default](config/defaults.example.json) memuat baseline yang disertakan pada saat build.
5. [Dependency dan lisensi pustaka](docs/DEPENDENCIES.md) mencatat versi dan komponen runtime yang dibundel.
6. [Migrasi dan kontrak API](docs/DATABASE-API.md) memuat cara memasang skema, menghasilkan tipe klien, dan menguji database.
7. [Autentikasi](docs/AUTHENTICATION.md) memuat cara mengaktifkan akun admin, MFA, sesi, dan akses target.
8. [Konfigurasi dan audit](docs/CONFIGURATION.md) memuat pewarisan pengaturan, revisi, dan audit.
9. [Pendaftaran agent](docs/AGENT-ENROLLMENT.md) memuat konfigurasi listener HTTPS dan CLI Linux.
10. [Antrean pekerjaan](docs/JOB-QUEUE.md) memuat lease, pembatalan, jadwal offline, dan pengiriman hasil.
11. [Target dan sandbox Linux](docs/TARGET-SANDBOX.md) memuat persetujuan lokal, pembatasan worker, autoscan, dan [upload privat](docs/TARGET-SANDBOX.md#upload-privat-lewat-dashboard).
12. [Paket aturan dan signature](docs/SIGNATURES.md) memuat batas aturan, cara menyusun signature hash, dan penerbitan lewat paket bertanda tangan.
13. [Notifikasi keluar](docs/NOTIFICATIONS.md) memuat saluran webhook dan email, peristiwa, verifikasi tanda tangan, dan percobaan ulang.

Jika ada perbedaan, spesifikasi MVP menjadi acuan perilaku produk. Perubahan keputusan harus memperbarui spesifikasi, backlog, dan konfigurasi terkait dalam perubahan yang sama.

## Keputusan utama

| Bagian | Pilihan |
| --- | --- |
| Sistem operasi pertama | Ubuntu Server 26.04 LTS, amd64 |
| Backend, worker, agent, mesin deteksi | Go |
| Dashboard | TypeScript, React, Vite |
| Database pusat | PostgreSQL |
| Aturan deteksi | JSON/YAML tervalidasi dan berversi |
| Parser kode | Tree-sitter sesuai kebutuhan, dimulai setelah deteksi dasar |
| Bentuk pemasangan | Standalone atau pusat dengan banyak agent |
| Kepemilikan | Satu organisasi per instalasi pusat |

Upload pada aplikasi target langsung masuk. Pemindaian dilakukan setelah penulisan stabil; deteksi dapat memicu karantina. Alur ini memiliki jeda ketika file mungkin sudah dapat digunakan sebelum dikarantina. HeemalScan tidak mengklaim mencegah eksekusi yang sudah terjadi.

Pembaruan data kerentanan otomatis. Upgrade runtime, framework, dependency proyek, dan perubahan konfigurasi target tetap dilakukan operator. Produk tidak menjalankan kode proyek selama pemindaian awal.
