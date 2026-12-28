# Menjalankan benchmark HS027

> **Bahasa Indonesia** | [English](README.en.md)

Runner menggunakan instalasi `.deb` pada enam VM Ubuntu 26.04 amd64. Pusat mendapat 2 vCPU dan 4 GiB RAM. Lima agent masing-masing mendapat 2 vCPU dan 2 GiB RAM. Disk setiap VM berukuran virtual 24 GiB. SSH hanya diteruskan ke loopback host, sedangkan jaringan antar-VM memakai multicast pada loopback. Aplikasi berjalan dengan unit systemd paket dan mTLS.

## Siapkan lab

Gunakan host Linux dengan KVM, QEMU, `cloud-localds`, `genisoimage`, Python 3, OpenSSH, OpenSSL, dan curl. Siapkan citra cloud resmi Ubuntu 26.04 amd64 yang sudah diverifikasi, serta direktori `.deb` PostgreSQL 18 dan dependensinya untuk instalasi offline pada citra tersebut. Pilih direktori fixture baru di filesystem privat. Runner menulis kunci lab, disk VM, dan hasil ke direktori tersebut.

Bangun artefak dari root repo sesuai [panduan instalasi](../../docs/INSTALLATION.md). Siapkan `dist/deb/` dan executable `heemalscan-license-issuer` serta `heemalscan-update-package` di `dist/issuer/linux-amd64/`.

```sh
npm run build:linux
npm run build-issuer:linux
npm run package:deb
bash tests/benchmark/start-lab.sh "$UBUNTU_IMAGE" "$FIXTURE_DIR" "$POSTGRES_DEBS"
```

Perintah terakhir menjaga VM tetap berjalan. Setelah `Lab ready`, jalankan dari terminal lain.

```sh
bash tests/benchmark/prepare-center.sh "$FIXTURE_DIR"
python3 -B tests/benchmark/run.py --disposable "$FIXTURE_DIR" setup
python3 -B tests/benchmark/run.py --disposable "$FIXTURE_DIR" cold
python3 -B tests/benchmark/run.py --disposable "$FIXTURE_DIR" large
```

`setup` membuat admin dengan MFA, mengaktifkan lisensi fixture lima agent, mengimpor aturan bertanda tangan, dan mendaftarkan agent. `cold` menjalankan scan penuh pada lima target berisi masing-masing 10.000 file. `large` menjalankan uji cache kecil, upload lokal serial dan burst, pemulihan koneksi, lalu scan 100.000 file. Uji karantina memakai dua signature SHA-256 penanda teks inert dengan ukuran 41 B dan 1 MiB. Fase juga mengukur respons kuota untuk burst upload dashboard. Jalankan `cache` atau `uploads` secara terpisah setelah `cold` jika ingin melihat hasil fase itu lebih dulu.

Angka mentah tersimpan di `result.json`. Gunakan laporan [HS027](../../docs/BENCHMARK.md) untuk definisi metrik. Simpan `result.json` jika diperlukan, lalu buat file `stop` untuk menghentikan VM. Direktori lab juga berisi kredensial sementara yang perlu dibuang setelah pengujian.
