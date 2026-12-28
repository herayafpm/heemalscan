# Uji kegagalan dan keamanan HS026

> **Bahasa Indonesia** | [English](README.en.md)

Suite ini menjalankan integrasi HTTPS dan mTLS dengan PostgreSQL, worker Linux, watcher, dan helper karantina. Runner menyiapkan cluster database baru dengan socket Unix privat, cgroup v2 tersendiri, dan filesystem sementara untuk skenario lintas perangkat. Setiap suite HTTPS memperoleh salinan skema migrasi yang kosong. Runner gagal jika sebuah suite wajib dilewati.

## Cara menjalankan

Bangun fixture dari root repo dengan versi Go dan Node proyek. Script menghasilkan executable Linux untuk arsitektur host (atau override `GOARCH`) serta SQL migrasi dari sumber yang sama.

```sh
bash tests/security/build.sh .cache/security-fixtures
```

Jalankan pada Ubuntu 26.04 amd64 atau arm64 dengan paket PostgreSQL dan cgroup v2 yang menyediakan pengontrol CPU, memori, dan PID. Ruang bebas pada filesystem `/var/tmp` harus memenuhi cadangan worker uji sebesar 1 GiB dan 1% dari kapasitas filesystem. Gunakan lingkungan uji terpisah. Runner memerlukan root untuk menjalankan worker dengan UID terpisah, membuat cgroup, dan memasang tmpfs untuk pengujian karantina lintas filesystem.

```sh
sudo bash tests/security/run.sh .cache/security-fixtures
```

`HS026 security and failure fixtures passed.` menandai selesainya seluruh suite. Setelah itu runner menghentikan cluster fixture dan membongkar filesystem serta cgroup sementara. [Cakupan dan hasil](../../docs/VALIDATION.md#validasi-kegagalan-dan-keamanan-hs026) · [Uji upgrade dan pemulihan paket](../../docs/UPGRADE.md)

Untuk turut menguji pembaruan daring, jalankan `sudo env HEEMALSCAN_TEST_ONLINE_ADVISORIES=ubuntu-2604-oci bash tests/security/run.sh .cache/security-fixtures`. Pengujian mengunduh feed publik dan mengaktifkannya pada database uji baru. Gunakan `osv-npm` untuk menguji npm, atau nilai `1` untuk menguji seluruh sumber yang didukung.
