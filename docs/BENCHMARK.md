# Benchmark rilis MVP HS027

> **Bahasa Indonesia** | [English](en/BENCHMARK.md)

## Lingkungan

- Enam VM KVM Ubuntu 26.04.1 amd64 dengan kernel `7.0.0-44-generic`. Pusat memakai 2 vCPU/4 GiB. Lima agent memakai 2 vCPU/2 GiB per VM. Seluruh VM berjalan pada AMD Ryzen 5 4600G yang sama melalui KVM di Ubuntu WSL2 dan berbagi CPU serta penyimpanan fisik.
- Paket `.deb` `0.1.0~dev`, engine `0.1.0-dev`, PostgreSQL 18, ext4 pada disk virtual QCOW2 24 GiB, TLS untuk dashboard, serta mTLS untuk agent. Lisensi fixture berlangganan memberi kuota lima agent. Aturan uji bertanda tangan menambahkan SHA-256 untuk teks sintetis pada baseline.
- Batas worker agent sebesar 50% dari satu core, 512 MiB, dan 64 PID. Jeda kestabilan file sebesar dua detik. Kebijakan auto-karantina diaktifkan pada target upload pengujian. [Panduan menjalankan ulang](../tests/benchmark/README.md)

## Cara pengukuran

- Pemindaian penuh melewati cache aplikasi dan meminta pekerjaan lewat API dashboard. Durasi mencakup pemrosesan `sync` pada agent termasuk klaim, pemindaian, dan penyerahan hasil ke pusat. Throughput membagi jumlah file yang memperoleh hash dengan durasi itu. PNG ikut dihitung jika SHA-256 tercatat dan diberi status cakupan analisis konten tersendiri. Cache penyimpanan OS mengikuti kondisi VM saat fixture disiapkan.
- Uji cache membandingkan waktu observasi per path sebelum dan sesudah quick scan. Untuk dataset cache yang lebih kecil daripada kapasitas cache, observasi yang bertahan dengan timestamp yang sama dihitung sebagai hit.
- Upload lokal selesai saat rename atomik selesai setelah isi ditulis dan file ditutup. Karantina lokal dikonfirmasi ketika jurnal agent berstatus `contained`, jalur sumber sudah kosong, dan hash blob cocok. Penyerahan ke pusat dikonfirmasi dari tanda terima yang tersimpan di SQLite. p50/p95/p99 memakai nearest rank atas satu latensi per file.
- CPU dan RAM berasal dari sampel `/proc/stat` dan `/proc/meminfo` di setiap VM. CPU dinyatakan sebagai persentase dari kedua vCPU. RAM adalah `MemTotal - MemAvailable`. Backlog karantina menghitung tindakan lokal yang telah ditahan dan masih menunggu tanda terima pusat.

## Scan penuh lima agent

Setiap target berisi 10.000 file sintetis atau 29.912.820 byte. Campuran per target terdiri dari 3.000 PHP, 2.500 JavaScript, 2.000 Python, 2.400 aset JSON, dan 100 PNG. Distribusi ukuran per target terdiri dari 100 file 69 B, 6.930 file 512 B, 2.475 file 4 KiB, dan 495 file 32 KiB.

| Agent | File dengan SHA-256 | Durasi | File/detik | CPU rata-rata | RAM puncak | Backlog observasi akhir |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 10.000 | 675,13 dtk | 14,81 | 31,61% | 371 MiB | 100 |
| 2 | 10.000 | 677,52 dtk | 14,76 | 31,23% | 375 MiB | 100 |
| 3 | 10.000 | 677,82 dtk | 14,75 | 31,99% | 374 MiB | 100 |
| 4 | 10.000 | 675,63 dtk | 14,80 | 31,51% | 374 MiB | 100 |
| 5 | 10.000 | 672,13 dtk | 14,88 | 31,35% | 390 MiB | 100 |

Lima agent menghitung hash 50.000 file dengan throughput agregat sekitar 73,8 file/detik. Pusat rata-rata menggunakan 5,5% CPU dan mencapai RAM 569 MiB. Setiap job melaporkan `partial` sesuai cakupan PNG. Worker memakai aturan `1.0.27` dan batas cgroup tercatat pada setiap agent.

Percobaan awal menemukan bahwa sandbox systemd agent membuat lokasi sementara default hanya-baca. Launcher paket kini memilih direktori state privat untuk staging verifikasi aturan bertanda tangan. Setelah paket dipasang ulang dan semua file fixture telah melewati jeda kestabilan, lima agent menyelesaikan pemindaian penuh dengan aturan yang aktif. Pengukuran memakai cache aplikasi yang dilewati oleh profil `full`. Data fixture telah dibaca pada percobaan awal sehingga cache OS dapat berisi data tersebut.

## Scan 100.000 file pada satu agent

Satu target berisi 299.128.200 byte dengan proporsi jenis dan ukuran yang sama seperti fixture 10.000 file. Pusat menerima hasil **100.000/100.000 file dengan SHA-256** dalam 2.073,20 detik atau 34 menit 33 detik. Throughput tercatat 48,23 file/detik dengan aturan `1.0.28`. Job berstatus `partial` sesuai cakupan PNG.

| VM | Sampel | CPU rata-rata | CPU puncak sampel | RAM puncak | Disk kosong awal |
| --- | ---: | ---: | ---: | ---: | ---: |
| Pusat | 385 | 2,13% | 16,42% | 575 MiB | 21,20 GiB |
| Agent 1 | 385 | 25,74% | 44,62% | 441 MiB | 20,82 GiB |

Backlog akhir sebanyak 1.084 observasi. Seluruhnya berstatus `unsupported`, dengan 1.000 berasal dari target 100.000 file dan 84 tersisa dari target sebelumnya. Hasil job dan backlog observasi adalah dua pengukuran terpisah. Uji waktu pengosongan antrean tercatat pada skenario burst karantina.

## Cache quick scan

| Kondisi dengan paket yang diperbaiki | File dengan SHA-256 | Hit | Durasi |
| --- | ---: | ---: | ---: |
| Quick scan pertama pada target baru | 1.000 | 0/1.000 | 24,06 dtk |
| Quick scan kedua tanpa perubahan file | 1.000 | 1.000/1.000 | 0,40 dtk |

Percobaan awal menghasilkan nol hit karena setiap `systemd-run` memberi path cgroup sementara yang berbeda. Identitas cache sekarang mengabaikan nama cgroup. Konfigurasi resource, aturan, bukti identitas file, dan identitas executable worker tetap masuk validasi cache. Uji regresi Linux memverifikasi bahwa penggantian worker tetap membatalkan cache. Uji ulang cache memakai aturan `1.0.28`, dan sebagian waktunya beririsan dengan scan satu agent pada VM terpisah.

## Latensi upload dengan antrean kosong

Setiap sampel menunggu tanda terima pusat sebelum file berikutnya dipublikasikan. Agent memakai aturan `1.0.28` untuk dua ukuran fixture dan memverifikasi hash blob pada setiap sampel.

| Ukuran file | Sampel | p50 lokal | p95 lokal | p99 lokal | p50 pusat | p95 pusat | p99 pusat |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 41 B | 40 | 2,486 dtk | 2,714 dtk | 5,005 dtk | 4,993 dtk | 5,121 dtk | 6,990 dtk |
| 1 MiB | 20 | 2,494 dtk | 2,749 dtk | 3,416 dtk | 4,972 dtk | 5,055 dtk | 5,112 dtk |

Target eksperimen **p95 karantina lokal ≤ 5 detik** terpenuhi pada kedua ukuran. Backlog karantina memuncak pada satu item di setiap seri. Ketelitian pengamatan lokal dan pusat mengikuti interval polling 25 ms dan 100 ms.

## Burst dan pemulihan koneksi

Seratus file 41 B dipublikasikan ke target proyek dalam 0,622 detik. Semua file memperoleh konfirmasi karantina lokal dan tanda terima dari pusat.

| Titik akhir | p50 | p95 | p99 |
| --- | ---: | ---: | ---: |
| Karantina lokal | 9,654 dtk | 16,692 dtk | 17,898 dtk |
| Tanda terima pusat | 62,823 dtk | 117,565 dtk | 122,583 dtk |

Backlog tanda terima mencapai 84 item dan habis 104,474 detik setelah karantina lokal terakhir. Uji upload dashboard terpisah mengirim 100 permintaan dengan hingga 20 permintaan bersamaan dari satu akun. Sistem menerima dan menyelesaikan 3 upload serta mengembalikan HTTP 429 untuk 97 permintaan sesuai kuota antrean akun.

Pusat dihentikan selama 10,605 detik pada uji pemulihan. Keempat file uji tetap berada di folder asal dengan alasan `quarantine_policy_unavailable`. Setelah pusat kembali siap, karantina lokal terakhir teramati 0,648 detik kemudian dan seluruh tanda terima pusat teramati setelah 3,191 detik.

## Gate rilis MVP

HS027 lulus pada profil lab ini. Pengukuran mencakup lima agent bersamaan, target tunggal 100.000 file, cache quick scan, upload serial, burst, dan pemulihan koneksi. Sampling cgroup agent mencatat `cpu.max=50000 100000`, `memory.max=536870912`, dan `pids.max=64`. Regresi 15 suite HS026 dijalankan ulang setelah koreksi cache. `npm run check`, build Linux amd64, paket `.deb`, dan verifikasi checksum juga lulus. [Validasi fungsi dan keamanan](VALIDATION.md) · [Panduan pengulangan](../tests/benchmark/README.md)

## Batas dukungan

Profil ini membuktikan perilaku pada fixture dan perangkat uji yang dicatat. Kapasitas riil bergantung pada ukuran file, format, aturan aktif, latensi penyimpanan, serta beban agent dan pusat. Agent memangkas cache observasi menuju 8.192 baris setiap 256 observasi. Hasil hit pada target 1.000 file berlaku untuk data yang muat di cache bersama agent.

Mesin MVP mendukung target direktori dan proyek Linux serta upload privat dashboard. Analisis bahasa utama mencakup PHP, JavaScript, TypeScript, dan Python dengan aturan pola yang tersedia. Pemindaian image Docker, audit OS penuh, dan pemindaian website aktif tercatat dalam backlog lanjutan. [Cakupan dan batas scanner](TARGET-SANDBOX.md) · [Backlog](IMPLEMENTATION-BACKLOG.md#di-luar-gate-mvp)
