# Konfigurasi dan audit HeemalScan

Buka `/pengaturan` pada dashboard HTTPS setelah masuk sebagai administrator. Halaman menampilkan nilai efektif dan nilai warisan. Pilih cakupan global, agent, atau target. Cakupan agent dan target memakai UUID aset yang terdaftar. Pilih pengaturan untuk menyimpan override atau kembali ke nilai warisan.

## Cakupan dan revisi

Urutan penerapan dari prioritas terendah adalah default bawaan, global, agent, lalu target. Target tanpa agent mewarisi global. Server memakai [contoh default](../config/defaults.example.json) sebagai baseline bawaan. Perubahan melalui dashboard disimpan sebagai revisi PostgreSQL.

Pengaturan yang dapat diubah mencakup anggaran CPU dan memori, ukuran serta batas scan, pengecualian path, kuota, heartbeat, pembaruan advisory, retensi, dan rancangan jadwal backup. Masing-masing memiliki cakupan dan batas sendiri. Pengaturan keamanan dan klaim lisensi tidak termasuk override admin. Path pengecualian memakai path relatif yang bersih. Tujuan backup sementara memakai direktori lokal absolut.

Setiap simpan mengganti peta override pada cakupan itu. Klik **Gunakan nilai warisan** untuk menghapus override pada satu pengaturan. Perubahan yang sama dengan override tersimpan mempertahankan revisi. Perubahan yang membuat kombinasi efektif tidak valid ditolak, termasuk kombinasi global dengan override agent yang sudah tersimpan.

Versi persetujuan mencakup konfigurasi bawaan dan revisi pada semua tingkat yang berlaku bagi cakupan tersebut. Jika ada perubahan sejak halaman dibuka, simpan akan mendapat konflik 409. Muat ulang pengaturan dan tinjau nilai baru sebelum mencoba lagi.

## Backup dan audit

Pengisian tujuan backup mengubah status menjadi menunggu verifikasi. Aktivasi tersedia setelah implementasi verifikasi tujuan dan pemulihan pada tahap backup. Pengaturan jadwal, retensi, dan batas pekerjaan sudah dapat disimpan. Pelaksanaannya mengikuti komponen terkait, termasuk sinkronisasi serta acknowledgement dari agent.

Setiap perubahan konfigurasi mencatat ID admin, waktu, cakupan, nomor revisi, ID korelasi, dan perbedaan nilai efektif yang aman dilihat. Tujuan backup serta path pengecualian ditandai sebagai disamarkan. Revisi dan audit disimpan dalam satu transaksi. Halaman dan API audit memberi akses baca pada catatan konfigurasi.

## API

| Metode dan rute | Hasil |
| --- | --- |
| GET /api/v1/configuration/schema | Katalog pengaturan, batas, cakupan, dan nilai yang ditetapkan produk |
| GET /api/v1/configuration/{scope} | Revisi, versi, override, nilai warisan, dan nilai efektif |
| PUT /api/v1/configuration/{scope} | Ganti override dengan badan berisi expected_version dan overrides |
| GET /api/v1/audit-events | Riwayat perubahan konfigurasi dengan pagination |

Sertakan parameter `id` untuk cakupan agent atau target. Gunakan `overrides: {}` untuk mengembalikan seluruh cakupan ke warisan. PUT membutuhkan sesi admin, origin HTTPS yang sama, dan header `X-CSRF-Token`. Lihat [OpenAPI](../api/openapi.json) untuk rincian tipe.

Jalankan `npm run db:migrate` sebelum memulai server dengan PostgreSQL. Pengujian PostgreSQL lewat `bash scripts/test-auth.sh` juga menjalankan skenario konfigurasi dan audit.
