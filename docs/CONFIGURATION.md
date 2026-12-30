# Konfigurasi dan audit HeemalScan

> **Bahasa Indonesia** | [English](en/CONFIGURATION.md)

Buka `/pengaturan` pada dashboard HTTPS setelah masuk sebagai administrator. Halaman menampilkan nilai efektif dan nilai warisan. Pilih cakupan global, agent, atau target. Cakupan agent dan target memakai UUID aset yang terdaftar. Pilih pengaturan untuk menyimpan override atau kembali ke nilai warisan.

## Cakupan dan revisi

Urutan penerapan dari prioritas terendah adalah default bawaan, global, agent, lalu target. Target tanpa agent mewarisi global. Server memakai [contoh default](../config/defaults.example.json) sebagai baseline bawaan. Perubahan melalui dashboard disimpan sebagai revisi PostgreSQL.

Pengaturan yang dapat diubah mencakup anggaran CPU dan memori, ukuran serta batas scan, pengecualian path, kuota, heartbeat, pembaruan advisory, retensi, dan rancangan jadwal backup. Masing-masing memiliki cakupan dan batas sendiri. Pengaturan keamanan dan klaim lisensi tidak termasuk override admin. Path pengecualian memakai path relatif yang bersih. Tujuan backup sementara memakai direktori lokal absolut.

Setiap simpan mengganti peta override pada cakupan itu. Klik **Gunakan nilai warisan** untuk menghapus override pada satu pengaturan. Perubahan yang sama dengan override tersimpan mempertahankan revisi. Perubahan yang membuat kombinasi efektif tidak valid ditolak, termasuk kombinasi global dengan override agent yang sudah tersimpan.

Versi persetujuan mencakup konfigurasi bawaan dan revisi pada semua tingkat yang berlaku bagi cakupan tersebut. Jika ada perubahan sejak halaman dibuka, simpan akan mendapat konflik 409. Muat ulang pengaturan dan tinjau nilai baru sebelum mencoba lagi.

## Backup dan audit

Tujuan backup diisi dengan direktori lokal absolut; jadwal dan retensi dapat disimpan bersamaan. Status tujuan tetap menunggu verifikasi sampai bukti snapshot sukses tercatat dari helper backup paket. Setelah admin menjalankan `heemalscan-server-admin backup setup` pada host, bukti snapshot tercatat di pusat dan `backup.enabled` dapat diaktifkan lewat **Pengaturan**. Helper membaca tujuan, interval, retensi, dan status aktif dari konfigurasi pusat; penerima enkripsi age tetap berasal dari `backup.env` privat. Timer memakai interval yang diterapkan saat `backup setup`; jalankan `backup setup` lagi setelah mengubah interval. Dokumentasi operator ada di [Panduan backup dan restore](BACKUP-RESTORE.md).

## Status penerapan runtime

Setiap katalog pengaturan menyertakan `runtime` dengan nilai `applied`, `partial`, atau `pending`. Dashboard menampilkan status ini pada pilihan dan detail pengaturan.

- `applied`: nilai dipakai runtime, yaitu zona waktu dasbor, batas CPU/memori/disk/timeout/arsip, stabilitas dan rekonsiliasi, pengecualian path, mode serta kuota karantina, ambang agent tidak aktif, jadwal advisori, pembersihan audit berdasarkan `storage.audit_retention_days`, detail scan bersih, riwayat scan repositori Git terminal, dan ID pengiriman webhook Git berdasarkan `storage.scan_detail_retention_days` (observasi yang membawa temuan dipertahankan sebagai bukti), riwayat pengiriman notifikasi terminal berdasarkan `storage.operational_log_retention_days` (antrean `pending` dipertahankan), peringatan kuota staging upload berdasarkan `storage.quota_warning_percentages`, interval heartbeat agent dari heartbeat ack, kuota antrean offline agent dari `agent.offline_spool_quota_mib` lewat heartbeat ack (data yang sudah melebihi batas baru dipertahankan sampai ruang berkurang), retry job `agent.retry_initial_seconds`, `agent.retry_max_seconds`, dan `agent.retry_max_attempts`, pengaturan backup `backup.destination`, `backup.enabled`, `backup.interval_hours_after_setup`, dan `backup.retain_successful_snapshots` melalui helper backup paket dan verifikasi tujuan, serta concurrency `scan.full_scan_concurrency_per_agent` dan `scan.file_worker_concurrency_per_agent`. Concurrency penuh mengizinkan beberapa lease scan berjalan bersamaan per agent; concurrency worker file membatasi pemanggilan worker bersamaan lintas scan aktif, sementara penelusuran file dalam satu target tetap berurutan. Pembersihan retensi berjalan berkala setiap jam. Backoff retry mengikuti nilai efektif saat kegagalan atau lease habis, sedangkan batas percobaan disalin ke job baru saat dibuat.
- `partial`: tidak ada pengaturan katalog yang berstatus ini saat ini.
- `pending`: tidak ada pengaturan katalog yang berstatus ini saat ini.

Nilai `ui.timezone` berlaku pada pemuatan halaman dasbor berikutnya; halaman yang sudah terbuka mengikuti zona waktu saat dimuat.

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
