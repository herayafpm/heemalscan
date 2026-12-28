# Antrean pekerjaan dan sinkronisasi agent

> **Bahasa Indonesia** | [English](en/JOB-QUEUE.md)

Antrean pusat menyimpan pekerjaan di PostgreSQL. Agent menyimpan lease aktif, hasil yang belum dikonfirmasi, dan jadwal lokal di `queue.sqlite` pada direktori identitas agent. Halaman `/pekerjaan` menampilkan pekerjaan pusat serta hasil jadwal lokal yang telah diterima pusat sesuai izin per target.

Terapkan migrasi `0005_job_queue.sql` dengan `npm run db:migrate` sebelum menjalankan pusat dengan PostgreSQL. Gunakan [panduan enrollment](AGENT-ENROLLMENT.md) untuk menjalankan listener agent dan mendaftarkan agent Linux.

## Pekerjaan pusat

Dashboard dapat mengantrekan profil cepat atau lengkap untuk target aktif yang ditugaskan pada agent. Admin memiliki cakupan global. Operator memerlukan izin scan pada target. Pembacaan riwayat mengikuti izin read. Gunakan [pendaftaran target](TARGET-SANDBOX.md#daftarkan-dan-setujui) untuk mengaktifkan direktori dan menyediakan opsi worker untuk `run` dan `sync`.

`POST /api/v1/scans` dan `POST /api/v1/jobs/{id}/cancel` memerlukan sesi, CSRF, dan `Idempotency-Key`. Ulangi operasi yang diragukan dengan kunci yang sama selama 24 jam. Kunci sama dengan permintaan berbeda menghasilkan 409. Pusat menyimpan mutasi dan respons replay dalam satu transaksi.

Agent menarik satu pekerjaan sekaligus dari cakupannya. Lease berlaku 90 detik dan dapat diperpanjang melalui progres hingga tenggat pekerjaan 24 jam. Lease yang habis ditutup dan dapat diklaim ulang dengan nomor percobaan baru. Retry sementara menggunakan jeda mulai 5 detik sampai 5 menit, dengan maksimal lima percobaan pada tahap ini.

Pembatalan muncul sebagai permintaan saat status masih queued atau running. Pusat mengonfirmasi pekerjaan yang belum diklaim saat rekonsiliasi. Untuk pekerjaan aktif, agent menerima permintaan saat mengirim progres. Pusat menerima konfirmasi pembatalan dari agent atau menutup lease setelah masa berlakunya berakhir. Hasil yang sah dan sudah selesai tetap tercatat sesuai status yang dilaporkan.

```sh
heemalscan-agent sync --state-dir "$STATE_DIR" \
  --worker-bin "$WORKER_BIN" --worker-cgroup "$WORKER_POOL" \
  --worker-uid "$WORKER_UID" --worker-gid "$WORKER_GID"
heemalscan-agent run --state-dir "$STATE_DIR" \
  --worker-bin "$WORKER_BIN" --worker-cgroup "$WORKER_POOL" \
  --worker-uid "$WORKER_UID" --worker-gid "$WORKER_GID"
```

`sync` menjalankan satu siklus antrean. `run` memeriksa pekerjaan sekitar setiap lima detik, memulai autoscan, dan tetap mengirim heartbeat saat scan berlangsung. Agent memperbarui lease scan aktif secara berkala dan mencatat jumlah file dalam hasil terminal. Agent tanpa opsi worker melaporkan `scanner_unavailable`.

## Jadwal lokal dan hasil offline

Gunakan target aktif yang ditugaskan pada agent dan disetujui di host yang sama. Penyiapan jadwal memverifikasi target dengan pusat. Worker dapat memproses jadwal saat pusat dapat dihubungi atau ketika agent yang sedang berjalan masih memiliki kebijakan terverifikasi dalam masa berlaku. Jika kebijakan belum tersedia, slot tetap menunggu sinkronisasi.

Setiap eksekusi jadwal mendapat waktu hingga 60 detik dan menyimpan cakupan parsial bila mencapai batas itu. Gunakan scan manual dari dashboard untuk pekerjaan yang membutuhkan lease lebih panjang.

```sh
heemalscan-agent schedule --state-dir /var/lib/heemalscan/agent \
  --target UUID-TARGET --profile quick --every-minutes 60
```

Gunakan `--every-minutes 0` untuk menghapus jadwal pada kombinasi target dan profil yang sama. Jalankan satu proses per direktori identitas. Jika beberapa interval terlewat, agent mencatat slot terbaru yang jatuh tempo agar restart tidak memicu penumpukan. Slot dan hasil disimpan dalam transaksi yang sama.

Setiap hasil memakai ID dan sequence SQLite. Pusat mengakui ID setelah transaksi PostgreSQL commit. Pengiriman ulang identik memperoleh konfirmasi yang sama. Pusat menolak penggunaan ulang ID atau sequence dengan payload berbeda dan dapat menerima event yang datang tidak berurutan. Hasil lease kedaluwarsa dikonfirmasi sebagai stale dan tidak mengubah percobaan aktif.

Agent hanya menghapus event yang diakui secara sah dan menyimpan selebihnya untuk retry. Jika ruang SQLite mencapai batas awal 512 MiB, siklus melaporkan kegagalan tulis tanpa membuang hasil lama. Pindahkan atau pulihkan `queue.sqlite` bersama identitas agent agar sequence dan hasil pending tetap tersedia.

Pengujian Linux dan PostgreSQL dapat dijalankan dengan `bash scripts/test-auth.sh '^TestAgentIdentityOverHTTPSWithPostgres$'`. Kontrak HTTP tersedia pada [OpenAPI](../api/openapi.json).
