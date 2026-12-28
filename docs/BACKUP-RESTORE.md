# Backup dan restore HeemalScan

> **Bahasa Indonesia** | [English](en/BACKUP-RESTORE.md)

Jalankan backup pada pusat dan setiap agent. Pusat menyimpan skema aplikasi PostgreSQL, konfigurasi, identitas dan kunci instalasi, TLS, serta blob upload aktif yang cocok dengan metadata database. Agent menyimpan konfigurasi, sertifikat dan identitas, antrean SQLite, serta jurnal dan blob karantina yang cocok dengan checksum. Arsip pusat juga mencatat ID agent aktif yang membutuhkan backup masing-masing.

Backup terjadwal menghentikan unit paket selama pengambilan snapshot dan memulai kembali unit yang sebelumnya aktif. Pilih jadwal sesuai jendela pemeliharaan. PostgreSQL tetap berjalan dan menggunakan snapshot transaksi bersama untuk metadata dan dump. Arsip ditulis langsung dalam format terenkripsi age. Setiap isi arsip memiliki SHA-256 di manifest terenkripsi. File `.hsbackup` hanya dipublikasikan setelah penulisan sukses. [Format age](https://age-encryption.org/v1) · [Snapshot PostgreSQL](https://www.postgresql.org/docs/18/app-pgdump.html)

## Penyiapan dan jadwal

Di perangkat pemulihan yang tepercaya, buat kunci dengan `age-keygen -o recovery.key` atau dengan binary Linux `heemalscan-backup keygen recovery.key`. Simpan dua salinan privat kunci yang bisa diakses saat host rusak. Salin hanya penerima publik `age1…` ke pusat dan agent. Simpan setiap host pada direktori tujuan privat tersendiri, di luar konfigurasi dan state paket. Simpan replika arsip di luar host agar kegagalan disk lokal tidak menghilangkan backup.

Buat direktori tujuan dan file konfigurasi root dengan mode 0600. Untuk pusat gunakan `/etc/heemalscan-server/backup.env`. Untuk agent gunakan `/etc/heemalscan-agent/backup.env`.

```ini
HEEMALSCAN_BACKUP_DIR=/mnt/backup/heemalscan-host-01
HEEMALSCAN_BACKUP_RECIPIENTS="age1PEMULIHAN"
HEEMALSCAN_BACKUP_KEEP=7
```

Pada pusat, `backup.destination`, `backup.interval_hours_after_setup`, `backup.retain_successful_snapshots`, dan `backup.enabled` dapat diatur lewat **Pengaturan**. Helper backup paket membaca pengaturan efektif itu dari pusat; `backup.env` tetap wajib untuk penerima age dan dapat dipakai sebagai fallback bila pengaturan pusat belum diisi. Setelah snapshot sukses, helper mencatat bukti verifikasi tujuan di pusat dan admin dapat mengaktifkan `backup.enabled`. Saat belum aktif, timer tidak menjalankan snapshot; `backup setup` dan `backup run` manual tetap boleh dijalankan untuk verifikasi awal. Untuk mengubah interval setelah aktivasi, jalankan `backup setup` lagi.

```sh
sudo install -d -m 0700 /mnt/backup/heemalscan-host-01
sudo heemalscan-server-admin backup setup
sudo heemalscan-agent-admin backup setup
```

Jalankan perintah yang sesuai paket pada masing-masing host. `setup` menjalankan snapshot pertama dan mengaktifkan timer jika snapshot berhasil. Default harian mengikuti zona waktu host dan dapat dijadwalkan ulang dengan `systemctl edit heemalscan-server-backup.timer` atau `heemalscan-agent-backup.timer`; pada pusat, interval dari **Pengaturan** diterapkan sebagai timer sementara pengaturan pusat tersedia. Untuk mengganti jadwal manual, tambahkan bagian `[Timer]`, nilai kosong `OnCalendar=` dan jadwal baru, kemudian mulai ulang timer. Retensi default menyimpan tujuh snapshot sukses per ID pusat atau agent; pada pusat nilai `backup.retain_successful_snapshots` menggantikan default tersebut. Kegagalan baru tidak memicu retensi. `backup run` memicu snapshot di luar jadwal. `backup status` mencetak bukti JSON terakhir dengan waktu, sumber, nama arsip, SHA-256, dan cakupan. Lihat `journalctl -u heemalscan-server-backup` atau `heemalscan-agent-backup` untuk diagnosis.

`backup status --last-success` mengambil bukti snapshot sukses terakhir setelah percobaan baru gagal.

Arsip yang tidak lengkap tidak dipublikasikan. Agent melaporkan `partial` jika state aktif masih dikunci, antrean tidak konsisten, ada tindakan karantina yang belum selesai, atau blob hilang ataupun berubah. Tinjau journal agent dan helper sebelum mengulangi pengambilan. Untuk beberapa VPS, kumpulkan JSON `backup status` dari masing-masing host melalui akses admin tepercaya. `heemalscan-backup coverage pusat.json agent-01.json agent-02.json` membandingkan bukti terbaru dengan daftar agent aktif di snapshot pusat. ID yang hilang atau berstatus parsial dan bukti yang lebih lama dari 36 jam menghasilkan status `partial` dan kode keluar nonnol. Ini menunjukkan cakupan per host pada waktu pengambilan masing-masing.

## Verifikasi, rotasi, dan kehilangan kunci

Simpan bukti SHA-256 dari host sumber melalui saluran admin tepercaya. Gunakan nilai tersebut saat memeriksa salinan arsip. Buat uji pemulihan berkala dari salinan di luar host.

```sh
heemalscan-backup verify --archive /media/backup/snapshot.hsbackup \
  --identity /media/recovery/recovery.key --sha256 HASH_DARI_BUKTI_SUMBER
```

Untuk rotasi, buat kunci pemulihan baru. Tambahkan penerima baru dan lama dalam satu nilai `HEEMALSCAN_BACKUP_RECIPIENTS` yang dipisahkan spasi. Jalankan snapshot, lalu verifikasi dengan kunci baru. Setelah berhasil, keluarkan penerima lama dari konfigurasi untuk snapshot berikutnya. Simpan kunci lama selama arsip yang hanya ditujukan kepadanya masih dibutuhkan. Arsip lama memerlukan salah satu private key penerimanya. Jika semua salinan kunci tersebut hilang, pilih arsip yang masih bisa dibuka atau buat snapshot baru dari sumber yang masih ada.

## Restore pada host bersih

Gunakan arsip dan SHA-256 dari sumber tepercaya. Siapkan host Ubuntu dan pasang paket dengan versi aplikasi yang tercatat pada bukti. Tinggalkan direktori bawaan paket dan unit dalam keadaan awal. Hentikan pusat lama serta agent lama yang digantikan sebelum menghidupkan penggantinya. Untuk pusat, buat role non-superuser dan database tujuan baru yang belum berisi objek aplikasi. Simpan URL tujuan di file misalnya `/root/restore-db.env` dengan mode `0600 root:root` dan satu baris `HEEMALSCAN_DATABASE_URL=...`. Tentukan `sslmode=verify-full` untuk PostgreSQL jarak jauh. Klien PostgreSQL pada host harus mendukung versi dump sumber.

```sh
sudo heemalscan-server-admin backup restore /root/restore-db.env \
  --archive /media/backup/pusat.hsbackup --identity /media/recovery/recovery.key \
  --sha256 HASH_PUSAT

sudo heemalscan-agent-admin backup restore \
  --archive /media/backup/agent.hsbackup --identity /media/recovery/recovery.key \
  --sha256 HASH_AGENT
```

Restore memverifikasi isi, menerapkan kepemilikan dengan akun lokal, dan mengimpor dump pusat dalam satu transaksi. File koneksi tujuan menggantikan kredensial database sumber. Jangan jalankan migrasi atau `init` sebelum restore karena restore memerlukan direktori bawaan dan database kosong. File sementara yang sudah didekripsi dibuat dengan akses privat dan dibersihkan saat perintah selesai. Jika host mati di tengah restore, tinjau direktori `.heemalscan-restore-*` di `/etc` dan `/var/lib` sebelum melanjutkan. Untuk mengulang dari arsip, mulai lagi pada instalasi dan database baru. [Restore PostgreSQL](https://www.postgresql.org/docs/18/app-pgrestore.html)

Sesudah restore, tinjau alamat listener, nama di sertifikat, akses ke CA eksternal, serta URL tujuan. Jalankan preflight pusat, mulai pusat dan cek `/health/ready`. Masuk dan periksa status lisensi serta data target dan karantina. Mulai agent pengganti setelah pusat siap. Jika salinan pusat dan agent berbeda waktu, pantau rotasi sertifikat, urutan heartbeat, dan status pekerjaan sebelum memulihkan operasi. Agent yang sertifikatnya tidak lagi cocok perlu didaftarkan ulang menurut prosedur enrollment.

Persetujuan folder dan jurnal karantina tetap terikat pada identitas filesystem asal. Setujui ulang folder yang dipindahkan ke host atau filesystem baru. Untuk membaca blob dari backup ketika identitas folder lama sudah berubah, gunakan `backup unpack --archive ... --identity ... --sha256 ... --destination /root/review-baru` dan tinjau blob di `state/quarantine` pada lingkungan pemulihan. Perintah ini mengekstrak ke direktori privat baru. Direktori kerja proyek dan hold directory eksternal dikelola oleh backup host proyek. Uji recovery sebelum memasang ulang jadwal pada host baru.

## Uji integrasi

Aktifkan `HEEMALSCAN_TEST_BACKUP=1` saat menjalankan `tests/packaging/lifecycle.sh` pada VM disposable seperti pada panduan paket. Uji membuat file karantina sintetis melalui helper, mengaktifkan timer, membandingkan cakupan, mencoba rotasi, dan memulihkan paket beserta database baru. Dengan `HEEMALSCAN_TEST_EXPORT=/path/fixture-baru`, uji menghasilkan bundel fixture untuk `tests/packaging/restore-host.sh --disposable-vm BUNDLE SERVER.deb AGENT.deb` pada VM kedua. Bundel ini berisi kunci dan kredensial uji sementara. [Persiapan VM uji paket](INSTALLATION.md#jalankan-uji-paket)
