# Upgrade dan rollback paket HeemalScan

> **Bahasa Indonesia** | [English](en/UPGRADE.md)

Jalankan upgrade sebagai root pada pusat dan setiap agent Ubuntu 26.04 amd64. Gunakan paket yang mendukung perintah `upgrade` sebagai versi awal. Pada instalasi sebelum HS024, pasang dahulu build dasar HS024 pada versi aplikasi yang sama dalam jendela pemeliharaan. Siapkan backup seperti biasa dan pastikan kedua listener serta agent kembali sehat. [Instalasi native](INSTALLATION.md) · [Backup dan restore](BACKUP-RESTORE.md)

## Siapkan artefak dan cadangan

- Siapkan dua berkas `.hsupdate` software yang ditandatangani penerbit tepercaya. `--previous` harus berisi paket `.deb` untuk versi yang terpasang. `--candidate` harus lebih baru dan cocok dengan kanal `server-linux-amd64` atau `agent-linux-amd64`. Unduhan kandidat dari dashboard memakai hak pembaruan lisensi. Simpan paket bertanda tangan untuk rilis yang sedang berjalan agar tersedia untuk upgrade berikutnya.
- Pusat memeriksa `paid_software` pada lisensi instalasi. Agent menggunakan bukti lisensi untuk agent tersebut yang telah diverifikasi. Pastikan kunci publik paket tersedia pada `update-trust` di pusat dan sudah dimuat ke identitas agent. Penerbit menggunakan kunci software terpisah dari kunci lisensi.
- Siapkan `backup.env` dan tujuan backup privat. Snapshot pra-upgrade masuk ke subdirektori `upgrade-UUID` sehingga retensi harian tidak menghapusnya. Pastikan private key pembuka backup dapat digunakan dari perangkat pemulihan.
- Pusat memeriksa riwayat migrasi dan checksum PostgreSQL. Kandidat boleh menambah migrasi di akhir riwayat. Agent mendukung upgrade dalam format antrean SQLite dan versi protokol yang sama. Siapkan dependensi Debian kandidat sebelum menjalankan perintah. `dpkg` hanya memasang paket yang dipilih. [Paket pembaruan](DATABASE-API.md#paket-pembaruan-bertanda-tangan)

### Migrasi antrean agent skema 8 ke 9

Rilis dengan concurrency scan memakai antrean SQLite skema 9 (tabel `leases` multi-lease). Preflight `upgrade apply` dari paket versi skema 8 sengaja menolak perubahan versi antrean, sehingga agent skema 8 tidak di-upgrade lewat jalur biasa. Jalankan langkah berikut dalam jendela pemeliharaan setelah backup agent sukses dan diverifikasi:

1. Hentikan `heemalscan-agent.service` dan `heemalscan-quarantine.service`; pastikan tidak ada scan yang berjalan.
2. Simpan salinan privat direktori state agent, termasuk `identity/queue.sqlite`, atau andalkan arsip `backup setup` yang sudah diverifikasi.
3. Pasang paket agent kandidat langsung dengan `dpkg -i` (dependensi Debian sudah tersedia).
4. Mulai layanan agent. `OpenSpool` memigrasikan antrean skema 8 ke skema 9 secara lokal tanpa menghapus lease yang masih tertunda; periksa `heemalscan-agent-admin`/health dan antrean sebelum melanjutkan scan baru.

Rollback setelah migrasi antrean tidak memakai `upgrade rollback` biasa: hentikan agent, pasang kembali paket skema 8, lalu pulihkan `identity`/`queue.sqlite` dari salinan sebelum migrasi. Tanpa pemulihan salinan tersebut, binary skema 8 tidak dapat membaca tabel `leases`. [Prosedur restore](BACKUP-RESTORE.md#restore-pada-host-bersih)

## Jalankan upgrade

```sh
sudo heemalscan-server-admin upgrade apply \
  --candidate /root/pusat-baru.hsupdate \
  --previous /root/pusat-terpasang.hsupdate
sudo heemalscan-server-admin upgrade status

sudo heemalscan-agent-admin upgrade apply \
  --candidate /root/agent-baru.hsupdate \
  --previous /root/agent-terpasang.hsupdate
sudo heemalscan-agent-admin upgrade status
```

Upgrade menahan klaim pekerjaan pusat dan perubahan dari dashboard, lalu menunggu lease aktif selesai. Agent menunggu putaran pekerjaan lokal sebelum berhenti. Antrean yang masih menunggu dan batas waktu yang sudah ditetapkan tetap mengikuti kebijakan antrean. Gunakan `--drain-timeout 3m` untuk menyesuaikan waktu tunggu. Batas yang tercapai membatalkan percobaan dan mengembalikan rilis sebelumnya ke layanan.

Setelah drain, upgrade membuat snapshot, memasang `.deb`, menjalankan migrasi PostgreSQL bila diperlukan, dan memeriksa versi serta kesehatan build kandidat sebelum membuka operasi. Pemeriksaan pusat menggunakan TLS dan dashboard loopback. Jika sertifikat memakai nama DNS, atur `HEEMALSCAN_UPGRADE_TLS_NAME` pada `service.env` agar sama dengan nama dalam sertifikat. Agent diuji dengan identitas, antrean lokal, dan unit helper yang terkonfigurasi. Pengujian kesehatan agent dapat berjalan saat pusat sementara tidak tersedia.

Pusat mengirim `X-HeemalScan-Protocol: 1`. Agent lama yang belum mengirim header memakai kontrak v1. Agent terautentikasi dengan versi operasi di luar jendela mendapat HTTP 426 dengan kode `agent_protocol_incompatible`. Pembacaan kebijakan target dan rotasi sertifikat memakai kontrak v1 yang terpisah. Watcher yang sudah memegang kebijakan terverifikasi mengikuti masa tenggang yang sama saat pusat berhenti sementara. [Kontrak API](../api/openapi.json)

## Lanjutkan atau pulihkan

`upgrade status` menunjukkan fase, kandidat, versi sebelumnya, dan bukti backup yang mencantumkan checksum. Jika proses terhenti, `upgrade resume` memeriksa jurnal yang sama dan melanjutkan tahap berikutnya. `upgrade rollback` memulihkan paket sebelumnya selama transaksi upgrade masih berjalan dan skema masih cocok. Setelah upgrade melewati titik commit, operasi dibuka kembali. Penurunan versi setelah titik itu memerlukan prosedur pemulihan terpisah agar perubahan baru tidak tergantikan.

Jika migrasi sudah mengubah skema dan kandidat gagal, pusat tetap berhenti dengan fase `restore_required`. Gunakan `.deb` sebelumnya dari `previous_deb` dan checksum `previous.sha256` di status. Pada host bersih, pasang paket tersebut dan gunakan `backup restore` dengan arsip serta checksum `backup.sha256`. Siapkan database kosong dengan akun PostgreSQL non-superuser. Periksa kesehatan, lisensi, serta pekerjaan menunggu sebelum mengarahkan agent ke pusat yang dipulihkan. Database lama dapat dipertahankan untuk investigasi. [Pemulihan host bersih](BACKUP-RESTORE.md#restore-pada-host-bersih)

Repo menyediakan `tests/packaging/build-upgrade-fixtures.sh` untuk membuat paket uji bertanda versi, serta `HEEMALSCAN_TEST_UPGRADE` pada `tests/packaging/lifecycle.sh` untuk menguji pengembalian paket, interupsi migrasi, dan pemulihan dari snapshot. Gunakan VM disposable dan letakkan executable Linux `heemalscan-update-package` dalam direktori fixture bersama paket uji. Nomor migrasi uji dihitung dari migrasi terakhir repo dan dicatat di `migration-base`.

`tests/packaging/vm-run.sh` membuat VM KVM sekali pakai dari cloud image Ubuntu 26.04, memasang PostgreSQL lewat cloud-init, menyalin artefak, dan menjalankan `lifecycle.sh`. Host memerlukan `/dev/kvm`, `qemu-system-x86_64`, `qemu-img`, `cloud-localds`, dan `ssh`. Bangun `dist/deb` dan `dist/issuer/linux-amd64` terlebih dahulu. Tanpa argumen kedua, skrip menjalankan uji paket dasar; dengan direktori fixture, skrip menjalankan uji upgrade. VM yang lulus dihapus, sedangkan VM yang gagal disimpan beserta log serial untuk diperiksa.

```sh
bash tests/packaging/build-upgrade-fixtures.sh FIXTURE_DIR
cp dist/issuer/linux-amd64/heemalscan-update-package FIXTURE_DIR/
sudo bash tests/packaging/vm-run.sh ubuntu-26.04-minimal-cloudimg-amd64.img FIXTURE_DIR
```

`tests/packaging/release-upgrade-vm.sh CLOUD_IMAGE DIREKTORI_LAMA DIREKTORI_BARU` menguji upgrade rilis nyata di VM terpisah, misalnya paket rilis `v0.13.0` ke `v0.14.0`. Setiap direktori harus berisi `.deb` server/agent amd64; direktori baru juga harus berisi `heemalscan-license-issuer` dan `heemalscan-update-package`. Skrip mengaktifkan lisensi `paid_software`, mendaftarkan agent, menandatangani paket dengan kunci uji sementara, menjalankan `upgrade apply` server dan agent, lalu memeriksa versi, migrasi, data yang dipertahankan, dan kesehatan layanan.
