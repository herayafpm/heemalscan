# Target dan sandbox Linux

> **Bahasa Indonesia** | [English](en/TARGET-SANDBOX.md)

Target direktori dan proyek didaftarkan dari dashboard, lalu disetujui oleh operator pada server Linux pemilik direktori. Setiap persetujuan mencatat ID target, versi, path yang disetujui, serta identitas device dan inode di SQLite privat agent. Mengganti direktori pada path yang sama memerlukan persetujuan ulang.

## Siapkan host

1. Terapkan migrasi `0006_target_sandbox.sql` dengan `npm run db:migrate`, lalu jalankan pusat dan agent sesuai [panduan enrollment](AGENT-ENROLLMENT.md).
2. Buat akun sistem UID dan GID khusus worker Linux amd64. Keduanya harus berbeda dari identitas controller dan dari akun proyek. Agent memerlukan izin untuk menjalankan proses dengan UID/GID tersebut. Worker mulai tanpa grup tambahan. Beri worker izin baca dan masuk pada direktori target melalui ACL atau izin filesystem yang sesuai.
3. Siapkan subtree cgroup v2 kosong khusus worker dengan controller `cpu`, `memory`, dan `pids` yang aktif pada `cgroup.subtree_control`. Controller agent perlu dapat membuat subgroup, menulis batas, menggunakan `cgroup.kill`, dan menjalankan child langsung ke subtree melalui kernel. Agent berjalan di luar pool. Pada sistem yang memakai systemd, siapkan subtree di bawah unit yang didelegasikan dan sediakan subtree yang sama saat agent dimulai ulang.
4. Siapkan executable `heemalscan-worker` dari build Linux. Gunakan path absolut tanpa symlink. File harus dimiliki root atau controller, dengan izin tulis hanya untuk pemilik. Kernel memerlukan Landlock ABI 6 atau lebih baru, seccomp yang bisa diterapkan ke semua thread, `openat2`, dan peluncuran proses langsung ke cgroup v2.

## Daftarkan dan setujui

Di dashboard HTTPS, buka **Target**, pilih agent, beri nama, lalu masukkan path absolut seperti `/srv/proyek`. Path harus kanonis. Direktori root sistem, `/proc`, `/sys`, `/dev`, symlink, dan target yang bertumpang tindih dengan penyimpanan privat agent ditolak. Dashboard mengembalikan ID dengan status menunggu persetujuan.

Jalankan perintah berikut pada host Linux yang memiliki target. Isi variabel dengan konfigurasi host tersebut. Hentikan loop `run` selama perintah administrasi berlangsung karena direktori identitas agent dikunci oleh satu proses.

```sh
heemalscan-agent approve-target \
  --state-dir "$STATE_DIR" \
  --worker-bin "$WORKER_BIN" \
  --worker-cgroup "$WORKER_POOL" \
  --worker-uid "$WORKER_UID" --worker-gid "$WORKER_GID" \
  --target "$TARGET_ID" --root /srv/proyek
```

Path lokal harus persis sama dengan proposal. Setelah sandbox berhasil membuka direktori dengan UID worker, agent menyimpan persetujuan dan melaporkan hasil lewat mTLS. Gunakan **Muat ulang status** di dashboard untuk melihat status aktif atau penyebab validasi gagal. Sertakan opsi worker yang sama saat menjalankan `heemalscan-agent run` atau `sync`. Setiap lease memeriksa ulang status pusat, versi, dan identitas direktori sebelum worker dimulai. **Nonaktifkan** membatalkan akses pada versi lama dan mengajukan pembatalan pekerjaan terkait.

## Batas worker

Worker menerima descriptor direktori yang disetujui. Landlock membatasi akses baca konten ke subtree itu. Seccomp menutup akses jaringan, eksekusi program tambahan, dan operasi metadata yang mengubah file. Batas CPU, memori, swap, serta jumlah proses berlaku pada seluruh cgroup. Supervisor menghentikan worker dan membersihkan subgrup setelah batas waktu habis. Jika sandbox tidak dapat dipasang, pemeriksaan gagal. [Dokumentasi Landlock](https://docs.kernel.org/userspace-api/landlock.html) · [Pengaturan sumber daya cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)

Titik awal lokal menggunakan 50% dari satu core, 512 MiB memori, 60 detik, swap nol, dan 64 task kernel per worker. Agent mengambil CPU, memori, dan waktu yang lebih kecil dari kebijakan pusat serta batas lokal operator. Cadangan disk menggunakan nilai yang lebih besar dari 1 GiB dan 10% pada volume penyimpanan agent. Pusat atau operator dapat memperketat cadangan tersebut. Pertahankan kuota SQLite yang sudah ada saat upgrade.

## Helper IPC karantina

`heemalscan-quarantine serve` menerima satu paket JSON per koneksi Unix `SOCK_SEQPACKET`. Helper memverifikasi UID peer lewat `SO_PEERCRED` dan memakai manifest lokal milik operator. Simpan manifest pada direktori privat milik root atau akun helper. Gunakan direktori socket milik helper dengan mode 0750 dan grup khusus controller. UID yang diizinkan harus non-root dan berbeda dari UID helper maupun worker. Catat device dan inode direktori dengan `stat -c '%d %i' -- /srv/proyek` setelah memverifikasi path.

```json
{
  "targets": [
    {
      "target_id": "00000000-0000-4000-8000-000000000001",
      "root_path": "/srv/proyek",
      "device": 2049,
      "inode": 12345
    }
  ]
}
```

```sh
heemalscan-quarantine serve \
  --socket "$HELPER_SOCKET" --manifest "$HELPER_MANIFEST" \
  --peer-uid "$CONTROLLER_UID" --socket-gid "$CONTROLLER_GID"
```

Operasi `check` menerima `target_id` dan `relative_path`. Ia memverifikasi metadata file reguler dengan satu hard link di dalam root yang diizinkan dan mengembalikan `{"ok":true}` atau `{"ok":false}`. Traversal, path absolut, symlink, mount bersarang, dan paket terlalu besar ditolak. Opsi `--vault` membuka transaksi dan pembacaan status dari agent terotorisasi. Muat perubahan manifest melalui restart helper.

## Inspeksi satu file

Untuk memeriksa file dalam target yang sudah disetujui, jalankan `inspect-file` pada host agent dengan konfigurasi worker yang sama seperti saat persetujuan. Path relatif terhadap direktori target. Perintah memeriksa status target dan pengaturan efektif lewat mTLS, serta menghormati daftar pengecualian target. Seperti `approve-target`, perintah memerlukan akses eksklusif ke state lokal.

```sh
heemalscan-agent inspect-file \
  --state-dir "$STATE_DIR" \
  --worker-bin "$WORKER_BIN" \
  --worker-cgroup "$WORKER_POOL" \
  --worker-uid "$WORKER_UID" --worker-gid "$WORKER_GID" \
  --target "$TARGET_ID" --path uploads/file.zip
```

Worker membuka file reguler yang terverifikasi tanpa mengikuti symlink, hard link, atau mount bersarang. Ia membaca konten sebagai aliran, mengidentifikasi tipe dari isi awal, menghitung SHA-256, dan memeriksa kembali identitas serta metadata sebelum mengembalikan hash. ZIP yang memerlukan akses acak disalin ke file anonim non-executable di memori dan disegel sebelum dibaca. TAR dan GZIP diproses sebagai aliran. Entri arsip tidak dibuat di direktori target. ZIP, TAR, dan GZIP dapat bertingkat. RAR, 7z, BZIP2, XZ, Zstandard, serta metode ZIP yang tidak tersedia menghasilkan status `unsupported`. [Resolusi path Linux](https://man7.org/linux/man-pages/man2/openat2.2.html) · [Staging anonim Linux](https://man7.org/linux/man-pages/man2/memfd_create.2.html)

Default konfigurasi sebesar 100 MiB per file, 500 MiB total ekspansi, 10.000 entri, dan kedalaman 5. Batas ekspansi serta jumlah entri digunakan bersama oleh seluruh lapisan arsip. Setiap member GZIP dihitung sebagai entri dan lapisan TAR di dalamnya menambah kedalaman. Kapasitas staging ikut dihitung dalam batas memori worker.

JSON berisi `status`, kode `reason` bila ada, tipe media, ukuran, hash bila file selesai dibaca, dan statistik arsip. `inspected` mengonfirmasi bahwa pipeline selesai. `partial` menunjukkan batas tercapai, path entri ditolak, atau arsip rusak. `unsupported` mencakup arsip terenkripsi, entri khusus, format yang belum didukung, dan file yang dikecualikan. `failed` mencakup file berubah, akses ditolak, dan batas waktu atau memori worker. Perintah menghasilkan kode keluar 0 ketika JSON hasil berhasil ditulis. Gunakan field `status` untuk membaca hasil pemeriksaan.

Hasil pemeriksaan CLI ditampilkan secara lokal. Scan direktori dari dashboard dan watcher menggunakan pipeline worker yang sama.

## Arsip image Docker

Ekspor image lokal yang sudah ada dengan `docker image save`. HeemalScan membaca TAR hasil ekspor dan mengikuti referensi dalam `manifest.json`, termasuk arsip dengan penyimpanan blob SHA-256. [Perintah ekspor Docker](https://docs.docker.com/reference/cli/docker/image/save/) · [Format manifest Docker](https://github.com/moby/docker-image-spec/blob/main/spec.md)

```sh
docker image save --output image.tar nama-image:tag
```

Unggah `image.tar` melalui **Periksa file**, atau tempatkan arsip di direktori target agent yang sudah disetujui. Untuk instalasi `.deb`, gunakan `heemalscan-agent-admin inspect-file --target "$TARGET_ID" --path image.tar` saat layanan agent dihentikan untuk membuka state secara eksklusif.

Hasil `image_archive` menampilkan tag bila tersedia, OS dan arsitektur yang dideklarasikan, digest konfigurasi, dan jumlah layer. Worker memeriksa SHA-256 konfigurasi dan isi layer, termasuk digest blob saat nama arsip memuat digest tersebut. Temuan berasal dari layer fisik yang dirujuk manifest. File yang ditimpa atau dihapus di layer berikutnya masih dapat memunculkan temuan. Symlink, hard link, dan penanda whiteout dilewati saat memindai isi fisik. Pemeriksaan berjalan offline tanpa memuat image atau mengeksekusi isinya. [Semantik layer dan whiteout](https://github.com/opencontainers/image-spec/blob/main/layer.md#whiteouts)

Batas file, ekspansi, entri, kedalaman, dan worker tetap berlaku. Setiap arsip mendukung hingga delapan image dan 128 layer per image, dengan maksimal 256 KiB per berkas manifest atau konfigurasi image. Layer TAR dan GZIP didukung. Arsip dengan referensi hilang, digest berbeda, atau batas yang tercapai melaporkan cakupan tidak lengkap. Docker save berlapis kompresi pada TAR terluar memakai jalur arsip umum.

## Arsip image OCI

Unggah TAR image OCI melalui **Periksa file** atau periksa file dalam target agent yang sudah disetujui. Arsip memakai `oci-layout` versi `1.0.0`, `index.json`, serta blob lokal yang dirujuk oleh descriptor SHA-256. Indeks bertingkat dapat memuat beberapa platform. Untuk ekspor hibrida dengan manifest kompatibilitas Docker yang dikenali, hasil memakai format Docker dan tag Docker. [Layout OCI](https://github.com/opencontainers/image-spec/blob/main/image-layout.md) · [Indeks image OCI](https://github.com/opencontainers/image-spec/blob/main/image-index.md)

Hasil `oci_layout` menampilkan digest manifest dan konfigurasi, OS, arsitektur, varian bila tersedia, serta jumlah layer. Platform berasal dari konfigurasi terverifikasi. Pemindaian layer fisik memakai aturan yang sama seperti Docker; layer yang dibagi antarimage diperiksa sekali. Descriptor manifest, konfigurasi, dan layer diperiksa menurut ukuran serta SHA-256. Blob layer diverifikasi sebelum didekompresi. [Descriptor OCI](https://github.com/opencontainers/image-spec/blob/main/descriptor.md)

Batas arsip Docker juga berlaku untuk OCI. Indeks OCI dibatasi sampai empat tingkat dan 256 descriptor. Layer boleh berbentuk TAR atau GZIP. Blob harus tersedia di arsip; metadata yang menunjuk ke URL tidak memicu koneksi. Blob hilang, ukuran berbeda, digest tidak cocok, dan media yang belum didukung seperti Zstandard atau artefak attestasi mengurangi cakupan yang dilaporkan. Cakupan yang berhasil diperiksa tetap muncul pada hasil parsial.

## Paket dan advisori image

Upload privat dan CLI agent melaporkan paket terpasang per image Linux. Worker membaca metadata Composer `vendor/composer/installed.json`, manifest paket di `node_modules`, dan Python `.dist-info/METADATA` pada `site-packages` atau `dist-packages`. Nama ekosistem, paket, dan versi terdeteksi disertakan dalam laporan. Jalur internal dan isi metadata mentah tidak dikirim.

Inventaris memproyeksikan metadata yang terlihat pada susunan layer terverifikasi. Penggantian entri dan penanda whiteout biasa maupun opaque diterapkan dalam memori tanpa mengekstrak image. Tautan tidak diikuti. Jika satu layer image belum berhasil diperiksa, inventaris image tersebut ditandai sebagian tanpa daftar paket. Batas awal adalah 512 paket per image, 128 KiB untuk total entri paket per arsip, dan 512 KiB per file metadata paket. Cakupan saat ini terbatas pada metadata paket aplikasi yang didukung. [Semantik perubahan layer OCI](https://github.com/opencontainers/image-spec/blob/main/layer.md#applying-changesets)

Pada upload dashboard, pusat mencocokkan versi terdeteksi dengan dataset advisori lokal Packagist, PyPI, npm, dan Ubuntu 26.04 yang aktif. Laporan menampilkan status katalog, ID advisori, tingkat keparahan, versi terdampak, dan versi perbaikan jika didukung katalog yang masih mutakhir. Hasil disimpan sesuai katalog pada waktu pemindaian. Untuk memakai pembaruan katalog, periksa kembali arsip. Setelah memilih upgrade manual, perbarui paket, build ulang image, dan unggah arsip baru untuk verifikasi. CLI agent menghasilkan inventaris lokal tanpa pencocokan terhadap katalog pusat.

### Paket sistem Ubuntu 26.04

Worker memeriksa identitas `ID=ubuntu`, `VERSION_ID=26.04`, dan `VERSION_CODENAME=resolute` pada `os-release` di layer akhir. Inventaris membaca nama, arsitektur, dan versi biner yang tercatat terpasang di `/var/lib/dpkg/status`. Tautan `os-release` bawaan Ubuntu dipetakan ke entri standar `usr/lib/os-release` dalam image. Database dpkg dibatasi 2 MiB dan tetap berbagi batas jumlah paket dengan inventaris aplikasi. Jika suatu layer memuat arsip internal dengan kompresi yang belum didukung, worker mencatat cakupan analisis konten parsial dan menyelesaikan verifikasi layer untuk inventaris. [Kebijakan format paket Debian](https://www.debian.org/doc/debian-policy/ch-controlfields.html)

Dashboard membandingkan paket biner dengan ambang perbaikan dari Ubuntu Security Notice (USN) menggunakan urutan versi `dpkg`, termasuk epoch, `~`, dan revisi Ubuntu. Laporan menautkan USN dan merangkum CVE terkait pada pemberitahuan tersebut. Katalog mencakup perbaikan keamanan yang sudah diterbitkan untuk paket image dengan nama eksplisit. Pemeriksaan kernel host, Ubuntu Pro, distro lain, dan aturan pola paket kernel di luar cakupan ini. [Ubuntu OVAL untuk image](https://documentation.ubuntu.com/security/security-updates/oval/#scanning-an-official-cloud-image)

## Aturan deteksi

`inspect-file` menambahkan objek `analysis` setelah pipeline memperoleh hash file yang stabil. Hasil mencantumkan versi aturan, cakupan analisis, dan daftar temuan. Aturan bawaan mencari sinyal heuristik pada PHP, JavaScript, TypeScript, dan Python. File teks dan konfigurasi menerima aturan lintas bahasa untuk kredensial dan indikator obfuscation. Untuk format biner lain, worker hanya memiliki cakupan signature hash SHA-256. Baseline `1.3.0` memuat 50 aturan, termasuk tiga aturan `dataflow` untuk pelacakan identifier terbatas (literal string dan komentar inline diabaikan, cast/sanitizer numerik tidak dianggap tainted; parser struktur ringan PHP/JavaScript/TypeScript/Python juga melacak parameter/return fungsi lokal, destructuring, dan assignment berantai; fuzz seed menguji ketahanan parser): heuristik backdoor dan eksekusi dinamis untuk PHP, JavaScript/TypeScript, dan Python; pola reverse shell dan unduh-lalu-jalankan; indikator obfuscation; format token rahasia (AWS, GitHub, Slack, Stripe, Google, SendGrid, npm, JWT, URL database, kunci PGP); serta satu signature diagnostik sintetis untuk memverifikasi jalur pencocokan hash. Semua aturan pola dan obfuscation hanya menghasilkan `review`, aturan rahasia menghasilkan `notify`, dan hanya hash persis berkeyakinan tinggi yang dapat menjadi `quarantine_candidate`. Lima belas aturan pola berkeyakinan sedang atau rendah, misalnya input request lalu `eval`, `system`, atau `os.system` pada baris berikutnya, mencocokkan sinyal yang tersebar dalam jendela tiga baris. Aturan lain dan aturan berkeyakinan tinggi tetap satu baris. `assert` dengan input request dipisah menjadi `php.assert-request` satu baris karena `assert` pada kode sah sering berdekatan dengan pembacaan request. Sinyal yang terpisah lebih jauh atau di berkas berbeda tidak digabung. Baris komentar dilewati. Literal Base64 panjang hanya ditandai bila baris yang sama memanggil dekoder atau eksekusi, jadi aset tertanam yang sah tidak lagi menimbulkan temuan. Baseline belum memuat signature malware nyata; signature dipasang melalui paket pembaruan bertanda tangan.

| Field | Arti |
| --- | --- |
| `analysis.status` | `analyzed` untuk cakupan aturan yang selesai. `partial` ketika ada bagian atau jenis konten yang dilewati. `unsupported` untuk konten yang belum menerima analisis teks. |
| `analysis.reasons` | Alasan pembatasan cakupan, misalnya format, bahasa, encoding, baris yang mencapai batas pembacaan 16 KiB, arsip yang berhenti sebelum selesai, atau batas keluaran temuan. |
| `analysis.findings` | ID aturan, kategori, severity, confidence, kategori tindakan, dan bukti. Worker mengutamakan temuan yang lebih berat dan mengembalikan hingga 12 temuan. |
| `evidence` | Kode bukti tetap, nomor baris, dan urutan entri arsip bila relevan. Temuan rahasia diberi `redacted: true`. Isi file, nama entri, dan nilai kredensial tidak ikut dilaporkan. |

Pola menggabungkan sinyal pada baris yang sama atau, untuk aturan berjendela, pada beberapa baris berurutan. Temuan pola dan obfuscation menghasilkan `review`. Temuan kredensial menghasilkan `notify`. Kategori `quarantine_candidate` tersedia dalam skema untuk signature hash malware atau backdoor yang tervalidasi kuat. Semua kategori saat ini hanya dilaporkan lewat JSON CLI. Status `analyzed` dengan daftar kosong berarti aturan yang dijalankan tidak menghasilkan temuan.

Nama file dan isi awal membantu memilih bahasa. Cache autoscan perlu mempertimbangkan klasifikasi bahasa selain hash konten dan versi paket aturan.

Worker membawa [paket aturan bawaan](../internal/detect/baseline.json) dari build. Gunakan [skema JSON](../internal/detect/rules.schema.json) untuk menyusun paket aturan format v1. Validator memeriksa struktur, keunikan ID, sintaks regexp Go, dan kesesuaian aksi dengan jenis aturan.

```sh
heemalscan-worker --validate-rules < internal/detect/baseline.json
```

Perintah validator mengembalikan versi paket valid. Aktivasi paket baru dilakukan melalui rebuild dan penggantian binary worker. Paket pembaruan bertanda tangan mengikuti HS021.

## Autoscan dan scan manual

Jalankan `heemalscan-agent run` dengan opsi worker yang sama seperti `approve-target`. Agent memeriksa target aktif yang sudah disetujui di host tersebut, melakukan scan awal, dan memasang watcher rekursif. Pembuatan atau perpindahan subdirektori memicu penelusuran ulang. Untuk file yang terpantau, tutup-tulis dan rename masuk memicu pemeriksaan setelah jeda kestabilan, yang defaultnya dua detik. Perubahan yang teramati selama pemeriksaan membatalkan hash hasil tersebut dan menjadwalkan ulang. Pada scan awal dan saat memulihkan event yang terlewat, agent menggunakan waktu perubahan metadata dan memverifikasi ulang identitas file. [Dokumentasi inotify](https://man7.org/linux/man-pages/man7/inotify.7.html)

Mode awal adalah observasi. Agent menyimpan hash, cakupan, dan temuan secara lokal. File yang pernah diperiksa dan kemudian dihapus ditandai `missing` tanpa menampilkan hash lama. Buka **Pekerjaan** di dashboard untuk meminta scan cepat atau lengkap dan melihat jumlah file yang diperiksa. Scan cepat dapat memakai hash yang sudah diverifikasi selama identitas file, konfigurasinya, profil, dan binary worker masih cocok. Scan lengkap membaca ulang file. Pergantian binary membatalkan cache sehingga versi aturan yang baru dapat dijalankan.

Agent menggabungkan event per path. Overflow kernel atau lebih dari 4.096 path tertunda memicu penelusuran ulang target. Rekonsiliasi berkala membaca ulang file setiap 24 jam secara default. Jika batas pemasangan watcher tercapai, agent mencoba rekonsiliasi cadangan setiap menit. Batas awal per target adalah 8.192 watch dan 200.000 entri pada kedalaman 64. Pemindaian manual melaporkan `partial` bila pemeriksaan terhambat atau sebagian konten tidak tercakup.

Agent memeriksa ulang otorisasi ke pusat di antara siklus pemantauan. Ketika koneksi terputus, agent yang masih berjalan dapat memakai kebijakan yang sudah diverifikasi selama paling lama 15 menit sejak konfirmasi terakhir. Startup baru memerlukan verifikasi pusat. Daftar pengecualian target berlaku pada penelusuran direktori dan autoscan.

Gunakan perintah berikut saat proses `run` dihentikan untuk membaca hingga 100 catatan terbaru per target. Tambahkan `--path RELATIF` untuk melihat satu file.

```sh
heemalscan-agent scan-status --state-dir "$STATE_DIR" --target "$TARGET_ID"
```

Penyimpanan observasi lokal dibatasi sekitar 8.192 catatan per agent dan menggunakan kuota spool yang sudah ada. Agent memprioritaskan laporan temuan yang belum diterima pusat saat ruang antrean terbatas. Dashboard menampilkan ringkasan pekerjaan dan metadata temuan yang sudah dilaporkan. Isi file dan detail diagnostik worker tetap berada di host agent. [Antrean pekerjaan](JOB-QUEUE.md)

## Upload privat lewat dashboard

Aktifkan fitur ini pada server pusat Linux amd64 dengan PostgreSQL dan HTTPS. Terapkan migrasi `0007_dashboard_uploads.sql` lewat `npm run db:migrate`. Siapkan direktori staging terpisah dengan mode 0700 yang dimiliki oleh akun pusat. Siapkan worker dengan UID/GID khusus dan subtree cgroup v2 yang didelegasikan seperti pada bagian sandbox. Worker pusat menerima descriptor baca satu file. Ia berjalan dengan pembatasan filesystem dan jaringan yang sama seperti worker agent.

Tambahkan opsi berikut pada perintah server yang sudah memakai sertifikat dan kunci TLS.

```sh
heemalscan-server --tls-cert "$TLS_CERT" --tls-key "$TLS_KEY" \
  --upload-staging-dir "$STAGING_DIR" \
  --upload-worker-bin "$WORKER_BIN" --upload-worker-cgroup "$WORKER_POOL" \
  --upload-worker-uid "$WORKER_UID" --upload-worker-gid "$WORKER_GID"
```

Administrator dan operator dapat membuka **Periksa file** dan mengirim satu file. Setiap akun mendapat target upload tersendiri. Pemilik dapat membaca daftar, detail, pratinjau teks, serta unduhan privat miliknya. Riwayat pekerjaan mengikuti izin yang sudah ada di dashboard. Nama file ditampilkan sebagai teks, data pratinjau dikirim dalam JSON hingga 4 KiB, dan unduhan dikirim sebagai lampiran biner. Pratinjau adalah cuplikan file asli yang dibuka atas permintaan pemilik. Temuan tetap menggunakan bukti tersamarkan.

| Batas awal | Nilai |
| --- | --- |
| Isi satu file | 100 MiB. Ubah dengan `--upload-max-mib`. |
| Kuota staging pusat | 1 GiB. Ubah dengan `--upload-quota-mib`. |
| Aktivitas per akun | Maksimal 3 upload yang sedang diterima, menunggu, atau diproses. |
| Riwayat staging | Maksimal 64 per akun dan 256 untuk seluruh pusat. |
| Waktu menerima isi | 90 detik. |
| Retensi file dan detail | 24 jam sejak reservasi. |

Server membuat reservasi sebelum membaca isi dan mencatat job antrean setelah data serta entri filesystem tersinkron ke disk. Koneksi yang terputus menghapus reservasi dan file parsial. Jika database sementara gagal dihubungi, pembersihan berkala merekonsiliasi reservasi yang belum selesai setelah lima menit. Upload yang sudah diterima mengikuti antrean dan retensi. Jika job dibatalkan setelah diterima, status menjadi dibatalkan dan blob tetap tercatat sampai kedaluwarsa.

Pusat memakai pipeline inspeksi dan aturan yang sama dalam mode observasi. Pengaturan dan komunikasi listener agent tidak diperlukan untuk scan upload di pusat.

## Karantina target agent Linux

Aktifkan **Mode karantina target** dari pengaturan target setelah meninjau hasil observasi. Jalankan agent dengan opsi worker yang biasa dan tambahkan `--quarantine-socket "$HELPER_SOCKET"`. Auto-karantina membutuhkan signature SHA-256 file teratas dengan kategori malware atau backdoor, tingkat keparahan tinggi atau kritis, confidence tinggi, dan aksi `quarantine_candidate`. Pencocokan pola, obfuscation, dan signature yang hanya muncul di dalam arsip tetap menjadi temuan. Paket aturan bawaan memuat signature diagnostik. Auto-karantina menggunakan signature terverifikasi yang ditambahkan ke paket aturan tepercaya.

Tambahkan `hold_path` ke entri manifest target. Path itu harus berada di filesystem yang sama dengan root target. Siapkan direktori hold dan vault di luar semua root target, masing-masing dengan mode 0700 serta dimiliki UID helper. Vault boleh berada di filesystem berbeda. Filesystem sumber harus mendukung read lease dan `RENAME_NOREPLACE`. Helper harus memiliki izin baca, izin lease untuk pemilik file yang relevan, dan hak memindahkan entri di direktori sumber. UID daemon agent, helper, dan worker dipisahkan. [File lease Linux](https://man7.org/linux/man-pages/man2/F_SETLEASE.2const.html) · [Rename Linux](https://man7.org/linux/man-pages/man2/rename.2.html)

```sh
heemalscan-quarantine serve \
  --socket "$HELPER_SOCKET" --manifest "$HELPER_MANIFEST" \
  --peer-uid "$CONTROLLER_UID" --socket-gid "$CONTROLLER_GID" \
  --vault "$VAULT_DIR" --quota-gib 5
```

Agent mencatat niat tindakan di SQLite sebelum mengirim permintaan. Helper mencatat path relatif, SHA-256, ukuran, identitas inode, UID/GID, mode, timestamp, dan versi aturan. Ia memvalidasi salinan di vault, lalu memindahkan sumber ke hold dengan rename atomik. Setelah direktori sumber dan hold tersinkron ke disk, salinan yang terverifikasi dipertahankan dan inode lama di hold dibersihkan. ID tindakan deterministik membuat pengiriman ulang bertemu jurnal yang sama.

Untuk tindakan yang terputus, helper melanjutkan verifikasi saat startup dan agent meminta status tindakan. `contained` diberikan setelah salinan terverifikasi, jalur sumber diperiksa sudah kosong, dan jurnal mencatat bahwa inode sumber tidak memiliki hard link tersisa. `partial` juga digunakan jika proses terhenti sebelum bukti penghapusan sempat disimpan. `failed` menandai tindakan yang gagal. Penulisan aktif, hard link, kuota, dan cadangan disk dapat menolak tindakan. Kuota efektif menggunakan batas yang lebih kecil dari pusat dan helper, dengan default 5 GiB. Helper mempertahankan blob dan jurnal karantina.

Buka riwayat karantina lokal ketika proses `run` dihentikan. SQLite agent memperbarui skema saat dibuka. Versi skema saat ini v10.

```sh
heemalscan-agent quarantine-status --state-dir "$STATE_DIR" --target "$TARGET_ID"
```

## Pemulihan dan whitelist

Terapkan migrasi `0008_quarantine_lifecycle.sql` dengan `npm run db:migrate`. Saat memperbarui instalasi, gunakan build pusat, agent, dan helper dari versi yang sama. Agent melaporkan inventaris terverifikasi lewat mTLS. Isi file tetap berada di vault pada host agent. Upload melalui halaman **Periksa file** diproses terpisah di pusat dalam mode observasi.

Buka **Karantina**, pilih file, lalu isi alasan untuk tindakan yang diajukan. Administrator dapat mengelola semua target. Operator memerlukan izin tindakan pada target yang bersangkutan. Riwayat mengikuti izin baca target.

- **Pulihkan sekali** untuk mengembalikan file ke jalur asal. Agent dapat mengarantina ulang file pada pemindaian berikutnya apabila deteksi yang sama muncul lagi.
- **Pulihkan dan masukkan ke whitelist** untuk mengembalikan file serta mengecualikan SHA-256 tersebut dari tindakan karantina pada target yang sama. Masa berlaku dapat diisi saat menyetujui. Deteksi tetap dicatat. Ketika isi berubah, hash lama tidak berlaku untuk isi baru.
- **Hapus permanen** untuk menghapus salinan di vault setelah konfirmasi. Pemulihan mempertahankan salinan di vault hingga penghapusan ini. Jika file telah dipulihkan, penghapusan salinan vault tidak menghapus file di jalur aktif.

Helper memvalidasi hash dan identitas direktori. Jika jalur asal sudah ditempati, termasuk oleh symlink, tindakan gagal dan salinan karantina tetap tersedia. Helper membuat inode baru dengan izin biasa dan mengembalikan UID/GID yang tercatat. Pemulihan dapat gagal jika helper tidak berhak menetapkan kepemilikan tersebut atau ruang cadangan pada filesystem asal tidak mencukupi. Bit setuid, setgid, ACL yang diwariskan dari hold, dan extended attribute dari file lama tidak dipulihkan.

Pusat mencatat pengajuan dan hasil tindakan. Jika agent sedang offline, tindakan menunggu hingga agent dapat mengambilnya. Jurnal helper memungkinkan retry dengan identitas tindakan yang sama. Jika keadaan jalur asal tidak dapat dipastikan setelah gangguan, dashboard menandainya **Perlu pemeriksaan manual**. Jurnal lokal tetap disimpan setelah blob dihapus. Saat ini agent menerima maksimal 4.096 catatan karantina lokal dan helper menerima maksimal 4.096 jurnal pemulihan atau penghapusan.

Untuk mencabut pengecualian aktif, buka daftar **Whitelist** dan konfirmasikan pencabutan. Pencabutan dan kedaluwarsa mengubah revisi kebijakan yang dipakai watcher saat memuat ulang target. Sebelum tindakan karantina otomatis, agent memeriksa kebijakan hash langsung ke pusat. Saat pemeriksaan tersebut gagal, agent mencatat cakupan parsial, menunda pemindahan, dan mencoba lagi pada siklus autoscan.

## Temuan dan kesehatan agent

Terapkan migrasi `0009_operations.sql` dengan `npm run db:migrate` sebelum memperbarui pusat dan agent. **Temuan** menampilkan laporan terbaru per file yang memiliki temuan atau cakupan terbatas pada target yang dapat dibaca akun. Tampilan memisahkan keparahan dan tingkat keyakinan. Agent mengirim path relatif, kategori, identitas aturan, dan posisi temuan melalui mTLS. Cuplikan file, credential yang terdeteksi, dan nama anggota arsip tetap berada di host agent.

Pusat mempertahankan temuan terakhir saat laporan yang lebih baru hanya mencatat pemeriksaan parsial, dilewati, atau gagal. Timestamp temuan menunjukkan usia bukti tersebut. Laporan lengkap tanpa temuan atau laporan bahwa file sudah tidak ada membersihkan temuan terbaru untuk path itu. Daftar menampilkan observasi yang sudah diterima pusat. Riwayat scan dan hasil upload privat tetap tersedia di **Pekerjaan** dan **Periksa file**.

Administrator dapat melihat CPU, RAM, ruang bebas pada filesystem antrean agent, backlog laporan lokal, dan jumlah scan yang menunggu di pusat melalui **Server & agent**. CPU muncul setelah dua sampel. Pusat menandai agent yang melampaui `agent.stale_after_seconds`, dengan nilai awal lima menit. Waktu pada halaman operasional mengikuti pengaturan `ui.timezone` (bawaan Asia/Jakarta). Setelah meninjau hasil observasi, administrator dapat mengaktifkan **Mode karantina target** melalui **Pengaturan**.

## Inventaris dependency dan runtime

Terapkan migrasi `0010_component_inventory.sql` sebelum memperbarui pusat dan agent. Dari halaman **Target**, buka **Buka inventaris** untuk melihat snapshot terbaru, asal bukti, cakupan, dan waktu pengamatan. Agent membuat snapshot saat scan manual atau terjadwal, rekonsiliasi awal dan berkala, serta setelah perubahan metadata yang teramati watcher. Watcher membatasi pengumpulan ke satu percobaan per target setiap 30 detik.

| Ekosistem | Bukti deklaratif | Bukti paket terpasang |
| --- | --- | --- |
| PHP | `composer.lock` dan deklarasi versi PHP yang tepat pada `composer.json` | `vendor/composer/installed.json` |
| JavaScript dan TypeScript | `package-lock.json` atau `npm-shrinkwrap.json` v1–v3 dan `engines.node` versi tepat | `package.json` paket di `node_modules` |
| Python | `requirements.txt`, `requirements-*.txt` dengan pin `==`, dan `.python-version` versi tepat | `METADATA` di `.dist-info` dalam `.venv` atau environment yang dipilih |
| Go | `go.mod` dengan versi modul tepat; replace lokal ditandai cakupan sebagian, replace remote memakai modul dan versi pengganti | Belum ada inventaris paket terpasang dari modul Go |

Rujukan format mencakup [Composer](https://getcomposer.org/doc/01-basic-usage.md), [npm lockfile](https://docs.npmjs.com/files/package-lock.json/), [format requirements pip](https://pip.pypa.io/en/stable/reference/requirements-file-format/), [metadata Python](https://packaging.python.org/en/latest/specifications/core-metadata/), dan [referensi modul Go](https://go.dev/ref/mod).

Agent mencatat dependency langsung dan transitif ketika metadata memungkinkan. Constraint, requirements bersyarat, include, tautan paket lokal, dan format yang belum didukung menghasilkan cakupan sebagian. Parser tidak mengikuti URL atau symlink, menjalankan instalasi, atau menjalankan hook proyek. Satu snapshot dibatasi 5.000 komponen dan 4 MiB. Pusat menampilkan snapshot sebagai usang setelah 48 jam, ketika versi persetujuan target berubah, atau setelah akses target atau agent dinonaktifkan. Pusat mempertahankan delapan snapshot terbaru dan melindungi snapshot yang masih dirujuk oleh pencocokan kerentanan.

Untuk mengambil snapshot segera, jalankan perintah berikut pada agent dengan konfigurasi worker yang sama seperti ketika menyetujui target.

```sh
heemalscan-agent inventory --state-dir "$STATE_DIR" --target "$TARGET_ID" \
  --worker-bin "$WORKER_BIN" --worker-cgroup "$WORKER_POOL" \
  --worker-uid "$WORKER_UID" --worker-gid "$WORKER_GID"
```

Tambahkan `--inventory-python-env ENV_RELATIF` untuk memilih satu environment di dalam target. Tambahkan `--inventory-host-runtimes php,node,python` untuk memeriksa runtime sistem yang dipilih. Kedua opsi juga tersedia pada `run` dan `sync`. Agent hanya memeriksa executable ELF sistem milik root yang diizinkan di `/usr/bin`, melalui argumen versi yang tetap dan UID worker. Bukti ini ditampilkan sebagai **Runtime CLI host**. Versi proses aplikasi atau container memerlukan bukti terpisah. [Opsi PHP CLI](https://www.php.net/manual/en/features.commandline.options.php) · [Opsi Node.js CLI](https://nodejs.org/api/cli.html#-v---version) · [Opsi Python CLI](https://docs.python.org/3/using/cmdline.html)

## Pencocokan kerentanan

Terapkan migrasi `0012_vulnerability_matching.sql` dengan `npm run db:migrate` sebelum menjalankan build pusat yang baru. Dari **Target → Buka kerentanan**, akun dengan izin baca melihat hasil, bukti, dan cakupan target. Pusat memeriksa antrean pencocokan setiap 30 detik. Snapshot baru, perubahan status kesegaran, serta pergantian dataset aktif akibat sinkronisasi, impor, atau rollback memicu pencocokan ulang. Hasil terakhir ditandai sebagai hasil sebelumnya saat pencocokan terbaru menunggu.

Mesin memakai identitas paket yang dinormalisasi beserta ekosistem dan membandingkan versi menurut format Composer, PEP 440, atau SemVer pada rentang OSV yang sesuai. Batas `introduced` dan `last_affected` bersifat inklusif. Batas `fixed` dan `limit` bersifat eksklusif. Alias advisori digabung per paket dan target. Bukti lockfile dan paket terpasang tetap dapat ditelusuri. Jika tersedia, vektor CVSS v3 dari advisori menghasilkan skor dasar. [Format OSV](https://ossf.github.io/osv-schema/) · [Versi Composer](https://getcomposer.org/doc/04-schema.md#version) · [PEP 440](https://packaging.python.org/en/latest/specifications/version-specifiers/) · [CVSS v3.1](https://www.first.org/cvss/v3.1/specification-document)

Versi yang cocok pada inventaris usang, format yang belum didukung, repositori khusus, dan build distro atau build lokal tanpa bukti vendor ditandai **Perlu verifikasi**. Dashboard mencantumkan feed yang belum tersedia dan batas pencocokan jika tercapai. Cakupan advisori berasal dari OSV Packagist, PyPI, npm, dan Go. Basis data backport vendor belum terintegrasi.

Bagian **Dukungan upstream runtime** memakai jadwal resmi untuk seri PHP, Node.js, dan Python yang tercantum pada 29 November 2026. Seri di luar katalog dan bulan akhir dukungan yang belum memiliki tanggal pasti dapat berstatus belum diketahui. Masa dukungan paket distribusi mengikuti kebijakan vendor masing-masing. Pembaruan dependency tetap dilakukan oleh pengguna. [Jadwal PHP](https://www.php.net/supported-versions.php) · [Arsip PHP](https://www.php.net/eol.php) · [Jadwal Node.js](https://github.com/nodejs/Release#release-schedule) · [Jadwal Python](https://devguide.python.org/versions/)

## Panduan dan rencana perbaikan

Terapkan migrasi `0013_remediation_tracking.sql` sebelum menjalankan build pusat terbaru. Buka **Panduan dan rencana perbaikan** dari temuan. Kandidat versi hanya tampil saat catatan `fixed` cocok dengan paket dan seluruh aturan pada kelompok advisori mendukung versi tersebut. Gunakan bukti lockfile dan versi terpasang untuk merencanakan upgrade, menguji kompatibilitas, dan menentukan langkah rollback. [Semantik rentang OSV](https://ossf.github.io/osv-schema/#affectedrangesevents-fields)

Admin dan operator dengan izin baca dan triase dapat menetapkan penanggung jawab serta tenggat. Catat alasan untuk mitigasi atau penerimaan risiko, lalu tentukan waktu berakhir untuk penerimaan risiko. Jika waktu tersebut terlewati, status rencana kembali ke **Perlu ditinjau**. Temuan dan rencana memiliki status masing-masing sehingga kecocokan advisori tetap terlihat selama mitigasi atau penerimaan risiko.

Setelah menerapkan perubahan secara manual, simpan status **Menunggu verifikasi** dan kumpulkan inventaris baru melalui agent. Pusat memerlukan agent yang aktif, cakupan inventaris lengkap, feed yang masih segar, dan bukti versi terpasang yang lebih baru dari versi terdampak serta memenuhi batas perbaikan advisori. Bukti lockfile saja, hilangnya paket dari laporan, advisori yang ditarik, dan snapshot parsial menahan verifikasi. Jika kerentanan teramati kembali setelah verifikasi, rencana dibuka untuk ditinjau. [Pengumpulan inventaris](#inventaris-dependency-dan-runtime)

Bagian **Notifikasi perbaikan** menampilkan perubahan tenggat dan risiko, tenggat yang tiba, penerimaan risiko yang berakhir, hasil verifikasi, serta temuan yang kembali teramati. Notifikasi diberikan kepada penanggung jawab yang memiliki akses. Admin aktif menerima notifikasi jika penanggung jawab belum ditetapkan atau kehilangan akses. Pengingat yang sama disimpan sekali untuk tiap penerima.
