# Paket aturan dan signature

> **Bahasa Indonesia** | [English](en/SIGNATURES.md)

Baseline bawaan (`internal/detect/baseline.json`, versi 1.2.0) hanya berisi heuristik dan satu hash diagnostik sintetis. Signature malware nyata tidak disertakan di repository. Signature dikirim sebagai paket aturan bertanda tangan lewat kanal `baseline` pada fitur lisensi `paid_rules`. Alur penerbitan dan impor ada di [paket pembaruan bertanda tangan](DATABASE-API.md#paket-pembaruan-bertanda-tangan).

## Batas yang ditegakkan engine

Validator menolak paket yang melanggar batas berikut, sehingga paket tidak dapat mengaktifkan tindakan di luar kebijakan:

| Jenis aturan | Kategori | Aksi yang diizinkan | Syarat tambahan |
| --- | --- | --- | --- |
| `sha256` | `malware`, `backdoor`, `diagnostic` | `review`; `quarantine_candidate` hanya untuk kategori bukan `diagnostic` | `quarantine_candidate` memerlukan keyakinan `high` dan severity `high` atau `critical`. Tanpa `languages` dan `all_of`. |
| `pattern` | `backdoor`, `malware` | `review` | Keyakinan `high` memerlukan sedikitnya dua sinyal. |
| `obfuscation` | `obfuscation` | `review` | Keyakinan `low`, severity `low` atau `medium`. |
| `secret` | `secret` | `notify` | Temuan selalu disamarkan. |

Satu paket memuat hingga 128 aturan dan 256 KiB. Satu aturan teks memakai hingga empat ekspresi reguler RE2 (maks 512 karakter, tidak boleh cocok dengan string kosong) dan satu sampai empat bahasa dari `php`, `javascript`, `typescript`, `python`, atau `all`. Secara bawaan semua sinyal harus cocok pada baris yang sama. Aturan `pattern` dengan sedikitnya dua sinyal dan keyakinan selain `high` boleh memakai `window` 2–8 sehingga sinyal boleh tersebar pada beberapa baris berurutan; baris kosong, komentar, dan baris terlalu panjang tetap dihitung sebagai jarak. Baris komentar dilewati oleh aturan `pattern`. Build lama menolak field `window` yang tidak dikenal, jadi paket aturan berjendela perlu `--minimum-engine` setara build pertama yang mendukungnya.

## Katalog hash (`signatures`)

Paket aturan dibatasi 128 aturan dan dikirim ke worker pada setiap pemeriksaan, jadi tidak cocok untuk ribuan hash. Katalog hash memakai jenis paket tersendiri, `signatures` pada kanal `malware-hashes`, dengan fitur lisensi `paid_rules`. Katalog dicocokkan oleh sisi tepercaya (agent dan pusat) terhadap SHA-256 yang dikembalikan worker, sehingga ukurannya tidak menambah biaya per file.

Format teks, satu entri per baris, pemisah satu spasi dan akhir baris LF (CRLF, tab, dan baris kosong ditolak):

```text
HSSIG1 2026.11.30
<sha256 huruf kecil> <malware|backdoor> <high|critical> <kode-keluarga>
```

Batas: 250.000 entri dan 24 MiB per katalog, hash tidak boleh ganda, kode keluarga memakai pola kode aturan (`^[a-z][a-z0-9_.-]{0,63}$`). Versi pada baris pertama harus sama dengan versi manifest. Hash yang cocok menghasilkan temuan `signature.exact-hash` dengan keyakinan `high` dan aksi `quarantine_candidate`; kode keluarga menjadi kode bukti. Parse 250.000 entri membutuhkan sekitar 0,4 detik dan alokasi sementara sekitar 130 MB pada laptop pengembangan.

```sh
heemalscan-update-package pack --kind signatures --channel malware-hashes \
  --version "$CATALOG_VERSION" --serial "$RELEASE_SERIAL" \
  --released-at "$RELEASED_AT_UTC" --minimum-engine "$MINIMUM_ENGINE" \
  --provenance "$RELEASE_SOURCE" --key-id update-1 \
  --private-key "$UPDATE_SIGNING_KEY" --payload catalog.txt --out signatures.hsupdate
```

### Alur di pusat dan agent

Terapkan migrasi `0018_signature_catalogs.sql`. Admin mengimpor `.hsupdate` katalog di **Pembaruan**; pusat memeriksa tanda tangan, versi, isi katalog, dan hak `paid_rules`, lalu menyimpan hingga tiga rilis katalog. **Pembaruan** dapat memilih ulang versi tersimpan atau menonaktifkan katalog.

- Upload dashboard: setelah worker selesai dan hash cocok dengan hash staging, pusat mencocokkan SHA-256 file dengan katalog terpilih. Hasil parse katalog disimpan di memori per amplop.
- Agent: agent mengambil katalog lewat `GET /agent/v1/signatures` (mTLS, ETag), memverifikasi tanda tangan dan hak lisensi, lalu menyimpannya sebagai `signatures.hsupdate` (mode 0600) di direktori identitas, terpisah dari antrean SQLite. Rilis di luar hak lisensi tidak dipasang dan katalog lama tetap dipakai. Respons 204 menghapus katalog lokal.
- Pemindaian agent: katalog diverifikasi ulang sebelum setiap pemindaian atau penyegaran watcher, dan hasil parse disimpan per digest. Pencocokan dilakukan setelah worker mengembalikan hash. Katalog tidak masuk kunci cache target; hasil cache hanya diperiksa ulang bila status katalog untuk hash file itu berubah (hash baru masuk atau dicabut).
- Karantina otomatis tetap mengikuti kebijakan target. Temuan katalog memenuhi syarat `quarantine_candidate` hanya untuk file utama yang diperiksa lengkap. Temuan, laporan observasi ke pusat, dan bukti karantina mencatat `signature.exact-hash` beserta versi katalog (`rule_version`), terpisah dari versi paket aturan.

### Sumber hash dan registri

Keputusan 1 Desember 2026 diperbarui 28 Desember 2026: katalog dapat diisi dari hash kasus yang diverifikasi sendiri dan dari feed gratis Aprensec berlisensi CC0-1.0. Langganan komersial dapat ditambahkan kemudian sebagai sumber terpisah setelah hak pakai dan redistribusinya disepakati. Ketentuan MalwareBazaar (abuse.ch) tidak memberi lisensi terbuka untuk penggunaan komersial dan menyebut kemungkinan langganan berbayar lewat Spamhaus, jadi data itu tidak dipakai tanpa perjanjian.

#### Feed gratis Aprensec

Untuk hash malware nyata tanpa biaya lisensi, `heemalscan-update-package catalog fetch --registry aprensec.hsreg` mengunduh feed CSV Aprensec di `https://www.aprensec.com/feeds/hashes/malware/aprensec-malware.csv`. Menurut halaman feed dan metadata dataset (JSON-LD) pada 28 Desember 2026, hash berkas tersebut berlisensi **CC0-1.0** sehingga boleh dipakai dan didistribusikan ulang, termasuk dalam produk. Feed tidak memerlukan akun atau kunci API, diperbarui setiap malam setelah 04:30 UTC, dan menurut Aprensec hanya memuat hash yang dikonfirmasi sedikitnya dua sumber independen serta bukan berkas yang dikenal baik. Probe pada 28 Desember 2026 berisi 3.578 hash dalam 105 keluarga; cakupannya jauh lebih kecil daripada feed komersial dan kualitasnya bergantung pada pihak ketiga.

`catalog fetch` memeriksa header CSV, format SHA-256 huruf kecil, jumlah kolom, dan hash ganda; data yang tidak sesuai ditolak sebelum registri diubah. Setiap hash dicatat dengan kategori `malware`, severity `high`, sumber `aprensec`, dan kode keluarga `aprensec.<nama-keluarga>` (misalnya `aprensec.emotet`; nama kosong atau tidak valid menjadi `aprensec.unknown`). Opsi `--category`, `--severity`, `--source`, dan `--url` tersedia untuk kebijakan lain atau cermin. Komentar di atas entri baru mencatat lisensi yang diasumsikan, URL, SHA-256 respons, jumlah entri, dan tanggal `listed` terbaru sebagai provenance.

```sh
# Unduh atau segarkan registri Aprensec di luar repository.
heemalscan-update-package catalog fetch --registry aprensec.hsreg

# Masukkan registri Aprensec ke catalog build bersama sumber lain.
heemalscan-update-package catalog build --version 2026.12.28 --out catalog.txt \
  own.hsreg aprensec.hsreg
```

Perintah `catalog fetch` aman diulang: hash yang sudah tercatat dengan klasifikasi sama dilewati. Data yang diunduh tidak disimpan di repository; hanya registri dan katalog di sisi penerbit. Letakkan registri `own` sebelum `aprensec.hsreg` pada `catalog build` bila ingin menimpa klasifikasi feed untuk kasus tertentu, lalu kemas dan tandatangani katalog dengan `pack --kind signatures` seperti di atas. Periksa ulang ketentuan dan lisensi Aprensec secara berkala karena feed pihak ketiga dapat berubah format, lisensi, atau ketersediaan; kegagalan format akan ditolak oleh `catalog fetch`. Evaluasi false positive sebelum menaikkan kebijakan karantina.

#### Evaluasi sumber hash tambahan dan umpan balik false positive

Evaluasi 29 Desember 2026 (ditinjau ulang pada hari yang sama setelah rilis 0.4.1): belum ada sumber hash gratis tambahan yang langsung dipilih untuk dibundel; tidak ada parser baru yang ditambahkan tanpa sumber yang lolos kriteria. Kriteria yang wajib dipenuhi sama dengan Aprensec: lisensi terbuka yang mengizinkan penggunaan komersial dan redistribusi ulang, feed HTTPS yang stabil tanpa kredensial rahasia, format hash SHA-256 berkas yang terdokumentasi, provenance yang jelas, serta mekanisme pembaruan. Kandidat yang ditinjau tetapi belum diintegrasikan:

- **abuse.ch (MalwareBazaar/URLhaus/ThreatFox)**: ketentuan publikasinya tidak memberi lisensi terbuka untuk redistribusi komersial dan sebelumnya sudah diputuskan tidak dipakai tanpa perjanjian.
- **AlienVault OTX dan VirusTotal**: API/umpan balik komunitas tidak menyediakan lisensi redistribusi massal yang jelas untuk katalog turunan; memerlukan verifikasi perjanjian terpisah.
- **ClamAV signature database**: bukan daftar hash SHA-256 berkas sederhana, berukuran besar, dan memerlukan parser serta peninjauan lisensi tersendiri.
- **OpenPhish/URL feed sejenis**: berisi URL, bukan hash berkas, dan ketentuan redistribusinya perlu ditinjau terpisah.

Sumber yang sudah tersedia tetap: registri kasus terverifikasi sendiri (`catalog add`/`catalog build`) dan feed Aprensec CC0-1.0 (`catalog fetch`). Tambahkan sumber baru hanya setelah lisensi dan formatnya diverifikasi dan diuji dengan fixture sintetis.

Alur umpan balik false positive operator: operator meninjau temuan di dashboard dan dapat menambahkan entri whitelist untuk hash target yang salah positif (dengan alasan dan masa berlaku opsional) melalui API whitelist/fitur karantina, lalu melaporkan hash dan keluarga katalog ke penerbit. Penerbit menghapus atau mengklasifikasikan ulang entri di registri di luar repository, membangun katalog dengan serial dan versi baru, menandatanganinya, lalu menerbitkannya melalui rilis atau workflow harian. Jangan mengubah katalog yang sudah ditandatangani; selalu terbitkan serial baru. Evaluasi ulang aturan/ambang sebelum menaikkan kebijakan karantina.

#### Katalog rilis dan otomatisasi

`scripts/refresh-aprensec.mjs` menjalankan `catalog fetch`, `catalog build`, `pack --kind signatures`, dan `verify` dalam satu langkah. Skrip menerima `--out`, `--package`, `--private-key`, `--public-key`, `--key-id`, `--minimum-engine`, `--version`, `--serial`, dan `--url`; nilai dapat juga diberikan lewat `HEEMALSCAN_UPDATE_PACKAGE`, `HEEMALSCAN_UPDATE_SIGNING_KEY`, `HEEMALSCAN_UPDATE_PUBLIC_KEY`, `HEEMALSCAN_CATALOG_VERSION`, dan `HEEMALSCAN_MINIMUM_ENGINE`. Versi default diturunkan dari tanggal `listed_max` feed (`YYYY.M.D`) dan serial `YYYYMMDD`; hasilnya ditulis ke `aprensec.hsreg`, `malware-hashes.txt`, `malware-hashes.hsupdate`, `aprensec-catalog.json`, dan kunci publik `heemalscan-<key-id>.pem`.

Workflow `Aprensec catalog refresh` berjalan harian pukul 05:15 UTC (setelah feed dibangun ulang) dan dapat dipicu manual. Workflow membangun `heemalscan-update-package`, menjalankan skrip dengan kunci privat `update-1` dari secret repositori, lalu mengunggah katalog bertanda tangan dan metadata sebagai artefak Actions selama 30 hari. Workflow `Release assets` juga menjalankan skrip yang sama pada saat rilis dan melampirkan `heemalscan-malware-hashes.hsupdate`, `heemalscan-malware-hashes.txt`, `heemalscan-malware-hashes.json`, serta `heemalscan-update-1.pem` ke aset rilis. Kunci publik `update-1` ada di `packaging/update-trust/update-1.pem`.

```sh
heemalscan-update-package verify --package heemalscan-malware-hashes.hsupdate \
  --trust update-1=heemalscan-update-1.pem --engine 0.13.0
```

Pasang kunci publik `heemalscan-update-1.pem` sebagai `/etc/heemalscan-server/update-trust/update-1.pem` dan pada agent melalui `--update-trust update-1=...`, pastikan lisensi memiliki fitur `paid_rules`, lalu impor `.hsupdate` di menu **Pembaruan**. Pusat memeriksa serial yang meningkat dan versi katalog; artefak harian memakai versi berbasis waktu `YYYY.MMDD.<menit>` dan serial detik Unix agar tetap menaik saat dijalankan berulang pada hari yang sama.

Workflow `Catalog health check` berjalan terjadwal pukul 06:15 UTC dan dapat dipicu manual; workflow ini membangun `heemalscan-update-package`, mengunduh katalog terbaru beserta `SHA256SUMS` dan kunci publik dari halaman katalog, memverifikasi checksum dan tanda tangan `update-1`, serta gagal bila katalog terbitan rusak atau tidak cocok dengan kunci publik repository.

Workflow harian juga menerbitkan salinan katalog terbaru ke `https://herayafpm.github.io/heemalscan/catalog/` dengan nama stabil `heemalscan-malware-hashes.hsupdate`, `heemalscan-malware-hashes.txt`, `heemalscan-malware-hashes.json`, `heemalscan-update-1.pem`, dan `SHA256SUMS`, sehingga operator dapat mengunduhnya tanpa login GitHub. Halaman utama `https://herayafpm.github.io/heemalscan/` menyediakan petunjuk APT dan tautan katalog beserta versi terbaru. Direktori `catalog/` dipertahankan ketika rilis menerbitkan repositori APT di root situs yang sama; kedua workflow berbagi grup concurrency `gh-pages` agar tidak saling menimpa.

Kunci privat `update-1` dan kunci GPG arsip APT hanya disimpan sebagai secret repositori (`HEEMALSCAN_UPDATE_PRIVATE_KEY` dan `HEEMALSCAN_APT_GPG_PRIVATE_KEY`) serta salinan lokal di mesin penerbit dengan ACL terbatas; buat backup terenkripsi offline dengan [prosedur manajemen kunci](#manajemen-backup-dan-rotasi-kunci). Repository hanya memuat kunci publik di `packaging/update-trust/` dan `packaging/apt/`; jangan pernah meng-commit kunci privat.

Penerbit menyimpan satu registri per sumber (`.hsreg`) di luar repository. Registri mencatat hash, kategori, severity, kode keluarga, dan kode sumber, serta komentar `#` untuk nomor kasus. Registri tidak dikirim ke pelanggan; katalog hanya memuat hash dan klasifikasinya.

```text
HSREG1
# kasus 2026-12-001
<sha256> backdoor critical webshell.php-generic own
```

```sh
# Catat sampel yang sudah diverifikasi manual; berkas hanya dibaca untuk dihitung hash-nya.
heemalscan-update-package catalog add --registry own.hsreg --source own \
  --category backdoor --severity critical --family webshell.php-generic \
  --note "kasus 2026-12-001" sampel1.php sampel2.php

# Hash dari sumber lain tanpa berkas sampel, satu registri per sumber.
heemalscan-update-package catalog add --registry vendor.hsreg --source vendor \
  --category malware --severity high --family vendor.botnet --sha256 <sha256>

# Gabungkan registri; urutan argumen menentukan prioritas bila hash sama diklasifikasikan berbeda.
heemalscan-update-package catalog build --version 2026.12.1 --out catalog.txt own.hsreg vendor.hsreg
```

`catalog add` melewati hash yang sudah tercatat dengan klasifikasi sama dan menolak hash yang sama dengan klasifikasi berbeda. `catalog build` menghasilkan katalog terurut yang deterministik, memvalidasinya dengan parser engine, lalu mencetak jumlah entri per sumber dan hash yang klasifikasinya dikalahkan registri berprioritas lebih tinggi. Kemas katalog dengan `pack --kind signatures` seperti contoh di atas. Sampel malware disimpan di luar repository dan tidak pernah dieksekusi oleh alat ini.

Hash hanya cocok dengan berkas yang identik. Katalog efektif untuk malware yang disebar tanpa perubahan, sedangkan webshell yang diubah per serangan tetap mengandalkan aturan heuristik.

## Manajemen, backup, dan rotasi kunci

Kunci privat penandatanganan tidak pernah masuk repositori, artefak rilis, log, atau fixture uji. Penerbit menyimpan dua salinan kerja:

- secret GitHub `HEEMALSCAN_UPDATE_PRIVATE_KEY` (Ed25519 `update-1`) dan `HEEMALSCAN_APT_GPG_PRIVATE_KEY` (GPG arsip APT);
- direktori lokal `~/.config/heemalscan/keys` (di Windows `%USERPROFILE%\.config\heemalscan\keys`) dengan izin hanya pengguna saat ini dan SYSTEM, berisi `update-1.key`, `update-1.pem`, `apt-archive.key`, `apt-archive-keyring.asc`, dan `README.txt`.

### Backup terenkripsi dan pemulihan

`scripts/backup-signing-keys.sh` memeriksa bahwa kunci publik cocok dengan kunci privat, membuat arsip `tar.gz`, mengenkripsinya dengan GPG symmetric AES-256 (`--s2k-mode 3`, SHA-512, 65011712 iterasi), lalu mendekripsi dan membandingkan byte setiap berkas sebelum menulis keluaran bermode `0600`:

```sh
bash scripts/backup-signing-keys.sh "$HOME/.config/heemalscan/keys" \
  "/media/offline/heemalscan-signing-keys-$(date -u +%Y%m%d).tar.gz.gpg"
```

Simpan passphrase di password manager yang terpisah dari berkas backup, dan simpan salinan backup di media offline atau penyimpanan terenkripsi. Jangan menaruh passphrase di repositori, skrip, atau riwayat shell. Variabel `HEEMALSCAN_BACKUP_PASSPHRASE_FILE` hanya untuk pengujian otomatis dan sebaiknya tidak dipakai di produksi.

Pemulihan ke direktori sementara:

```sh
install -d -m 0700 /var/tmp/heemalscan-keys-restore
gpg --decrypt heemalscan-signing-keys-YYYYMMDD.tar.gz.gpg |
  tar -xz -C /var/tmp/heemalscan-keys-restore
cmp <(openssl pkey -in /var/tmp/heemalscan-keys-restore/update-1.key -pubout) \
  /var/tmp/heemalscan-keys-restore/update-1.pem
gpg --show-keys --with-colons /var/tmp/heemalscan-keys-restore/apt-archive-keyring.asc
```

Fingerprint publik yang diharapkan: SPKI SHA-256 `update-1` `a6e3ee8ac7aaca06adbac07222448b386fe5afbdbafb70212ca54cf53a88c41a`; fingerprint GPG arsip APT `43910CDEDCFC8B0C2877DF4876631268C2A4D071`. Setelah pemulihan atau penggantian kunci di secret GitHub, verifikasi dengan menjalankan `Aprensec catalog refresh` manual dan `heemalscan-update-package verify` pada katalog yang dihasilkan.

Uji restore backup secara berkala dengan skrip verifikasi (meminta passphrase, mendekripsi ke direktori sementara, memeriksa lima berkas, dan mencocokkan kunci dengan repository):

```sh
bash scripts/verify-key-backup.sh /media/offline/heemalscan-signing-keys-YYYYMMDD.tar.gz.gpg
```

Checklist pemeliharaan kunci:
- [ ] Jalankan `verify-key-backup.sh` minimal setiap kuartal dan setelah rotasi kunci.
- [ ] Simpan catatan tanggal verifikasi dan SHA-256 backup di password manager bersama passphrase.
- [ ] Perbarui `README.txt` di direktori kunci lokal setiap ada rotasi.
- [ ] Pastikan passphrase dan media backup tidak disimpan di satu tempat yang sama.
- [ ] Setelah `Aprensec catalog refresh` manual pascapemulihan, verifikasi katalog dengan `heemalscan-update-package verify`.

### Rotasi terencana kunci `update-N`

1. Buat kunci Ed25519 baru di luar repositori, misalnya `update-2`:
   ```sh
   openssl genpkey -algorithm Ed25519 -out update-2.key
   openssl pkey -in update-2.key -pubout -out update-2.pem
   ```
   Catat fingerprint SPKI SHA-256 publiknya dan buat backup terenkripsi.
2. Commit hanya `update-2.pem` di `packaging/update-trust/update-2.pem`. Pertahankan `update-1.pem` selama masa transisi. Perbarui `README.txt` backup kunci dan dokumentasi trust.
3. Tambahkan private key baru sebagai secret `HEEMALSCAN_UPDATE_PRIVATE_KEY_2`, lalu ubah workflow `release.yml` dan `aprensec-refresh.yml` agar menulis `update-2.key` dan memakai `--key-id update-2`. Perbarui nama aset publik `heemalscan-update-2.pem`, tautan halaman landasan, serta skrip release yang menyalin kunci publik. Uji PR dengan `Foundation checks`.
4. Sebelum katalog harian berikutnya ditandatangani `update-2`, pastikan server dan agent operator sudah memercayai `update-2`: launch script pusat memuat semua `*.pem` di `/etc/heemalscan-server/update-trust/` dengan nama berkas sebagai key ID, dan agent menerima `--update-trust update-2=...` (dapat diulang untuk kedua kunci). Rilis paket yang menyertakan kunci baru harus lebih dulu tersedia bagi operator.
5. Picu `Aprensec catalog refresh` manual atau terbitkan rilis yang ditandatangani `update-2`; verifikasi dengan `--trust update-1=... --trust update-2=...`. Setelah minimal satu siklus rilis dan jendela upgrade operator terlewati, hapus `update-1.pem` dari trust dir operator, hapus `update-1` dari workflow/dokumentasi, dan arsipkan kunci lama. Jangan mencabut kunci lama sebelum yakin tidak ada paket atau katalog lama yang masih perlu diverifikasi.

### Rotasi terencana kunci GPG APT

1. Buat kunci RSA 4096-bit baru dengan masa berlaku terbatas dan hanya untuk signing (misalnya `cert,sign`), tanpa subkey enkripsi. Ekspor kunci publik dan simpan private key terenkripsi terpisah.
2. Selama masa transisi, gabungkan kunci lama dan baru ke `packaging/apt/heemalscan-archive-keyring.asc` (satu berkas dapat memuat beberapa blok publik). Perbarui secret `HEEMALSCAN_APT_GPG_PRIVATE_KEY` dengan kunci privat baru dan jalankan ulang workflow rilis untuk menerbitkan `InRelease`/`Release.gpg` bertanda tangan kunci baru.
3. Operator memperbarui keyring dari `https://herayafpm.github.io/heemalscan/heemalscan-archive-keyring.asc`, lalu memverifikasi `apt-get update` dengan `signed-by` keyring tersebut. Setelah kunci lama tidak lagi menandatangani rilis dan semua operator punya waktu memperbarui keyring, hapus kunci lama dari keyring repositori dan aset rilis.
4. Backup kunci baru dengan skrip backup; jangan mencetak isi kunci privat ke log.

### Rotasi darurat jika kunci bocor

- Perlakukan kunci sebagai kompromi: hapus kunci publik yang bocor dari `packaging/update-trust/` atau `packaging/apt/heemalscan-archive-keyring.asc`, hentikan penandatanganan dengan kunci lama, dan buat kunci pengganti dengan key ID baru.
- Cabut secret GitHub yang lama dan ganti dengan secret baru; jangan hanya menimpa nilai dengan key ID yang sama.
- Terbitkan katalog/paket dengan kunci baru, publikasikan kunci publik baru dan peringatan keamanan ke operator (rilis GitHub, halaman proyek, dan kanal keamanan yang tersedia), lalu minta operator menghapus kunci lama dari direktori trust dan `/etc/apt/keyrings`.
- Verifikasi ulang tanda tangan katalog, APT, dan checksum rilis; simpan catatan insiden di luar repositori publik bila memuat detail sensitif.

## Menyusun signature hash

1. Kumpulkan sampel dari sumber yang lisensinya jelas dan simpan provenance (asal, tanggal, hak penggunaan). Jangan menyalin signature dari sumber berlisensi yang melarang redistribusi.
2. Hitung SHA-256 seluruh file. Hash hanya cocok pada file persis yang sama; perubahan satu byte menghindarinya.
3. Tulis aturan `sha256` dengan `evidence` berupa kode tetap, misalnya `known_webshell_hash`. Gunakan `review` dulu. Naikkan ke `quarantine_candidate` hanya bila sampel sudah diverifikasi manual dan keyakinan `high`.
4. Validasi: `heemalscan-worker --validate-rules < aturan.json`.
5. Uji pada corpus: tambahkan fixture sintetis yang menghasilkan hash yang sama untuk kelompok `policy` ([cara mengulang](../tests/corpus/README.md)). Jangan memasukkan sampel malware nyata ke repository; gunakan konten sintetis yang hash-nya ditanam di paket uji.
6. Ukur kebisingan dengan memindai basis kode sah sebelum menerbitkan, seperti yang dilakukan pada [validasi HS033](VALIDATION.md#validasi-aturan-deteksi-baseline-110-hs033).

## Menerbitkan

Naikkan `version` JSON dan `serial` rilis pada setiap paket baru. Contoh pengemasan dan verifikasi tercantum pada panduan paket pembaruan. Paket `baseline` 1.2.0 diuji dengan mengemas dan memverifikasinya memakai kunci sementara. Build rilis melaporkan versi engine `0.13.0`; paket dengan `--minimum-engine 0.1.0-dev` tetap kompatibel dengan build tersebut.
