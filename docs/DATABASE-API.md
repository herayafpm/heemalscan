# Migrasi PostgreSQL dan kontrak API

> **Bahasa Indonesia** | [English](en/DATABASE-API.md)

## Migrasi awal

Gunakan PostgreSQL 15 atau lebih baru karena skema memakai pengosongan sebagian kolom foreign key ketika riwayat pekerjaan dihapus. PostgreSQL 16 digunakan pada pengujian migrasi. Siapkan database aplikasi dan gunakan akun migrasi yang berhak membuat skema. Koneksi mengikuti pengaturan libpq, termasuk kebijakan TLS dan kredensial setempat.

Contoh penggunaan pada Linux dari root proyek:

```sh
PGHOST=127.0.0.1 PGPORT=5432 PGUSER=heemalscan_migrator PGDATABASE=heemalscan npm run db:migrate
```

Migrasi menyimpan tabel di skema `heemalscan`. Runner mengambil advisory lock dalam transaksi database, memverifikasi checksum migrasi yang sudah diterapkan, lalu menjalankan migrasi yang tertunda. Menjalankan perintah lagi pada skema yang sama hanya memverifikasi riwayat. File migrasi yang sudah diterapkan bersifat tetap. Perubahan selanjutnya menggunakan file bernomor berikutnya. Gunakan backup untuk kembali dari migrasi yang tidak kompatibel.

`bash scripts/test-migrations.sh` memerlukan Node.js dan klien PostgreSQL sekurangnya semajor dengan server. Perintah membuat dua database sementara pada server pengujian yang dipilih lewat `PGHOST` dan `PGDATABASE`. Akun pengujian harus dapat membuat database. Skrip menguji migrasi, constraint, backup dan restore, serta penolakan checksum yang berbeda pada salinan restore.

## Kontrak HTTP

[OpenAPI](../api/openapi.json) adalah sumber tipe klien. `npm run api:generate` memperbarui tipe TypeScript. `npm run api:check` memeriksa bahwa hasil generasi sesuai dengan kontrak. Kolom `x-implementation` menunjukkan status layanan. Status pusat, health check, [autentikasi](AUTHENTICATION.md), dan pembacaan target dengan izin tersedia. Endpoint akun dan target aktif setelah PostgreSQL dan HTTPS dikonfigurasi.

Endpoint dashboard menggunakan cookie sesi dan token CSRF untuk mutasi. Endpoint agent memakai mTLS setelah pendaftaran; pendaftaran memakai token sekali pakai dan TLS dengan verifikasi server. Cakupan target dan capability diperiksa oleh backend sebelum pembacaan atau perubahan. Cursor berikutnya bersifat opaque dan terikat pada filter serta cakupan pemanggil.

Agent mengirim metadata per file ke `POST /agent/v1/targets/{id}/observations`. Pusat menerima laporan untuk target aktif yang ditugaskan kepada agent itu. Laporan dengan waktu observasi yang sama atau lebih awal tidak mengganti hasil yang sudah disimpan. `GET /api/v1/findings` memerlukan sesi serta izin baca target. Metrik kesehatan opsional pada heartbeat tersedia untuk administrator melalui `GET /api/v1/agents`.

Snapshot komponen dikirim melalui `POST /agent/v1/targets/{id}/inventory` untuk target aktif pada versi yang disetujui agent. Pengiriman ulang dengan ID dan payload yang sama bersifat idempoten. `GET /api/v1/targets/{id}/inventory` memerlukan izin baca target dan menggunakan ID snapshot yang sama saat memuat halaman berikutnya.

Kesalahan JSON membawa `code`, `message`, `correlation_id`, dan `retryable`. Handler fondasi juga mengembalikan ID yang sama melalui header `X-Correlation-ID`.

## Idempotensi

Untuk operasi yang menerima `Idempotency-Key`, gunakan kunci baru untuk setiap tindakan pengguna dan kirim kunci yang sama saat mengulang permintaan. Simpan rekaman berdasarkan identitas pemanggil, operasi, dan hash kunci. Fingerprint permintaan mencakup parameter path dan body tervalidasi dengan serialisasi kanonis. Kunci yang sama dengan fingerprint berbeda menghasilkan 409. Permintaan yang cocok memperoleh kembali status dan respons yang tersimpan.

Handler mutasi akan mengikat perubahan data, ID pekerjaan, dan rekaman idempotensi dalam transaksi yang sama. Persaingan kunci diselesaikan oleh constraint unik dan pembacaan record setelah transaksi yang menang commit. Respons yang mengandung kredensial, kode aktivasi, atau token mentah berada di luar replay storage ini. Otorisasi perlu diperiksa pada setiap retry. TTL rekaman awal adalah 24 jam dari commit.

Pusat menyimpan tanda terima event agent berdasarkan ID agent dan ID event. Pusat baru mengirim acknowledgement setelah commit. Event dengan ID sama dan payload berbeda harus ditolak sebagai konflik. Mutasi operasional beserta aturan replay tersebut diaktifkan saat handler masing-masing tersedia.

## Pembaruan data advisori

Terapkan seluruh migrasi hingga `0031_advisory_ecosystems.sql` sebelum menjalankan pusat versi ini. Aktifkan `--advisory-online` pada konfigurasi pusat atau set `HEEMALSCAN_ADVISORY_ONLINE=true` pada konfigurasi paket `.deb` untuk menjadwalkan pengunduhan HTTPS dari dump OSV Packagist, PyPI, npm, dan Go serta feed OVAL image Ubuntu 26.04 dari Canonical. Instalasi offline dapat mengimpor paket bertanda tangan. [Dump OSV per ekosistem](https://google.github.io/osv.dev/data/#per-ecosystem-downloads) · [Feed OVAL Canonical](https://security-metadata.canonical.com/oval/)

Administrator dapat mengatur interval pemeriksaan dan ambang usang melalui pengaturan global. Default-nya satu jam dengan jitter dan ambang 24 jam sejak pemeriksaan yang berhasil. Pusat mencatat ETag sesudah promosi berhasil dan melakukan backoff per sumber dengan menghormati `Retry-After`. Halaman **Advisori** menampilkan waktu data hulu, pemeriksaan terakhir, kegagalan, dan dataset aktif. Permintaan ke penyedia feed tidak menyertakan inventaris atau identitas target. URL dari isi advisori tidak diikuti.

Pusat menyiapkan seluruh dump dalam staging dan mengubah pointer dataset dalam satu transaksi setelah validasi berhasil. Rekaman yang berubah menghasilkan revisi baru. Penarikan eksplisit dipertahankan pada kolom `withdrawn_at`. ID yang hilang dari dump per ekosistem tidak muncul dalam dataset aktif sumber tersebut dan tetap dapat ditemukan dalam snapshot lama yang masih tersimpan. Alias valid disimpan bersama revisi tanpa menggabungkan paket lintas ekosistem. Qualifier repositori OSV tetap disimpan. Untuk pencocokan berikutnya, `heemalscan.active_advisory_revisions` memuat keanggotaan dataset aktif beserta status penarikan. [Skema OSV](https://ossf.github.io/osv-schema/)

Packagist, PyPI, dan Go dibatasi masing-masing 64 MiB terkompresi dan 60.000 rekaman. Batas npm adalah 320 MiB terkompresi dan 350.000 rekaman. Untuk sumber OSV, batas tambahan adalah 640 MiB setelah dekompresi dan 4 MiB per rekaman. Feed OVAL Ubuntu dibatasi 8 MiB terkompresi dan 64 MiB setelah dekompresi. Lima versi terakhir dipertahankan untuk rollback, bersama versi lama yang sedang aktif jika dipilih kembali. Rollback menjeda pembaruan sumber sampai administrator memilih **Lanjutkan pembaruan**. Impor offline dan rollback tercatat di audit.

### Paket offline bertanda tangan

Siapkan pasangan kunci Ed25519 pada mesin penerbit. Pusat menerima kunci publik PEM melalui `--advisory-public-key /path/advisory-public.pem`. Simpan kunci privat di mesin penerbit. Format privat yang diterima adalah PKCS#8 PEM.

```sh
umask 077
openssl genpkey -algorithm ED25519 -out advisory-private.pem
openssl pkey -in advisory-private.pem -pubout -out advisory-public.pem
heemalscan-advisory pack \
  --source osv-packagist --archive packagist.zip --private-key advisory-private.pem \
  --serial "$ADVISORY_SERIAL" --data-at "$ADVISORY_DATA_UTC" --out packagist.hsadv
```

Gunakan `osv-pypi` untuk dump PyPI, `osv-npm` untuk dump npm, `osv-go` untuk dump Go, dan `ubuntu-2604-oci` untuk `oci.com.ubuntu.resolute.usn.oval.xml.bz2`. Untuk Ubuntu, gunakan file `.xml.bz2` langsung sebagai `--archive`. Isi waktu data dari waktu snapshot hulu dalam RFC3339 dan naikkan nomor serial pada setiap penerbitan baru per sumber. Impor `.hsadv` melalui **Advisori → Paket offline**. Pusat memverifikasi tanda tangan manifest, hash, ukuran, struktur arsip, dan nomor serial sebelum promosi. Paket yang sama bisa dikirim ulang tanpa mengaktifkan kembali versi yang telah di-rollback.

Runtime mengambil data dari OSV dan build HeemalScan tidak menyertakan dump advisori. Lisensi mengikuti produsen rekaman. OSV mencatat GitHub Advisory Database dan PyPI Advisory Database sebagai CC BY 4.0 serta Drupal Advisory Database sebagai MIT. Sebelum mendistribusikan paket data kepada pelanggan, catat atribusi dan periksa lisensi semua rekaman dari sumber yang disertakan. Tanda tangan paket membuktikan penerbit paket yang dipercaya instalasi. [Atribusi dan lisensi sumber OSV](https://google.github.io/osv.dev/data/#current-data-sources)

## Hasil pencocokan per target

`GET /api/v1/targets/{id}/vulnerabilities` memerlukan sesi HTTPS dan izin baca target. Respons memisahkan status pencocokan `waiting_inventory`, `pending`, atau `current`, cakupan feed, kecocokan advisori, dan jadwal dukungan runtime. Untuk melanjutkan halaman, kirim `check` dari `check_id` dan `offset` dari `next_offset`. HTTP 409 berarti hasil sudah diganti dan pemanggil perlu membaca halaman pertama lagi. [Kontrak OpenAPI](../api/openapi.json)

## API rencana perbaikan

Buat rencana melalui `POST /api/v1/remediation-plans` dengan ID temuan dan `Idempotency-Key`. Lihat rencana, notifikasi penerima, dan panduan melalui `GET /api/v1/targets/{id}/remediation-plans`. Parameter `finding` memilih temuan dan `cursor` mengambil halaman lanjutan. Ubah rencana melalui `PUT /api/v1/targets/{id}/remediation-plans/{finding}` dengan versi yang terakhir dibaca. HTTP 409 menandakan versi rencana berubah.

Semua operasi memakai sesi HTTPS. Perubahan memerlukan CSRF dan izin baca serta triase pada target. Penerima dapat menandai notifikasi pribadi melalui `POST /api/v1/targets/{id}/remediation-notifications/{notice}/read`. Hanya hasil verifikasi berbasis inventaris yang menetapkan status `verified_fixed`. [Kontrak OpenAPI](../api/openapi.json)

## Git, temuan, dan cache pusat

Migrasi Git mencakup `0022_git_repositories.sql` sampai `0033_additional_ecosystems.sql`. Tabel utama: `git_credentials`, `git_repositories`, `git_agent_allowed_hosts`, `git_agent_known_hosts`, `git_repository_scans`, `git_scan_findings`, `git_webhook_deliveries`, `git_repository_findings`, `git_finding_occurrences`, `git_remediation_plans`, `git_scan_components`, `git_scan_vulnerabilities`, `git_pr_reports`, `git_repository_grants`, `git_pr_inline_comments`, dan `git_blob_cache`.

Migrasi `0030_git_pr_rbac.sql` menambahkan provider PR per repo, tabel `git_repository_grants`, dan `git_pr_inline_comments`; `0031_advisory_ecosystems.sql` menambahkan ekosistem NuGet/crates.io/Maven; `0032_rubygems_advisories.sql` menambahkan RubyGems; `0033_additional_ecosystems.sql` menambahkan SwiftURL/Pub/Hex, `git_pr_reports.check_run_id`, serta `pull_request_number` pada kunci komentar inline PR. Endpoint Git admin: `GET/PUT /api/v1/git/repositories/{id}`, `POST .../test`, `GET .../webhooks`, `POST .../webhooks/{deliveryId}/retry`, `GET .../pr-reports`, `POST .../pr-reports/{scanId}/retry`, `GET /api/v1/git/notifications`, `POST /api/v1/git/notifications/{id}/read`, `GET /api/v1/git/findings`, `POST /api/v1/git/findings/{id}/status`, dan `PUT /api/v1/git/findings/{id}/plan`. Endpoint agent mTLS: `/agent/v1/git/scans/claim`, `/agent/v1/git/scans/{id}/result`, `/agent/v1/git/blobs/lookup`, dan `/agent/v1/git/blobs/store`.

Pencocokan lockfile Git memakai dataset advisori aktif yang sama dengan target dan menyimpan hasil `affected`/`unknown` per scan; temuan `affected` masuk `git_repository_findings` dengan kategori `vulnerability` dan detail JSON. Laporan PR GitHub memakai antrean `git_pr_reports` dan kredensial token terenkripsi. [Kontrak OpenAPI](../api/openapi.json)

## Lisensi

[Interface entitlement Go](../internal/licensing/entitlement.go) menetapkan titik pemeriksaan untuk enrollment agent, scan pada target yang telah diotorisasi, pemulihan karantina, dan pembaruan berbayar. Handler tetap memeriksa hak akses pengguna. Enrollment yang lolos pemeriksaan lisensi harus memesan slot kuota secara atomik agar permintaan bersamaan tidak melampaui lisensi.

### Penerbitan dan verifikasi lisensi offline

Pusat mengekspor fingerprint dari PKI instalasi yang sudah ada. Kirim fingerprint ke penerbit sebagai identitas instalasi.

```sh
heemalscan-server --agent-pki-dir "$INSTALLATION_PKI" --license-binding
```

Siapkan direktori privat di mesin penerbit. Gunakan pasangan kunci baru untuk lisensi dan distribusikan kunci publik lewat kanal tepercaya bersama `key_id`. Simpan salinan cadangan terenkripsi untuk private key dan registri SQLite penerbit. Saat membuat cadangan registri dengan menyalin file, tutup proses CLI yang sedang menggunakannya terlebih dahulu.

```sh
umask 077
install -d -m 700 "$ISSUER_DIR"
openssl genpkey -algorithm ED25519 -out "$ISSUER_DIR/seller.key"
openssl pkey -in "$ISSUER_DIR/seller.key" -pubout -out "$ISSUER_DIR/seller.pub.pem"
heemalscan-license-issuer issue --registry "$ISSUER_DIR/licenses.sqlite" \
  --private-key "$ISSUER_DIR/seller.key" --key-id seller-1 \
  --customer-id "$CUSTOMER_ID" --binding "$INSTALLATION_BINDING" --plan trial \
  --out "$ISSUER_DIR/trial.hslicense"
```

Trial berlaku hingga 30 hari dengan maksimal tiga agent. Opsi trial bawaan memakai kedua batas tersebut. Untuk `subscription`, gunakan `--max-agents`, `--expires-at`, dan `--updates-until`. Untuk `perpetual`, gunakan `--max-agents` dan `--updates-until`. Tambahkan `--feature` untuk setiap kode fitur. Status perpetual tetap aktif jika masa lisensinya masih berlaku. `updates_until` membatasi tanggal rilis paket pembaruan yang diperbolehkan untuk fitur berlisensi, termasuk pemasangan ulang rilis lama yang masih tercakup.

- `renew` menerbitkan revisi baru dengan binding yang sama. Sertakan `--license-id` dan `--expect-revision`. Trial dapat dikonversi ke paket berbayar melalui `--plan`.
- `transfer` menjaga kuota, fitur, serta tanggal akhir yang berlaku. Sertakan ID dan revisi, fingerprint instalasi tujuan melalui `--binding`, serta path baru untuk `--out` dan `--revocation-out`.
- `revoke` membuat berkas revokasi bertanda tangan melalui `--revocation-out` untuk binding dan revisi yang dicabut.
- `history` menampilkan riwayat per ID. `export` mengeluarkan kembali berkas berdasarkan ID dan opsi `--revision` jika penulisan berkas gagal setelah perubahan tercatat. Gunakan path output baru.

Pusat memverifikasi tanda tangan dengan kunci publik yang dikonfigurasi, lalu memeriksa masa berlaku dan kecocokan fingerprint instalasi. Tambahkan `--license-revocation BERKAS` untuk memeriksa bukti revokasi. Untuk rotasi, berikan `--license-trust ID=FILE` sekali per kunci yang masih dipercaya. Registri penerbit menolak penggunaan satu ID untuk kunci publik berbeda.

```sh
heemalscan-server --agent-pki-dir "$INSTALLATION_PKI" \
  --verify-license "$LICENSE_FILE" --license-trust seller-1="$TRUSTED_SELLER_PUBLIC_KEY"
```

Pemeriksaan menghasilkan JSON untuk lisensi bertanda tangan yang cocok dengan instalasi. Kode keluar nol berarti lisensi aktif.

Format v1 memakai JSON ringkas dengan urutan field tetap, fitur terurut, dan waktu UTC RFC3339 berpresisi detik. Tanda tangan Ed25519 mencakup jenis artefak dan payload kanonis. Format yang menyimpang ditolak, termasuk field ganda. Berkas revokasi perlu diterima oleh instalasi offline sebelum pencabutan atau transfer berlaku di sana. [Dokumentasi Ed25519](https://pkg.go.dev/crypto/ed25519)

### Aktivasi lisensi dan kuota agent

Terapkan migrasi `0014_license_activation.sql`. Pusat memerlukan PostgreSQL, HTTPS, dan `--agent-pki-dir` yang mengarah ke identitas instalasi. Pasang kunci publik penerbit dengan `--license-trust ID=FILE_PEM`. Admin memakai **Lisensi** untuk menyalin fingerprint dan mengimpor berkas lisensi atau revokasi. Aktivasi offline menggunakan verifikasi lokal.

Untuk aktivasi online, jalankan layanan terpisah dari build penerbit. Gunakan sertifikat TLS yang cocok dengan origin layanan. Registri diakses oleh layanan aktivasi dan CLI penerbit. Kunci penandatangan lisensi digunakan oleh CLI penerbit saat menerbitkan artefak. Layanan HTTPS memakai kunci TLS untuk transport.

```sh
heemalscan-license-service --listen "$ISSUER_LISTEN" \
  --registry "$ISSUER_DIR/licenses.sqlite" --tls-cert "$ISSUER_TLS_CERT" --tls-key "$ISSUER_TLS_KEY"
```

Setelah lisensi diterbitkan untuk fingerprint pelanggan, terbitkan kode sekali pakai menggunakan perintah berikut. Salurkan kode lewat kanal privat. Pusat menggunakan `--license-origin https://nama-penerbit.example` dan, untuk CA HTTPS privat, `--license-ca FILE_PEM`.

```sh
heemalscan-license-issuer activation-code --registry "$ISSUER_DIR/licenses.sqlite" \
  --license-id "$LICENSE_ID" --expect-revision "$LICENSE_REVISION" --expires-in 24h
```

Pusat menukar kode melalui HTTPS dan membuktikan kepemilikan kunci instalasi menggunakan challenge sekali pakai. Pengulangan dari instalasi yang sama dalam masa berlaku kode mengembalikan artefak yang sama. Layanan penerbit hanya menyimpan hash kode dan challenge. Status lisensi aktif diperiksa ke penerbit setiap 24 jam jika origin dikonfigurasi. Gangguan layanan dilaporkan di dashboard dan pusat menerapkan masa berlaku dari bukti lokal. Pengingat kedaluwarsa tersedia pada ambang 30, 7, dan 1 hari.

Status aktif dan slot yang tersedia diperlukan saat penerbitan dan penukaran token pendaftaran. Slot dipakai saat agent berhasil terdaftar. Agent yang sudah terdaftar tetap tersedia ketika kuota turun atau lisensi berakhir. Scan terotorisasi, jadwal, pemulihan karantina, dan akses data tetap beroperasi. Hak pembaruan berbayar memerlukan lisensi aktif, fitur yang sesuai, dan tanggal rilis yang tercakup. Alur instalasi paket berbayar masuk tahap HS021.

Pusat menyimpan waktu tertinggi yang diamati di PostgreSQL. Ketika waktu mundur lebih dari satu menit, pusat menampilkan anomali dan mencatatnya dalam audit lisensi. Restart memakai waktu tertinggi tersebut untuk pemeriksaan masa berlaku. Simpan PKI dan database bersama backup. Aktivasi offline bergantung pada distribusi bukti revokasi. Perlindungan terhadap penyalinan oleh root dan manipulasi jam memiliki batas pada instalasi yang sepenuhnya dikendalikan administrator. [Kontrak API pusat](../api/openapi.json)

## Paket pembaruan bertanda tangan

Terapkan migrasi `0015_signed_updates.sql`. Konfigurasikan kunci publik pada pusat dan agent melalui `--update-trust ID=FILE_PEM`. Gunakan pasangan kunci Ed25519 yang terpisah dari kunci lisensi. Saat rotasi, daftarkan kunci lama dan baru selama rilis lama masih boleh dipilih. Gunakan ID baru untuk rilis yang ditandatangani dengan kunci baru.

| Jenis | Kanal | Fitur lisensi | Pemrosesan |
| --- | --- | --- | --- |
| `rules` | `baseline` | `paid_rules` | JSON aturan divalidasi oleh engine. Pusat dan agent mengirim aturan terpilih sebagai data ke worker terisolasi. |
| `signatures` | `malware-hashes` | `paid_rules` | Katalog `HSSIG1` divalidasi penuh. Pusat dan agent mencocokkan SHA-256 hasil worker di sisi tepercaya. [Katalog hash](SIGNATURES.md#katalog-hash-signatures) |
| `advisory` | `osv-packagist`, `osv-pypi`, `osv-npm`, `osv-go`, `ubuntu-2604-oci` | `paid_advisories` | Payload ZIP OSV atau OVAL Ubuntu `.xml.bz2` memakai validasi dan promosi dataset yang sama dengan pembaruan daring. |
| `software` | `server-linux-amd64`, `agent-linux-amd64` | `paid_software` | Struktur wadah Debian diperiksa. Paket tersedia untuk diunduh dan dipasang melalui alur installer HS022 dan upgrade HS024. |

Gunakan `heemalscan-update-package` dari build penerbit. Setiap rilis menyertakan kanal, versi SemVer, serial yang meningkat, waktu rilis UTC RFC3339, versi engine minimum, dan identitas sumber. Untuk aturan, versi manifest harus sama dengan versi JSON. Untuk advisori, berikan waktu data hulu melalui `--data-at`. Tanda tangan mencakup manifest dan digest SHA-256 untuk seluruh payload. [Format paket Debian](https://manpages.debian.org/unstable/dpkg-dev/deb.5.en.html)

```sh
heemalscan-update-package pack --kind rules --channel baseline \
  --version "$RULE_VERSION" --serial "$RELEASE_SERIAL" \
  --released-at "$RELEASED_AT_UTC" --minimum-engine "$MINIMUM_ENGINE" \
  --provenance "$RELEASE_SOURCE" --key-id update-1 \
  --private-key "$UPDATE_SIGNING_KEY" --payload "$RULES_JSON" --out rules.hsupdate

heemalscan-update-package verify --package rules.hsupdate \
  --trust update-1="$TRUSTED_UPDATE_PUBLIC_KEY" --engine "$ENGINE_VERSION"
```

Admin mengimpor `.hsupdate` di **Pembaruan**. Pusat memeriksa tanda tangan, kompatibilitas, isi paket, fitur lisensi, dan tanggal rilis sebelum promosi. Setelah masa pembaruan perpetual berakhir, paket dengan tanggal rilis yang masih tercakup dapat diimpor selama lisensi aktif. Data advisori yang dipromosikan beserta provenance muncul di **Advisori**. Impor paket advisori publik `.hsadv` memakai alur public feed.

Pusat menyimpan hingga enam rilis aturan terkini dan tiga kandidat software per kanal. **Pembaruan** mendukung pemilihan ulang artefak tersimpan dan kembali ke aturan bawaan. **Advisori** menangani rollback dataset. Pengiriman ulang paket yang sama mempertahankan pilihan setelah rollback. Pusat mengirim paket aturan melalui mTLS. Agent memverifikasi tanda tangan dan hak untuk paket baru, lalu memakai paket lokal valid ketika koneksi pusat terputus. Perubahan aturan memicu rekonsiliasi file yang sudah dipindai. [Kontrak API](../api/openapi.json)

Referensi teknis tersedia pada [OpenAPI 3.1.1](https://spec.openapis.org/oas/v3.1.1.html) dan [PostgreSQL 15](https://www.postgresql.org/docs/15/ddl-constraints.html).
