# Validasi HeemalScan

> **Bahasa Indonesia** | [English](en/VALIDATION.md)

> Catatan: bagian awal dokumen ini mencatat validasi fondasi HS001 (27 November 2026) beserta batasnya saat itu. Status implementasi terkini dan bukti validasi lanjutan ada pada bagian-bagian berikutnya, khususnya [validasi ulang lokal 26 Desember 2026](#validasi-ulang-lokal-26-desember-2026) dan [ringkasan README](../README.id.md).

Tanggal: 27 November 2026. Cakupan: HS001, versi 0.1.0-dev. Hasil ini tidak menyatakan bahwa scanner, karantina, autentikasi, database, atau lisensi telah tersedia.

## Hasil yang sudah diperiksa

| Pemeriksaan | Hasil |
| --- | --- |
| npm ci dari package-lock.json | Lulus; 164 paket diinstal, audit npm melaporkan 0 kerentanan saat pemeriksaan |
| Build React/TypeScript/Vite | Lulus; aset statis disertakan dalam executable server Go |
| Format source/config build | Lulus gofmt dan Prettier |
| Lint dan tipe | Lulus go vet, ESLint, dan TypeScript |
| Unit test Go | Lulus package server dan command |
| Build native Windows amd64 | Enam executable berhasil dibangun |
| Smoke test HTTP binary native | Dashboard, aset JS, API status, liveness, readiness 503, route setup, dan 404 lulus |
| Build Linux amd64 | Enam executable berhasil dibangun dengan CGO_ENABLED=0 |
| Eksekusi Linux terbatas | Agent/server --version berhasil pada Ubuntu 24.04.5 WSL; operasi agent yang belum tersedia ditolak dengan exit 2 |
| Browser lokal | Ringkasan, navigasi kesiapan instalasi, dan tombol pembaruan status bekerja |
| Viewport kecil | Halaman ringkasan/kesiapan diperiksa pada lebar 390 px; tidak ditemukan horizontal overflow |
| Console browser | Tidak ada error/warning yang tercatat pada alur yang diperiksa |
| Blok private key pada source | Pencarian pola tidak menemukan blok private key |

Unit test memeriksa perbedaan status aktif/belum siap, penolakan binding non-loopback, aset/endpoint yang tidak ada, header keamanan, dan penolakan operasi executable yang belum diimplementasikan. Scope Go sengaja hanya cmd, internal, dan web; package Go milik dependency node_modules tidak ikut dieksekusi.

Build menghasilkan SHA256SUMS serta THIRD-PARTY-NOTICES.txt. Checksum bukan tanda tangan penerbit. Dependency audit bukan bukti bahwa seluruh aplikasi bebas kerentanan.

## Batas validasi

Butir di bawah menggambarkan keadaan saat fondasi HS001 divalidasi. Bagian validasi per tahap berikutnya menggantikan sebagian besar butir ini.

- Ubuntu Server 26.04 amd64 baru tersedia sejak HS022 (WSL dan VM KVM Ubuntu 26.04.1); hasil Ubuntu 24.04 WSL pada tahap fondasi tidak menggantikan gate tersebut.
- Workflow GitHub Actions (action dipin ke commit) berjalan di repository privat sejak 1 Desember 2026. Job `build-and-test` (termasuk race detector) dan `database` lulus mulai commit `151a2c8`; run sebelumnya tidak dimulai karena batas anggaran Actions. CI memakai runner Ubuntu 24.04 dan PostgreSQL 16, sedangkan validasi tahap lanjut memakai Ubuntu 26.04 dan PostgreSQL 18, jadi CI tidak menggantikan gate Ubuntu 26.04.
- Readiness 503 sampai PostgreSQL dan antrean terkonfigurasi hanya berlaku pada mode tanpa database; sejak HS006 readiness 200 saat keduanya tersedia.
- Pengukuran false positive dan benchmark scanner dicatat pada HS025 sampai HS027.

## Validasi skema dan kontrak HS002

Tanggal 28 November 2026. Pengujian database menggunakan PostgreSQL 16.16 pada container sementara di WSL.

| Pemeriksaan | Hasil |
| --- | --- |
| PostgreSQL kosong, migrasi bersamaan dan pengulangan | Satu migrasi diterapkan. Proses lain memverifikasi riwayat. |
| Constraint dan retensi | Database menolak relasi lintas target, status terminal tanpa waktu selesai, dan ID duplikat. Penghapusan riwayat scan mempertahankan bukti temuan. |
| Backup dan restore | `pg_dump` dan `pg_restore` memulihkan skema serta data fixture. Runner menerima riwayat hasil restore. |
| Drift checksum | Runner menolak riwayat migrasi yang telah diubah pada salinan restore. |
| OpenAPI dan build | Tipe dashboard dihasilkan dari kontrak. `npm run check` memeriksa tipe, format, lint, unit test, dan smoke test HTTP. |
| Respons kesalahan HTTP | Metode yang salah pada endpoint aktif mendapat 405. Operasi yang masih direncanakan mendapat 404. Keduanya menyertakan ID korelasi. |

## Validasi autentikasi HS003

Pengujian integrasi memakai PostgreSQL 16.16 sementara dan server HTTPS dengan sertifikat fixture yang dipercaya oleh klien pengujian.

| Pemeriksaan | Hasil |
| --- | --- |
| Setup admin | Token digunakan satu kali. Penerbitan bootstrap berikutnya ditolak ketika akun telah dibuat. |
| MFA dan sesi | Kata sandi hanya membuat challenge. Cookie diterbitkan setelah MFA. TOTP dan kode pemulihan yang sudah dipakai ditolak. |
| Transport, CSRF, dan pembatasan | HTTP, origin berbeda, mutasi tanpa CSRF, challenge yang mencapai batas, dan percobaan melebihi kuota ditolak. |
| Hak akses | Viewer hanya membaca target yang diberikan. Operator memerlukan izin yang tepat. Pencabutan grant berlaku pada permintaan selanjutnya. |
| Logout | Pemakaian ulang cookie yang dicabut menghasilkan 401. |
| Database | Migrasi 0001 dan 0002, pengulangan, backup/restore, dan pemeriksaan checksum lulus. |

Formulir akun menggunakan HTTPS dan PostgreSQL terkonfigurasi. Readiness pusat tetap 503 selama antrean belum tersedia. Validasi runtime Ubuntu Server 26.04 tetap berada pada gate rilis.

## Validasi konfigurasi HS004

Pengujian integrasi lewat HTTPS menggunakan PostgreSQL 16.16 sementara.

| Pemeriksaan | Hasil |
| --- | --- |
| Pewarisan | Global, agent, target, dan pengembalian ke nilai warisan bekerja. |
| Validasi | Batas nilai, path traversal, cakupan salah, perubahan keamanan/lisensi, dan kombinasi global yang merusak override agent ditolak. |
| Revisi | Perubahan serentak atas versi yang sama menghasilkan satu simpan dan satu konflik. Simpan nilai yang sama mempertahankan nomor revisi. |
| Audit | ID admin dan korelasi sesuai respons. Nilai efektif numerik tercatat, path privat disamarkan, dan cursor melanjutkan riwayat. |
| Backup | Tujuan bisa disimpan dengan status menunggu verifikasi. Permintaan aktivasi ditolak. |
| Migrasi | Penerapan, pengulangan, backup/restore database pengujian, dan pemeriksaan checksum mencakup migrasi 0003. |

`npm run check` dan build Linux amd64 lulus. Smoke test melayani halaman pengaturan dari binary Windows. Verifikasi backup pada tabel di atas menyangkut status konfigurasi serta pemulihan database fixture. Layanan backup dan penerapan pengaturan oleh agent mengikuti tahap terkait.

## Validasi identitas agent HS005

Pengujian memakai executable Linux amd64, HTTPS dengan sertifikat fixture, dan PostgreSQL 16.16 sementara.

| Pemeriksaan | Hasil |
| --- | --- |
| Startup pusat | Binary membuka dua listener HTTPS terpisah. Halaman dashboard tidak tersedia di listener agent dan akses agent tanpa sertifikat ditolak. |
| Pendaftaran | CLI berhasil mendaftar dan mengirim heartbeat. Server menolak token yang terpakai atau kedaluwarsa. CSR invalid tidak menghabiskan token. |
| Verifikasi transport | Klien tidak mengirim token saat sertifikat pusat tidak dipercaya. TLS menolak sertifikat agent yang kedaluwarsa. |
| Hak akses dan pencabutan | Agent hanya membaca target terkait. Pencabutan menolak sertifikat lama dan baru. Pendaftaran ulang memakai identitas baru. |
| Rotasi | Percobaan ulang setelah respons hilang memperoleh sertifikat pengganti yang sama dan mempertahankan ID serta sequence lokal. |
| Penyimpanan dan audit | File identitas privat, lock menolak proses kedua, dan audit tidak memuat token atau CSR. |
| Migrasi dan build | Migrasi 0004, pengulangan, backup/restore fixture, `npm run check`, dan build Linux amd64 lulus. |

Antrean job dan sinkronisasi kebijakan belum berjalan. Validasi runtime Ubuntu Server 26.04 tetap berada pada gate rilis.

## Validasi antrean HS006

Pengujian memakai PostgreSQL 16.16 sementara, listener HTTPS, SQLite agent, dan executable Linux amd64.

| Pemeriksaan | Hasil |
| --- | --- |
| Antrean dan cakupan | Permintaan ulang memakai job yang sama. Agent lain tidak bisa mengklaim atau melaporkan progres job di luar cakupannya. |
| Pembatalan | Status tetap running ketika pembatalan diminta dan berubah setelah konfirmasi agent. |
| Restart pusat | Proses server dihentikan paksa. Proses pengganti membaca PostgreSQL dan merekonsiliasi lease yang kedaluwarsa. |
| Restart agent dan hasil | Setelah respons pusat hilang, proses CLI baru mengirim ulang hasil dari SQLite. Pusat mengakui hasil tanpa membuat tindakan ganda. |
| Percobaan lama | Retry memperoleh lease baru. Event percobaan lama diakui sebagai stale dan tidak menimpa percobaan aktif. |
| Jadwal offline | Slot tersimpan saat koneksi gagal. Simulasi kegagalan tulis pada jadwal baru tetap memungkinkan pengiriman hasil lama. |
| Urutan hasil | Pusat menerima event di luar urutan, mengenali pengiriman ulang, dan menolak konflik payload. |
| Migrasi dan build | Migrasi 0005, pengulangan, backup/restore fixture, `npm run check`, dan build Linux amd64 lulus. |

Hasil uji memakai status `scanner_unavailable` untuk pekerjaan yang memerlukan mesin scan. Validasi runtime Ubuntu Server 26.04 berada pada gate rilis.

## Validasi target, sandbox, dan pipeline HS007–HS008

Uji runtime memakai Linux amd64 di Ubuntu 24.04 WSL dan PostgreSQL 16 sementara. `npm run check` dan `npm run build:linux` lulus.

| Pemeriksaan | Hasil |
| --- | --- |
| Persetujuan target | Pusat menerapkan sesi dan CSRF untuk admin serta mTLS untuk agent. Agent lain dan sertifikat yang tidak dikirim ditolak. Target menunggu sampai persetujuan berhasil. |
| Versi dan identitas | Percobaan persetujuan dengan path yang berbeda ditolak. Agent menolak direktori yang diganti pada path yang sama. Penonaktifan target menaikkan versi dan mengajukan pembatalan pekerjaan terkait. |
| Sandbox | Worker UID terpisah dapat membuka direktori yang diizinkan. Pembacaan lewat symlink di luar cakupan, penulisan di target, dan pembuatan socket internet ditolak. |
| Batas proses | Uji OOM, timeout, disk cadangan, dan izin direktori menghasilkan kegagalan terpisah. Controller tetap dapat menjalankan worker setelah OOM dan timeout. |
| Helper lokal | UID yang diizinkan dapat memeriksa metadata file reguler. Peer lain, operasi pindah, target asing, traversal, symlink, hard link, FIFO, dan paket berlebih ditolak. |
| Pipeline file | Hash PHP dan ZIP konsisten lewat CLI agent dan worker aktual. Uji stream mencakup 100 MiB kurang satu byte, tepat 100 MiB, dan 100 MiB lebih satu byte. |
| Pipeline arsip | ZIP, TAR, dan GZIP bertingkat lulus. Uji mencakup batas ekspansi, jumlah, kedalaman, beberapa member GZIP, path berbahaya, arsip terenkripsi, entri khusus, format belum didukung, dan CRC salah. |
| PostgreSQL | Migrasi bersamaan, pengulangan, constraint, backup/restore fixture, dan penolakan drift lulus sampai migrasi 0006. |

Uji sandbox kernel diaktifkan dengan `HEEMALSCAN_TEST_CGROUP_PARENT` yang menunjuk subtree uji cgroup v2 terpisah. Uji helper memerlukan `HEEMALSCAN_TEST_PRIVILEGED_LINUX=1` dan UID root pada host uji. Untuk menguji CLI penuh bersama PostgreSQL, tambahkan `HEEMALSCAN_TEST_AGENT_BIN` dan `HEEMALSCAN_TEST_WORKER_BIN` yang menunjuk binary Linux dari build yang sama. Build worker dengan `CGO_ENABLED=0` untuk pembatasan seluruh thread Go.

Uji runtime pada Ubuntu Server 26.04 amd64 masih menjadi gate rilis.

## Validasi mesin aturan HS009

| Pemeriksaan | Hasil |
| --- | --- |
| Aturan bahasa | Fixture positif dan negatif lulus untuk PHP, JavaScript, TypeScript, dan Python. Satu sinyal tanpa pasangannya tidak memicu aturan pola. |
| Kompilasi paket | Validator menerima baseline `1.0.0`. Versi skema yang salah, ID duplikat, regexp invalid, dan kebijakan karantina yang terlalu lemah ditolak. |
| Signature dan tindakan | Hash fixture cocok dengan tepat. Signature yang diizinkan sebagai kandidat memerlukan confidence tinggi. Obfuscation menghasilkan review. |
| Rahasia dan batas laporan | Nilai kredensial dan nama entri ZIP tidak muncul di JSON. Temuan yang lebih berat dipertahankan saat keluaran mencapai 12 temuan. |
| Cakupan | Konten biner, bahasa yang belum didukung, dan baris panjang menghasilkan status analisis yang menjelaskan bagian yang dilewati. |
| Jalur CLI | Worker Linux memeriksa fixture PHP dan entri ZIP di dalam sandbox. Pengulangan menghasilkan JSON identik. Integrasi mTLS dan PostgreSQL 16 lulus pada WSL. |
| Build | `npm run check` dan `npm run build:linux` lulus. |

Tolok ukur deteksi dan false positive pada corpus proyek masih menjadi gate rilis. Uji runtime Ubuntu Server 26.04 amd64 masih terbuka.

## Validasi autoscan HS010

| Pemeriksaan | Hasil |
| --- | --- |
| Scan awal dan subdirektori | Agent Linux mendaftar melalui mTLS, membuka target aktif yang disetujui, dan menyimpan observasi awal. File di subdirektori baru terdeteksi. |
| Upload bertahap | File tetap menunggu lebih lama dari jeda kestabilan saat descriptor tulis masih terbuka. Setelah ditutup, hasil memuat SHA-256 dari isi lengkap. |
| Rename dan delete | Rename dari luar target memicu inspeksi. File terhapus ditandai `missing` dan hash sebelumnya dibuang. |
| Perubahan saat scan dan restart | Worker fixture menahan proses selama file diganti. Controller membuang hash lama dan mengulang pembacaan file baru. Agent yang dimulai ulang menangkap perubahan dan penghapusan saat proses mati. |
| Burst dan overflow | Event berulang untuk path yang sama digabungkan. Simulasi overflow kernel dan antrean lokal memicu penelusuran ulang. Uji pemulihan dengan worker nyata menemukan isi yang berubah saat watcher tidak menerima event. |
| Invalidasi cache | Scan cepat menggunakan kembali hasil hash yang cocok. Penggantian binary memicu pembacaan ulang dan menghasilkan generasi cache baru. |
| Antrean pusat dan jadwal | Ringkasan dari scan manual dan jadwal sampai ke PostgreSQL dengan jumlah file dan status parsial. Uji regresi cakupan agen, lease, serta pengiriman durable lulus. |
| SQLite | Migrasi v2 ke v3 mempertahankan persetujuan lokal dan event yang belum dikonfirmasi. |
| Build | `npm run check` dan `npm run build:linux` lulus. |

Pengujian Linux menggunakan Ubuntu 24.04 WSL, cgroup sementara, dan PostgreSQL 16 sementara. Gate rilis Ubuntu Server 26.04 amd64 masih terbuka.

## Validasi upload dashboard HS011

| Pemeriksaan | Hasil |
| --- | --- |
| Akun dan cakupan | Tanpa sesi ditolak. Viewer tidak dapat mengunggah. Mutasi tanpa CSRF ditolak. Admin dan operator menerima target tersendiri. Akun lain mendapat 404 untuk detail, preview, dan blob. |
| Staging privat | Blob tersimpan dengan mode 0600 di direktori 0700. Rute publik, rute aset, dan path staging yang ditebak tidak menyajikan blob. |
| Streaming | Limit diuji dengan permintaan tanpa Content-Length. File tepat pada batas diterima. Satu byte di atas batas, multipart dengan field tambahan, dan upload melebihi slot akun ditolak. |
| Pembersihan | Koneksi yang diputus selama transfer tidak meninggalkan reservasi aktif atau file parsial. Janitor membersihkan reservasi yang terlantar dan file yang kedaluwarsa. |
| Worker dan antrean | Worker Linux membaca descriptor privat dan mengembalikan hash yang sama. Lease pusat yang kedaluwarsa direkonsiliasi dan pekerjaan berhasil diklaim ulang. |
| Pratinjau dan unduhan | HTML dikirim sebagai JSON yang di-escape. Unduhan pemilik memakai lampiran biner, `no-store`, dan `nosniff`. |
| Migrasi dan regresi | Migrasi 0007, pengulangan, backup/restore fixture, dan penolakan drift lulus. Uji autentikasi dan agent tetap lulus. |
| Build | `npm run check` dan `npm run build:linux` lulus. |

Uji HTTPS dan worker memakai PostgreSQL 16 dan Ubuntu 24.04 WSL. Uji runtime pada Ubuntu Server 26.04 masih terbuka.

## Validasi transaksi karantina HS012

| Pemeriksaan | Hasil |
| --- | --- |
| Kebijakan per target | Default observasi. Override boolean diterima pada target dan ditolak pada scope global. Nilai efektif dan kuota diproyeksikan ke agent. |
| Bukti deteksi | Keputusan otomatis mensyaratkan signature SHA-256 file teratas, kategori malware/backdoor, dan confidence tinggi. Fixture parsial, lemah, diagnostik, serta entri arsip ditolak. |
| IPC lokal | UID controller yang ditentukan dapat memindahkan fixture dan membaca status jurnal. UID lain dan operasi yang tidak dikenal ditolak. |
| Filesystem | Uji berhasil dengan sumber dan vault pada filesystem yang sama dan pada dua filesystem berbeda, memakai tmpfs sementara sebagai vault lintas filesystem. Hash salinan diverifikasi dan jalur sumber hilang. |
| Penolakan dan race | Hash salah, hard link, writer aktif, izin pemindahan yang kurang, kuota, dan cadangan disk tidak menghasilkan `contained`. File yang bertukar sebelum capture dikembalikan. File pengganti yang muncul setelah capture tetap ada dan status parsial. |
| Jurnal helper | Gangguan disimulasikan pada batas penyimpanan jurnal, setelah blob dibuat, setelah rename, setelah unlink, dan setelah bukti penghapusan dipersistenkan. Recovery mempertahankan data dan hanya mengonfirmasi containment saat bukti yang dibutuhkan lengkap. |
| Jurnal agent | Migrasi SQLite mempertahankan persetujuan dan outbox. Niat tersimpan sebelum IPC. Saat balasan pertama hilang, agent memakai pencarian status tanpa mengirim tindakan baru. |
| Build dan regresi | `npm run check` dan `npm run build:linux` lulus. Uji PostgreSQL untuk autentikasi, agent, dan upload dashboard tetap lulus. |

Fixture karantina memakai data sintetis di Ubuntu 24.04 WSL. Pengujian paket signature produksi dan Ubuntu Server 26.04 tetap berada pada gate rilis.

## Validasi pemulihan dan whitelist HS013

| Pemeriksaan | Hasil |
| --- | --- |
| Pemulihan dan penghapusan | Helper mengembalikan isi dengan SHA-256 yang sama dan izin biasa. File atau symlink pada jalur asal tetap utuh ketika terjadi konflik. Penghapusan blob setelah pemulihan mempertahankan file di jalur asal. |
| IPC dan recovery | UID yang terotorisasi dapat mengajukan pemulihan melalui socket. UID lain ditolak. Pengulangan setelah gangguan pada tahap staging, publikasi, dan penghapusan mencapai hasil yang sama. |
| HTTPS dan mTLS | Mutasi tanpa CSRF maupun oleh viewer ditolak. Agent yang ditugaskan menerima perintah. Agent lain tidak dapat membaca kebijakan target atau memberikan hasil tindakan. Lease kedaluwarsa menghasilkan token baru dengan ID tindakan yang sama. |
| Jembatan agent | Agent melaporkan item SQLite melalui mTLS, menerima perintah dashboard, meneruskannya ke socket helper fixture, dan mengembalikan hasil ke PostgreSQL. Helper filesystem diuji terpisah melalui socket nyata. |
| Whitelist dan audit | Pemulihan sekali tidak menambah pengecualian. Pemulihan dengan whitelist menyimpan persetujuan untuk SHA-256 dan target yang tepat. Hash lain, target lain, pencabutan, dan kedaluwarsa diuji. Pengajuan dan hasil tindakan tercatat di audit. |
| Peningkatan skema | Migrasi SQLite v4 ke v5 mempertahankan item lama untuk pelaporan awal. Migrasi PostgreSQL 0008 diuji bersama migrasi paralel, backup, restore, dan penolakan checksum drift. |
| Build dan regresi | `npm run check` dan `npm run build:linux` lulus. Uji autentikasi, agent, serta upload dashboard dengan PostgreSQL 16 lulus. |

Fixture helper dijalankan di Ubuntu 24.04 WSL. API diuji melalui HTTPS dan PostgreSQL 16 sementara. Validasi runtime Ubuntu Server 26.04 masih terbuka.

## Validasi dashboard temuan dan kesehatan HS014

| Pemeriksaan | Hasil |
| --- | --- |
| Cakupan akun dan agent | Agent tanpa sertifikat serta agent yang belum diberi target ditolak. Viewer memperoleh metadata hanya setelah memiliki izin baca pada target. Inventaris kesehatan hanya tersedia bagi administrator. |
| Pengiriman SQLite | Agent mengirim metadata, termasuk kategori obfuscation dan diagnostik, menerima acknowledgement, dan menandai laporan lokal sebagai terkirim. Bukti internal worker tidak keluar dari spool. |
| Laporan ulang dan cakupan | Pengiriman ulang tidak menggandakan catatan. Laporan lama diabaikan. Cakupan parsial tanpa temuan baru mempertahankan bukti sebelumnya. Pemeriksaan lengkap tanpa temuan membersihkan hasil terbaru. |
| Heartbeat | Persentase di luar rentang ditolak. Metrik yang valid tampil pada daftar agent. Agent yang melampaui batas lima menit ditandai terlambat. |
| Migrasi dan regresi | PostgreSQL 0009 lulus migrasi paralel, backup dan restore. Regresi autentikasi, antrean agent, karantina, dan upload privat lulus. `npm run check` dan `npm run build:linux` lulus. |

Validasi memakai PostgreSQL 16 sementara dan Ubuntu 24.04 WSL. Pengujian runtime pada Ubuntu Server 26.04 masih terbuka.

## Validasi inventaris dependency dan runtime HS015

| Pemeriksaan | Hasil |
| --- | --- |
| Parser dan jenis bukti | Fixture Composer, npm v1–v3, requirements, serta metadata paket terpasang diperiksa. Perbedaan versi terpasang dan deklaratif tercatat terpisah. Dependency transitif, paket scoped npm, dan normalisasi nama Python tercakup. |
| Sumber terbatas | Constraint dan pin wildcard, paket lokal, include, symlink, dan requirements bersyarat tidak menghasilkan versi tebakan. |
| Agent dan worker | CLI mengumpulkan metadata melalui sandbox worker. Hook proyek pada fixture tidak dipanggil. Probe opsional mengembalikan versi Python sistem dengan jenis bukti runtime CLI host. |
| Rekonsiliasi | Perubahan versi dependency ketika agent dihentikan ditemukan setelah restart dan muncul pada snapshot terbaru di dashboard. |
| Publikasi snapshot | Agent lain serta pemanggil tanpa sertifikat ditolak. Viewer tanpa grant tidak bisa membaca inventaris. Laporan tersimpan secara atomik, aman terhadap replay, dan diikat ke versi target. Paginasi memakai snapshot yang sama. |
| Freshness dan migrasi | Snapshot lama ditandai usang dan laporan terlambat tidak mengganti snapshot baru. Delapan snapshot terakhir dipertahankan. Migrasi PostgreSQL 0010, backup dan restore, serta migrasi antrean SQLite pada fixture lulus. |
| Build dan regresi | `npm run check`, `npm run build:linux`, isolasi worker, dan uji integrasi autentikasi, agent, karantina, serta upload lulus. |

Pengujian menggunakan Ubuntu 24.04 WSL dan PostgreSQL 16 sementara. Verifikasi pada Ubuntu Server 26.04 dan probe langsung untuk PHP serta Node.js masih terbuka.

## Validasi pembaruan advisori HS016

| Pemeriksaan | Hasil |
| --- | --- |
| Sumber daring | Adaptor mengambil dan mengaktifkan dump OSV asli pada database PostgreSQL 16 sementara. Pengujian mencatat 7.495 rekaman Packagist dan 27.109 rekaman PyPI. |
| Isolasi sumber dan retry | Fixture HTTP 429 pada satu sumber tidak mengubah dataset sumber lain. Permintaan berikutnya mengikuti `Retry-After`. Respons 304 mempertahankan snapshot dan memperbarui waktu pemeriksaan. |
| Perubahan, penarikan, dan staging | Revisi dengan versi perbaikan dan waktu penarikan baru terlihat pada dataset aktif. Rekaman rusak membatalkan promosi dan menyisakan dataset terakhir yang valid. |
| Paket offline | Kunci berbeda, perubahan isi paket, arsip rusak, path anggota di luar format, dan arsip di atas batas ditolak. Penerimaan paket memerlukan sesi admin, Origin dashboard, dan CSRF. |
| Rollback | Dataset sebelumnya dapat diaktifkan kembali dan sumber dijeda. Pengiriman ulang paket identik tidak membatalkan rollback. Paket dengan serial yang sudah disusul ditolak. |
| Migrasi dan regresi | Migrasi 0011 diuji bersama backup dan restore. Build Linux amd64, `npm run check`, serta regresi autentikasi, agent, dan upload lulus. |

Pengujian integrasi dijalankan di Ubuntu 24.04 WSL. Validasi runtime pada Ubuntu Server 26.04 masih terbuka.

## Validasi pencocokan kerentanan HS017

| Pemeriksaan | Hasil |
| --- | --- |
| Batas versi | Unit test mencakup batas inklusif dan eksklusif OSV, rentang bersebelahan, interval yang terputus, versi eksplisit, versi prerelease, serta PEP 440 epoch dan postrelease. |
| Pencocokan ulang | Impor paket offline yang ditandatangani, penarikan advisori, dan rollback mengganti hasil pada snapshot inventaris yang sama. Paginasi dengan ID hasil lama mengembalikan HTTP 409. |
| Isolasi dan deduplikasi | Akun tanpa izin target ditolak. Nama PyPI yang dinormalisasi dan nama alternatif PURL cocok dengan paket yang sama. Alias advisori digabung pada paket yang sama dengan bukti lockfile dan metadata terpasang tetap tersedia. Identitas temuan bertahan setelah inventaris usang dan rollback. |
| Cakupan dan kepastian | Fixture build lokal dan repositori khusus membutuhkan verifikasi. Kecocokan dari snapshot usang diturunkan menjadi perlu verifikasi. npm muncul sebagai belum memiliki feed. Status akhir dukungan runtime tampil terpisah. |
| Upgrade data advisori | Migrasi 0012 diuji setelah mengaktifkan 7.495 rekaman Packagist dan 27.109 rekaman PyPI pada skema 0011. Migrasi membuat 13.828 entri indeks paket Packagist dan 32.266 entri PyPI dari data yang sudah tersimpan. |
| Build dan regresi | `npm run check`, build Linux amd64, migrasi, backup dan restore, serta uji HTTPS autentikasi, agent, dan upload lulus. |

Uji integrasi menggunakan Ubuntu 24.04 WSL dan PostgreSQL 16 sementara. Verifikasi pada Ubuntu Server 26.04 dan validasi backport melalui feed vendor masih terbuka.

## Validasi rencana perbaikan HS018

| Pemeriksaan | Hasil |
| --- | --- |
| Panduan dari advisori | Kandidat versi harus tercantum sebagai `fixed` dan memenuhi semua aturan pada kelompok advisori. Uji mencakup rentang dengan beberapa batas perbaikan dan rentang yang hanya memiliki `last_affected`. |
| Akses dan retry | Uji HTTPS mencakup pemisahan target, penolakan viewer dan operator tanpa triase saat menulis, CSRF, pemilihan penanggung jawab, retry pembuatan, dan penolakan versi rencana lama. |
| Tenggat dan risiko | Pengingat tenggat dan kedaluwarsa risiko dibuat sekali per penerima. Pengguna lain tidak dapat menandai notifikasi milik penanggung jawab. Mitigasi dan penerimaan risiko mempertahankan status advisori. |
| Bukti verifikasi | Agent offline, snapshot parsial, versi yang hanya dideklarasikan, versi yang lebih lama, dan ketiadaan bukti perbaikan menahan verifikasi. Snapshot lengkap setelah permintaan dengan versi terpasang yang memenuhi perbaikan menyimpan waktu dan ID snapshot. Kecocokan yang teramati kembali membuka rencana. |
| Build dan migrasi | `npm run check`, build Linux amd64, migrasi 0013, backup dan restore, serta regresi HTTPS autentikasi, agent, karantina, dan upload diuji. |

Pengujian integrasi memakai Ubuntu 24.04 WSL dan PostgreSQL 16 sementara. Pengujian langsung pada Ubuntu Server 26.04 masih terbuka.

## Validasi penerbitan dan verifikasi lisensi HS019

| Pemeriksaan | Hasil |
| --- | --- |
| Tanda tangan dan format | Payload berubah, penandatangan berbeda, `key_id` tak dikenal, binding berbeda, field ganda, serialisasi alternatif, dan versi format tak dikenal ditolak. |
| Masa berlaku dan hak | Uji mencakup batas awal dan akhir berlaku, tanggal yang tidak valid, trial lebih dari 30 hari atau tiga agent, kuota, fitur, dan tanggal rilis pembaruan perpetual. |
| Registri penerbit | Uji mencakup revisi lama, penggunaan kembali ID kunci dengan kunci berbeda, pemulihan artefak setelah penulisan gagal, rotasi trust, dan transfer perpetual setelah periode pembaruan berakhir. Perintah export memulihkan salinan byte yang sama. |
| Eksekusi Linux | Build pelanggan dan build penerbit Linux amd64 dijalankan di Ubuntu 24.04 WSL. Alur trial, perpanjangan dengan rotasi kunci, transfer antar-identity PKI, verifikasi revokasi, dan ekspor ulang lulus. Daftar checksum pelanggan dan penerbit diverifikasi terpisah. |
| Build dan fixture | `npm run check`, `npm run build:linux`, dan `npm run build:issuer:linux` lulus. Kunci uji dibuat sementara dan build tidak mengemas kunci penerbit. |

Aktivasi, penerapan kuota pada enrollment, dan pemeriksaan revokasi terjadwal dicakup HS020. Pengujian langsung pada Ubuntu Server 26.04 masih terbuka.

## Validasi aktivasi lisensi dan kuota HS020

| Pemeriksaan | Hasil |
| --- | --- |
| Aktivasi | Impor offline lulus ketika layanan penerbit tidak tersedia. Aktivasi online menggunakan challenge HTTPS. Challenge kedaluwarsa, bukti yang diputar ulang, dan kode dari instalasi lain ditolak. Pengulangan yang sah mengembalikan bukti yang sama. |
| Kuota dan izin | Instalasi tanpa lisensi aktif ditolak saat meminta token. Dua agent yang memperebutkan slot terakhir menghasilkan satu pendaftaran berhasil. Kuota yang lebih rendah mempertahankan agent terdaftar. API dashboard diuji untuk admin, viewer, dan CSRF. |
| Revokasi dan transfer | Transfer ditolak pada instalasi yang salah. Pemeriksaan ke penerbit mengambil bukti revokasi saat transfer. Impor revokasi dan verifikasi penugasan agent diuji. |
| Masa berlaku dan korupsi data | Restart saat kedaluwarsa dan jam mundur mempertahankan batas hak. Data tanda tangan yang rusak membuat lisensi tidak valid. Ketika lisensi berakhir atau dicabut, gerbang pembaruan menolak hak berbayar, sedangkan pemulihan dan penjadwalan scan terotorisasi lulus. |
| Build dan integrasi | `npm run check`, build Linux amd64 pelanggan dan penerbit, migrasi 0014, backup dan restore, serta uji HTTPS dan PostgreSQL 16 lulus di Ubuntu 24.04 WSL. Executable penerbit juga diuji dengan challenge yang diverifikasi melalui TLS. |

Integrasi pemasangan paket berbayar ada pada HS021. Pengujian langsung pada Ubuntu Server 26.04 masih terbuka.

## Validasi paket pembaruan HS021

| Pemeriksaan | Hasil |
| --- | --- |
| Format dan tanda tangan | Uji mencakup perubahan isi dan byte tambahan, kunci signing yang tidak dikenal, rotasi kunci, versi engine di bawah syarat, dan paket aturan bertanda tangan dengan isi yang tidak dapat dikompilasi. |
| Hak pembaruan dan rollback | Uji HTTPS mencakup penolakan tanpa hak, paket di luar periode pembaruan, dan rilis lama yang masih dicakup lisensi perpetual. Pengiriman ulang paket yang sama mempertahankan pilihan rollback. Worker terisolasi mendeteksi fixture menggunakan aturan terpilih. |
| Pengiriman ke agent | Uji mTLS memeriksa pemilihan aturan aktif, penolakan jika hak lokal tidak memenuhi syarat, penyimpanan paket valid di SQLite, pemilihan aturan bawaan, dan pengaktifan kembali salinan lokal yang sudah diterima. |
| Advisori dan software | Impor advisori menyimpan metadata manifest bertanda tangan dan rollback memulihkan dataset sebelumnya. Unduhan paket software berbayar lulus untuk lisensi yang memenuhi syarat dan ditolak setelah revokasi. |
| CLI penerbit | Binary Linux menandatangani dan memverifikasi aturan serta berkas `.deb` fixture yang dibangun dengan `dpkg-deb`. Verifikasi aturan dengan engine di bawah syarat ditolak. |
| Build dan integrasi | `npm run check`, build Linux amd64 pelanggan dan penerbit, migrasi 0015, backup dan restore, serta regresi HTTPS autentikasi, agent, upload, dan pencocokan kerentanan lulus. |

Pengujian integrasi memakai Ubuntu 24.04 WSL dan PostgreSQL 16 sementara. Validasi installer pada Ubuntu Server 26.04 tercakup di HS022.

## Validasi installer Ubuntu HS022

| Pemeriksaan | Hasil |
| --- | --- |
| Build paket | Kedua `.deb` amd64 dibangun dan checksum diverifikasi. `npm run check` dan ShellCheck lulus. `preinst` menolak Ubuntu 24.04. |
| Instalasi dan preflight | Pemasangan bersih menyediakan akun, konfigurasi privat, dan unit systemd tanpa mengaktifkannya. Kedua listener diperiksa sebelum mulai. Port yang sudah digunakan ditolak. Inisialisasi berulang mempertahankan kunci autentikasi, identitas instalasi, dan sertifikat. |
| Pusat dan database | SQL yang disertakan menerapkan migrasi 0001–0015 pada PostgreSQL 18. Percobaan kedua memverifikasi seluruh checksum. Dashboard HTTPS menolak klien yang tidak mempercayai CA lokal. Bootstrap TOTP dan scan upload dengan worker terisolasi lulus. |
| Agent dan helper | Lisensi trial ditandatangani dan diimpor. Agent mendaftar melalui HTTPS, mengirim heartbeat melalui mTLS, menyetujui target, dan memindai fixture menggunakan worker. Unit karantina membuka socket privat dengan UID, GID, dan mode yang sesuai. |
| Pemasangan ulang dan penghapusan | Pemasangan ulang mempertahankan konfigurasi, PKI, dan state agent. `remove` menghentikan unit dan mempertahankan data. `purge` ditolak ketika ada bind mount di bawah state. Setelah mount dilepas, purge menghapus data lokal paket dan mempertahankan database serta file proyek. |

Alur lulus pada Ubuntu 26.04 WSL dan VM KVM Ubuntu 26.04.1 amd64 dengan kernel `7.0.0-44-generic`. VM menggunakan satu host untuk pusat dan agent. [Citra Ubuntu untuk VM](https://cloud-images.ubuntu.com/minimal/releases/resolute/release-20261124/) · [Cara mengulangi uji](INSTALLATION.md#jalankan-uji-paket)

## Validasi backup dan restore HS023

| Pemeriksaan | Hasil |
| --- | --- |
| Kerahasiaan dan verifikasi | Unit test mencakup isi arsip, checksum luar dan dalam, perubahan ciphertext, file symlink, benturan file/direktori, dan nama di luar cakupan. Kunci yang tidak cocok ditolak. |
| Jadwal dan rotasi | Timer aktif setelah snapshot pertama. Snapshot selama rotasi dapat dibuka penerima baru, snapshot lama menolaknya, dan snapshot berikutnya menolak kunci lama. Unit yang sedang berjalan dimulai kembali setelah backup. |
| Retensi dan cakupan | Retensi fixture menyisakan dua snapshot sukses. Blob karantina yang sengaja dipindah memicu status `partial`, mempertahankan snapshot dan bukti sukses terakhir, serta menandai agent tersebut pada laporan cakupan. |
| Restore instalasi bersih | Uji menggunakan database PostgreSQL 18 baru dan memasang ulang paket sebelum restore. Login admin, lisensi aktif, identitas agent dan komunikasi mTLS, metadata karantina, kepemilikan, serta SHA-256 blob pulih. Arsip rusak, kunci yang salah, dan restore ulang ke direktori yang sudah berisi data ditolak. |
| Restore lintas host | Arsip dari sumber Ubuntu 26.04 WSL dipindah ke VM Ubuntu 26.04.1 baru. Pusat pulih dengan database dan role PostgreSQL baru. Login dengan kode pemulihan, lisensi, heartbeat agent, metadata, kepemilikan file, dan SHA-256 blob cocok. Folder proyek lama tidak tersedia di VM tujuan. |
| Build dan regresi | `npm run check`, build Linux amd64, pembentukan kedua `.deb`, serta validasi checksum paket dan ShellCheck lulus. |

Siklus backup dan restore lulus pada Ubuntu 26.04 WSL dan VM KVM Ubuntu 26.04.1 amd64. [Cara mengulangi uji](BACKUP-RESTORE.md#uji-integrasi)

## Validasi upgrade dan rollback HS024

| Pemeriksaan | Hasil |
| --- | --- |
| Preflight dan drain | Isi paket yang berubah ditolak sebelum pemeliharaan. Batas tunggu dengan lease aktif mempertahankan daemon lama dan lease. Uji barrier memblokir klaim baru, memberi waktu pekerjaan yang sudah berjalan, dan membatasi startup kandidat pada health check. |
| Migrasi dan downgrade | Uji checksum menolak perubahan atau pengurangan riwayat. SQL fixture yang gagal sebelum commit mengembalikan versi paket lama dengan skema semula. ID dan status pekerjaan menunggu cocok. |
| Kelanjutan proses | Unit upgrade dihentikan ketika SQL fixture berjalan. Jurnal tetap berada pada fase `migrating` dengan marker `frozen`. `upgrade resume` menjalankan ulang migrasi, memeriksa kandidat, lalu membuka operasi. |
| Agent dan protokol | Agent naik versi dengan identitas dan format antrean yang sama. Permintaan pekerjaan dengan versi protokol yang tidak didukung mendapat HTTP 426, sementara kebijakan target mTLS dapat dibaca. |
| Pemulihan sesudah perubahan skema | Kandidat gagal health check setelah migrasi commit. Pusat berhenti dalam `restore_required` dan paket lama tidak dipasang pada skema baru. Snapshot pra-upgrade dan paket sebelumnya memulihkan pusat pada instalasi bersih dengan role serta database PostgreSQL baru. ID dan status pekerjaan menunggu tetap cocok. |

Seluruh alur paket lulus pada Ubuntu 26.04 WSL dan VM KVM Ubuntu 26.04.1 amd64 dengan systemd dan PostgreSQL 18. Regresi instalasi, backup terjadwal, restore, `npm run check`, pemeriksaan statis Go untuk Linux, dan checksum paket juga lulus. Pengujian memakai rilis yang ditandatangani oleh kunci fixture sementara. [Panduan dan cara mengulang uji](UPGRADE.md)

Pada 1 Desember 2026, fixture upgrade diperbaiki agar migrasi uji menyusul migrasi terakhir repo (kini 0019 dan 0020 setelah 0018), karena nomor tetap 0016 dan 0017 bentrok dengan migrasi HS031 dan HS032. Uji upgrade lengkap diulang pada VM KVM Ubuntu 26.04.1 sekali pakai dengan PostgreSQL 18.6 dan paket dari commit tersebut; ketiga skenario (paket rusak dan SQL gagal, interupsi migrasi dan upgrade agent, kegagalan health setelah perubahan skema dan pemulihan snapshot) lulus.

## Validasi corpus deteksi HS025

Baseline `1.0.0` diuji pada 22 fixture evaluasi sintetis yang terpisah dari 4 fixture tuning dan 4 fixture kebijakan karantina. Cakupan mencakup PHP, JavaScript, TypeScript, Python, placeholder kredensial, bentuk obfuscation, signature diagnostik, ZIP, TAR, perbedaan antara ekstensi dan tipe konten, serta batas entri arsip. [Provenance dan cara mengulang uji](../tests/corpus/README.md)

| Metrik evaluasi | Hasil |
| --- | --- |
| Cakupan | 18 lengkap, 2 parsial, 2 tidak didukung. |
| True positive | 10 fixture dengan indikator yang memunculkan temuan. |
| True negative | 6 fixture bersih dengan analisis lengkap tanpa temuan. Empat fixture bersih tanpa cakupan lengkap tetap tercatat pada cakupan. |
| False positive | 1. `benign-base64-asset` ditandai untuk tinjauan oleh `generic.encoded-literal`. |
| False negative | 1. `javascript-split-lines` melewatkan dua token pada baris berbeda karena aturan baseline mencocokkan pola per baris. |
| Precision dan recall | Masing-masing 10/11 (90,9%). |
| Kelayakan karantina | 0 dari 11 fixture bersih evaluasi memenuhi syarat. Signature test mengizinkan hash persis pada file utama dengan inspeksi lengkap. Hash berbeda, temuan pada anggota arsip, dan hash persis pada arsip parsial tidak memenuhi syarat. |

Angka ini berlaku untuk indikator sintetis pada fixture, termasuk hash diagnostik. Uji karantina mengukur keputusan kelayakan agent. Percobaan pemindahan dan pemulihan file dicatat pada tahap karantina dan restore.

Ketiga jalur inspeksi menghasilkan keluaran yang sama pada Ubuntu 26.04 WSL dan VM KVM Ubuntu 26.04.1 amd64 dengan kernel `7.0.0-44-generic`. Skrip sandbox menempatkan fixture di `/var/tmp` agar batas cadangan disk diukur pada penyimpanan VM. `npm run check`, ShellCheck, serta `go vet` untuk agent dan worker Linux lulus. Seluruh uji paket agent lulus di Ubuntu WSL setelah fixture migrasi antrean SQLite versi 2 dan 4 dikoreksi agar sesuai dengan skema lama.

## Validasi kegagalan dan keamanan HS026

| Skenario | Bukti |
| --- | --- |
| RBAC, CSRF, dan sesi | Akses lintas target dan lintas pemilik upload ditolak. Mutasi memerlukan wewenang dan token CSRF. Cookie sesi dilindungi dan replay setelah logout ditolak. |
| mTLS dan pencabutan | Agent tanpa sertifikat, sertifikat kedaluwarsa, serta sertifikat lama dan baru dari agent yang dicabut ditolak. Retry rotasi setelah balasan hilang mempertahankan identitas agent. |
| Isolasi path, race, dan arsip | Worker menolak baca dan tulis di luar batas yang diuji serta koneksi jaringan. Penggantian file saat scan membuang hasil lama dan memicu inspeksi ulang. Arsip rusak, format di luar cakupan, dan batas arsip menghasilkan status yang sesuai. |
| Kuota dan cadangan disk | Slot dan ukuran upload, kuota lisensi, kuota karantina, dan cadangan disk diuji. Worker kembali menerima pekerjaan setelah OOM dan timeout. Sumber tetap dapat dibaca saat kuota karantina atau cadangan disk terlampaui. |
| Overflow, offline, dan retry | Overflow memicu rekonsiliasi filesystem. Perubahan selama agent berhenti ditemukan saat mulai kembali. Event dari antrean SQLite dikirim ulang setelah respons hilang. Percobaan lama tidak menimpa hasil terbaru, dan perintah karantina yang diputar ulang mempertahankan hasilnya. |
| Masking dan kunci | Nilai kredensial fixture dan nama anggota arsip tidak muncul pada hasil scan. Token enrollment tidak masuk audit. Kunci CA dan instalasi dengan mode baca grup ditolak. Verifikasi backup, tanda tangan update, dan rotasi kunci lisensi lulus. |
| Karantina dan pemulihan | Pemulihan lintas filesystem mempertahankan hash. File yang muncul di jalur tujuan dipertahankan saat terjadi benturan. Inode, mode, dan isi file lain yang berdekatan tetap sama sepanjang karantina, restore, dan penghapusan salinan vault. |

Kelima suite HTTPS dan sepuluh suite Linux/Go yang diwajibkan runner lulus di Ubuntu 26.04 WSL dan VM KVM Ubuntu 26.04.1 amd64 dengan kernel `7.0.0-44-generic`. Keduanya memakai cluster PostgreSQL 18 sementara dan data fixture. `npm run check`, ShellCheck, serta `go vet` untuk paket server dan IPC karantina Linux juga lulus. Pengujian paket yang menghentikan layanan di tengah upgrade dan memulihkan snapshot tercatat pada [HS024](#validasi-upgrade-dan-rollback-hs024). [Cara mengulang HS026](../tests/security/README.md)

## Validasi benchmark dan gate rilis HS027

Enam VM Ubuntu 26.04.1 amd64 menjalankan paket pusat dan agent dengan PostgreSQL 18, lisensi lima agent, mTLS, serta pembaruan aturan bertanda tangan. Uji lima agent menghasilkan 50.000 hash. Uji satu agent menghasilkan 100.000 hash dalam 34 menit 33 detik. Target p95 karantina lokal terpenuhi untuk fixture 41 B dan 1 MiB dengan antrean kosong. Seluruh 100 file burst dikarantina dan diterima pusat.

Benchmark menemukan dan memverifikasi dua koreksi. Launcher agent menyiapkan file sementara verifikasi paket pada direktori privat, dan pergantian path cgroup systemd mempertahankan cache ketika kebijakan sama. Uji cache pada paket hasil koreksi menghasilkan 1.000 hit dari 1.000 file. Seluruh suite HS026 di Ubuntu WSL, `npm run check`, build Linux amd64, serta pemeriksaan checksum paket lulus kembali. [Metrik, profil, dan batas dukungan](BENCHMARK.md)

## Validasi arsip image Docker HS028

Percobaan di Ubuntu 26.04.1 WSL memakai TAR keluaran Docker Engine 29.1.3 dari image fixture lokal. Ekspor tersebut berisi `manifest.json`, layout OCI, dan blob SHA-256. Upload privat melalui HTTPS dan `inspect-file` pada agent mTLS memeriksa digest, mencatat tag, `linux/amd64`, serta jumlah layer, dan menghasilkan temuan kredensial tersamarkan dari isi layer. Uji memastikan akun lain mendapat HTTP 404 saat membuka hasil upload.

Fixture terprogram mencakup TAR lama, layer GZIP, symlink dan whiteout, manifest ganda, digest konfigurasi atau blob yang berubah, dan batas kedalaman. TAR biasa tetap memakai pipeline arsip umum. `npm run check`, suite regresi Linux, build Linux amd64, dan checksum `.deb` lulus. [Cakupan dan penggunaan](TARGET-SANDBOX.md#arsip-image-docker)

## Validasi arsip image OCI HS029

Arsip OCI untuk uji integrasi dibuat dari keluaran Docker Engine 29.1.3 dengan menghapus `manifest.json` Docker. `oci-layout`, `index.json`, dan blob SHA-256 dipertahankan. Upload privat melalui HTTPS dengan PostgreSQL 18 dan `inspect-file` pada agent mTLS memverifikasi format `oci_layout`, digest manifest, identitas `linux/amd64`, serta temuan kredensial yang disamarkan. Akun lain mendapat HTTP 404 saat membuka laporan upload.

Fixture terprogram mencakup indeks bertingkat untuk `linux/amd64` dan `linux/arm64/v8`, pemindaian sekali untuk layer yang dipakai bersama, blob hilang, ukuran atau digest berbeda, media yang belum didukung, dan batas descriptor serta kedalaman indeks. Uji memastikan blob dengan digest salah ditolak sebelum dekompresi, serta temuan yang sudah diperoleh tetap tersedia saat cakupan parsial. [Cakupan dan penggunaan](TARGET-SANDBOX.md#arsip-image-oci)

Seluruh rangkaian regresi keamanan lulus di Ubuntu 26.04.1 WSL dengan arsip hasil ekspor dan dengan fixture bawaan. Uji isolasi Linux mencakup penerimaan laporan inspeksi 9 KiB dan penolakan keluaran yang melampaui 16 KiB pada kedua mode inspeksi. `npm run check`, build Linux amd64, dan checksum kedua paket `.deb` lulus.

## Validasi paket dan advisori image HS030

Fixture multi-layer memeriksa penggantian metadata Composer, penghapusan paket npm, whiteout opaque pada direktori Python, serta penolakan tautan dan pengabaian deklarasi tanpa bukti instalasi. Verifikasi mencakup paket dari blob OCI yang dipakai bersama oleh dua platform, serta arsip dengan digest layer salah yang menyisakan inventaris parsial tanpa daftar paket. Laporan diuji agar tidak memuat jalur internal atau isi metadata mentah.

Uji integrasi upload memasang dataset PyPI sintetis bertanda tangan dan memeriksa CVE, severity kritis, versi terpasang, serta saran versi perbaikan. Uji mencakup katalog kosong, katalog kedaluwarsa yang menyembunyikan versi perbaikan, dan ekosistem npm tanpa katalog yang ditandai belum tersedia. Laporan arsip disimpan dan diuji melalui HTTPS dengan PostgreSQL 18. Akun lain menerima HTTP 404 saat meminta hasil. Inventaris juga diperiksa melalui CLI agent. [Cakupan dan penggunaan](TARGET-SANDBOX.md#paket-dan-advisori-image)

Seluruh rangkaian regresi keamanan lulus di Ubuntu 26.04.1 WSL dengan fixture bawaan dan pengulangan yang menyertakan ekspor Docker serta arsip OCI pada HS028 dan HS029. `npm run check`, `go vet` untuk paket yang berubah di Linux, build Linux amd64, dan checksum kedua paket `.deb` lulus.

## Validasi katalog advisori npm HS031

Pembaruan langsung melalui HTTPS dari OSV mengaktifkan 233.234 rekaman npm pada PostgreSQL 18 sementara. Dump bertanggal 30 November 2026 berukuran 222.710.659 byte dan promosi daring selesai dalam 62 detik pada Ubuntu 26.04.1 WSL. CLI juga berhasil memvalidasi seluruh dump dan menandatanganinya sebagai `.hsadv` dengan kunci uji sementara. [Dump resmi OSV](https://google.github.io/osv.dev/data/#per-ecosystem-downloads)

Uji HTTPS mencakup promosi paket npm bertanda tangan, rollback melalui API, dan pencocokan paket scoped pada target dan arsip OCI. Aktivasi sumber memicu pencocokan ulang atas snapshot target yang sama. Versi tepat pada batas SemVer `fixed` menghapus kecocokan setelah snapshot baru diterima. Uji pembaruan memastikan kegagalan pada satu sumber tidak menghalangi npm. Migrasi 0016 diterapkan pada database versi 0015 dan dijalankan ulang, dengan status dataset PyPI aktif yang dijeda tetap tersimpan.

Seluruh suite regresi keamanan, `npm run check`, pemeriksaan tipe API, `go vet` Linux, ShellCheck, build Linux amd64, dan checksum kedua paket `.deb` lulus. [Cara mengulang uji pembaruan daring](../tests/security/README.md)

## Validasi paket sistem Ubuntu image HS032

Impor `ubuntu-2604-oci` dari OVAL Canonical resmi (`oci.com.ubuntu.resolute.usn.oval.xml.bz2`) mengaktifkan 558 rekaman pada PostgreSQL sementara, dan paket `.hsadv` bertanda tangan kunci uji sementara diterima. Image dasar Ubuntu 26.04 dalam format OCI menghasilkan inventaris dpkg lengkap berisi 87 paket; 40 di antaranya cocok dengan USN dengan versi perbaikan vendor dan referensi CVE. Uji integrasi upload mencakup OCI layout dan `docker save`, distro selain Ubuntu yang tidak dicocokkan, versi tepat pada batas perbaikan yang tidak lagi cocok, serta urutan versi `dpkg`. Migrasi 0017 diterapkan dua kali pada database versi 0016 dengan status dataset npm yang dijeda tetap tersimpan. Pengujian berjalan pada Ubuntu 26.04.1 WSL; log tersimpan di `.cache/hs032`. [Cakupan dan penggunaan](TARGET-SANDBOX.md#paket-sistem-ubuntu-2604)

## Validasi aturan deteksi baseline 1.1.0 HS033

Baseline `1.1.0` memuat 46 aturan. Uji unit memeriksa setiap aturan dengan satu sampel yang harus cocok dan kontrol sah yang tidak boleh cocok, seperti `->exec(` PDO, `RegExp.exec`, `array_map('trim', ...)`, backtick pada SQL, dan URL database berisi placeholder. Nilai mirip token dirakit dari potongan agar repository tidak memuat string berbentuk rahasia. Seluruh aturan diperiksa mematuhi batas aksi: pola dan obfuscation hanya `review`, rahasia hanya `notify`.

Corpus kini terdiri atas 77 fixture evaluasi, 7 tuning, dan 4 kebijakan karantina. Hasil evaluasi pada Ubuntu 26.04 WSL, baik lewat stream maupun worker bersandbox:

| Metrik evaluasi | Baseline 1.0.0 (22 fixture) | Baseline 1.1.0 (77 fixture) |
| --- | --- | --- |
| True positive | 10 | 47 |
| True negative | 6 | 24 |
| False positive | 1 | 0 |
| False negative | 1 | 2 |
| Precision dan recall | 90,9% dan 90,9% | 100% dan 95,9% |

Dua false negative yang diterima: `javascript-split-lines` (dua token pada baris berbeda, batas aturan per baris) dan `encoded-shape-evaluation` (literal Base64 tanpa pemanggilan dekoder, akibat penyempitan `generic.encoded-literal`). False positive `benign-base64-asset` hilang karena penyempitan yang sama, jadi perbaikan itu dibuat setelah melihat fixture tersebut. Angka 100% precision pada fixture sintetis menunjukkan aturan tidak memicu pada kontrol yang dirancang, bukan tingkat false positive pada kode nyata; pengukuran pada basis kode nyata belum dilakukan. Fixture lama tetap dipertahankan, sedangkan ekspektasi dua fixture di atas dan isi fixture tuning `encoded-shape` disesuaikan dengan catatan.

Baseline 1.1.0 juga dipindai pada 90.702 file teks dalam 111 projek lokal (PHP, JavaScript, TypeScript, Python, konfigurasi, termasuk `vendor`; `node_modules` dilewati). Tidak satu pun dari 38 aturan backdoor, reverse shell, dan unduh-lalu-jalankan memicu temuan. Pemindaian pertama menemukan satu aturan berisik dan satu penyesuaian:

| Temuan | Jumlah | Penilaian dan tindakan |
| --- | ---: | --- |
| `php.chr-chain` | 3 | Positif palsu pada pustaka PDF dan barcode (header PNG dan set karakter berisi byte kontrol). Aturan dipersempit agar hanya menghitung `chr()` berisi karakter ASCII yang dapat dicetak. |
| `secret.google-api-key` | 13 | Kunci klien Firebase (`google-services.json`, `firebase.ts`) yang memang dimuat di aplikasi. Benar sebagai temuan, tetapi severity diturunkan ke `low`; pembatasan kunci dilakukan di konsol Google. |
| `secret.database-url-password` | 11 | Sepuluh di `.env.example`, `docker-compose.yml`, CI, dan dokumen; satu di `.env` nyata. Dibiarkan sebagai notifikasi berkeyakinan rendah. |
| `generic.escaped-bytes`, `secret.literal-credential`, `secret.private-key-header` | 26, 82, 9 | Aturan lama; sebagian besar pada `vendor`. Tidak diubah pada tahap ini. |

Pemindaian ini hanya mengukur kebisingan pada kode milik pemilik produk, yang diasumsikan bersih. Hasilnya bukan bukti bahwa aturan mendeteksi backdoor sungguhan, dan temuan pada berkas pelanggan dapat berbeda. Rincian jalur dan isi temuan tidak disimpan di repository.

Suite regresi keamanan HS026 lulus penuh di Ubuntu 26.04 WSL dengan baseline baru, begitu pula `npm run check`. [Corpus dan cara mengulang](../tests/corpus/README.md)

## Validasi katalog signature hash HS034

| Aspek | Hasil |
| --- | --- |
| Format dan batas | Uji unit menolak magic atau versi salah, kategori dan severity di luar kebijakan, hash pendek atau huruf besar, kode keluarga tidak valid, kolom kurang atau lebih, tab, CRLF, baris kosong, baris terlalu panjang, hash ganda, dan jumlah entri di atas 250.000. Parse 250.000 entri sekitar 0,4 detik di laptop pengembangan. |
| Paket bertanda tangan | Paket `signatures` dikemas dan diverifikasi lewat CLI. Kanal salah, versi katalog berbeda dengan manifest, payload rusak, dan hash ganda ditolak. |
| Pusat | Uji HTTPS dengan PostgreSQL 18 mencakup impor, pencocokan hash, cache parse, penolakan viewer, penonaktifan, dan pemilihan ulang. Migrasi 0018 diterapkan pada database baru. |
| Upload | Upload dashboard yang hash-nya ada di katalog menghasilkan temuan `signature.exact-hash` di urutan pertama dengan aksi `quarantine_candidate`. |
| Agent | Uji mTLS memastikan katalog sampai di agent, tidak diganti oleh rilis di luar hak lisensi, dihapus saat pusat menonaktifkannya, dan kembali saat versi lama dipilih. Katalog lokal bermode 0600, ditolak bila tanda tangan rusak, kunci tidak tepercaya, atau berkas dapat dibaca akun lain. |
| Versi bukti | Temuan katalog membawa versi katalog. Laporan observasi agent dan permintaan karantina memakai versi itu, bukan versi paket aturan. |
| Cache pemindaian | Dengan worker Linux nyata, hasil cache diperiksa ulang ketika hash file masuk katalog dan ketika hash dicabut, tanpa mengubah kunci cache target. Hasil yang sudah sesuai katalog tetap memakai cache. |

Seluruh suite regresi keamanan HS026, test agent dengan worker, dan `npm run check` lulus di Ubuntu 26.04 WSL dan Windows. Katalog nyata belum diuji karena belum ada sumber hash; pengujian memakai hash konten sintetis.

## Validasi deteksi lintas baris HS035

Aturan pola kini dapat memakai `window` 2–8 baris. Uji unit memeriksa sinyal pada baris berurutan, tepat di batas tiga baris, terpisah empat baris, baris kosong dan komentar sebagai jarak, urutan terbalik, isolasi antarberkas, serta penolakan jendela untuk aturan berkeyakinan tinggi, aturan rahasia, signature hash, dan aturan satu sinyal.

| Metrik evaluasi | Baseline 1.1.0 (77 fixture) | Baseline 1.2.0 (83 fixture) |
| --- | --- | --- |
| True positive | 47 | 51 |
| True negative | 24 | 27 |
| False positive | 0 | 0 |
| False negative | 2 | 1 |
| Precision dan recall | 100% dan 95,9% | 100% dan 98,1% |

`javascript-split-lines` kini terdeteksi; fixture ini menjadi alasan perubahan, jadi perbaikannya dibuat setelah melihat kasus tersebut. Enam fixture baru mencakup sinyal terpisah satu atau dua baris, sinyal terpisah lima baris, `assert` dengan `$_GET` pada baris berikutnya, dan `new Function` jauh dari `req.query`. False negative tersisa adalah `encoded-shape-evaluation` dari HS033.

Uji unit awal menemukan `assert($ready)` yang diikuti `$_GET` pada baris berikutnya ikut ditandai. `assert` kemudian dipisah ke aturan satu baris. Kebisingan diukur pada 6.601 berkas `node_modules` projek dan 8.139 berkas cache modul Go dengan baseline 1.1.0 dan 1.2.0; jumlah temuan per aturan identik, sehingga jendela tidak menambah temuan pada kode pihak ketiga tersebut. Korpus ini didominasi JavaScript dan Go, jadi kebisingan pada basis kode PHP dan Python besar belum terukur.

Sampel uji yang menyerupai webshell disusun dari penanda saat runtime. Windows Defender memblokir berkas test yang memuat pola tersebut secara literal.

## Validasi notifikasi keluar HS036

| Aspek | Hasil |
| --- | --- |
| Validasi saluran | Uji unit menolak URL bukan HTTPS, URL dengan kredensial, peristiwa asing atau ganda, tingkat di bawah sedang, nama dengan baris baru, penerima email dengan CR/LF, host berisi port, dan mode keamanan SMTP tanpa TLS. |
| Webhook | Server HTTPS uji menerima header peristiwa, stempel waktu, dan tanda tangan HMAC yang cocok. Payload tidak memuat `link_path` dan memuat tautan dashboard. Status 500 dan 429 dicoba ulang; 400 dan redirect 302 langsung gagal. Alamat metadata `169.254.169.254` diblokir dan sertifikat tidak tepercaya gagal sebagai `tls`. |
| Email | Server SMTP uji dengan STARTTLS dan TLS langsung menerima autentikasi PLAIN hanya setelah TLS, dua penerima, waktu WIB, dan tautan dashboard. Judul berisi CR/LF tidak dapat menyisipkan header. Server tanpa STARTTLS ditolak. |
| Rahasia | Rahasia terikat ke ID saluran dan tidak dapat dibuka untuk saluran lain. Uji PostgreSQL memastikan kunci webhook dan kata sandi SMTP tidak tersimpan sebagai teks biasa, tidak muncul di API daftar, dan tidak tercatat di audit. |
| Pengumpulan dan pengiriman | Dengan PostgreSQL 18, lima peristiwa (temuan agent tinggi, karantina, agent terlambat, dua kerentanan yang dirangkum, pengingat lisensi tujuh hari) terkirim ke webhook dengan tanda tangan valid; temuan rendah tidak dikirim; jalur berkas tidak ikut saat opsi nonaktif. Pengumpulan ulang tidak menggandakan pengiriman. Respons 502 menyimpan status menunggu, satu percobaan, kode `http_502`, dan jadwal ulang. |
| Pengelolaan | Viewer ditolak. Uji kirim sampai ke webhook. Perubahan dan penghapusan memeriksa versi, rotasi kunci menghasilkan kunci baru, rotasi untuk saluran email ditolak, penghapusan ikut menghapus riwayat, dan audit mencatat pembuatan, perubahan, rotasi, serta uji kirim. |

Integration test berjalan pada suite HS026 di Ubuntu 26.04 WSL dan ditambahkan ke job `database` di CI. Pengiriman ke layanan email atau webhook pihak ketiga yang sebenarnya belum diuji; pengujian memakai server HTTPS dan SMTP lokal.

## Validasi ulang lokal 26 Desember 2026

- `scripts/test-migrations.sh` lulus terhadap PostgreSQL 16.16 pada container Docker di WSL Ubuntu 24.04: migrasi bersamaan, pengulangan, constraints, backup/restore, dan deteksi drift checksum.
- `scripts/test-auth.sh` serta `TestAgentIdentityOverHTTPSWithPostgres`, `TestVulnerabilityMatchingOverHTTPSWithPostgres`, `TestSignedUpdatesOverHTTPSWithPostgres`, dan `TestOutboundNotificationsOverHTTPSWithPostgres` lulus terhadap PostgreSQL 16.16.
- Uji unit baru `cmd/server` untuk validasi opsi, penolakan URL PostgreSQL yang tidak aman, dan perintah awal lulus di Windows serta Linux.
- `go vet ./...`, `go test ./...`, dan `go test -race ./...` di WSL Ubuntu 24.04 lulus untuk seluruh paket kecuali pengujian arsip ZIP `internal/filepipe` dan corpus yang bergantung padanya. Kernel WSL 5.15 belum mendukung `MFD_NOEXEC_SEAL` untuk staging arsip; bukti Ubuntu 26.04 tetap menjadi gate rilis.
- `ui.timezone` kini diterapkan ke seluruh halaman dasbor melalui meta HTML yang diisi server dari konfigurasi global. Uji frontend memeriksa format Asia/Jakarta, UTC, zona waktu lain, dan fallback zona tidak valid; uji integrasi PostgreSQL memastikan halaman `/` mengikuti perubahan zona waktu.
- Retensi audit mengikuti `storage.audit_retention_days` lewat layanan pembersihan berkala. Uji unit dan integrasi PostgreSQL 16.16 memastikan peristiwa berumur 60 hari terhapus pada batas 30 hari, peristiwa 10 hari tersisa, dan kebijakan tidak valid tidak menyentuh database.
- Retry job memakai `agent.retry_initial_seconds`, `agent.retry_max_seconds`, dan `agent.retry_max_attempts` efektif per agent. Uji integrasi PostgreSQL 16.16 memastikan job baru menyalin batas percobaan, kegagalan pertama dijadwalkan ulang sesuai backoff awal terkonfigurasi, dan kegagalan pada percobaan terakhir menjadi `failed` dengan kode `temporary_unavailable`.
- Interval heartbeat agent mengikuti `agent.heartbeat_seconds` dari heartbeat ack. Uji unit memeriksa pemilihan interval 5–1800 detik dan fallback satu menit; uji integrasi PostgreSQL 16.16 memastikan perubahan konfigurasi agent dikirim balik pada heartbeat ack.
- Retensi detail scan menghapus `agent_scan_observations` lama tanpa temuan dan mempertahankan observasi yang membawa temuan. Retensi log operasional menghapus riwayat pengiriman notifikasi terminal (`sent`/`failed`) lama dan mempertahankan antrean `pending`. Uji integrasi PostgreSQL 16.16 memverifikasi kedua batas tersebut.
- Kuota antrean offline agent diterima lewat heartbeat ack, disimpan di state agent, dan diterapkan ke `PRAGMA max_page_count` SQLite pada pembukaan maupun saat heartbeat. Uji Linux memverifikasi kuota awal, perubahan kuota, dan penolakan nilai di luar batas; uji integrasi PostgreSQL memverifikasi nilai default dan nilai agent dikirim pada heartbeat ack.
- Persentase peringatan kuota (`storage.quota_warning_percentages`) dibaca dari konfigurasi global dan dipakai pada ringkasan upload (`quota_bytes`, `used_bytes`, `quota_warning`). Uji unit memeriksa ambang `warning`/`critical`, dan uji integrasi PostgreSQL memverifikasi nilai konfigurasi.
- Integrasi backup terkelola menambahkan tabel `backup_verifications` (migrasi 0020), perintah `heemalscan-backup settings` dan `record-verification`, serta pembacaan tujuan/retensi/interval/status aktif oleh `backup-control`. Verifikasi tujuan tersimpan setelah snapshot sukses, dan `backup.enabled` hanya diterima bila tujuan tersebut sudah terverifikasi. Uji integrasi PostgreSQL 16.16 memverifikasi penolakan aktivasi sebelum bukti ada, penerimaan setelah bukti dicatat, serta pembacaan `BackupSettings`. Sintaks `backup-control` diperiksa dengan `bash -n`; eksekusi systemd/timer pada VM Ubuntu 26.04 tetap diperlukan sebelum rilis.
- Concurrency scan mengikuti `scan.full_scan_concurrency_per_agent` dan `scan.file_worker_concurrency_per_agent` lewat heartbeat ack. Pusat mengizinkan beberapa job berjalan per agent sesuai batas dan jumlah slot yang diminta agent; agent memakai antrean multi-lease SQLite serta limiter worker dinamis. Uji integrasi PostgreSQL 16.16 memverifikasi dua claim paralel dan penolakan claim ketiga pada batas dua, serta nilai heartbeat ack. Uji Linux WSL memverifikasi penyimpanan dua lease lokal, penyelesaian satu lease tanpa mengganggu lease lain, migrasi antrean skema 8 ke skema 9 dengan lease tertunda, batas awal/perubahan kuota SQLite, dan limiter worker dinamis. Penelusuran file dalam satu target tetap berurutan; concurrency worker berlaku lintas scan aktif.
- Validasi lanjutan 26 Desember 2026: `scripts/test-migrations.sh` lulus dengan migrasi 0020 terhadap PostgreSQL 16.16; `go test -race` untuk paket command, config, jobs, agents, backup, retention, uploads, server, serta uji Linux agentclient terpilih lulus; `internal/upgrade` lulus di Linux; `shellcheck packaging/deb/backup-control` lulus.
- VM Ubuntu 26.04.1 LTS (kernel `7.0.0-48-generic`, PostgreSQL 18.7) dijalankan dengan KVM bersarang di WSL 2 memakai `tests/packaging/vm-run.sh`. Lifecycle paket dasar lulus: dashboard autentikasi dan worker upload dalam unit systemd, enrollment dan sandbox agent dengan heartbeat mTLS, instalasi ulang, remove, serta purge. Dengan `HEEMALSCAN_TEST_BACKUP=1`, lifecycle backup juga lulus: backup terjadwal, rotasi dua penerima, kehilangan kunci, retensi, kegagalan parsial, serta restore bersih beserta login, lisensi, heartbeat agent, dan blob karantina. `vm-run.sh` kini meneruskan variabel tersebut ke VM. Pengujian VM juga mencakup pengaturan backup dari pusat: tujuan/retensi/interval dibaca dari revisi konfigurasi, snapshot mencatat verifikasi tujuan, timer memakai drop-in interval, dan `backup.enabled=false` melewati backup terjadwal sementara `true` menjalankannya. Pengujian ini menemukan dan memperbaiki bug parsing `settings --shell` pada `heemalscan-backup`.
- Suite keamanan HS026 penuh lulus pada VM Ubuntu 26.04.1 melalui `tests/security/vm-run.sh` dengan fixture yang dibangun dari commit yang sama: kelima suite HTTPS/mTLS, corpus deteksi, workerbox/Landlock, filepipe/`MFD_NOEXEC_SEAL`, karantina, backup, lisensi, updatepkg, dan notifikasi. Pengujian ini menemukan dan memperbaiki pembacaan `agent_id` NULL pada `jobs.Service.Maintain` untuk job upload pusat, serta pembaruan skema fixture SQLite lama pada uji Linux agent. Katalog tetap 33 pengaturan `applied`, 0 `partial`, dan 0 `pending`.
- Setelah artefak Linux dan paket `.deb` dibangun ulang dari commit terkini, lifecycle upgrade VM dengan fixture upgrade lulus: penolakan paket rusak, rollback kegagalan SQL dengan antrean tetap, interupsi migrasi yang dapat dilanjutkan, upgrade agent mempertahankan identitas, serta kegagalan pasca-migrasi yang memblokir downgrade dan memulihkan antrean dari snapshot.
- Lifecycle paket dasar VM kini juga menjalankan uji scan paralel end-to-end: konfigurasi agent diatur ke `full_scan_concurrency_per_agent=2` dan `file_worker_concurrency_per_agent=2`, dua job scan nyata dibuat pada target yang sama, keduanya teramati berstatus `running` bersamaan, lalu keduanya selesai `completed` dengan worker nyata.
- Seluruh 36 binary uji `-race` untuk paket Go yang memiliki test lulus pada VM Ubuntu 26.04 (setara `go test -race ./...` untuk paket ber-test), termasuk `filepipe`, `agentclient`, `workerbox`, `server`, `upgrade`, dan `notify`.
- Migrasi manual antrean agent skema 8 ke 9 divalidasi di VM Ubuntu 26.04 dengan paket `.deb` sintetis dari binary commit sebelum multi-lease (`spool-version` 8): binary lama membuat `queue.sqlite` skema 8, lalu setelah `dpkg -i` paket skema 9 binary baru memigrasikan antrean ke skema 9 dengan tabel `leases` dan tanpa tabel `lease`. Runner reproducible tersedia di `tests/security/build-race-fixtures.sh`, `tests/security/vm-race.sh`, dan `tests/packaging/vm-spool-migration.sh`.
- Email notifikasi kini memakai zona waktu dari pengaturan global `ui.timezone` (dengan fallback Asia/Jakarta) alih-alih WIB tetap. Uji unit memverifikasi format `UTC` dan `Asia/Jakarta`; `npm run check` dan ShellCheck runner VM lulus.
- Validasi online advisori di VM Ubuntu 26.04 dengan `HEEMALSCAN_TEST_ONLINE_ADVISORIES=ubuntu-2604-oci` lulus: `TestOfficialOSVRefreshWithPostgres` mengunduh dan mengaktifkan feed OVAL Canonical pada database PostgreSQL 18. Dasbor memakai latar halaman putih dengan sidebar gelap; screenshot demo dengan data produksi belum dijalankan, sedangkan uji restore lintas host VM kedua kemudian lulus pada 28 Desember 2026 (lihat [Validasi rilis 0.1.0](#validasi-rilis-010-28-desember-2026)).

## Validasi CI 28 Desember 2026

- `Foundation checks` pada commit `c749903` lulus di GitHub Actions (run `52219281023`): job `build-and-test` (5m 20s) menjalankan `npm run check`, `go test -race ./cmd/... ./internal/... ./web`, build Linux/amd64 dan penerbit, paket `.deb`, serta verifikasi `SHA256SUMS`; job `database` (2m 6s) lulus untuk migrasi, autentikasi, identitas agent, pencocokan kerentanan, pembaruan bertanda tangan, dan notifikasi keluar dengan PostgreSQL 16.
- `Release gate Ubuntu 26.04` lulus di GitHub Actions (run `52221064349`, 6m 19s) pada runner Ubuntu 26.04 dengan PostgreSQL 18, mencakup rangkaian pemeriksaan yang sama.

## Validasi rilis 0.1.0 28 Desember 2026

- Uji restore host kedua (`tests/packaging/restore-host.sh`) lulus dengan paket rilis `0.1.0` pada dua VM Ubuntu 26.04.1 LTS (kernel `7.0.0-48-generic`, PostgreSQL 18.7). VM pertama menjalankan `tests/packaging/lifecycle.sh` dengan `HEEMALSCAN_TEST_BACKUP=1` dan `HEEMALSCAN_TEST_EXPORT` lalu mengekspor bundel pusat dan agent terenkripsi. VM kedua yang bersih memulihkan server pusat dan agent dengan role serta database PostgreSQL baru, lalu memverifikasi login, lisensi aktif, heartbeat mTLS, metadata karantina, dan blob karantina.
- Workflow `Foundation checks` lulus untuk pull request rilis `0.1.0` (#3) dan commit squash-nya; pull request Dependabot #1 (`cross-spawn` 7.1.2) dan #2 (`minimatch` 11.0.28) juga lulus dan sudah digabung.

## Validasi rilis 0.1.1 28 Desember 2026

- `Foundation checks` pada pull request rilis `0.1.1` (#6) lulus: `build-and-test` (3m 22s) dan `database` (1m 31s), termasuk build paket `.deb` dan verifikasi checksum.
- Analisis CodeQL untuk Go (1m 47s) dan JavaScript/TypeScript (55s) lulus pada pull request tersebut.
- `Release gate Ubuntu 26.04` pada tag `v0.1.1` lulus (run `52229456377`, 4m 47s) dengan PostgreSQL 18.
- Workflow `Release assets` lulus saat publikasi rilis (run `52230149940`, 2m 49s) dan melampirkan 10 aset ke GitHub Release `v0.1.1`: dua paket `.deb`, tiga binary penerbit Linux amd64, `LICENSE`, `NOTICE`, dua berkas notifikasi pihak ketiga, dan `SHA256SUMS`.

## Validasi notifikasi eksternal 28 Desember 2026

- Pengiriman webhook nyata melalui HTTPS ke `webhook.site` lulus: server pusat mengirim `POST` dengan `X-HeemalScan-Event: notification.test`, timestamp, delivery ID, dan tanda tangan `X-HeemalScan-Signature: sha256=...`; endpoint eksternal menerima payload 301 byte dan status pengiriman `sent`.
- Pengiriman email nyata melalui `smtp.ethereal.email:587` dengan STARTTLS lulus (`sent`); pesan `[HeemalScan] Uji notifikasi HeemalScan` diterima di INBOX untuk penerima uji. Kredensial layanan uji eksternal bersifat sementara dan tidak disimpan di repository.

## Validasi inventaris modul Go dan OSV Go 28 Desember 2026

- Parser `go.mod` membaca dependency langsung dan `// indirect`, mendukung replace remote, serta menandai replace lokal dan versi tidak valid sebagai cakupan sebagian; uji unit Linux `internal/inventory` lulus.
- Migrasi `0021_go_advisories.sql` lulus pengujian migrasi PostgreSQL (konkurensi, retry, constraint, backup/restore, dan deteksi drift checksum).
- Sumber `osv-go` diuji daring dengan `TestOfficialOSVRefreshWithPostgres` dan mengaktifkan 10.292 rekaman advisori Go pada database uji.
- Pemetaan OpenAPI diperbarui untuk ekosistem `Go` dan sumber `osv-go`; tipe klien dihasilkan ulang.

## Validasi rilis 0.2.0 28 Desember 2026

- `Foundation checks` dan `CodeQL` (Go dan JavaScript/TypeScript) lulus pada pull request rilis `0.2.0` (#16), termasuk build paket `.deb`, uji migrasi, autentikasi, dan integrasi HTTPS.
- `Release gate Ubuntu 26.04` pada tag `v0.2.0` lulus (run `52236339203`).
- Workflow `Release assets` pada rilis `v0.2.0` lulus (run `52236895583`) dan melampirkan 11 aset termasuk `SHA256SUMS.sigstore.json`. Verifikasi lokal: `sha256sum -c --strict SHA256SUMS` seluruhnya OK, `cosign verify-blob` menghasilkan `Verified OK`, dan `gh attestation verify` lulus.
- Uji VM packaging dengan paket `0.2.0` lulus: instalasi, preflight, TLS, PostgreSQL, systemd, pemasangan ulang, remove, dan purge.
- Uji VM upgrade/rollback dengan fixture `0.2.0` lulus: penolakan paket rusak, rollback kegagalan SQL, interupsi migrasi yang dapat dilanjutkan, upgrade agent mempertahankan identitas, serta kegagalan pasca-migrasi yang memblokir downgrade dan memulihkan antrean dari snapshot.
- Refresh daring seluruh sumber advisori dengan `HEEMALSCAN_TEST_ONLINE_ADVISORIES=1` lulus pada database PostgreSQL baru dalam 132,98 detik: `osv-go` 10.292 rekaman, `osv-npm` 234.876, `osv-packagist` 7.659, `osv-pypi` 27.478, dan `ubuntu-2604-oci` 806.
- UI dwibahasa diverifikasi lewat screenshot headless untuk Bahasa Indonesia dan Inggris (`?lang=en`/`?lang=id`) pada halaman admin, ringkasan, dan halaman masuk; bahasa default tetap Bahasa Indonesia.

## Validasi konektor feed hash Aprensec 28 Desember 2026

- Halaman feed Aprensec dan metadata JSON-LD datasetnya menyatakan hash berkas berlisensi `CC0-1.0`, tanpa akun atau kunci API; feed memuat hash yang menurut penyedia dikonfirmasi sedikitnya dua sumber independen dan bukan berkas yang dikenal baik.
- `heemalscan-update-package catalog fetch --registry aprensec.hsreg` daring pada 28 Desember 2026 mengunduh CSV resmi (SHA-256 respons `66c9bb9720f75996145e5e293b5b3111f45fc9eb1ec6780c020f4a981ab887fd`, 3.578 hash, 105 keluarga, `listed_max=2026-12-28`) dan menambahkan 3.578 entri ke registri di luar repository. Eksekusi ulang menghasilkan `added=0` dan `skipped=3578` tanpa duplikasi.
- `catalog build --version 2026.12.28` menghasilkan katalog `HSSIG1` berisi 3.578 entri bersumber `aprensec` (SHA-256 berkas `ff4983cf0e7f89ef543dbc9de8dfd89869a47bf41228968e5616a91b421628d0`) yang lolos validasi parser engine; hash dan katalog nyata tidak di-commit ke repository.
- Uji unit `internal/sigcatalog` lulus untuk parsing CSV (termasuk BOM UTF-8), normalisasi kode keluarga dan batas panjang, penolakan header/hash/duplikat/baris rusak/feed kosong, validasi HTTPS, status non-200, kegagalan jaringan, dan catatan provenance.

## Validasi rilis 0.3.1 28 Desember 2026

- Pull request #19 (fitur 0.3.0), #20 (kunci publik update-1), #21 (rilis 0.3.1), dan #22 (versi fixture upgrade) lulus `Foundation checks` dan `CodeQL`; `Release gate Ubuntu 26.04` pada tag `v0.3.1` (commit `ed9fb83`) lulus (run `52254269252`). Rilis `v0.3.0` ditarik sebelum aset terunggah dan digantikan `v0.3.1`.
- Workflow `Release assets` pada `v0.3.1` lulus (run `52254272322`) dan melampirkan 20 aset: paket `.deb` amd64 dan arm64, binary penerbit, SBOM CycloneDX/SPDX, katalog hash Aprensec bertanda tangan beserta teks dan metadata, kunci publik `update-1`, keyring APT, lisensi, notice, dan checksum. Verifikasi lokal: `sha256sum -c --strict SHA256SUMS` 18 berkas OK, `cosign verify-blob` menghasilkan `Verified OK`, dan `gh attestation verify` lulus.
- Katalog rilis `heemalscan-malware-hashes.hsupdate` (versi `2026.12.28`, serial `20261228`, 3.578 entri, SHA-256 payload `ff4983cf...`) lolos `heemalscan-update-package verify` dengan `update-1.pem`; metadata mencatat feed CC0-1.0 dengan SHA-256 `66c9bb97...` dan 3.578 hash.
- Workflow `Aprensec catalog refresh` dipicu manual (run `52255300703`) lulus dalam 40 detik dan mengunggah artefak `aprensec-catalog` (277.551 byte); katalog harian versi `2026.1228.818`, serial `1798445937`, lolos verifikasi dengan kunci `update-1`. Kedua workflow menurunkan kunci publik dari kunci privat penandatangan dan tidak mencetak kunci privat.
- SBOM rilis `heemalscan-0.3.1.cdx.json` (CycloneDX 1.5, 251 komponen) dan `heemalscan-0.3.1.spdx.json` (SPDX 2.3, 252 paket) berhasil dibuat dari 24 artefak (17 modul Go, 234 paket npm); uji unit `sbom.test.mjs`, `refresh-aprensec.test.mjs`, dan `apt-repo.test.mjs` lulus.
- ARM64: delapan binary Linux arm64 dibangun sebagai ELF AArch64; paket `.deb` arm64 terverifikasi dengan `Architecture: arm64`; eksekusi dasar `--version` server, agent, dan `heemalscan-update-package` di bawah `qemu-aarch64-static` melaporkan `os:linux`, `arch:arm64`. VM KVM arm64 penuh tidak tersedia di lingkungan validasi ini.
- Repositori APT `https://herayafpm.github.io/heemalscan` aktif dari branch `gh-pages`; `InRelease` dan `Release.gpg` lolos verifikasi GPG dengan keyring arsip (fingerprint `43910CDEDCFC8B0C2877DF4876631268C2A4D071`), dan `apt-get update` melalui HTTPS diikuti simulasi pemasangan `heemalscan-server`/`heemalscan-agent` versi 0.3.1 dari repositori langsung berhasil.
- VM Ubuntu 26.04.1 LTS (kernel `7.0.0-48-generic`, PostgreSQL 18.7) dengan paket `0.3.1` lulus lifecycle, preflight, TLS, systemd, scan paralel, serta uji end-to-end katalog: katalog sintetis bertanda tangan diimpor lewat API, disinkronkan ke agent, dan `inspect-file` menghasilkan temuan `signature.exact-hash` (`aprensec.fixture`, `quarantine_candidate`) pada versi katalog. Uji upgrade/rollback fixture `0.3.1` juga lulus: penolakan paket rusak, rollback kegagalan SQL, interupsi migrasi yang dapat dilanjutkan, upgrade agent `0.3.2~dev` mempertahankan identitas, serta kegagalan pasca-migrasi `0.3.3~dev` memblokir downgrade dan memulihkan antrean dari snapshot.
- VM Debian 13 (trixie, kernel `6.12.122+deb13-cloud-amd64`, PostgreSQL 17.12) dengan paket `0.3.1` lulus lifecycle, preflight, TLS, systemd, upload dashboard, sinkronisasi katalog signature bertanda tangan ke agent, heartbeat mTLS, pemindaian paralel, reinstall, remove, dan purge. Dukungan Debian 13 untuk arm64 dibangun sebagai paket tetapi belum diuji di VM arm64.

## Validasi rilis 0.3.2 28 Desember 2026

- Pull request #30 (icon baru, social preview, SBOM lisensi, rilis 0.3.2) dan #31 (paket RPM) lulus `Foundation checks` dan `CodeQL`; `Release gate Ubuntu 26.04` pada tag `v0.3.2` (commit `3baa453`) lulus (run `52272753934`).
- Workflow `Release assets` pada `v0.3.2` lulus (run `52272759297`) dan melampirkan 24 aset: 4 paket `.deb` (amd64/arm64), 4 paket `.rpm` (x86_64/aarch64), binary penerbit, SBOM, katalog hash Aprensec bertanda tangan, kunci publik, keyring APT, lisensi, notice, dan checksum. Verifikasi lokal: `sha256sum -c --strict SHA256SUMS` 22 berkas OK, `cosign verify-blob` menghasilkan `Verified OK`, `gh attestation verify` lulus, dan `heemalscan-update-package verify` katalog rilis `2026.12.28`/serial `20261228` lulus dengan `update-1`.
- SBOM rilis `heemalscan-0.3.2.cdx.json` (CycloneDX 1.5, 251 komponen, 187 dengan lisensi) dan `heemalscan-0.3.2.spdx.json` (SPDX 2.3, 252 paket, 188 lisensi dideklarasikan) dibuat dari 24 artefak; uji unit SBOM, refresh Aprensec, dan apt-repo lulus.
- Halaman landasan, favicon baru, `apple-touch-icon`, dan `assets/social-preview.png` diverifikasi live di `https://herayafpm.github.io/heemalscan/` (semua 200); halaman memuat metadata katalog live dan tautan APT/katalog.
- VM Ubuntu 26.04.1 LTS (kernel `7.0.0-48-generic`, PostgreSQL 18.7) dengan paket `0.3.2` lulus lifecycle, preflight, TLS, systemd, katalog signature E2E, backup terjadwal/rotasi, serta restore bersih (login, lisensi, heartbeat agent, metadata dan blob karantina). Uji upgrade/rollback fixture `0.3.2` (kandidat `0.3.3~dev`/`0.3.4~dev`) juga lulus.
- Suite keamanan HS026 lengkap lulus di VM Ubuntu 26.04 (`HS026 security and failure fixtures passed.`), dan refresh daring semua sumber advisori lulus dalam 133,80 detik: `osv-go` 10.292, `osv-npm` 234.876, `osv-packagist` 7.659, `osv-pypi` 27.478, dan `ubuntu-2604-oci` 806 rekaman.
- Upgrade APT nyata dari `0.3.1` ke `0.3.2` di VM Ubuntu 26.04 baru lulus: kedua paket `0.3.1` dipasang lebih dulu, repositori APT bertanda tangan ditambahkan dengan keyring, lalu `apt-get update && apt-get install heemalscan-server heemalscan-agent` mencapai versi `0.3.2` dan binary melaporkan versi benar.
- Debian 13 (kernel `6.12.122+deb13-cloud-amd64`, PostgreSQL 17.12) dengan paket `0.3.2` lulus lifecycle, preflight, TLS, systemd, upload dashboard, katalog signature E2E, heartbeat mTLS, pemindaian paralel, reinstall, remove, dan purge.
- Paket RPM x86_64 dan aarch64 berhasil dibangun dan diverifikasi metadata arch-nya. `dnf install` dua paket x86_64 dari aset rilis di container Fedora 43 (dengan resolusi dependency) berhasil, binary melaporkan `0.3.2`, akun/direktori/unit systemd/service.env dibuat dengan benar, dan `rpm -e` menghapus binary sambil mempertahankan konfigurasi. Lifecycle systemd penuh pada VM Fedora/RHEL belum dijalankan.
- ARM64: binary, `.deb`, dan `.rpm` arm64/aarch64 berarsitektur benar; smoke test `--version`/`--protocol-version`/`--spool-version` di bawah `qemu-aarch64-static` lulus; uji Go ARM64 untuk `sigcatalog`, `updatepkg`, `detect`, dan `licensing` lulus di `qemu-aarch64-static`. Uji `filepipe`/`inventory` tidak dapat berjalan penuh di qemu-user karena syscall (`function not implemented`). Percobaan VM ARM64 penuh via TCG akhirnya melewati boot dan instalasi paket setelah emulasi yang sangat lambat, tetapi lifecycle gagal saat startup layanan pusat karena PostgreSQL/port belum siap di bawah TCG; lifecycle systemd ARM64 penuh tetap belum tervalidasi.

## Validasi penguatan otomasi 28 Desember 2026 (pasca-0.3.2)

- Rilis `v0.3.2` tetap menjadi rilis publik terbaru; perubahan penguatan otomasi, SBOM, kunci, dan dokumentasi RFC pada PR #36 (`95c13b4`) belum menjadi rilis baru.
- `Foundation checks` pada PR #36 lulus untuk push (`52288417505`) dan pull request (`52288424347`): `build-and-test` (4m53s/4m24s, termasuk `arm64-qemu-smoke.sh`), `database` (1m30s/1m26s), dan job baru `arm64` native pada `ubuntu-26.04-arm` (4m36s/4m20s) yang menjalankan `npm run check`, `go test -race`, build/paket arm64/aarch64, dan suite keamanan HS026 lengkap. CodeQL Go (1m39s) dan JavaScript/TypeScript (55s) lulus.
- VM Fedora Cloud 43 x86_64 (image `Fedora-Cloud-Base-Generic-43-1.6.x86_64.qcow2`, SHA-256 `846574c8a97cd2d8dc1f231062d73107cc85cbbbda56335e264a46e3a6c8ab2f`, kernel `6.17.1-300.fc43.x86_64`, SELinux `Enforcing`) menjalankan `tests/packaging/rpm-vm-run.sh` dengan `tests/packaging/rpm-lifecycle.sh`: instalasi `heemalscan-server`/`heemalscan-agent` via `dnf`, verifikasi akun/direktori/unit systemd/izin `service.env`, preflight, TLS lokal, PostgreSQL, katalog signature bertanda tangan E2E, upload dashboard, heartbeat agent mTLS, pemindaian paralel, reinstall via `dnf reinstall`, dan remove via `dnf remove` dengan konfigurasi/state tetap dipertahankan. Purge manual diverifikasi; RPM aarch64 dan distro kompatibel RHEL selain Fedora belum diuji lifecycle penuh di VM.
- `tests/packaging/rpm-container.sh x86_64` lulus di container Fedora 43 (instalasi, verifikasi binary/akun/unit/izin, `rpm -e`). Script ini juga ditambahkan ke workflow `Release gate Ubuntu 26.04`.
- `tests/packaging/apt-upgrade-vm.sh` lulus pada VM Ubuntu 26.04 baru dengan repositori APT live: pasang paket `0.3.1`, tambahkan repo bertanda tangan, lalu upgrade ke `0.3.2` melalui `apt-get`.
- `tests/packaging/arm64-qemu-smoke.sh` lulus untuk artefak `0.3.2`: `--version`/`--protocol-version`/`--spool-version` arm64 dan unit test Go `sigcatalog`, `updatepkg`, `detect`, `licensing` di bawah `qemu-aarch64-static`; job CI native `arm64` ditambahkan pada `ubuntu-26.04-arm` untuk `npm run check`, uji race Go, packaging arm64, dan suite keamanan HS026.
- SBOM: `scripts/sbom.mjs` kini membaca lisensi modul Go dari berkas `LICENSE` di cache modul lokal; SBOM `0.3.2` hasil build ulang berisi 251 komponen CycloneDX dengan 205 lisensi (188 npm + 17 Go) dan 252 paket SPDX dengan 206 lisensi dideklarasikan. `scripts/schemas/` menyimpan skema resmi CycloneDX 1.5 dan SPDX 2.3; `scripts/sbom-schema.test.mjs` dan `npm run sbom:validate` memvalidasi dokumen terhadap skema tersebut. `npm run check` lulus dengan 11 uji Node.
- Kunci penandatanganan: `scripts/backup-signing-keys.sh` diuji di WSL dengan salinan sementara direktori kunci dan passphrase uji: memverifikasi kecocokan `update-1.key`/`update-1.pem` dan kunci GPG APT, menulis arsip terenkripsi AES-256 bermode `0600`, mendekripsi untuk perbandingan byte setiap berkas, dan menolak kunci yang tidak cocok. Salinan terenkripsi offline nyata dengan passphrase pemilik tetap menjadi tindakan manual pemilik kunci; runbook backup/rotasi/darurat ditambahkan di `docs/SIGNATURES.md` dan `docs/en/SIGNATURES.md`.
- Rancangan keamanan integrasi repositori Git dan riwayat commit ditambahkan sebagai RFC di `docs/GIT-INTEGRATION.md` dan `docs/en/GIT-INTEGRATION.md`; implementasi belum dimulai dan tidak ada klaim fitur Git pada rilis.

## Validasi rilis 0.4.0 29 Desember 2026

- PR #38 (`feat: tahap 1 integrasi Git, screenshot/placeholder, dan rilis 0.4.0`) lulus `Foundation checks` dan `CodeQL` untuk push (`52436604026`) dan pull request (`52436611308`): `build-and-test` (4m31s/4m40s), `database` (1m28s/1m30s, termasuk `scripts/test-gitrepos.sh` baru), serta job `arm64` native pada `ubuntu-26.04-arm` (6m18s/5m46s) yang menjalankan `npm run check`, `go test -race`, build/paket arm64/aarch64, verifikasi container `.deb` dan `.rpm` ARM64, dan suite keamanan HS026.
- Tahap 1 integrasi Git: migrasi `0022_git_repositories.sql` diterapkan di pengujian migrasi PostgreSQL; uji unit `internal/gitrepos` (validasi URL HTTPS/SSH, allowlist host, enkripsi AES-256-GCM, metadata kredensial, validasi sebelum database) dan `TestGitReposWithPostgres` lulus pada PostgreSQL 16.16 lokal serta job `database` CI. API hanya mengembalikan metadata kredensial; secret tidak muncul di respons, log, atau audit. Clone, pemindaian riwayat commit, dan eksekusi kode belum diaktifkan.
- UI: kartu login diperbesar dan diambil ulang melalui HTTPS (`passwordField=true`, tidak ada pesan mode HTTP); screenshot dasbor, login, dan mobile diperbarui di `docs/images/` dan `packaging/pages/assets/`. Semua input teks/textarea/select formulir memiliki placeholder atau opsi default yang jelas; halaman `/git` ditambahkan ke navigasi dan rute.
- Rilis `v0.4.0` (tag pada commit `cc367ff`): workflow `Release assets` (`52437523282`) lulus dalam 5m4s dan melampirkan 24 aset (4 `.deb`, 4 `.rpm`, 3 binary penerbit, 2 SBOM, katalog hash bertanda tangan beserta teks/metadata/kunci publik, keyring APT, lisensi/notice, `SHA256SUMS`, dan bundle Sigstore). `Release gate Ubuntu 26.04` (`52437523267`, 6m16s) dan `Foundation checks` `main` (`52437498672`, 5m50s) lulus; verifikasi lokal: `sha256sum -c --strict SHA256SUMS` 22 berkas OK, `cosign verify-blob` `Verified OK`, `gh attestation verify` lulus, `heemalscan-update-package verify` katalog `2026.12.28`/serial `20261228` lulus dengan `update-1` dan engine `0.4.0`.
- SBOM `heemalscan-0.4.0.cdx.json` (251 komponen, 204 berlisensi) dan `heemalscan-0.4.0.spdx.json` (252 paket, 205 lisensi dideklarasikan) lolos validasi skema CycloneDX 1.5/SPDX 2.3 melalui `scripts/validate-sbom.mjs`.
- Verifikasi container/paket: `tests/packaging/deb-container.sh amd64` lulus di container Ubuntu 26.04; `rpm-container.sh` lulus di container Fedora 43; RPM rilis `0.4.0` juga lulus instal/verifikasi/uninstall di container Rocky Linux 10. VM Fedora Cloud 43 x86_64 dengan SELinux enforcing lulus lifecycle penuh (preflight, TLS, PostgreSQL, systemd, katalog E2E, upload dashboard, heartbeat agent, scan paralel, reinstall, remove, purge manual). Percobaan VM Rocky 10 mencapai instalasi, preflight, TLS, dan service, tetapi upload worker tidak selesai dalam batas waktu uji sehingga lifecycle VM Rocky belum dinyatakan lulus.
- `scripts/verify-key-backup.sh` diuji bersama `scripts/backup-signing-keys.sh`: roundtrip terenkripsi dekripsi/verifikasi lima berkas kunci cocok dengan kunci publik repository, dan arsip tidak valid ditolak. Dokumen evaluasi sumber hash tambahan dan alur umpan balik false positive ditambahkan di `docs/SIGNATURES.md`/`docs/en/SIGNATURES.md`.
- Pengumuman rilis dibuat di Discussions #39: `https://github.com/herayafpm/heemalscan/discussions/39`.

## Validasi rilis 0.4.1 29 Desember 2026

- Perbaikan kritis: endpoint allowlist Git `GET`/`PUT` kini memakai pola HTTP ber-metode sehingga tidak ada registrasi ganda yang dapat membuat `heemalscan-server` panic saat startup dengan migrasi `0022_git_repositories.sql`. Uji integrasi HTTP baru `TestGitReposOverHTTPSWithPostgres` mencakup autentikasi, CSRF, metadata kredensial terenkripsi, rotasi, allowlist, konflik, disable, dan pencabutan kredensial.
- PR #41 lulus `Foundation checks` dan `CodeQL` untuk push (`52441547188`: build-and-test 4m27s, database 1m36s, arm64 6m47s) dan pull request (`52441555993`: 4m57s, 1m32s, 4m54s; CodeQL Go 2m17s, JS 49s). Job `arm64` native pada `ubuntu-26.04-arm` kini menjalankan `tests/packaging/lifecycle.sh` penuh (instalasi, preflight, TLS lokal, PostgreSQL, systemd, katalog signature E2E, upload dashboard, heartbeat agent, scan paralel, reinstall, remove, purge) selain verifikasi container `.deb`/`.rpm` dan suite keamanan HS026.
- Rilis `v0.4.1` (tag pada commit `755471f`): `Release assets` (`52442520943`) lulus dalam 4m56s dengan 24 aset; `Release gate Ubuntu 26.04` (`52442519783`, 6m56s), `Foundation checks` `main` (`52442507502`, 6m9s), dan CodeQL `main` (`52442507570`, 1m55s) lulus. Verifikasi lokal: `sha256sum -c --strict SHA256SUMS` 22 berkas OK, `cosign verify-blob` `Verified OK`, `gh attestation verify` lulus, katalog `2026.12.28`/serial `20261228` lulus `verify` dengan engine `0.4.1`, dan SBOM `0.4.1` lolos validasi skema CycloneDX 1.5/SPDX 2.3.
- Workflow `Catalog health check` dipicu manual (`52443525847`) dan lulus dalam 32 detik dengan memverifikasi checksum dan tanda tangan `update-1` katalog live.
- VM Rocky Linux 10 (kernel `6.12.0-264.16.1.el10_3`, SELinux `Enforcing`) berhasil melewati instalasi RPM, preflight, TLS lokal, dan startup service, tetapi upload worker tetap berjalan melewati batas waktu uji (120 detik) dan job dikembalikan ke antrean setelah lease habis; lifecycle VM Rocky belum dinyatakan lulus. Instalasi/verifikasi/uninstall RPM rilis `0.4.1` di container Rocky Linux 10 tetap lulus. VM Fedora Cloud 43 tetap menjadi bukti lifecycle RPM VM penuh.
- Screenshot halaman `/git` ditambahkan di `docs/images/git.png` dan ditautkan dari `docs/GIT-INTEGRATION.md` serta versi Inggris. Tahap 2 integrasi Git (clone terisolasi dan pemindaian pohon/riwayat commit) belum diimplementasikan.
- Pengumuman rilis dibuat di Discussions #42: `https://github.com/herayafpm/heemalscan/discussions/42`.

## Validasi rilis 0.4.2 29 Desember 2026

- Rate limit 20 permintaan per 5 menit per IP per aksi ditambahkan pada mutasi kredensial, repositori, dan allowlist Git; uji integrasi HTTP `TestGitReposOverHTTPSWithPostgres` kini juga memverifikasi respons `429`.
- PR #44 lulus `Foundation checks` (push `52445903243`: build-and-test 5m59s, database 1m32s, arm64 4m45s; PR `52445910302`: 4m1s, 1m27s, 5m54s) dan CodeQL (Go 1m51s, JS 1m5s).
- Rilis `v0.4.2` (commit `e9ae03a`): `Release assets` (`52446746314`, 5m8s) melampirkan 24 aset; `Release gate Ubuntu 26.04` (`52446746569`, 5m48s) dan `Foundation checks` `main` (`52446734493`, 6m16s) lulus. Verifikasi lokal: checksum 22 berkas OK, `cosign verify-blob` `Verified OK`, `gh attestation verify` lulus, katalog `2026.12.28` lulus `verify` dengan engine `0.4.2`, dan SBOM `0.4.2` lolos validasi skema CycloneDX 1.5/SPDX 2.3.
- Diagnosis VM Rocky Linux 10: worker manual `/usr/libexec/heemalscan-server/worker --inspect-upload` menggantung hingga timeout 10 detik dengan waktu sistem tinggi pada kernel `6.12.0-264.16.1.el10_3`, meskipun `--check-host` lulus; lifecycle VM Rocky tetap belum lulus. Instalasi/uninstall RPM di container Rocky 10 tetap lulus.
- Evaluasi sumber hash tambahan ditinjau ulang: tidak ada feed baru yang lolos kriteria lisensi/redistribusi, sehingga tidak ada parser baru. Tahap 2 integrasi Git (clone terisolasi/riwayat commit) belum diimplementasikan.
- Pengumuman rilis: Discussions #45 (`https://github.com/herayafpm/heemalscan/discussions/45`).

## Validasi rilis 0.4.3 29 Desember 2026

- Perbaikan deadlock sandbox worker Linux ABI 6: `workerbox.Enter` kini menyematkan goroutine ke satu thread yang dibatasi Landlock dan mengandalkan seccomp `TSYNC` untuk semua thread, menghindari `LANDLOCK_SCOPE_SIGNAL` memblokir sinyal runtime Go (`tgkill`/`EPERM`, putaran `sched_yield`) saat `AllThreadsSyscall` dipakai pada kernel 6.12.
- Uji manual worker di VM Rocky Linux 10 (`6.12.0-264.16.1.el10_3`, SELinux Enforcing): inspeksi file selesai dalam ~0,03 detik (sebelumnya menggantung sampai timeout). Lifecycle RPM VM penuh lulus di Rocky Linux 10 dan diverifikasi ulang di Fedora Cloud 43 (install, preflight, TLS, PostgreSQL, systemd, katalog E2E, upload, heartbeat, scan paralel, reinstall, remove, purge).
- PR #47 lulus `Foundation checks` (push `52454002048`: build-and-test 9m40s, database 1m18s, arm64 4m52s; PR `52454008541`: 6m12s, 1m36s, 4m44s) dan CodeQL (Go 2m14s, JS 1m0s).
- Rilis `v0.4.3` (commit `2a82dce`): `Release assets` (`52455346183`, 9m29s) melampirkan 24 aset; `Release gate Ubuntu 26.04` (`52455346542`, 7m0s), `Foundation checks` `main` (`52455334837`) dan `Foundation checks` tag (`52455346563`, 6m20s) lulus. Verifikasi lokal: checksum 22 berkas OK, `cosign verify-blob` `Verified OK`, `gh attestation verify` lulus, katalog `2026.12.29`/serial `20261229` (payload `dc39afdb...`) lulus `verify` dengan engine `0.4.3`, SBOM `0.4.3` lolos validasi skema.
- Workflow harian `Aprensec catalog refresh` terjadwal berjalan dan menerbitkan katalog baru `2026.12.29`.
- Pengumuman rilis: Discussions #48 (`https://github.com/herayafpm/heemalscan/discussions/48`). Tahap 2 integrasi Git dan sumber hash eksternal baru masih belum diimplementasikan.

## Validasi rilis 0.4.4 29 Desember 2026

- Uji frontend baru `web/src/forms.test.ts` memverifikasi semua `<input>` dan `<textarea>` non-checkbox memiliki placeholder; `npm run test --workspace @heemalscan/web` lulus 14 uji.
- CI ARM64 native kini memasang dan purge `.deb` di container Ubuntu 26.04 dan Debian 13 (selain `.rpm` aarch64 dan `lifecycle.sh` native); PR #50 lulus `Foundation checks` (push `52471827155`: build-and-test 6m7s, database 1m25s, arm64 7m14s; PR `52471835401`: 4m52s, 1m21s, 6m37s) dan CodeQL (Go 2m10s, JS 1m1s).
- Landing page menambahkan screenshot `/git`; social preview 1280×640 diperbarui dengan dasbor terbaru, badge Fedora 43/Rocky 10, dan versi `0.4.4`.
- Rilis `v0.4.4` (commit `02b6793`): `Release assets` (`52472957357`, 4m41s) melampirkan 24 aset; `Release gate Ubuntu 26.04` (`52472957999`, 7m0s), `Foundation checks` tag (`52472958000`, 6m39s), dan CodeQL `main` (`52472942177`, 2m9s) lulus. Verifikasi lokal: checksum 22 berkas OK, `cosign verify-blob` `Verified OK`, `gh attestation verify` lulus, katalog `2026.12.29`/serial `20261229` lulus `verify` dengan engine `0.4.4`, dan SBOM `0.4.4` lolos validasi skema CycloneDX 1.5/SPDX 2.3.
- Pengumuman rilis: Discussions #51 (`https://github.com/herayafpm/heemalscan/discussions/51`). Tahap 2 integrasi Git dan sumber hash eksternal baru tetap belum diimplementasikan.

## Validasi rilis 0.5.0 30 Desember 2026

- Integrasi Git tahap 2: migrasi `0023_git_scans.sql` diterapkan di pengujian migrasi; uji integrasi `internal/gitrepos` mencakup antrean scan, claim/lease, verifikasi token/attempt, laporan temuan, konflik, dan `include_history` ditolak; uji HTTP `TestGitReposOverHTTPSWithPostgres` mencakup endpoint `/api/v1/git/repositories/{id}/scans` dan detail scan.
- Uji `internal/agentclient` lulus untuk validasi URL, penyesuaian izin pohon clone, dan clone nyata dari server Git HTTP lokal (git-http-backend): konfigurasi Git diperkeras, symlink yang mengarah ke `/etc/passwd` menjadi file regular (tidak dieksekusi/diikuti), commit SHA tervalidasi, dan direktori sementara dibersihkan setelah scan.
- PR #53 lulus `Foundation checks` (push `52671388051`: build-and-test 5m6s, database 1m26s, arm64 5m44s; PR `52671393458`: 4m53s, 1m25s, 5m1s) dan CodeQL (Go 1m33s, JS 59s). Kegagalan awal pada job database/arm64 (agent memanggil endpoint scan Git pada server uji lama dan menerima 404) diperbaiki dengan memperlakukan 404 sebagai fitur belum tersedia di pusat.
- Rilis `v0.5.0` (commit `44e4aa2`): `Release assets` (`52672322345`, 4m9s) melampirkan 24 aset; `Release gate Ubuntu 26.04` (`52672322840`, 7m8s), `Foundation checks` tag (`52672322863`, 6m38s), dan `Foundation checks` `main` (`52672307312`, 6m0s) lulus. Verifikasi lokal: checksum 22 berkas OK, `cosign verify-blob` `Verified OK`, `gh attestation verify` lulus, katalog `2026.12.29` lulus `verify` dengan engine `0.5.0`, dan SBOM `0.5.0` lolos validasi skema CycloneDX 1.5/SPDX 2.3.
- Belum divalidasi: uji VM end-to-end terhadap server Git lokal HTTPS/SSH dengan repositori jahat sintetis, pemindaian riwayat commit (`include_history`), dan timeline per commit.
- Pengumuman rilis: Discussions #54 (`https://github.com/herayafpm/heemalscan/discussions/54`).

## Validasi rilis 0.6.0 30 Desember 2026

- Integrasi Git tahap 3: migrasi `0024_git_operations.sql` diterapkan di pengujian migrasi (termasuk dua migrasi bersamaan, constraint, backup/restore, dan deteksi checksum drift). Uji `internal/agentclient` lulus untuk parsing batas 100 commit/101 baris, filter pohon (`symlink`, submodule, path traversal, `.git`, ukuran besar), clone HTTPS dari server Git HTTP lokal, clone SSH dari server SSH dalam proses, clone commit SHA dengan checkout detached, serta repositori jahat sintetis (hook/script tidak dieksekusi, submodule `file://` tidak diambil, symlink keluar root menjadi file regular).
- Uji riwayat penuh dengan worker `TestGitHistoryScanWithWorker` lulus di suite keamanan Linux pada runner ARM64 native (`52679403996` dan `52679411200`): fixture multi-commit dengan file berbahaya yang kemudian dihapus melaporkan temuan pada commit yang memuatnya, blob identik dipakai ulang lintas path/commit, symlink/submodule dilewati, `.gitmodules` yang tidak didukung menghasilkan cakupan `partial` yang terlihat, dan hook repositori tidak dijalankan. Di WSL lokal, pengujian worker ini tidak dapat dijalankan karena sandbox `clone3`/cgroup lingkungan WSL; verifikasi worker dilakukan pada runner ARM64 tersebut.
- Uji integrasi PostgreSQL 16.16 dan HTTP di WSL lulus: `TestGitReposWithPostgres` (antrean scan pilihan, `include_history`, claim/lease, laporan temuan, ringkasan, webhook HMAC/rotasi/dedup/penonaktifan), `TestGitReposOverHTTPSWithPostgres` (endpoint dashboard scan, summary, webhook, validasi 401/202/204/404), `TestGitAgentEndpointsOverHTTPSWithPostgres` (enrollment mTLS, klaim scan agent, laporan hasil valid, token salah 409, detail scan), `TestOutboundNotificationsOverHTTPSWithPostgres` (peristiwa `git.scan_failed` dan payload), serta `TestAgentIdentityOverHTTPSWithPostgres` (termasuk retensi riwayat scan Git terminal vs scan aktif berdasarkan `storage.scan_detail_retention_days`).
- PR #56 lulus semua pemeriksaan setelah perbaikan `55c3930`: `Foundation checks` push `52679403996` (build-and-test 5m16s, database 1m26s, arm64 6m19s) dan PR `52679411200` (build-and-test 4m26s, database 1m47s, arm64 5m57s); CodeQL Go 1m54s dan JavaScript/TypeScript 1m3s. Kegagalan awal arm64 (uji riwayat mengharapkan `completed` padahal `.gitmodules` membuat cakupan `partial`) diperbaiki dan diverifikasi.
- Rilis `v0.6.0` (commit `8f09c29`): `Release assets` (`52680332737`, 4m45s) melampirkan 24 aset; `Release gate Ubuntu 26.04` (`52680332827`, 7m14s), `Foundation checks` tag (`52680332769`, 5m52s), dan `Foundation checks` `main` (`52680307176`, 6m2s) lulus. Verifikasi lokal: 22 checksum OK, `cosign verify-blob` `Verified OK`, `gh attestation verify` lulus, katalog `2026.12.30` lulus `verify` dengan engine `0.6.0`, dan SBOM `0.6.0` lolos validasi skema CycloneDX 1.5/SPDX 2.3.
- Belum divalidasi: validasi VM paket penuh untuk skenario Git (clone HTTPS/SSH, riwayat, repositori jahat) dan pengiriman webhook dari penyedia Git nyata (GitHub) ke endpoint publik; pengujian webhook saat ini memakai request lokal bertanda tangan HMAC. Analisis PR real-time penuh tetap non-tujuan.
- Pengumuman rilis: Discussions #57 (`https://github.com/herayafpm/heemalscan/discussions/57`).

## Validasi rilis 0.7.0 30 Desember 2026

- Validasi VM paket penuh Git: VM Debian 13 (trixie, kernel `6.12.122+deb13-cloud-amd64`, PostgreSQL 17.12) menjalankan `tests/packaging/lifecycle.sh` dengan `HEEMALSCAN_TEST_GIT=1` memakai paket `.deb` `0.7.0` hasil build commit ini. Skenario lulus: server Git HTTPS lokal (`git_http.py` + `git-http-backend`), server SSH lokal dengan host key dipin, repo jahat sintetis multi-commit (hook/script tidak dieksekusi, submodule `file://` tidak diambil, symlink tidak keluar root), scan riwayat 3 commit (temuan file terhapus tetap ditemukan per commit), scan commit SHA lewat SSH, allowlist dan known_hosts melalui API dasbor/lease mTLS, serta webhook GitHub bertanda tangan (`X-Hub-Signature-256`, `X-GitHub-Delivery`) yang mengantrekan scan dan menolak replay. Log: `PASS: clone HTTPS lokal, scan riwayat multi-commit, dan repositori jahat tanpa eksekusi.`, `PASS: clone SSH lokal dengan known_hosts dari UI dan scan commit SHA terpilih.`, `PASS: webhook GitHub bertanda tangan mengantrekan scan dan replay ditolak.` Lifecycle dasar (upload, katalog, heartbeat, scan paralel, reinstall, remove, purge) juga lulus.
- Webhook GitHub nyata: event `push` asli dari repositori fixture privat sementara dialirkan dengan `gh webhook forward --events=push` ke listener lokal; header `X-GitHub-Event: push`, `X-GitHub-Delivery` (`1555eb04-0412-11f2-8ed3-00c3805d7992`), dan `X-Hub-Signature-256` terverifikasi cocok dengan HMAC-SHA256 body (9167 byte), ref `refs/heads/main`. Repositori fixture sementara kemudian diarsipkan; penghapusan memerlukan scope `delete_repo`.
- Uji integrasi PostgreSQL 16.16/HTTP di WSL lulus: `TestGitReposWithPostgres` (cancel/retry, paginasi/filter scan dan temuan, webhook GitHub/GitLab/Bitbucket/generik + replay + dedup, known_hosts via lease), `TestGitReposOverHTTPSWithPostgres` (endpoint cancel/retry/known-hosts/query), `TestGitAgentEndpointsOverHTTPSWithPostgres`, `TestOutboundNotificationsOverHTTPSWithPostgres` (ringkasan temuan Git pada event `finding` + `git.scan_failed`), `TestAgentIdentityOverHTTPSWithPostgres` (termasuk retensi delivery webhook dan riwayat scan), serta uji `-race` agentclient (clone HTTPS/SSH/commit, parser, cache blob SQLite, migrasi skema spool v8->v10).
- CI PR #59 setelah perbaikan fixture skema dan ekspektasi `--spool-version` 10 lulus semua: `Foundation checks` push `52689735023` (build-and-test 4m42s, database 1m42s, arm64 6m9s) dan PR `52689741212` (build-and-test 4m3s, database 1m38s, arm64 5m58s), CodeQL Go 1m58s dan JS 49s. Kegagalan awal (tabel cache baru belum dihapus di fixture skema lama; skrip container/QEMU masih mengharapkan spool 9) sudah diperbaiki.
- Rilis `v0.7.0` (commit `c77f4b6`): `Release assets` (`52690623755`), `Release gate Ubuntu 26.04` (`52690624197`), `Foundation checks` tag (`52690624288`) dan `main` (`52690607714`) lulus; verifikasi lokal: 22 checksum OK, `cosign` Verified OK, attestation lulus, katalog `2026.12.30` valid dengan engine `0.7.0`, SBOM valid.
- Sisa catatan operasional: tiga repositori fixture webhook privat sementara (`herayafpm/heemalscan-webhook-fixture-1798608479308`, `-1798608534102`, `-1798608599662`) berstatus arsip dan perlu dihapus setelah token `gh` memiliki scope `delete_repo`. Analisis PR real-time penuh tetap non-tujuan.
- Pengumuman rilis: Discussions #60 (https://github.com/herayafpm/heemalscan/discussions/60).

## Validasi rilis 0.9.0 30 Desember 2026

- Rilis 0.9.0 menambahkan form edit repositori, log/retry webhook, dan triase temuan Git di /temuan. Validasi VM Debian 13 0.8.0 mencakup clone HTTPS token (GIT_ASKPASS), clone SSH known_hosts UI, scan riwayat/commit, repo jahat, serta webhook GitHub/GitLab/Bitbucket + replay; log lengkap tersedia di riwayat rilis. Belum divalidasi: check/komentar PR live, pencocokan kerentanan lockfile, dan rencana perbaikan Git.

## Validasi rilis 0.10.0 30 Desember 2026

- Rilis 0.10.0 menambahkan edit repo/uji koneksi, penjadwal scan, log/retry webhook, rencana perbaikan Git di /perbaikan, analisis diff PR + laporan status/komentar GitHub, inventaris lockfile + pencocokan advisori, dan cache blob pusat. Uji integrasi lokal lulus untuk operasi tersebut (termasuk API GitHub tiruan dan endpoint cache blob), uji migrasi konkuren/backup-restore/drift lulus hingga `0028_git_pr_inventory_cache.sql`. Validasi VM Debian 13 paket 0.10.0 lulus untuk PR diff base-head, inventaris lockfile, clone HTTPS token/SSH, riwayat/commit, repo jahat, webhook GitHub/GitLab/Bitbucket + replay, edit/uji koneksi, log/retry webhook, triase/rencana. Validasi VM backup/restore dengan `HEEMALSCAN_TEST_BACKUP=1` dan `HEEMALSCAN_TEST_GIT=1` lulus, termasuk verifikasi langsung baris `git_repositories`, `git_credentials`, `git_agent_known_hosts`, `git_repository_scans`, `git_webhook_deliveries` (retry), `git_repository_findings` (reviewed), `git_remediation_plans` (planned), dan `git_blob_cache` pada database hasil restore. Pengiriman check/komentar GitHub nyata belum diuji terhadap akun live (diuji terhadap API tiruan lokal).

## Validasi rilis 0.11.0 30 Desember 2026

- Rilis 0.11.0 menambahkan notifikasi rencana perbaikan Git + auto verifikasi/reopen, laporan PR GitHub (komentar inline) / GitLab / Bitbucket + log/retry, parser lockfile yarn/pnpm/Pipfile/poetry/pdm/uv, cache blob pusat untuk pohon terkini dan diff PR, serta filter/paginasi temuan Git. Uji lokal lulus: integrasi PostgreSQL/HTTP untuk notifikasi/auto-verifikasi/reopen rencana Git, mock API GitHub/GitLab/Bitbucket termasuk komentar inline dan retry, parser lockfile, endpoint cache blob, notifikasi keluar, dan migrasi `0029_git_plans_pr_reports.sql` (konkuren, backup/restore, drift).
- Validasi VM Debian 13 paket 0.11.0 lulus untuk skenario Git lengkap termasuk inventaris `package-lock.json` dan `Pipfile.lock`, PR diff base-head, edit/uji koneksi, log/retry webhook, triase, rencana perbaikan, clone HTTPS token/SSH, riwayat/commit, repo jahat, serta webhook GitHub/GitLab/Bitbucket + replay.
- Validasi backup/restore lintas host Ubuntu 26.04 lulus dengan `HEEMALSCAN_TEST_GIT=1`, `HEEMALSCAN_TEST_BACKUP=1`, dan ekspor bundle: VM pertama menjalankan lifecycle Git + backup dan verifikasi restore internal; VM kedua memulihkan arsip ke role database baru dan memverifikasi baris `git_repositories`, `git_credentials`, `git_agent_known_hosts`, `git_repository_scans`, `git_webhook_deliveries` (retry), `git_repository_findings` (reviewed), `git_remediation_plans` (planned), dan `git_blob_cache` lewat SQL langsung serta `recovered.py`.
- Sisa celah validasi: pengiriman check/komentar/inline GitHub/GitLab/Bitbucket live belum dijalankan ke akun penyedia nyata (diuji terhadap API tiruan lokal); screenshot `/git` belum diperbarui pada rilis ini.

## Validasi rilis 0.12.0 30 Desember 2026

- Rilis 0.12.0 menambahkan provider PR per repositori (termasuk GitLab/Bitbucket Server self-hosted), komentar inline GitLab/Bitbucket, deduplikasi komentar inline lintas scan, notifikasi keluar kegagalan laporan PR, grant operator per repositori (baca/triase), dan riwayat occurrence temuan Git. Uji lokal lulus: integrasi PostgreSQL/HTTP untuk provider GitHub/GitLab/Bitbucket/Bitbucket Server self-hosted dengan mock API, komentar inline + retry/dedup, akses operator (read/triage/revoke) dan occurrence, notifikasi keluar, serta migrasi `0030_git_pr_rbac.sql` (konkuren, backup/restore, drift).
- Validasi VM Debian 13 paket 0.12.0 lulus skenario Git lengkap termasuk inventaris lockfile, PR diff base-head, webhook GitHub/GitLab/Bitbucket + replay, edit/uji koneksi, log/retry webhook, triase, dan rencana perbaikan.
- Validasi backup/restore lintas host Ubuntu 26.04 `0.12.0` lulus dengan `HEEMALSCAN_TEST_GIT=1` dan ekspor bundle: VM pertama menjalankan lifecycle Git + backup + verifikasi restore internal, VM kedua memulihkan ke role database baru dan memverifikasi baris Git serta `git_blob_cache` lewat SQL langsung dan `recovered.py`.
- Sisa celah: pengiriman ke akun provider live belum dijalankan (mock API lokal), screenshot `/git` belum diperbarui, scan file terhapus pada diff PR dan ekosistem OSV tambahan (NuGet/Cargo/Maven) belum ada, serta uji upgrade VM `0.10.0 → 0.11.0` belum dijalankan.

## Validasi rilis 0.13.0 30 Desember 2026

- Rilis 0.13.0 menambahkan scan file terhapus pada diff PR (`--no-renames --diff-filter=D`), komentar inline kerentanan dependency, advisori NuGet/crates.io/Maven, parser `Cargo.lock`/`packages.lock.json`/`pom.xml`/`gradle.lockfile`, komparator versi NuGet/Maven, serta uji eksplisit notifikasi kegagalan laporan PR. Uji lokal lulus untuk parser lockfile/manifest, pencocokan versi/advisori, `deletedGitPaths` + scan diff terhapus (unit), provider PR mock, notifikasi keluar, dan migrasi `0031_advisory_ecosystems.sql` (konkuren/backup-restore/drift).
- VM Debian 13 paket 0.13.0 lulus skenario Git termasuk scan diff PR dengan file terhapus dan inventaris `Pipfile.lock`/`package-lock.json`.
- Backup/restore lintas host Ubuntu 26.04 `0.13.0` lulus dengan verifikasi baris Git dan `git_blob_cache` pada database hasil restore.
- Sisa celah: live provider account belum diuji, screenshot `/git` belum diperbarui, uji upgrade VM belum dijalankan, dan analisis hunk/AST penuh belum ada.

## Validasi rilis 0.14.0 30 Desember 2026

- Rilis 0.14.0 menambahkan advisori RubyGems (`osv-rubygems`, parser `Gemfile.lock` dengan normalisasi platform, komparator versi RubyGems, migrasi `0032_rubygems_advisories.sql`), komentar inline PR hanya pada baris hunk diff provider (sisi lama untuk file terhapus, anchor/version Bitbucket Server), analisis aliran data identifier terbatas pada baseline aturan `1.3.0`, serta refresh screenshot `/git`.
- Uji lokal lulus: parser lockfile/manifest termasuk `Gemfile.lock` (`x86_64-linux` dinormalisasi ke `1.16.0`), pencocokan versi RubyGems (`.pre`, `.rcN`), parser diff hunk + komentar inline mock GitHub/GitLab/Bitbucket Cloud/Bitbucket Server, `TestGitReposWithPostgres` termasuk beban cache blob pusat (500 entri store+lookup selesai sekitar 214 ms pada PostgreSQL 16.16) dan prune retensi 30 hari, `TestAgentIdentityOverHTTPSWithPostgres`, `TestGitAgentEndpointsOverHTTPSWithPostgres`, `TestGitReposOverHTTPSWithPostgres`, `TestOutboundNotificationsOverHTTPSWithPostgres`, `TestVulnerabilityMatchingOverHTTPSWithPostgres`, serta migrasi `0032_rubygems_advisories.sql` (konkuren/backup-restore/drift).
- Uji UI browser headless dengan API mock: akun operator non-admin membuka `/temuan`, mengubah triase temuan Git menjadi `reviewed` dengan CSRF, membuka `/perbaikan?git_finding=...`, menyimpan rencana `planned` beserta alasan, dan menandai notifikasi rencana dibaca. Alur grant operator (`read`/`triage`) tetap diuji lewat integrasi API PostgreSQL/HTTP. Screenshot `/git` diambil ulang dari dasbor 0.14.0 dengan data fixture lokal dan disalin ke aset landing page.
- VM Ubuntu 26.04 upgrade/rollback dengan fixture 0.14.0 lulus: paket rusak ditolak dan rollback, interupsi migrasi dilanjutkan, upgrade agent mempertahankan identitas, serta kegagalan pasca-perubahan skema memblokir downgrade dan snapshot memulihkan antrean.
- VM Debian 13 paket 0.14.0 lulus skenario Git termasuk inventaris `Gemfile.lock` (RubyGems), `Pipfile.lock`, dan `package-lock.json`, serta scan diff PR base-head dengan file terhapus.
- Backup/restore lintas host Ubuntu 26.04 `0.14.0` lulus dengan verifikasi baris Git dan `git_blob_cache` pada database hasil restore.
- Sisa celah: pengiriman check/komentar/inline ke akun live GitHub/GitLab/Bitbucket belum dijalankan karena tidak tersedia repo dan kredensial disposable; parser AST penuh belum ada (hanya pelacakan aliran data identifier terbatas).

## Validasi rilis 0.15.0 30 Desember 2026

- Rilis 0.15.0 menambahkan ekosistem/advisori SwiftURL (`Package.resolved`), Pub (`pubspec.lock`), dan Hex (`mix.lock`) dengan migrasi `0033_additional_ecosystems.sql`; GitHub Checks API check run dengan anotasi hunk (best effort) dan `check_run_id`; pembersihan komentar inline usang per nomor PR; metrik `cache_entries`/`cache_bytes`/`cache_stale_entries` pada ringkasan Git; serta pengabaian literal string/komentar inline dan sanitizer numerik pada analisis aliran data terbatas.
- Uji lokal lulus: parser lockfile/manifest dan pencocokan SemVer ekosistem baru; `TestGitReposWithPostgres` termasuk Checks API + anotasi, pembersihan komentar inline usang (baris DB terhapus), beban cache blob 500 entri, halaman 1.000 temuan + 60 lease scan bersamaan (sekitar 0,3–0,4 detik pada PostgreSQL 16.16), dan ringkasan cache; migrasi `0033_additional_ecosystems.sql` (konkuren/backup-restore/drift); `TestGitReposOverHTTPSWithPostgres`, `TestGitAgentEndpointsOverHTTPSWithPostgres`, dan `TestVulnerabilityMatchingOverHTTPSWithPostgres`.
- E2E browser headless terhadap server dan PostgreSQL nyata (bukan mock): sesi admin memberi grant `triage` lewat halaman `/git`, operator non-admin mengubah triase temuan Git menjadi `reviewed` di `/temuan`, lalu menyimpan rencana perbaikan `planned` beserta penanggung jawab dan alasan di `/perbaikan`; status dan rencana diverifikasi lewat API.
- Upgrade rilis nyata di VM Ubuntu 26.04: paket rilis GitHub `v0.13.0` (server/agent) di-upgrade ke `v0.14.0` melalui `heemalscan-server-admin upgrade apply` dan `heemalscan-agent-admin upgrade apply` bertanda tangan dengan lisensi `paid_software` aktif; data sentinel, migrasi `0032`, advisori RubyGems, versi paket, dan kesehatan server/agent terverifikasi.
- VM Debian 13 paket `0.15.0` lulus skenario Git termasuk inventaris `Gemfile.lock`, `Package.resolved`, `pubspec.lock`, `mix.lock`, `Pipfile.lock`, `package-lock.json` serta PR diff base-head. Satu run awal gagal pada assertion timing uji paralel yang sudah ada; run ulang lulus termasuk dua scan paralel dengan worker nyata.
- Backup/restore lintas host Ubuntu 26.04 `0.15.0` lulus dengan verifikasi baris Git dan `git_blob_cache` pada database hasil restore.
- Uji riwayat 100 commit dengan worker (`TestGitHistoryScaleWithWorker`) ditambahkan untuk suite keamanan Linux/CI.
- Sisa celah: validasi pengiriman ke akun provider live GitHub/GitLab/Bitbucket belum dijalankan karena tidak tersedia repo/kredensial disposable; parser AST penuh dan saran patch otomatis belum ada (analisis aliran data masih berbasis token terbatas).

## Validasi rilis 0.16.0 31 Desember 2026

- Rilis 0.16.0 menambahkan saran upgrade per ekosistem pada komentar ringkasan, komentar inline kerentanan, dan anotasi check run GitHub; parser struktur ringan PHP/JavaScript/TypeScript untuk fungsi lokal (parameter ke sink, parameter ke return), destructuring, assignment berantai, literal/komentar, dan sanitizer; serta verifikasi pembersihan komentar inline usang untuk GitHub, GitLab, Bitbucket Cloud, dan Bitbucket Server.
- Uji lokal lulus: `TestBoundedStructuralDataflow` (alur parameter/return fungsi, destructuring, assignment berantai, sanitizer, literal string, nama properti), `TestVulnerabilityFixSuggestion`, `TestGitReposWithPostgres` (saran upgrade pada ringkasan/inline/check-run, DELETE komentar usang dan pembersihan baris DB untuk keempat provider, beban cache 500 entri, halaman 1.000 temuan + 60 lease pararel), `TestGitReposOverHTTPSWithPostgres`, dan `npm run check`.
- VM Debian 13 paket `0.16.0` lulus skenario Git lengkap termasuk inventaris lockfile (`Gemfile.lock`, `Package.resolved`, `pubspec.lock`, `mix.lock`, `Pipfile.lock`, `package-lock.json`), PR diff base-head, triase/rencana, serta instalasi/preflight/TLS/PostgreSQL/systemd/reinstall/remove/purge.
- Tidak ada perubahan skema baru pada 0.16.0; migrasi terakhir tetap `0033_additional_ecosystems.sql`.
- Sisa celah: validasi pengiriman ke akun provider live GitHub/GitLab/Bitbucket belum dijalankan karena tidak tersedia repo/kredensial disposable; parser AST penuh semua bahasa belum ada; pembuatan patch berkas otomatis belum ada (baru panduan upgrade).

## Validasi rilis 0.17.0 31 Desember 2026

- Rilis 0.17.0 menambahkan blok `suggestion` GitHub pada komentar inline kerentanan bila baris lockfile rentan ada di hunk diff PR; parser struktur Python (`def`, parameter/return, blok indentasi, destructuring, literal/komentar, sanitizer `int/float/bool/str`, `subprocess.*` hanya dengan `shell=True`); dukungan Gradle version catalog (`libs.versions.toml`) dan Yarn Berry (`__metadata`/workspace `-use.local` dilewati); serta uji ketahanan/fuzz seed parser.
- Uji lokal lulus: `TestBoundedStructuralDataflow` (PHP/JS/TS/Python termasuk alur fungsi/parameter/return/sanitizer/subprocess), `TestFlowParserRobustness` + seed `FuzzAnalyzeFlow`, `TestPRDiffSuggestedLockfileLine`, `TestVulnerabilityFixSuggestion`, `TestGitReposWithPostgres` (blok `suggestion` GitHub, pembersihan komentar inline usang keempat provider, beban cache dan skala), `TestAdditionalLockfileParsers` (Gradle catalog + Yarn Berry), serta `npm run check`.
- Upgrade rilis nyata di VM Ubuntu 26.04: paket rilis GitHub `v0.15.0` di-upgrade ke `v0.16.0` melalui `upgrade apply` bertanda tangan untuk server dan agent; data sentinel, skema, advisori, versi, dan kesehatan layanan terverifikasi.
- VM Debian 13 paket `0.17.0` lulus skenario Git lengkap termasuk inventaris lockfile (`Gemfile.lock`, `Package.resolved`, `pubspec.lock`, `mix.lock`, `berry/yarn.lock`, `gradle/libs.versions.toml`, `Pipfile.lock`, `package-lock.json`), PR diff base-head, triase/rencana, serta instalasi/preflight/TLS/PostgreSQL/systemd/reinstall/remove/purge.
- Tidak ada perubahan skema baru pada 0.17.0; migrasi terakhir tetap `0033_additional_ecosystems.sql`.
- Sisa celah: validasi pengiriman ke akun provider live GitHub/GitLab/Bitbucket belum dijalankan karena tidak tersedia repo/kredensial disposable; parser AST penuh semua bahasa belum ada; patch otomatis untuk lockfile yang barisnya tidak muncul di hunk PR belum ada.
