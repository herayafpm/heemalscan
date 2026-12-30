# Spesifikasi MVP HeemalScan

> **Bahasa Indonesia** | [English](en/MVP-SPEC.md)

Versi 0.1, 27 November 2026. Dokumen ini menetapkan perilaku produk untuk implementasi pertama. Keputusan produk berasal dari pembahasan dengan pemilik; default teknis melengkapi keputusan tersebut dan harus dievaluasi dalam benchmark.

## Tujuan dan batas produk

HeemalScan menyediakan pemeriksaan malware/backdoor, secret, dan kerentanan komponen untuk sistem milik pengguna. Produk berjalan lokal tanpa harus mengirim source code ke layanan penjual. Instalasi pusat dapat melayani beberapa VPS melalui agent.

MVP mencakup Ubuntu Server 26.04 LTS amd64. Satu instalasi melayani satu organisasi. ARM64, distribusi lain, dan layanan multi-tenant ditunda sampai memperoleh pengujian tersendiri.

| Termasuk MVP | Tahap lanjutan |
| --- | --- |
| File/folder, upload untuk pemeriksaan lewat dashboard, dan direktori proyek | (Di luar gate MVP; integrasi repository Git tahap 1-4 tersedia terpisah) |
| Signature, hash, aturan pola, deteksi secret, indikator obfuscation | Analisis aliran data lintas fungsi/file yang mendalam |
| Deteksi dasar PHP, JS/TS, Python, dan aturan lintas bahasa | Analisis semantik khusus bahasa tambahan |
| Inventaris dependency dan runtime untuk ekosistem yang didukung | Audit menyeluruh paket OS, konfigurasi VPS, layanan, dan kernel |
| Autoscan, scan awal, rekonsiliasi, jadwal, pembatalan | Monitoring perilaku proses dan sandbox eksekusi |
| Karantina, pemulihan, whitelist hash, audit | Perbaikan source code atau paket secara otomatis |
| Advisory otomatis, panduan manual, pelacakan perbaikan | Scan image/layer Docker, konfigurasi runtime container, dan website aktif |
| Lisensi, installer, upgrade, backup/restore | Billing, pembayaran, dan portal reseller |

Agent dipasang pada VPS sejak MVP; keberadaan agent tidak berarti seluruh keamanan host atau container telah diaudit. Direktori bind mount yang diizinkan dapat diperiksa sebagai file biasa, tanpa klaim cakupan Docker.

## Peran dan perjalanan pengguna

Administrator mengelola instalasi, agent, target, kebijakan, kuota, pengguna, lisensi, dan backup. Operator melihat serta menangani temuan pada target yang ditugaskan. Viewer hanya membaca. Pemulihan, whitelist, dan penghapusan membutuhkan capability eksplisit; operator tidak mendapat izin tersebut secara otomatis. Semua pembatasan ditegakkan di API.

Alur onboarding: instalasi pusat, pembuatan akun admin tanpa password bawaan, pengaturan MFA, aktivasi lisensi, pendaftaran agent, pemilihan direktori, scan awal dalam mode observasi, peninjauan hasil, lalu pengaktifan karantina otomatis oleh admin.

Halaman MVP: ringkasan kesehatan, server/agent, target, pekerjaan scan, temuan/detail bukti, karantina, pengecualian, advisory, rencana perbaikan, pengaturan, lisensi, dan audit. Bahasa antarmuka awal Bahasa Indonesia; waktu disimpan UTC dan ditampilkan menurut timezone pengguna, default Asia/Jakarta.

Upload melalui dashboard adalah target pemeriksaan tersendiri: disimpan di area staging privat, bukan direktori publik. Upload aplikasi pelanggan tetap mengikuti alur masuk langsung pada aplikasi tersebut; MVP tidak menyisipkan gateway upload.

## Cakupan inventaris komponen

Inventaris menyimpan identitas paket, ekosistem, versi tepat, sumber bukti, target, waktu pengamatan, dan status kelengkapan. Informasi manifest/lockfile dipisahkan dari komponen yang terverifikasi terpasang atau berjalan.

| Ekosistem | Input awal |
| --- | --- |
| PHP | composer.lock; metadata Composer terpasang jika tersedia; versi runtime melalui adapter tepercaya |
| JS/TS | package-lock.json dan metadata paket terpasang; versi Node.js melalui adapter tepercaya |
| Python | requirements dengan versi tepat dan metadata dist-info pada environment terpilih; versi interpreter melalui adapter tepercaya |

Dependency transitif dicatat jika tersedia pada lockfile/metadata. Format lockfile lain, constraint tanpa versi pasti, paket lokal/private, dan dependency yang tidak dapat diidentifikasi diberi status cakupan tidak lengkap. Jangan menebak versi. Adapter runtime hanya menjalankan executable sistem yang didaftarkan/diizinkan, tanpa menjalankan script proyek, lifecycle hook, shell bebas, atau binary yang ditemukan sembarang dalam proyek.

## Pemindaian dan status cakupan

Scan awal membuat inventaris direktori. Pemantauan menggunakan event filesystem, menangani pembuatan, perubahan, dan rename masuk. Event berulang digabungkan. Tutup tulis merupakan sinyal awal; pemeriksaan kestabilan dan verifikasi identitas/hash tetap diperlukan, termasuk untuk upload yang ditulis bertahap.

Rekonsiliasi berkala menangkap perubahan ketika agent mati atau event terlewat. Overflow pemantauan memicu rekonsiliasi terarah dan peringatan. File yang berubah selama scan diantrekan ulang dengan versi baru. File yang hilang dicatat sebagai hilang, bukan dinyatakan bersih.

Status pekerjaan: queued, running, completed, partial, failed, canceled. Masing-masing file/detektor memiliki status checked, skipped, unsupported, error, atau changed_during_scan. Hasil tanpa temuan selalu menyertakan cakupan, aturan, dan batas pemeriksaannya.

Cache hasil menggunakan hash konten, versi engine, versi rule set, profil, dan versi detektor terkait. Perubahan salah satu unsur membatalkan hasil cache terkait. Advisory baru memicu pencocokan inventaris, tidak harus membaca semua file lagi. Pengecualian whitelist tetap dievaluasi terhadap kebijakan terbaru.

## Kebijakan deteksi dan tindakan

Severity menyatakan dampak; confidence menyatakan kekuatan bukti. Indikator obfuscation, satu nama fungsi berisiko, atau pencocokan pola lemah tidak cukup untuk karantina otomatis. Rule set mencatat jenis detektor, bukti, confidence, kategori tindakan, serta hasil pengujiannya.

| Temuan | Tindakan setelah mode perlindungan aktif |
| --- | --- |
| Malware/backdoor berkeyakinan tinggi pada upload | Karantina otomatis |
| Malware/backdoor dengan bukti kuat pada source code | Karantina otomatis dan notifikasi prioritas tinggi |
| Indikasi mencurigakan yang belum cukup bukti | Tinjauan |
| Kerentanan kode/dependency atau konfigurasi berisiko | Laporan dan panduan perbaikan |
| Secret | Laporan dengan nilai disamarkan |
| File sistem | Laporan; penanganan manual |
| Scan timeout, format tidak didukung, batas ukuran | Belum berhasil diperiksa sepenuhnya; retry untuk kegagalan sementara |
| Hash sesuai whitelist yang berlaku | Dicatat sebagai diizinkan melalui pengecualian |

Dalam mode observasi, semua tindakan otomatis berupa laporan. Kebijakan diatur per direktori dengan path kanonis, larangan target beririsan yang ambigu, serta pengecualian eksplisit. Cache dan log tidak dikecualikan diam-diam. File sistem secara default tidak dapat menjadi target karantina otomatis.

## Karantina dan pengecualian

Karantina berada di luar web root, terpisah dari target scan, dengan nama opaque serta akses terbatas. Data asli tidak disajikan sebagai HTML atau dieksekusi. Menyimpan file di lokasi privat tidak menghentikan proses yang sudah berjalan atau handle yang sudah terbuka.

Pemindahan memastikan identitas dan hash sama dengan versi yang dipindai. Simpan lokasi asal, hash, ukuran, owner/group, mode, metadata yang didukung, bukti, waktu, dan versi aturan. Untuk perpindahan antar filesystem, gunakan copy/verifikasi/persistensi/unlink dengan jurnal pemulihan; jangan melaporkan sukses sebelum sumber berhasil dinonaktifkan. Race, hard link, atau jalur lain yang tidak dapat diamankan menjadi karantina parsial/gagal yang terlihat.

Tindakan pengguna: tetap karantina, pulihkan sekali, pulihkan dan whitelist, atau hapus permanen. Pulihkan sekali tidak menciptakan pengecualian; file bisa dikarantina lagi pada scan berikutnya. Pemulihan memeriksa path, symlink, dan konflik; file yang sudah ada tidak ditimpa otomatis. Metadata berhak tinggi seperti setuid/capability tidak dipulihkan tanpa kebijakan khusus dan audit.

Whitelist default: hash SHA-256, target tertentu, alasan, pemberi izin, timestamp, dan expiry opsional. Berlaku untuk tindakan malware/backdoor terhadap konten tersebut, bukan untuk menutup temuan CVE atau secret yang berbeda. Tidak tersedia whitelist nama/path global pada MVP. Perubahan konten membuat pengecualian tidak cocok lagi. Pencabutan pengecualian memicu evaluasi ulang.

## Advisory dan tindak lanjut

Pusat mengunduh data dari adapter sumber tepercaya: OSV dan advisory vendor/distribusi sesuai cakupan. Setiap adapter harus melewati evaluasi lisensi, atribusi, penggunaan offline, dan hak redistribusi sebelum dibundel untuk pelanggan. Hindari asumsi bahwa semua sumber publik boleh dijual ulang.

Pembaruan menggunakan staging, validasi struktur/sumber, checkpoint per sumber, dan promosi atomik. Kegagalan satu sumber tidak menghilangkan data valid sumber lain. Simpan asal, waktu, versi, hash, alias advisory, perubahan rentang terdampak, dan penarikan advisory. Dedup berdasarkan identitas/alias tanpa menggabungkan paket yang berbeda.

Setelah pembaruan, cocokkan inventaris dengan advisory baru/berubah dan tandai inventaris kedaluwarsa untuk penyegaran agent. Status EOL terpisah dari CVE. Backport vendor/distribusi harus diperhitungkan; versi upstream saja tidak cukup untuk menyatakan paket distribusi rentan. Bila konteks tidak diketahui, tampilkan ketidakpastian.

Panduan perbaikan berisi sumber resmi, versi terpasang, versi perbaikan yang tersedia, prasyarat eksploitasi, langkah migrasi/upgrade, pengujian, restart/redeploy, dan rollback yang sesuai target. Perintah hanya dibuat bila identitas lingkungan cukup jelas; selain itu berikan langkah pemeriksaan. Tidak ada eksekusi upgrade otomatis. Jika patch/mitigasi belum tersedia, nyatakan demikian. MVP tidak bergantung pada layanan AI eksternal.

Status tindak lanjut: perlu ditinjau, perbaikan direncanakan, mitigasi sementara, risiko diterima sementara, menunggu verifikasi, selesai terverifikasi. Simpan pemilik, alasan, tenggat, bukti tindakan, dan masa berlaku penerimaan risiko. Mitigasi/risiko diterima tidak sama dengan aman. Kerentanan selesai hanya setelah pemeriksaan setara menunjukkan kondisi terdampak telah hilang. Target tidak terjangkau bukan bukti selesai. Untuk malware, catat contained terpisah dari pernyataan seluruh server bebas kompromi.

Notifikasi MVP berada di dashboard. Dedup pada temuan/aset/perubahan penting; ingatkan tenggat dan kegagalan operasional tanpa mengulang notifikasi identik. Integrasi email/webhook merupakan ekstensi berikutnya, bukan dependensi MVP.

## Default yang dapat dikonfigurasi

Admin dapat mengubah konfigurasi global dan override per agent/target dengan validasi, audit, versi, dan acknowledgement agent. Batas lisensi hanya berubah melalui lisensi baru; admin pelanggan tidak dapat menaikkannya melalui konfigurasi biasa.

| Pengaturan | Default |
| --- | --- |
| Scan direktori penuh | 1 per agent |
| Worker file | Maksimal 2 per agent |
| CPU worker beserta anak proses | 50% dari satu inti, bukan 50% seluruh mesin |
| Memori total worker beserta anak proses | 512 MiB |
| Ukuran pemeriksaan isi file | 100 MiB |
| Ekstraksi arsip per file teratas | 500 MiB total, 10.000 entri, kedalaman 5 |
| Timeout pemeriksaan per file | 60 detik; hasil parsial tercatat |
| Jeda kestabilan file | 2 detik, dilanjutkan verifikasi versi konten |
| Rekonsiliasi | 24 jam dengan jitter |
| Pembaruan advisory | 1 jam dengan jitter dan kepatuhan rate limit |
| Peringatan data advisory kedaluwarsa | 24 jam sejak sukses terakhir per sumber |
| Heartbeat agent | 60 detik; stale setelah 5 menit tanpa kabar |
| Kuota karantina | 5 GiB per agent |
| Kuota antrean hasil offline | 512 MiB per agent |
| Detail scan | 90 hari |
| Log operasional | 14 hari |
| Audit | 365 hari |
| Ambang peringatan kuota | 80% dan 95% |
| Ruang disk cadangan | Nilai yang lebih besar antara 1 GiB dan 10% kapasitas filesystem terkait |
| Retry kegagalan sementara | Maksimal 5 percobaan; backoff 5 detik sampai 5 menit dengan jitter |

Batas ekstraksi bersifat kumulatif termasuk arsip bertingkat. Entri path traversal, symlink berbahaya, dan arsip terenkripsi tidak diekstrak secara tidak aman. Berhenti pada batas dengan status partial/unsupported.

File karantina dan temuan terbuka tidak memiliki penghapusan otomatis default. Kuota penuh atau headroom tidak cukup dapat menggagalkan karantina; sumber tidak dianggap telah diamankan. UI dan log lokal menampilkan insiden tersebut. Antrean offline penuh tidak boleh membuang hasil diam-diam: agent menggabungkan event menjadi kebutuhan rekonsiliasi, mempertahankan jurnal tindakan yang belum dikirim, dan menandai degradasi. Jika jurnal tidak bisa dipersistenkan, tindakan destruktif tidak dimulai.

Retensi detail scan tidak menghapus bukti yang masih dirujuk temuan terbuka atau karantina. Batas memori/CPU diterapkan pada grup worker; layanan komunikasi agent tidak dimatikan tanpa pelaporan. Scan ulang yang melebihi resource tetap terlihat sebagai gagal/parsial.

## Lisensi produk

Satu lisensi mengikat satu instalasi pusat dengan identitas kunci instalasi, jumlah agent, dan entitlement fitur. Trial: 30 hari dan 3 agent. Berlangganan dan perpetual memiliki batas agent yang diterbitkan penjual. Instalasi internal pengembang menggunakan lisensi internal yang diterbitkan alat penjual; tidak ada bypass tersembunyi pada build pelanggan.

Lisensi memuat license_id, customer_id, installation_public_key_hash, plan, max_agents, features, issued_at, valid_from, expires_at opsional, updates_until, key_id, dan signature. Trial serta subscription wajib memiliki expires_at. Lisensi perpetual dapat tidak memiliki expires_at, dengan masa pembaruan/dukungan tersendiri.

Ed25519 memverifikasi payload berversi dengan encoding kanonis. Private key penerbit hanya berada pada lingkungan penerbit terpisah; pelanggan menerima public key dan berkas lisensi. Transport online tetap terenkripsi. Lisensi bukan tempat menyimpan secret pelanggan.

Aktivasi online menukar kode sekali pakai dan bukti kepemilikan kunci instalasi untuk berkas bertanda tangan. Aktivasi offline menggunakan ekspor permintaan dan impor berkas hasil penerbit. Cek online dilakukan sekali sehari ketika tersedia; outage koneksi saja tidak menonaktifkan lisensi yang masih valid.

MVP menyediakan CLI penerbit untuk menerbitkan, memperpanjang, mencabut, dan memindahkan lisensi; layanan aktivasi minimal terpisah melayani pertukaran kode serta status/revocation. Tidak mencakup pembayaran. Backup kunci penerbit, rotasi key_id, dan jejak penerbitan wajib tersedia sebelum penjualan.

Status: unlicensed, active, expired, revoked, invalid. Pengingat expiry: 30, 7, dan 1 hari. Instalasi baru tanpa lisensi valid belum dapat mendaftarkan agent. Setelah lisensi valid kedaluwarsa atau dicabut, pemindaian lokal pada target/agent yang sebelumnya diotorisasi, karantina, pemulihan, dan akses data tetap tersedia; pendaftaran agent baru serta pembaruan berbayar dibatasi. Jadwal yang ada tetap berjalan. Penurunan kuota tidak mematikan agent lama, tetapi menampilkan over-limit dan memblokir tambahan.

Lisensi perpetual yang masa pembaruannya habis mempertahankan fitur yang telah dibeli. Hak paket pembaruan ditentukan oleh entitlement dan tanggal rilis paket; instalasi ulang paket lama yang masih berhak diperoleh harus dimungkinkan.

Pusat mengirim bukti entitlement yang dapat diverifikasi agent untuk enrollment dan status pembaruan. Agent memakai status valid terakhir ketika terputus. Data lisensi rusak/tampered tidak menaikkan hak dan menghasilkan peringatan; tidak menghapus data karantina. Seluruh perubahan status diaudit.

Lisensi offline tidak dapat menjamin revocation instan, pencegahan cloning oleh root, atau deteksi manipulasi jam yang sempurna. Catat waktu maksimum yang pernah dilihat dan anomali clock, tetapi jangan mengklaim perlindungan mutlak. Migrasi resmi memindahkan identitas/entitlement dengan jejak audit; perubahan IP tidak membatalkan lisensi.

## Instalasi dan operasi

Distribusi awal berupa paket .deb pusat dan agent dengan unit systemd. Pusat berisi API, dashboard statis, scheduler, worker pusat, dan koneksi PostgreSQL. Agent menyediakan controller, worker terisolasi, dan helper karantina dengan kemampuan terbatas. Docker Compose dapat ditambahkan setelah installer native stabil.

Installer memeriksa OS/arsitektur, disk, port, permission, dan dependensi; tidak mengambil alih PostgreSQL atau data aplikasi yang sudah ada. TLS dapat memakai sertifikat operator atau CA internal. Tidak ada mode skip-verification produksi. UI bootstrap admin hanya tersedia melalui token sekali pakai lokal dengan expiry.

Upgrade aplikasi dilakukan admin setelah preflight, verifikasi artifact bertanda tangan, backup, drain pekerjaan, migrasi, dan health check. Kegagalan memakai rollback yang kompatibel atau restore database dalam maintenance; rollback binary saja tidak dianggap cukup setelah migrasi tak kompatibel. Uninstall menyimpan data secara default; purge membutuhkan tindakan eksplisit.

Backup meliputi database, konfigurasi, kunci/identitas yang diperlukan, metadata, serta isi karantina pada masing-masing agent. Backup pusat saja tidak memulihkan file karantina agent. Backup dienkripsi, tujuan ditentukan admin, dan diverifikasi lewat restore. Default jadwal setelah tujuan dikonfigurasi: harian, 7 snapshot sukses; simpan snapshot lama bila backup baru gagal. Tidak ada klaim backup aktif sebelum tujuan lolos uji.

## Kriteria rilis

Semua acceptance criteria P0 pada backlog harus lulus. Uji nyata di Ubuntu 26.04 amd64 wajib, termasuk instalasi bersih, upgrade, restore, kegagalan koneksi, resource terbatas, dan lisensi offline. Tidak ada klaim throughput atau ketepatan deteksi sebelum corpus dan benchmark direkam.

Dataset uji harus memisahkan tuning dari evaluasi, memuat proyek bersih serta sampel sintetis/berbahaya yang ditangani secara terisolasi. Aturan auto-quarantine memerlukan bukti positif dan negatif, tanpa salah karantina pada corpus bersih rilis yang ditetapkan; hal ini tidak menjamin nol false positive di dunia nyata.

## Referensi teknis

- [Ubuntu 26.04 release notes](https://documentation.ubuntu.com/release-notes/26.04/).
- [Go Ed25519](https://pkg.go.dev/crypto/ed25519) untuk signing dan verification.
- [OSV query API](https://github.com/google/osv.dev/blob/master/docs/api/post-v1-query.md) untuk identitas paket dan versi.
- [Debian security FAQ](https://www.debian.org/security/faq.en.html) untuk konteks backport perbaikan keamanan.
- [Tree-sitter parsers](https://tree-sitter.github.io/tree-sitter/using-parsers/index.html) untuk integrasi parser tahap analisis berikutnya.
