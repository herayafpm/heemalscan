# Paket aturan dan signature

> **Bahasa Indonesia** | [English](en/SIGNATURES.md)

Baseline bawaan (`internal/detect/baseline.json`, versi 1.1.0) hanya berisi heuristik dan satu hash diagnostik sintetis. Signature malware nyata tidak disertakan di repository. Signature dikirim sebagai paket aturan bertanda tangan lewat kanal `baseline` pada fitur lisensi `paid_rules`. Alur penerbitan dan impor ada di [paket pembaruan bertanda tangan](DATABASE-API.md#paket-pembaruan-bertanda-tangan).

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

Keputusan 1 Desember 2026: katalog diisi dari hash kasus yang diverifikasi sendiri. Langganan komersial dapat ditambahkan kemudian sebagai sumber terpisah setelah hak pakai dan redistribusinya disepakati. Ketentuan MalwareBazaar (abuse.ch) tidak memberi lisensi terbuka untuk penggunaan komersial dan menyebut kemungkinan langganan berbayar lewat Spamhaus, jadi data itu tidak dipakai tanpa perjanjian.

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

## Menyusun signature hash

1. Kumpulkan sampel dari sumber yang lisensinya jelas dan simpan provenance (asal, tanggal, hak penggunaan). Jangan menyalin signature dari sumber berlisensi yang melarang redistribusi.
2. Hitung SHA-256 seluruh file. Hash hanya cocok pada file persis yang sama; perubahan satu byte menghindarinya.
3. Tulis aturan `sha256` dengan `evidence` berupa kode tetap, misalnya `known_webshell_hash`. Gunakan `review` dulu. Naikkan ke `quarantine_candidate` hanya bila sampel sudah diverifikasi manual dan keyakinan `high`.
4. Validasi: `heemalscan-worker --validate-rules < aturan.json`.
5. Uji pada corpus: tambahkan fixture sintetis yang menghasilkan hash yang sama untuk kelompok `policy` ([cara mengulang](../tests/corpus/README.md)). Jangan memasukkan sampel malware nyata ke repository; gunakan konten sintetis yang hash-nya ditanam di paket uji.
6. Ukur kebisingan dengan memindai basis kode sah sebelum menerbitkan, seperti yang dilakukan pada [validasi HS033](VALIDATION.md#validasi-aturan-deteksi-baseline-110-hs033).

## Menerbitkan

Naikkan `version` JSON dan `serial` rilis pada setiap paket baru. Contoh pengemasan dan verifikasi tercantum pada panduan paket pembaruan. Paket `baseline` 1.1.0 diuji dikemas dan diverifikasi dengan kunci sementara. Build pengembangan melaporkan versi engine `0.1.0-dev`, yang menurut SemVer lebih rendah dari `0.1.0`; gunakan `--minimum-engine 0.1.0-dev` bila paket harus berjalan pada build tersebut.
