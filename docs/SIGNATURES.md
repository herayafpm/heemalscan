# Paket aturan dan signature

Baseline bawaan (`internal/detect/baseline.json`, versi 1.1.0) hanya berisi heuristik dan satu hash diagnostik sintetis. Signature malware nyata tidak disertakan di repository. Signature dikirim sebagai paket aturan bertanda tangan lewat kanal `baseline` pada fitur lisensi `paid_rules`. Alur penerbitan dan impor ada di [paket pembaruan bertanda tangan](DATABASE-API.md#paket-pembaruan-bertanda-tangan).

## Batas yang ditegakkan engine

Validator menolak paket yang melanggar batas berikut, sehingga paket tidak dapat mengaktifkan tindakan di luar kebijakan:

| Jenis aturan | Kategori | Aksi yang diizinkan | Syarat tambahan |
| --- | --- | --- | --- |
| `sha256` | `malware`, `backdoor`, `diagnostic` | `review`; `quarantine_candidate` hanya untuk kategori bukan `diagnostic` | `quarantine_candidate` memerlukan keyakinan `high` dan severity `high` atau `critical`. Tanpa `languages` dan `all_of`. |
| `pattern` | `backdoor`, `malware` | `review` | Keyakinan `high` memerlukan sedikitnya dua sinyal. |
| `obfuscation` | `obfuscation` | `review` | Keyakinan `low`, severity `low` atau `medium`. |
| `secret` | `secret` | `notify` | Temuan selalu disamarkan. |

Satu paket memuat hingga 128 aturan dan 256 KiB. Satu aturan teks memakai hingga empat ekspresi reguler RE2 (maks 512 karakter, tidak boleh cocok dengan string kosong) dan satu sampai empat bahasa dari `php`, `javascript`, `typescript`, `python`, atau `all`. Semua sinyal harus cocok pada baris yang sama; baris komentar dilewati oleh aturan `pattern`.

## Menyusun signature hash

1. Kumpulkan sampel dari sumber yang lisensinya jelas dan simpan provenance (asal, tanggal, hak penggunaan). Jangan menyalin signature dari sumber berlisensi yang melarang redistribusi.
2. Hitung SHA-256 seluruh file. Hash hanya cocok pada file persis yang sama; perubahan satu byte menghindarinya.
3. Tulis aturan `sha256` dengan `evidence` berupa kode tetap, misalnya `known_webshell_hash`. Gunakan `review` dulu. Naikkan ke `quarantine_candidate` hanya bila sampel sudah diverifikasi manual dan keyakinan `high`.
4. Validasi: `heemalscan-worker --validate-rules < aturan.json`.
5. Uji pada corpus: tambahkan fixture sintetis yang menghasilkan hash yang sama untuk kelompok `policy` ([cara mengulang](../tests/corpus/README.md)). Jangan memasukkan sampel malware nyata ke repository; gunakan konten sintetis yang hash-nya ditanam di paket uji.
6. Ukur kebisingan dengan memindai basis kode sah sebelum menerbitkan, seperti yang dilakukan pada [validasi HS033](VALIDATION.md#validasi-aturan-deteksi-baseline-110-hs033).

## Menerbitkan

Naikkan `version` JSON dan `serial` rilis pada setiap paket baru. Contoh pengemasan dan verifikasi tercantum pada panduan paket pembaruan. Paket `baseline` 1.1.0 diuji dikemas dan diverifikasi dengan kunci sementara. Build pengembangan melaporkan versi engine `0.1.0-dev`, yang menurut SemVer lebih rendah dari `0.1.0`; gunakan `--minimum-engine 0.1.0-dev` bila paket harus berjalan pada build tersebut.
