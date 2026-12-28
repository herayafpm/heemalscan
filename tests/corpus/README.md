# Corpus deteksi HS025

> **Bahasa Indonesia** | [English](README.en.md)

Semua fixture adalah data sintetis yang dibuat untuk pengujian HeemalScan dan dikelola bersama kode proyek. Kasus `diagnostic-baseline-hash` memakai ulang string diagnostik dari [uji mesin deteksi](../../internal/detect/scan_test.go). Fixture kredensial memakai placeholder. Referensi pola dinamis ditulis sebagai teks di dalam literal, dokumentasi, atau komentar. Arsip dibuat dari isi fixture dan dibaca sebagai data tanpa mengeksekusi isinya.

[Manifest corpus](../../internal/agentclient/testdata/detection-corpus.json) menyimpan label dan resep byte yang diuji. `signal` menandai indikator yang sengaja ditanam untuk pengukuran deteksi. `clean` menandai contoh benign, termasuk kontrol yang menyerupai indikator. `findings` mencatat aturan dan tindakan yang harus dilaporkan oleh baseline saat ini. `note` menjelaskan kasus yang hasilnya berbeda dari label. Status inspeksi dan analisis, alasan cakupan, dan nomor anggota arsip juga diperiksa.

| Kelompok | Fixture | Penggunaan |
| --- | ---: | --- |
| `tuning` | 7 | Contoh kerja untuk iterasi aturan. |
| `evaluation` | 83 | Pengukuran tetap untuk baseline yang disertakan di binary. |
| `policy` | 4 | Uji kelayakan karantina oleh agent dengan [signature sintetis khusus test](../../internal/agentclient/testdata/detection-corpus-policy.json). |

Test menolak byte identik lintas kelompok, termasuk isi anggota arsip. Pertahankan pemisahan ini saat menambah fixture. Signature sintetis dikemas dalam binary pengujian. Skor baseline memakai kelompok `evaluation`.

## Cara menjalankan

Jalankan dari root repo pada Linux amd64. ZIP memerlukan dukungan `memfd` kernel. Pengujian stream juga berjalan pada job Go di CI Linux.

```sh
go test -count=1 -v ./internal/agentclient -run '^TestDetectionCorpus$'
```

Untuk menguji jalur file agent dan upload dashboard, gunakan host Linux yang menyediakan `cgroup v2` dengan pengontrol CPU, memori, dan PID. Perintah berikut menjalankan binary yang baru dibangun dari repo ini pada cgroup sementara. Skrip memerlukan root untuk membuat cgroup dan menurunkan hak worker ke UID/GID 65534.

```sh
mkdir -p .cache/corpus
CGO_ENABLED=0 go build -o .cache/corpus/heemalscan-worker ./cmd/worker
CGO_ENABLED=0 go test -c -o .cache/corpus/agentclient.test ./internal/agentclient
sudo bash tests/corpus/sandbox.sh .cache/corpus/heemalscan-worker .cache/corpus/agentclient.test
```

Keluaran `rules=` mencatat jumlah fixture per status cakupan, TP, TN, FP, FN, precision, recall, serta ID kasus yang keliru. Unit pengukuran adalah satu fixture. Temuan apa pun dihitung sebagai sinyal positif, sementara fixture bersih dengan inspeksi atau analisis yang belum lengkap dan tanpa temuan tetap tercatat pada cakupan. Lihat [hasil HS025](../../docs/VALIDATION.md#validasi-corpus-deteksi-hs025) untuk angka baseline dan batas interpretasinya.
