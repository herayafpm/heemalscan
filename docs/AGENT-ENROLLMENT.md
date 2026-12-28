# Pendaftaran agent Linux

> **Bahasa Indonesia** | [English](en/AGENT-ENROLLMENT.md)

Listener agent melayani pendaftaran, heartbeat, pembacaan target milik agent, dan rotasi sertifikat. Dashboard tetap menggunakan listener localhost. Agent berjalan sebagai proses Linux dan membuka koneksi ke pusat.

Untuk paket `.deb` Ubuntu 26.04, ikuti [panduan instalasi native](INSTALLATION.md#pasang-agent). Panduan di bawah menggunakan binary langsung.

## Siapkan pusat

Terapkan semua migrasi dengan `npm run db:migrate`, termasuk `0014_license_activation.sql`. Gunakan PostgreSQL, kunci autentikasi, dan akun admin sesuai [panduan akun](AUTHENTICATION.md).

Buat PKI instalasi sekali di direktori baru, lalu simpan direktori tersebut bersama backup instalasi.

```sh
heemalscan-server --init-agent-pki /etc/heemalscan/agent-pki
```

Paket PKI berisi sertifikat CA agent, kunci penandatangan CA, dan kunci identitas instalasi terpisah. Jadikan direktori dapat dibaca oleh akun layanan pusat saja. Database mengikat kedua identitas publik pada saat listener pertama diaktifkan. Pakai kembali PKI yang sama saat restart atau pemulihan.

Gunakan sertifikat HTTPS pusat yang dipercaya dan sesuai dengan nama atau IP yang dipakai oleh klien. Sertifikat HTTPS pusat juga harus cocok dengan alamat yang dipakai untuk membuka dashboard. Contoh menjalankan pusat pada jaringan privat:

```sh
heemalscan-server --listen 127.0.0.1:8080 \
  --tls-cert /etc/heemalscan/tls/server.crt --tls-key /etc/heemalscan/tls/server.key \
  --agent-listen 10.0.0.5:8443 --agent-pki-dir /etc/heemalscan/agent-pki \
  --license-trust seller-1=/etc/heemalscan/seller.pub.pem
```

Alamat agent di atas adalah contoh IP privat pusat. Aktifkan listener pada IP dan port yang bisa dijangkau VPS yang dikelola. Dashboard admin tetap melalui localhost. Untuk pusat yang hanya digunakan lokal, listener agent juga dapat memakai IP loopback.

## Daftarkan agent

1. Masuk ke dashboard HTTPS sebagai admin dan aktifkan lisensi di **Lisensi**. [Aktivasi dan kuota](DATABASE-API.md#aktivasi-lisensi-dan-kuota-agent)
2. Buka **Server & agent** dan buat token pendaftaran. Token disimpan sebagai hash di PostgreSQL, berlaku sekali dan kedaluwarsa setelah 15 menit secara default.
3. Pada VPS Linux, masukkan token lewat stdin dan pasang kunci publik lisensi penerbit dari kanal tepercaya. Jika sertifikat HTTPS pusat memakai CA privat, tambahkan `--server-ca /path/ke/ca-https-pusat.pem`.

```bash
read -rsp 'Token enrollment: ' enrollment_token
printf '\n'
printf '%s\n' "$enrollment_token" | heemalscan-agent enroll \
  --server https://pusat.example.internal:8443 \
  --license-trust seller-1=/etc/heemalscan/seller.pub.pem \
  --name vps-produksi-01 --state-dir /var/lib/heemalscan/agent
unset enrollment_token
```

Agent memverifikasi HTTPS sebelum mengirim token dan CSR bertanda tangan. Kunci privat Ed25519 dibuat dan disimpan lokal di direktori identitas privat. Gunakan akun layanan yang sama untuk pendaftaran dan operasi. Direktori state memakai mode 0700 dan file identitas 0600. Jika respons enrollment hilang setelah token terpakai, admin dapat mencabut entri yang tertinggal dan membuat token baru untuk identitas baru.

Agent memverifikasi amplop lisensi dan bukti penugasan yang mengikat identitas agent ke instalasi. Saat rotasi penerbit, jalankan `heartbeat` atau `run` dengan `--license-trust ID=FILE` untuk setiap kunci yang tetap dipercaya. Daftar tersebut disimpan di state agent. Agent yang sudah terdaftar dapat menjalankan scan yang diotorisasi dan pemulihan ketika lisensi kedaluwarsa atau dicabut.

Gunakan `--update-trust ID=FILE` pada `enroll`, `sync`, atau `run` untuk memasang kepercayaan terhadap paket aturan. Jalankan pusat, agent, dan worker dari build yang sama. Agent menyimpan paket yang sudah diverifikasi di antrean SQLite lokal dan mengambil pembaruan saat sinkronisasi. [Paket pembaruan](DATABASE-API.md#paket-pembaruan-bertanda-tangan)

## Operasikan dan cabut akses

```sh
heemalscan-agent heartbeat --state-dir /var/lib/heemalscan/agent
heemalscan-agent run --state-dir /var/lib/heemalscan/agent
```

`heartbeat` menguji koneksi satu kali. `run` mengirim heartbeat setiap menit dan memeriksa rotasi. Pusat menampilkan waktu heartbeat terakhir. Sertifikat berlaku hingga 30 hari, dengan rotasi dimulai 10 hari sebelum kedaluwarsa. Agent menyimpan calon kunci sebelum permintaan rotasi. Bila respons hilang, percobaan dengan kunci yang sama dapat mengambil sertifikat pengganti selama masa overlap hingga 24 jam atau hingga sertifikat lama kedaluwarsa, mana yang lebih dulu. Rotasi mempertahankan ID agent dan urutan heartbeat.

Di halaman `/server`, pilih agent lalu cabut aksesnya. Pusat memeriksa status pencabutan di PostgreSQL pada setiap permintaan mTLS. Sertifikat yang dicabut gagal mengakses pusat pada permintaan berikutnya. Setelah dicabut atau kedaluwarsa, pendaftaran ulang menggunakan token dan direktori identitas baru. Cadangkan state lama bila diperlukan.

Pengujian terisolasi Linux dan PostgreSQL dapat dijalankan dengan `bash scripts/test-auth.sh '^TestAgentIdentityOverHTTPSWithPostgres$'`. [OpenAPI](../api/openapi.json) membedakan operasi dashboard dan listener agent. Lihat juga [antrean dan jadwal agent](JOB-QUEUE.md).
