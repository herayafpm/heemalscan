# Akun dan autentikasi HeemalScan

> **Bahasa Indonesia** | [English](en/AUTHENTICATION.md)

## Menyiapkan akun admin pertama

Terapkan seluruh migrasi dengan `npm run db:migrate`. Tetapkan `HEEMALSCAN_DATABASE_URL` pada proses server dan CLI. Gunakan URL PostgreSQL yang mengarah ke database yang sama dengan migrasi. Host selain IP loopback memerlukan `sslmode=verify-full`.

Buat `HEEMALSCAN_AUTH_KEY` sekali dengan `go run ./cmd/server --generate-auth-key` atau flag yang sama pada binary. Simpan nilai Base64 itu di penyimpanan rahasia instalasi dan masukkan ke environment server serta CLI. Gunakan kembali kunci yang sama saat restart dan restore karena kunci melindungi seed autentikator yang tersimpan.

Siapkan sertifikat HTTPS tepercaya yang cocok dengan alamat dashboard. Server tahap ini mendengarkan pada IP loopback. Dengan environment yang sudah diisi, jalankan:

```sh
go run ./cmd/server --issue-bootstrap
go run ./cmd/server --tls-cert /path/to/dashboard.crt --tls-key /path/to/dashboard.key
```

Perintah pertama menampilkan JSON berisi token sekali pakai yang berlaku 15 menit. Perlakukan token seperti kredensial. Penerbitan ulang mengganti token bootstrap sebelumnya. Buka `/siapkan` pada alamat HTTPS yang dicetak server, masukkan token, tambahkan kunci TOTP ke aplikasi autentikator, lalu konfirmasi kode untuk membuat akun. Simpan delapan kode pemulihan yang ditampilkan. Masuk melalui `/masuk` menggunakan kata sandi dan salah satu metode MFA.

Akun memakai nama yang terdiri dari 3–64 karakter ASCII. Kata sandi baru memerlukan minimal 12 karakter. TOTP menggunakan SHA-1, enam digit, dan langkah 30 detik. Kode dari langkah waktu yang sudah dipakai ditolak. Setelah setup, tunggu kode berikutnya sebelum masuk dengan autentikator atau gunakan kode pemulihan.

## Sesi dan izin

Verifikasi kata sandi membuat challenge MFA selama lima menit. Verifikasi MFA yang berhasil membuat sesi delapan jam melalui cookie `Secure`, `HttpOnly`, `SameSite=Strict`. Keluar mencabut sesi dari PostgreSQL. Mutasi akun memeriksa origin yang sama dan, setelah login, header `X-CSRF-Token`. Sesi mengacu pada status dan peran akun terkini.

Admin dapat menerbitkan token akun tambahan melalui `POST /api/v1/auth/invitations`. Token mengikat nama akun serta peran dan berlaku 15 menit. Serahkan token secara privat kepada pemilik akun untuk digunakan di `/siapkan`. API mengembalikan token dalam respons pertama.

Admin mengelola akses global. Operator memerlukan izin yang sesuai pada target, termasuk izin terpisah untuk pemulihan, whitelist, dan penghapusan karantina. Viewer hanya dapat menerima `read`. Admin mengganti daftar izin melalui `PUT /api/v1/auth/users/{id}/targets/{targetId}/grants` dengan objek `capabilities`. Daftar kosong mencabut seluruh izin akun pada target. `GET /api/v1/targets` dan `GET /api/v1/targets/{id}` menerapkan pembatasan tersebut. Kontrak lengkap tersedia di [OpenAPI](../api/openapi.json).

## Penyimpanan dan pengujian

Argon2id memakai salt acak per akun. PostgreSQL menyimpan hash token sesi, challenge, token penyiapan, dan kode pemulihan. Seed TOTP disimpan dengan AES-GCM serta kunci instalasi. Challenge membatasi enam percobaan MFA dan pembatas per IP serta nama akun disimpan di database. Kredensial, cookie, kode keamanan, dan isi request tidak dicatat oleh handler.

`bash scripts/test-auth.sh` memakai PostgreSQL pengujian dengan izin membuat database. Skrip membuat database sementara, menjalankan migrasi, menguji API lewat HTTPS, lalu menghapus database fixture. Jalankan dari root proyek dengan `PGHOST`, `PGDATABASE`, `PGUSER`, dan kredensial fixture sesuai lingkungan.

Referensi algoritme tersedia di [Go Argon2id](https://pkg.go.dev/golang.org/x/crypto/argon2) dan [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238).
