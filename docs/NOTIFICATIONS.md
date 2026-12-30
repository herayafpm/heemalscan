# Notifikasi keluar

> **Bahasa Indonesia** | [English](en/NOTIFICATIONS.md)

Pusat dapat mengirim peringatan ke webhook HTTPS atau email (SMTP) tanpa admin harus membuka dashboard. Notifikasi dashboard per pengguna tetap berjalan seperti sebelumnya; notifikasi keluar adalah salinan ringkas untuk saluran yang dipilih admin.

## Menyiapkan

1. Terapkan migrasi `0019_outbound_notifications.sql` (dan `0024_git_operations.sql` untuk peristiwa `git`). Pusat menolak mulai bila migrasi belum diterapkan.
2. Masuk sebagai administrator dan buka **Notifikasi** (`/notifikasi`).
3. Pilih **Tambah saluran**, isi jenis, nama, peristiwa, dan tingkat minimum, lalu simpan.
4. Untuk webhook, salin kunci tanda tangan yang muncul sekali setelah saluran dibuat. Bila hilang, pilih **Buat kunci baru**; kunci lama langsung tidak berlaku.
5. Pilih **Kirim uji** untuk memastikan alamat, sertifikat, dan kredensial benar. Hasil uji dicatat di audit.

Rahasia saluran (kunci HMAC webhook dan kata sandi SMTP) dienkripsi AES-GCM dengan kunci turunan dari `HEEMALSCAN_AUTH_KEY` dan terikat ke ID saluran. Rahasia tidak pernah dikembalikan oleh API daftar dan tidak dicatat di audit. Bila `HEEMALSCAN_AUTH_KEY` diganti, rahasia lama tidak terbaca: pengiriman ditandai gagal dengan kode `channel_unreadable`, lalu admin perlu membuat kunci webhook baru atau mengisi ulang kata sandi SMTP.

## Peristiwa

| Pilihan | Peristiwa | Tingkat | Sumber |
| --- | --- | --- | --- |
| Temuan agent | `finding.detected` | Tertinggi dari temuan berkas (sedang, tinggi, kritis) | Hasil pemindaian agent; satu pesan per berkas per isi temuan, jadi pemindaian ulang dengan temuan sama tidak dikirim ulang. |
| Karantina | `quarantine.contained` | tinggi | Berkas yang berhasil dikarantina agent. |
| Agent terlambat | `agent.late` | tinggi | Heartbeat melewati `agent.stale_after_seconds` (bawaan 300 detik); satu pesan per periode terputus. |
| Kerentanan | `vulnerability.detected` | Tertinggi dalam kelompok | Kerentanan baru dirangkum per target per jam. |
| Rencana perbaikan | `remediation.*` | sedang atau tinggi | Tenggat terlewati/berubah, penerimaan risiko berakhir atau berubah, serta verifikasi/reopen rencana kerentanan maupun temuan Git. |
| Lisensi | `license.expiry.30`, `.7`, `.1` | tinggi atau kritis | Pengingat masa berlaku lisensi. |
| Temuan Git | `finding.detected` | Tertinggi dari temuan Git (sedang, tinggi, kritis) | Satu pesan per temuan Git stabil (terdeduplikasi lintas scan); memuat nama repositori, ID aturan, kategori, commit terakhir, dan jumlah kemunculan (serta jalur bila **Sertakan jalur berkas** aktif). |
| Scan repositori Git | `git.scan_failed` | tinggi | Scan repositori Git berstatus `failed` atau `partial`; satu pesan per scan, memuat nama repositori, status, kode kesalahan, dan ref. |

Tingkat minimum saluran hanya menyaring temuan agent dan kerentanan. Peristiwa hanya dikirim bila terjadi setelah saluran dibuat dan dalam 24 jam terakhir, sehingga mengaktifkan saluran tidak mengirim ulang riwayat lama.

## Isi pesan dan privasi

Pesan memuat judul, tingkat, waktu, nama dan ID target atau agent, serta ringkasan (ID aturan, jumlah temuan, SHA-256 dan ukuran berkas karantina). Isi berkas, bukti baris, dan nilai rahasia tidak pernah dikirim. Jalur berkas relatif hanya disertakan bila opsi **Sertakan jalur berkas** aktif. Bila **Alamat dashboard** diisi, pesan menyertakan tautan ke halaman terkait.

## Webhook

Pusat mengirim `POST` JSON ke URL HTTPS dengan TLS 1.2 atau lebih baru dan sertifikat yang dipercaya sistem. Redirect tidak diikuti. Alamat link-local (misalnya metadata cloud `169.254.169.254`), multicast, dan alamat tidak spesifik ditolak; alamat privat dan loopback diizinkan untuk relai internal.

| Header | Isi |
| --- | --- |
| `X-HeemalScan-Event` | Nama peristiwa, misalnya `finding.detected` atau `notification.test` |
| `X-HeemalScan-Delivery` | ID pengiriman; sama pada setiap percobaan ulang |
| `X-HeemalScan-Timestamp` | Waktu Unix saat pengiriman |
| `X-HeemalScan-Signature` | `sha256=` diikuti HMAC-SHA256 heksadesimal atas `timestamp + "." + body` dengan kunci saluran |

```json
{
  "schema_version": 1,
  "id": "6f1c…",
  "event": "finding.detected",
  "severity": "high",
  "title": "Temuan high pada target web",
  "occurred_at": "2026-12-01T03:04:05Z",
  "target": { "id": "…", "name": "web" },
  "details": { "count": 2, "rules": ["php.dynamic-request", "secret.github-token"] },
  "link": "https://dashboard.example/temuan"
}
```

Penerima sebaiknya menghitung ulang tanda tangan dengan perbandingan waktu-konstan, menolak stempel waktu yang terlalu lama (misalnya lebih dari lima menit), dan mengabaikan `X-HeemalScan-Delivery` yang sudah diproses.

```python
import hashlib, hmac, time

def valid(secret: bytes, headers, body: bytes) -> bool:
    timestamp = headers["X-HeemalScan-Timestamp"]
    if abs(time.time() - int(timestamp)) > 300:
        return False
    expected = "sha256=" + hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, headers["X-HeemalScan-Signature"])
```

Respons 2xx dianggap terkirim. Respons 408, 429, 5xx, galat jaringan, waktu habis, dan galat TLS dicoba ulang. Respons 4xx lain dan alamat yang diblokir langsung gagal.

## Email

Isi server SMTP, port, keamanan (`starttls` untuk port 587 atau `tls` untuk port 465), nama pengguna, kata sandi, alamat pengirim, dan hingga sepuluh penerima. Pusat mewajibkan TLS: server yang tidak menawarkan STARTTLS ditolak dengan kode `starttls_unavailable`, dan autentikasi PLAIN hanya dikirim setelah TLS aktif. Pesan berupa teks biasa UTF-8 dengan waktu mengikuti pengaturan global `ui.timezone` (bawaan Asia/Jakarta). Saat mengubah saluran email, kosongkan kata sandi untuk mempertahankan nilai lama.

Kode kegagalan SMTP: `smtp_auth` untuk kredensial ditolak (balasan 530, 534, atau 535), `starttls_unavailable` untuk server tanpa STARTTLS, dan `smtp_` diikuti kode balasan server untuk penolakan lain, misalnya `smtp_550` (permanen) atau `smtp_451` (sementara, dicoba ulang).

## Kode kegagalan

Halaman **Notifikasi** menampilkan arti kode berikut di riwayat pengiriman dan hasil **Kirim uji**.

| Kode | Arti | Dicoba ulang |
| --- | --- | --- |
| `http_NNN` | Penerima webhook membalas status HTTP `NNN` | Hanya 408, 429, dan 5xx |
| `network` | Tidak dapat terhubung ke server tujuan | Ya |
| `timeout` | Server tujuan tidak merespons | Ya |
| `tls` | Sertifikat server tidak dipercaya | Ya |
| `blocked_address` | Alamat tujuan link-local, multicast, atau tidak spesifik | Tidak |
| `invalid_url` | URL webhook tidak valid | Tidak |
| `smtp_auth`, `starttls_unavailable`, `smtp_NNN` | Lihat bagian Email | `smtp_4xx` saja |
| `channel_unreadable` | Rahasia saluran tidak terbaca setelah `HEEMALSCAN_AUTH_KEY` berganti | Tidak |

## Pengiriman dan percobaan ulang

Pusat mengumpulkan peristiwa dan mengirim antrean setiap 15 detik. Percobaan ulang berjarak 1 menit, 5 menit, 15 menit, 1 jam, 3 jam, 6 jam, lalu 12 jam; setelah delapan percobaan pengiriman ditandai gagal. Halaman **Notifikasi** menampilkan 50 pengiriman terbaru beserta jumlah percobaan dan kode kegagalan. Menghapus saluran juga menghapus riwayat pengirimannya. Saluran yang dinonaktifkan tidak mengumpulkan atau mengirim peristiwa baru.
