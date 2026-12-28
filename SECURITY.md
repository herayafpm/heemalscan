# Security Policy / Kebijakan Keamanan

**English** · [Bahasa Indonesia](#bahasa-indonesia)

## English

### Supported versions

| Version | Status |
| --- | --- |
| `0.1.x` (`0.1.0-dev` and subsequent `0.1.x` releases) | Supported |
| Older or unreleased development snapshots | Not supported |

### Reporting a vulnerability

Please report suspected vulnerabilities **privately**. Do not open a public issue with exploit
details, proof-of-concept code, or affected customer data.

1. Prefer GitHub's private vulnerability reporting on the repository's **Security** tab
   (**Report a vulnerability**).
2. If that channel is not available, contact the maintainer
   [@herayafpm](https://github.com/herayafpm) through GitHub to arrange a private channel before
   sharing sensitive details.

Include as much of the following as you can:

- Affected version, commit, component, and configuration.
- Deployment mode (standalone or multi-VPS) and relevant OS/kernel details.
- Impact and a clear reproduction path or proof of concept.
- Any suggested mitigation, if known.
- Whether you plan to publish or disclose the issue elsewhere.

Redact secrets, tokens, personal data, and customer content. **Do not send real malware samples or
live credentials.** Synthetic files, hashes, or minimal test cases are preferred.

This is a volunteer-maintained project without a bug bounty or guaranteed response SLA. Reports
will be reviewed on a best-effort basis, and coordinated disclosure is appreciated; please allow
time for a fix before publishing details.

### Scope and known boundaries

In scope: source code in this repository, build and packaging scripts, the dashboard and API,
agent/worker isolation, authentication, backup/restore, upgrade, licensing, and notification
code.

Out of scope: vulnerabilities in third-party dependencies (report them upstream), missing
security headers without a demonstrated impact, social engineering, denial-of-service from
unbounded resource consumption that requires already-trusted administrative access, and issues
that rely on a compromised host or database administrator.

Some design boundaries are documented rather than bugs:

- Quarantine does not stop an already-running process or close existing file handles.
- Application-layer audit logs are not tamper-proof against a database administrator.
- Agent revocation restricts central-server access; it cannot stop an offline process that already
  has access to a host.
- The bundled hash-signature catalog contains no real malware hashes until verified sources are
  imported; test fixtures use synthetic hashes.

See the [Architecture guide](docs/en/ARCHITECTURE.md) and [Validation record](docs/en/VALIDATION.md)
for the full model and test coverage.

## Bahasa Indonesia

### Versi yang didukung

| Versi | Status |
| --- | --- |
| `0.1.x` (`0.1.0-dev` dan rilis `0.1.x` berikutnya) | Didukung |
| Snapshot pengembangan lama atau yang belum dirilis | Tidak didukung |

### Melaporkan kerentanan

Laporkan dugaan kerentanan secara **privat**. Jangan membuka issue publik yang memuat detail
eksploitasi, kode proof-of-concept, atau data pelanggan yang terdampak.

1. Utamakan pelaporan kerentanan privat GitHub pada tab **Security** repositori
   (**Report a vulnerability**).
2. Jika saluran itu belum tersedia, hubungi pemelihara
   [@herayafpm](https://github.com/herayafpm) melalui GitHub untuk menyiapkan saluran privat
   sebelum membagikan detail sensitif.

Sertakan sebanyak mungkin informasi berikut:

- Versi, commit, komponen, dan konfigurasi yang terdampak.
- Mode pemasangan (standalone atau multi-VPS) dan detail OS/kernel yang relevan.
- Dampak dan langkah reproduksi atau proof of concept yang jelas.
- Mitigasi yang disarankan, bila ada.
- Rencana publikasi atau pengungkapan di tempat lain, bila ada.

Samarkan secret, token, data pribadi, dan konten pelanggan. **Jangan mengirim sampel malware
nyata atau kredensial aktif.** File sintetis, hash, atau kasus uji minimal lebih diutamakan.

Proyek ini dikelola secara sukarela tanpa bug bounty atau SLA respons yang dijamin. Laporan
ditinjau sebatas kemampuan, dan pengungkapan terkoordinasi sangat dihargai; beri waktu untuk
perbaikan sebelum mempublikasikan detail.

### Cakupan dan batas yang diketahui

Termasuk cakupan: source code di repositori ini, skrip build dan packaging, dasbor dan API,
isolasi agent/worker, autentikasi, backup/restore, upgrade, lisensi, dan kode notifikasi.

Di luar cakupan: kerentanan pada dependency pihak ketiga (laporkan ke upstream), header keamanan
yang hilang tanpa dampak terbukti, social engineering, denial-of-service dari konsumsi resource
tanpa batas yang membutuhkan akses administratif tepercaya, dan masalah yang bergantung pada host
atau administrator database yang sudah diretas.

Beberapa batas desain memang didokumentasikan dan bukan bug:

- Karantina tidak menghentikan proses yang sudah berjalan atau menutup handle file yang terbuka.
- Log audit tingkat aplikasi tidak kebal manipulasi oleh administrator database.
- Pencabutan agent membatasi akses ke server pusat; ia tidak dapat menghentikan proses offline yang
  sudah memiliki akses ke host.
- Katalog signature hash bawaan tidak berisi hash malware nyata sampai sumber terverifikasi
  diimpor; fixture pengujian memakai hash sintetis.

Lihat [panduan arsitektur](docs/ARCHITECTURE.md) dan [catatan validasi](docs/VALIDATION.md) untuk
model lengkap dan cakupan pengujian.
