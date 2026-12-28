# Contributing to HeemalScan / Berkontribusi ke HeemalScan

**English** · [Bahasa Indonesia](#bahasa-indonesia)

## English

Thanks for considering a contribution. HeemalScan is a security platform, so careful changes,
clear evidence, and safe test data matter more than speed.

### Before you start

- Open an issue to discuss significant changes, new features, or behavior changes before writing a
  large pull request.
- Report security vulnerabilities privately by following [SECURITY.md](SECURITY.md). Do not open a
  public issue with exploit details.
- Follow the [Code of Conduct](CODE_OF_CONDUCT.md).
- Never commit real malware samples, live credentials, private keys, customer data, or production
  evidence. Use synthetic fixtures in `tests/` and redact sensitive output from logs.
- For user-facing text, keep the existing Indonesian UI consistent. Documentation is maintained in
  both Indonesian (`docs/`) and English (`docs/en/`).

### Development setup

Prerequisites are Node.js `22.22.1`, npm `11.12.1`, and Go `1.27.4`. From the repository root:

```sh
npm ci
npm run check
npm run dev:server
```

See the [Development guide](docs/en/DEVELOPMENT.md) · [Panduan pengembangan](docs/DEVELOPMENT.md)
for hot reload, Linux cross-compilation, maintenance commands, and the embedded-dashboard build
order. The OpenAPI contract in `api/openapi.json` is the source of truth for dashboard types:
change the contract first, then run `npm run api:generate`; do not edit generated types by hand.
`npm run api:check` must pass.

### Tests and validation

- Every change must pass `npm run check`.
- Changes to PostgreSQL queries, migrations, or authentication require the relevant database
  tests, for example `scripts/test-migrations.sh` and `scripts/test-auth.sh` with a disposable
  PostgreSQL instance.
- Read the [test suite index](tests/README.md) to find local, PostgreSQL, Linux, and VM suites, then run the relevant tests in `tests/security/`, `tests/packaging/`, or the affected Go package. Linux-specific paths need Linux verification; do not assume Windows results cover them.
- Update `docs/VALIDATION.md` and `docs/en/VALIDATION.md` only with results you actually observed,
  including the environment and any remaining gaps.
- Bug fixes should include a regression test when practical. Do not weaken a security check to
  make a test pass.

### Pull requests

- Keep pull requests focused. Separate unrelated refactors from behavior changes when possible.
- Use clear commit messages, for example `feat: ...`, `fix: ...`, `docs: ...`, `test: ...`, or
  `chore: ...`.
- In the pull request description, explain what changed, why, how it was tested, and any security
  or operational impact.
- Update both language versions when you change documentation: `README.md` / `README.id.md` and
  `docs/en/<NAME>.md` / `docs/<NAME>.md`.
- By submitting a contribution, you agree that it is licensed under the Apache License 2.0, as
  described in [LICENSE](LICENSE). No separate CLA is required.

## Bahasa Indonesia

Terima kasih telah mempertimbangkan kontribusi. HeemalScan adalah platform keamanan, sehingga
perubahan yang cermat, bukti yang jelas, dan data uji yang aman lebih penting daripada kecepatan.

### Sebelum memulai

- Buka issue untuk mendiskusikan perubahan besar, fitur baru, atau perubahan perilaku sebelum
  menulis pull request yang besar.
- Laporkan kerentanan keamanan secara privat menurut [SECURITY.md](SECURITY.md). Jangan membuka
  issue publik yang memuat detail eksploitasi.
- Patuhi [Code of Conduct](CODE_OF_CONDUCT.md).
- Jangan pernah meng-commit sampel malware nyata, kredensial aktif, private key, data pelanggan, atau
  bukti produksi. Gunakan fixture sintetis di `tests/` dan samarkan keluaran sensitif pada log.
- Untuk teks antarmuka, pertahankan konsistensi bahasa Indonesia yang sudah ada. Dokumentasi
  dipelihara dalam dua bahasa: Indonesia (`docs/`) dan Inggris (`docs/en/`).

### Menyiapkan lingkungan pengembangan

Prasyarat: Node.js `22.22.1`, npm `11.12.1`, dan Go `1.27.4`. Dari root repositori:

```sh
npm ci
npm run check
npm run dev:server
```

Lihat [panduan pengembangan](docs/DEVELOPMENT.md) · [Development guide](docs/en/DEVELOPMENT.md)
untuk hot reload, cross-compile Linux, perintah pemeliharaan, dan urutan build dasbor yang
disertakan. Kontrak OpenAPI di `api/openapi.json` adalah sumber kebenaran tipe dasbor: ubah
kontrak terlebih dahulu, lalu jalankan `npm run api:generate`; jangan mengubah tipe hasil
generasi secara manual. `npm run api:check` harus lulus.

### Pengujian dan validasi

- Setiap perubahan harus lulus `npm run check`.
- Perubahan pada query PostgreSQL, migrasi, atau autentikasi memerlukan pengujian database terkait,
  misalnya `scripts/test-migrations.sh` dan `scripts/test-auth.sh` dengan instance PostgreSQL
  sementara.
- Baca [indeks suite pengujian](tests/README.md) untuk menemukan suite lokal, PostgreSQL, Linux, dan VM, lalu jalankan pengujian terkait di `tests/security/`, `tests/packaging/`, atau paket Go yang terdampak. Jalur khusus Linux memerlukan verifikasi di Linux; jangan menganggap hasil Windows mencakup jalur tersebut.
- Perbarui `docs/VALIDATION.md` dan `docs/en/VALIDATION.md` hanya dengan hasil yang benar-benar
  diamati, termasuk lingkungannya dan celah yang tersisa.
- Perbaikan bug sebaiknya menyertakan uji regresi bila memungkinkan. Jangan melemahkan pemeriksaan
  keamanan agar pengujian lulus.

### Pull request

- Jaga pull request tetap fokus. Pisahkan refactor yang tidak terkait dari perubahan perilaku bila
  memungkinkan.
- Gunakan pesan commit yang jelas, misalnya `feat: ...`, `fix: ...`, `docs: ...`, `test: ...`, atau
  `chore: ...`.
- Pada deskripsi pull request, jelaskan apa yang berubah, alasannya, cara pengujiannya, serta
  dampak keamanan atau operasionalnya.
- Perbarui kedua versi bahasa saat mengubah dokumentasi: `README.md` / `README.id.md` dan
  `docs/en/<NAME>.md` / `docs/<NAME>.md`.
- Dengan mengirimkan kontribusi, Anda menyetujui bahwa kontribusi tersebut dilisensikan di bawah
  Apache License 2.0 sesuai [LICENSE](LICENSE). Tidak diperlukan CLA terpisah.
