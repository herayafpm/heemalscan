# Dependency fondasi HeemalScan

> **Bahasa Indonesia** | [English](en/DEPENDENCIES.md)

Versi dipilih dari metadata registry npm dan toolchain Go. Instalasi menggunakan versi tepat dan package-lock.json; tidak memakai dependency Git atau URL paket arbitrer. HeemalScan dilisensikan di bawah Apache License 2.0; lihat [LICENSE](../LICENSE), [NOTICE](../NOTICE), dan [THIRD-PARTY-NOTICES.txt](../THIRD-PARTY-NOTICES.txt).

## Komponen runtime

| Dependency | Versi | Lisensi | Distribusi |
| --- | --- | --- | --- |
| Go standard library/runtime | Toolchain 1.27.4 | BSD-3-Clause | Dalam executable |
| React | 19.3.1 | MIT | Dalam bundle dashboard |
| React DOM | 19.3.1 | MIT | Dalam bundle dashboard |
| Scheduler | Transitive, dikunci package-lock.json | MIT | Dalam bundle dashboard |
| pgx | 5.13.0 | MIT | Koneksi PostgreSQL pada server |
| golang.org/x/crypto | 0.59.0 | BSD-3-Clause | Argon2id pada server |
| modernc.org/sqlite | 1.63.0 | BSD-3-Clause | Antrean lokal agent, tanpa CGO |
| filippo.io/age | 1.3.2 | BSD-3-Clause | Enkripsi arsip backup dengan penerima X25519 |

Tidak ada font, analytics, CDN, atau API eksternal yang diperlukan dashboard. Status dibaca dari origin yang sama. Build menyertakan THIRD-PARTY-NOTICES.txt dengan pemberitahuan dasar serta lisensi modul Go yang ditautkan.

## Tooling pengembangan

| Tool | Versi | Lisensi |
| --- | --- | --- |
| Vite | 8.4.0 | MIT |
| Plugin React Vite | 6.3.0 | MIT |
| TypeScript | 6.0.3 | Apache-2.0 |
| ESLint | 10.15.0 | MIT |
| ESLint JS config | 10.0.1 | MIT |
| typescript-eslint | 8.74.0 | MIT |
| React Hooks ESLint | 7.1.1 | MIT |
| React Refresh ESLint | 0.5.8 | MIT |
| globals | 17.14.0 | MIT |
| Prettier | 3.10.1 | MIT |
| openapi-typescript | 7.13.0 | MIT |
| Types React / React DOM / Node | 19.3.3 / 19.3.0 / 22.20.7 | MIT |

Tooling dan dependency transitifnya tidak disalin sebagai node_modules ke distribusi. Metadata dan lisensi penuh masing-masing tersedia pada paket terpasang. Perubahan bundler atau dependency runtime harus mengevaluasi ulang isi bundle dan memperbarui notice. Parser native dan aturan pihak ketiga saat ini tidak dibundel; feed advisori OSV/OVAL diunduh atau diimpor sebagai data runtime dan tidak ditautkan ke dalam binary.

## Referensi

- [Go downloads](https://go.dev/dl/).
- [Vite guide](https://vite.dev/guide/).
- [React build from scratch](https://react.dev/learn/build-a-react-app-from-scratch).
- [npm registry](https://registry.npmjs.org/).
