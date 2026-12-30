# HeemalScan Test Suites / Suite Pengujian HeemalScan

Most checks run from the repository root. Use a disposable Ubuntu 26.04 amd64 VM for package,
security, and benchmark suites that need root, cgroups, systemd, or KVM. Never run destructive
package/VM scripts on a production or shared development host. All fixtures, certificates, and
credentials are synthetic and test-only; do not commit real malware samples or real keys.

Sebagian besar pemeriksaan dijalankan dari root repositori. Gunakan VM Ubuntu 26.04 amd64 sekali
pakai untuk suite paket, keamanan, dan benchmark yang membutuhkan root, cgroup, systemd, atau KVM.
Jangan menjalankan skrip paket/VM yang destruktif pada host produksi atau host pengembangan
bersama. Semua fixture, sertifikat, dan kredensial bersifat sintetis dan khusus pengujian; jangan
meng-commit sampel malware nyata atau kunci asli.

## Suite overview / Ringkasan suite

| Suite | Verifies / Yang diuji | Environment / Lingkungan | Runbook |
| --- | --- | --- | --- |
| `npm run check` | API contract, frontend build, formatting, lint/types, Go + frontend unit tests, native builds, HTTP smoke test | Local dev machine: Node.js 22.22.1, npm 11.12.1, Go 1.27.4; Linux or Windows | [DEVELOPMENT.md](../docs/en/DEVELOPMENT.md) · [DEVELOPMENT.md](../docs/DEVELOPMENT.md) |
| `scripts/test-migrations.sh`, `scripts/test-auth.sh` | Migrations, constraints, backup/restore checksum drift, HTTPS authentication and feature integration tests | Local PostgreSQL (disposable maintenance DB, `psql`/`createdb`/`dropdb`, PostgreSQL client tools) | [DATABASE-API.md](../docs/en/DATABASE-API.md) · [DATABASE-API.md](../docs/DATABASE-API.md) |
| `tests/corpus` | Synthetic detection corpus, ZIP/TAR handling, agent file-path inspection, sandbox worker | Linux amd64; stream test works without root, sandbox test needs root + cgroup v2 + `memfd` | [English](corpus/README.en.md) · [Bahasa Indonesia](corpus/README.md) |
| `tests/security` | HTTPS/mTLS, PostgreSQL integration, worker sandbox/Landlock, quarantine IPC, file pipeline, backup, licensing, update packages, notifications | Ubuntu 26.04 amd64, root, PostgreSQL, cgroup v2, `/var/tmp` reserve; VM/race runners need KVM + QEMU + `cloud-localds` | [English](security/README.en.md) · [Bahasa Indonesia](security/README.md) |
| `tests/packaging` | `.deb`/`.rpm` install and verification, preflight/systemd/reinstall/remove/purge, encrypted backup/restore, upgrade/rollback, second-host restore, agent spool schema 8 → 9 migration, APT upgrade, and ARM64 QEMU smoke tests | Disposable Ubuntu 26.04 or Fedora/Rocky Cloud amd64 VM; Ubuntu 26.04/Fedora 43 containers (Docker); built packages, issuer tools; KVM VM runner needs QEMU + `cloud-localds` + `ssh` | [INSTALLATION](../docs/en/INSTALLATION.md#run-package-tests) · [BACKUP-RESTORE](../docs/en/BACKUP-RESTORE.md#integration-tests) · [UPGRADE](../docs/en/UPGRADE.md) · [Bahasa Indonesia](../docs/INSTALLATION.md#jalankan-uji-paket) |
| `scripts/sbom-schema.test.mjs`, `npm run sbom:validate` | CycloneDX 1.5 and SPDX 2.3 document validation against upstream JSON schemas; Go module license detection | Local Node.js with `ajv` devDependency; schema fixtures under `scripts/schemas/` | [INSTALLATION](../docs/en/INSTALLATION.md#prepare-packages) · [Bahasa Indonesia](../docs/INSTALLATION.md#siapkan-paket) |
| `tests/benchmark` | HS027 lab: five agents, 100,000-file scan, quick-scan cache, serial/burst upload, connection recovery, quotas | Linux host with KVM/QEMU; six Ubuntu 26.04 VMs, cloud image, offline PostgreSQL 18 `.deb`s, built artifacts and issuer tools | [English](benchmark/README.en.md) · [Bahasa Indonesia](benchmark/README.md) |

## Local checks / Pemeriksaan lokal

`npm run check` is the mandatory baseline for every change. It verifies the OpenAPI contract,
builds the embedded dashboard, checks formatting/lint/types, runs Go and frontend tests, builds the
seven native executables, and runs the HTTP smoke test. `npm run test` runs the Go and frontend
unit tests only. For the race detector on Linux, build the frontend first and ensure a C compiler
is available:

`npm run check` adalah pemeriksaan wajib untuk setiap perubahan. Perintah ini memverifikasi
kontrak OpenAPI, membangun dasbor yang disematkan, memeriksa format/lint/tipe, menjalankan uji Go
dan frontend, membangun tujuh executable native, serta menjalankan smoke test HTTP. `npm run test`
hanya menjalankan unit test Go dan frontend. Untuk race detector di Linux, bangun frontend terlebih
dahulu dan pastikan kompiler C tersedia:

```sh
npm ci
npm run check
npm run build:web
go test -race ./cmd/... ./internal/... ./web
```

PostgreSQL integration tests create and drop temporary databases on the server selected by the
`PG*` environment variables. Use a disposable PostgreSQL maintenance database with a role allowed
to create databases. `tests/database/constraints.sql` is applied by the migration test runner.

Uji integrasi PostgreSQL membuat dan menghapus database sementara pada server yang dipilih oleh
environment variable `PG*`. Gunakan database pemeliharaan PostgreSQL sekali pakai dengan role
yang diizinkan membuat database. `tests/database/constraints.sql` diterapkan oleh runner uji
migrasi.

```sh
PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres PGDATABASE=postgres \
  bash scripts/test-migrations.sh
PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres PGDATABASE=postgres \
  bash scripts/test-auth.sh
```

Pass a Go test regex as the first argument to `scripts/test-auth.sh` to run one integration test,
for example `bash scripts/test-auth.sh '^TestAgentIdentityOverHTTPSWithPostgres$'`. CI runs the
migration test, authentication suite, and these four focused suites: agent identity,
vulnerability matching, signed updates, and outbound notifications.

Berikan regex nama test Go sebagai argumen pertama `scripts/test-auth.sh` untuk menjalankan satu
uji integrasi, misalnya `bash scripts/test-auth.sh '^TestAgentIdentityOverHTTPSWithPostgres$'`.
CI menjalankan uji migrasi, suite autentikasi, dan empat suite terfokus berikut: identitas agent,
pencocokan kerentanan, pembaruan bertanda tangan, dan notifikasi keluar.

## Linux sandbox and security suites / Suite sandbox dan keamanan Linux

`tests/corpus` checks the synthetic detection corpus. The stream test runs on Linux amd64 and
requires kernel `memfd` support; the sandbox variant runs the real worker binary under cgroup v2
and requires root to create the cgroup and drop the worker to UID/GID 65534. Commands and details
are in the [corpus runbook](corpus/README.en.md).

`tests/corpus` memeriksa corpus deteksi sintetis. Uji stream berjalan pada Linux amd64 dan
membutuhkan dukungan `memfd` kernel; varian sandbox menjalankan binary worker nyata di bawah
cgroup v2 dan membutuhkan root untuk membuat cgroup serta menurunkan worker ke UID/GID 65534.
Perintah dan detail ada di [runbook corpus](corpus/README.md).

```sh
go test -count=1 -v ./internal/agentclient -run '^TestDetectionCorpus$'
```

`tests/security` runs the HS026 failure and security suites: HTTPS/mTLS integrations, PostgreSQL,
worker sandbox, watcher, quarantine helper, backup, licensing, update packages, and notifications.
The direct runner needs Ubuntu 26.04 amd64, root, PostgreSQL, cgroup v2, and the `/var/tmp` reserve
described in the [security runbook](security/README.en.md). For an isolated run, build fixtures
and use the disposable VM runner:

`tests/security` menjalankan suite kegagalan dan keamanan HS026: integrasi HTTPS/mTLS, PostgreSQL,
sandbox worker, watcher, helper karantina, backup, lisensi, paket pembaruan, dan notifikasi.
Runner langsung membutuhkan Ubuntu 26.04 amd64, root, PostgreSQL, cgroup v2, dan cadangan
`/var/tmp` yang dijelaskan di [runbook keamanan](security/README.md). Untuk eksekusi terisolasi,
bangun fixture lalu gunakan runner VM sekali pakai:

```sh
bash tests/security/build.sh .cache/security-fixtures
sudo bash tests/security/run.sh .cache/security-fixtures
sudo env HEEMALSCAN_TEST_ONLINE_ADVISORIES=ubuntu-2604-oci \
  bash tests/security/run.sh .cache/security-fixtures

sudo bash tests/security/vm-run.sh "$UBUNTU_IMAGE" .cache/security-fixtures
bash tests/security/build-race-fixtures.sh .cache/race-fixtures
sudo bash tests/security/vm-race.sh "$UBUNTU_IMAGE" .cache/race-fixtures
```

The `HEEMALSCAN_TEST_ONLINE_ADVISORIES` line is optional and downloads public feeds; omit it for a
fully offline run. `build-race-fixtures.sh` requires Go and `gcc`. `vm-run.sh` and `vm-race.sh`
require `/dev/kvm`, QEMU, `cloud-localds`, SSH, and an Ubuntu 26.04 cloud image.

Baris `HEEMALSCAN_TEST_ONLINE_ADVISORIES` bersifat opsional dan mengunduh feed publik; hilangkan
baris itu untuk pengujian sepenuhnya offline. `build-race-fixtures.sh` membutuhkan Go dan `gcc`.
`vm-run.sh` dan `vm-race.sh` membutuhkan `/dev/kvm`, QEMU, `cloud-localds`, SSH, dan cloud image
Ubuntu 26.04.

## Package and VM suites / Suite paket dan VM

`tests/packaging` installs real `.deb` packages and modifies system paths (`/etc`, `/var/lib`,
systemd units, PostgreSQL). Run it only on a fresh disposable Ubuntu 26.04 amd64 VM. Build the
packages and issuer tools on Linux first:

`tests/packaging` memasang paket `.deb` nyata dan mengubah path sistem (`/etc`, `/var/lib`, unit
systemd, PostgreSQL). Jalankan hanya pada VM Ubuntu 26.04 amd64 baru yang memang untuk dibuang.
Bangun paket dan alat penerbit di Linux terlebih dahulu:

```sh
npm ci
npm run build:linux
npm run build-issuer:linux
npm run package:deb
```

The reproducible KVM runner creates a fresh VM and runs the package lifecycle. Requirements are
`/dev/kvm`, `qemu-system-x86_64`, `qemu-img`, `cloud-localds`, `ssh`, `ssh-keygen`, and `tar`, plus
a verified Ubuntu 26.04 amd64 cloud image. Passing VMs are deleted; failed VMs and serial logs are
kept for inspection.

Runner KVM reproducible membuat VM baru dan menjalankan lifecycle paket. Kebutuhan:
`/dev/kvm`, `qemu-system-x86_64`, `qemu-img`, `cloud-localds`, `ssh`, `ssh-keygen`, dan `tar`, serta
cloud image Ubuntu 26.04 amd64 yang sudah diverifikasi. VM yang lulus dihapus; VM yang gagal
beserta log serial disimpan untuk diperiksa.

```sh
# Basic package lifecycle
sudo bash tests/packaging/vm-run.sh "$UBUNTU_IMAGE"

# Lifecycle plus encrypted backup/restore verification
sudo env HEEMALSCAN_TEST_BACKUP=1 bash tests/packaging/vm-run.sh "$UBUNTU_IMAGE"

# Upgrade/rollback fixtures
mkdir -p "$UPGRADE_FIXTURES"
bash tests/packaging/build-upgrade-fixtures.sh "$UPGRADE_FIXTURES"
cp dist/issuer/linux-amd64/heemalscan-update-package "$UPGRADE_FIXTURES/"
sudo bash tests/packaging/vm-run.sh "$UBUNTU_IMAGE" "$UPGRADE_FIXTURES"

# Manual agent spool schema 8 -> 9 migration with old and new agent packages
sudo bash tests/packaging/vm-spool-migration.sh "$UBUNTU_IMAGE" "$OLD_AGENT_DEB" "$NEW_AGENT_DEB"

# Debian package install/verify/purge in a disposable Ubuntu 26.04 container
sudo bash tests/packaging/deb-container.sh amd64

# RPM install/uninstall verification in a disposable Fedora 43 container
sudo bash tests/packaging/rpm-container.sh x86_64

# Full RPM lifecycle on a disposable Fedora or Rocky Linux Cloud KVM VM
sudo bash tests/packaging/rpm-vm-run.sh "$FEDORA_IMAGE"

# Real APT upgrade on a fresh Ubuntu VM
sudo bash tests/packaging/apt-upgrade-vm.sh "$UBUNTU_IMAGE" \
  old-server.deb old-agent.deb 0.15.0

# ARM64 artifact and QEMU user-mode smoke test (after arm64 builds)
bash tests/packaging/arm64-qemu-smoke.sh
```

CI runs `arm64-qemu-smoke.sh` inside the `build-and-test` job and also has a native
`arm64` job on `ubuntu-26.04-arm` that runs `npm run check`, Go race tests, arm64
packaging, ARM64 `.deb`/`.rpm` container checks, the native `lifecycle.sh` package
lifecycle, and the HS026 security suite. `rpm-container.sh`, `rpm-vm-run.sh`, and
`apt-upgrade-vm.sh` remain manual release checks because they need Docker or KVM and
a published target version; the Fedora 43 and Rocky Linux 10 VM lifecycles were
used for the recorded validation.

Second-host restore (`restore-host.sh`) and the detailed `HEEMALSCAN_TEST_BACKUP` /
`HEEMALSCAN_TEST_EXPORT` flow are documented in
[BACKUP-RESTORE.md](../docs/en/BACKUP-RESTORE.md#integration-tests) ·
[BACKUP-RESTORE.md](../docs/BACKUP-RESTORE.md#uji-integrasi). The human-readable installation and
upgrade steps are in [INSTALLATION.md](../docs/en/INSTALLATION.md#run-package-tests) and
[UPGRADE.md](../docs/en/UPGRADE.md).

Helper di atas mencakup `deb-container.sh`, `rpm-container.sh`,
`rpm-vm-run.sh`, `apt-upgrade-vm.sh`, dan `arm64-qemu-smoke.sh`. CI menjalankan smoke test ARM64
QEMU di job `build-and-test` dan job native `arm64` pada `ubuntu-26.04-arm` untuk
`npm run check`, uji race Go, packaging arm64, verifikasi container `.deb`/`.rpm`
ARM64, lifecycle paket native `lifecycle.sh`, dan suite keamanan HS026. Tiga
skrip pertama tetap menjadi pemeriksaan rilis manual karena membutuhkan Docker
atau KVM serta versi target yang sudah dipublikasikan; lifecycle VM Fedora 43
dan Rocky Linux 10 dipakai pada validasi rilis.

Pemulihan host kedua (`restore-host.sh`) dan alur rinci `HEEMALSCAN_TEST_BACKUP` /
`HEEMALSCAN_TEST_EXPORT` didokumentasikan di [BACKUP-RESTORE.md](../docs/BACKUP-RESTORE.md#uji-integrasi)
· [versi Inggris](../docs/en/BACKUP-RESTORE.md#integration-tests). Langkah instalasi dan upgrade
untuk operator ada di [INSTALLATION.md](../docs/INSTALLATION.md#jalankan-uji-paket) dan
[UPGRADE.md](../docs/UPGRADE.md).

## Benchmark lab / Lab benchmark

`tests/benchmark` runs the HS027 benchmark on six Ubuntu 26.04 VMs using `.deb` packages and
systemd units. It measures five concurrent agents, a 100,000-file target, quick-scan cache,
serial/burst uploads, connection recovery, and quota responses. It requires a Linux host with
KVM/QEMU, a cloud image, offline PostgreSQL 18 packages, and built `.deb` plus issuer tools. See
the [benchmark runbook](benchmark/README.en.md) for the full sequence.

`tests/benchmark` menjalankan benchmark HS027 pada enam VM Ubuntu 26.04 menggunakan paket `.deb`
dan unit systemd. Pengukuran mencakup lima agent bersamaan, target 100.000 file, cache quick
scan, upload serial/burst, pemulihan koneksi, dan respons kuota. Diperlukan host Linux dengan
KVM/QEMU, cloud image, paket PostgreSQL 18 offline, serta `.deb` dan alat penerbit yang sudah
dibangun. Lihat [runbook benchmark](benchmark/README.md) untuk urutan lengkapnya.

## Validation evidence / Bukti validasi

Recorded results, environments, and known gaps are in
[VALIDATION.md](../docs/en/VALIDATION.md) and [VALIDATION.md](../docs/VALIDATION.md). CI workflows are
in `.github/workflows/`; VM-only suites remain manual release-gate checks on Ubuntu 26.04.

Hasil yang tercatat, lingkungan, dan celah yang diketahui ada di
[VALIDATION.md](../docs/VALIDATION.md) dan [versi Inggris](../docs/en/VALIDATION.md). Workflow CI ada di
`.github/workflows/`; suite khusus VM tetap menjadi pemeriksaan gate rilis manual di Ubuntu 26.04.
