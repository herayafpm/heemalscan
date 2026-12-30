<p align="center">
  <img src="docs/images/icon.png" alt="HeemalScan icon" width="96" height="96">
</p>

# HeemalScan

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Foundation checks](https://github.com/herayafpm/heemalscan/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/herayafpm/heemalscan/actions/workflows/ci.yml)
[![Release gate Ubuntu 26.04](https://github.com/herayafpm/heemalscan/actions/workflows/release-gate.yml/badge.svg?branch=main)](https://github.com/herayafpm/heemalscan/actions/workflows/release-gate.yml)
[![Go 1.27](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)](go.mod)
[![Node.js 22](https://img.shields.io/badge/Node.js-22.22-5FA04E?logo=nodedotjs&logoColor=white)](.node-version)
[![Ubuntu 26.04](https://img.shields.io/badge/Ubuntu-26.04%20LTS-E95420?logo=ubuntu&logoColor=white)](docs/en/INSTALLATION.md)
[![PostgreSQL 15+](https://img.shields.io/badge/PostgreSQL-15%2B-4169E1?logo=postgresql&logoColor=white)](docs/en/DATABASE-API.md)

**English** | [Bahasa Indonesia](README.id.md)

HeemalScan is a **self-hosted security platform** for scanning files and project directories, monitoring Linux servers, quarantining malware, and managing vulnerabilities from detection through remediation. It is designed for teams that need a calm, auditable security workspace while keeping source code and evidence on their own infrastructure.

![HeemalScan dashboard overview](docs/images/dashboard.png)

> The dashboard interface supports Indonesian and English. Use the language switch in the sidebar or account page; technical documentation is also available in both languages.

## Why HeemalScan?

- **Local-first by design.** Agents scan source code on the target host and sync only the minimum evidence needed by policy. The central server does not read the agent filesystem directly.
- **Linux-native agent.** Outbound mTLS connection, persistent SQLite spool, offline operation, multiple concurrent jobs, and an isolated worker using a dedicated UID/GID, cgroup v2, Landlock, and seccomp.
- **Layered detection.** Rule-based heuristics for PHP, JavaScript/TypeScript, and Python; secret detection; archive inspection (ZIP/TAR, `docker save`, OCI layout); hash-signature catalogs; and cross-line pattern rules.
- **Inventory and vulnerability management.** Dependency and runtime inventories (including Go modules), advisory matching for Packagist, PyPI, npm, and Go, Ubuntu 26.04 OCI package advisories (OVAL/USN), remediation plans, deadlines, risk acceptance, and post-upgrade verification.
- **Response that stays under control.** Quarantine with restore, whitelist, delete, and audit trails; observation mode before automatic quarantine; target-scoped RBAC and MFA.
- **Operable from day one.** Native `.deb` packages for Ubuntu Server 26.04 LTS and Debian 13 on amd64 and arm64, `.rpm` packages for Fedora/RHEL-compatible `x86_64` and `aarch64`, a signed APT repository, release SBOMs (CycloneDX and SPDX), encrypted backups with restore, signed upgrades with rollback, signed update packages and a signed CC0 malware-hash catalog, and outbound email/webhook notifications.
- **No hidden dashboard dependencies.** No CDNs, remote fonts, or analytics in the dashboard. The static frontend is embedded in the Go server binary.

## Screenshots

| Sign in | Dashboard (mobile) |
| --- | --- |
| ![Sign in](docs/images/login.png) | <img src="docs/images/dashboard-mobile.png" alt="HeemalScan mobile dashboard" width="240"> |

## Architecture

```mermaid
flowchart LR
    subgraph Hosts["Linux hosts (Ubuntu 26.04)"]
        Agent["HeemalScan agent<br/>mTLS · SQLite spool"]
        Worker["Isolated worker<br/>UID/GID · cgroup v2 · Landlock/seccomp"]
        QuarantineHelper["Quarantine helper<br/>local IPC"]
        Agent --> Worker
        Agent --> QuarantineHelper
    end

    subgraph Central["Central server"]
        Dashboard["Dashboard and API<br/>HTTPS · MFA · RBAC"]
        Scheduler["Scheduler and job queue"]
        UploadWorker["Upload worker"]
        DB[("PostgreSQL 15+")]
        Dashboard --> DB
        Scheduler --> DB
        UploadWorker --> DB
    end

    Browser["Admin / operator browser"] -->|HTTPS| Dashboard
    Agent <-->|"outbound mTLS"| Central
    Feeds["OSV / Canonical OVAL feeds"] -.->|"optional, opt-in"| Central
```

| Component | Responsibility |
| --- | --- |
| `heemalscan-server` | Dashboard, API, authentication, configuration, scheduler, and upload inspection |
| `heemalscan-agent` | Target watcher, local queue, outbound mTLS communication, and worker orchestration |
| `heemalscan-worker` | Isolated file, archive, and rule evaluation under resource and syscall limits |
| `heemalscan-quarantine` | Narrow local IPC helper for validated quarantine, restore, and delete operations |
| `heemalscan-advisory` | Advisory dataset import, refresh, and packaging tooling |
| `heemalscan-backup` / `heemalscan-upgrade` | Encrypted backup/restore and signed upgrade/rollback helpers |
| License/update issuer tools | Publisher-side CLI for signed license and update package operations |

Source code is scanned on the target host. The central server stores findings, minimum evidence, metadata, inventories, and audit events; dashboard uploads are inspected in private staging storage. Full source is not copied to the central server by the agent.

## Quick start (development)

Prerequisites:

- Node.js `22.22.1` and npm `11.12.1` (see `.node-version`)
- Go `1.27.4` (the Go toolchain is downloaded automatically when needed)
- Linux or Windows for development builds (the validated build matrix targets Linux and Windows; see the Development guide)

```sh
npm ci
npm run check
npm run dev:server
```

Open <http://127.0.0.1:8080> for the Go-served dashboard. Without PostgreSQL, the server stays in foundation mode and readiness returns `503`; configure PostgreSQL and HTTPS to use accounts and agents.

`npm run check` validates the API contract, builds the frontend, checks formatting, lint and types, runs Go and frontend tests, builds the seven native executables, and executes an HTTP smoke test. For hot-reloading frontend development, run `npm run build:web` once, then use `npm run dev` (Vite on <http://127.0.0.1:5173>) alongside `npm run dev:server`.

See the [Development guide](docs/en/DEVELOPMENT.md) for build outputs, Linux cross-compilation, maintenance commands, and development security boundaries.

## Production installation

The MVP targets **Ubuntu Server 26.04 LTS amd64** with systemd, cgroup v2 (`cpu`, `memory`, `pids`), and Landlock ABI 6. The central server requires **PostgreSQL 15 or newer**.

Packages are built on Linux with Node.js and `dpkg-deb`:

```sh
npm ci
npm run build:linux
npm run package:deb
sha256sum -c --strict dist/deb/SHA256SUMS
```

The resulting `.deb` files are installed separately for the central server and each agent. High-level flow:

1. Install `heemalscan-server`, create a PostgreSQL role and database, and apply `/usr/share/heemalscan-server/migrate.sql`.
2. Run `sudo heemalscan-server-admin init --local-tls` (or configure your own TLS certificates), then run `preflight` and start `heemalscan-server.service`.
3. Issue a one-time bootstrap token with `heemalscan-server-admin issue-bootstrap` and create the first admin account with TOTP at `/siapkan`.
4. Install `heemalscan-agent` on each host, enroll it with a one-time token, approve target directories locally, and start `heemalscan-agent.service`.

Read the full [native installation guide](docs/en/INSTALLATION.md) · [Panduan instalasi Bahasa Indonesia](docs/INSTALLATION.md) for exact commands, multi-VPS setup, permissions, quarantine manifest, remove/purge behavior, and package tests.

## Documentation

Full documentation index: [docs/README.md](docs/README.md) (English and Indonesian).

| Topic | English | Bahasa Indonesia |
| --- | --- | --- |
| Native installation and package tests | [INSTALLATION.md](docs/en/INSTALLATION.md) | [INSTALLATION.md](docs/INSTALLATION.md) |
| Accounts, MFA, sessions, and RBAC | [AUTHENTICATION.md](docs/en/AUTHENTICATION.md) | [AUTHENTICATION.md](docs/AUTHENTICATION.md) |
| Linux agent enrollment and certificates | [AGENT-ENROLLMENT.md](docs/en/AGENT-ENROLLMENT.md) | [AGENT-ENROLLMENT.md](docs/AGENT-ENROLLMENT.md) |
| Targets, Linux sandbox, archives, scans, quarantine, remediation | [TARGET-SANDBOX.md](docs/en/TARGET-SANDBOX.md) | [TARGET-SANDBOX.md](docs/TARGET-SANDBOX.md) |
| Job queue and agent synchronization | [JOB-QUEUE.md](docs/en/JOB-QUEUE.md) | [JOB-QUEUE.md](docs/JOB-QUEUE.md) |
| Configuration, revisions, and audit | [CONFIGURATION.md](docs/en/CONFIGURATION.md) | [CONFIGURATION.md](docs/CONFIGURATION.md) |
| PostgreSQL migrations and OpenAPI contract | [DATABASE-API.md](docs/en/DATABASE-API.md) | [DATABASE-API.md](docs/DATABASE-API.md) |
| Backups, verification, rotation, and restore | [BACKUP-RESTORE.md](docs/en/BACKUP-RESTORE.md) | [BACKUP-RESTORE.md](docs/BACKUP-RESTORE.md) |
| Signed upgrades and rollback | [UPGRADE.md](docs/en/UPGRADE.md) | [UPGRADE.md](docs/UPGRADE.md) |
| Rule packages, signatures, and hash catalogs | [SIGNATURES.md](docs/en/SIGNATURES.md) | [SIGNATURES.md](docs/SIGNATURES.md) |
| Outbound webhook and email notifications | [NOTIFICATIONS.md](docs/en/NOTIFICATIONS.md) | [NOTIFICATIONS.md](docs/NOTIFICATIONS.md) |
| Architecture and security boundaries | [ARCHITECTURE.md](docs/en/ARCHITECTURE.md) | [ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| MVP scope, policies, and release criteria | [MVP-SPEC.md](docs/en/MVP-SPEC.md) | [MVP-SPEC.md](docs/MVP-SPEC.md) |
| Development, build, and maintenance | [DEVELOPMENT.md](docs/en/DEVELOPMENT.md) | [DEVELOPMENT.md](docs/DEVELOPMENT.md) |
| Dependencies and third-party licenses | [DEPENDENCIES.md](docs/en/DEPENDENCIES.md) | [DEPENDENCIES.md](docs/DEPENDENCIES.md) |
| Benchmark and support limits | [BENCHMARK.md](docs/en/BENCHMARK.md) | [BENCHMARK.md](docs/BENCHMARK.md) |
| Validation evidence and test runners | [VALIDATION.md](docs/en/VALIDATION.md) | [VALIDATION.md](docs/VALIDATION.md) |
| Implementation backlog and historical roadmap (HS001–HS036) | [IMPLEMENTATION-BACKLOG.md](docs/en/IMPLEMENTATION-BACKLOG.md) | [IMPLEMENTATION-BACKLOG.md](docs/IMPLEMENTATION-BACKLOG.md) |

## Repository layout

```text
cmd/            Executables: server, worker, agent, quarantine, advisory, backup, upgrade, issuer tools
internal/       Domain and infrastructure packages (auth, agents, jobs, detection, uploads, licensing, ...)
web/            React + TypeScript + Vite dashboard
migrations/     PostgreSQL migrations
packaging/      Debian packaging, systemd units, and helpers
api/            OpenAPI contract
config/         Default configuration baseline
scripts/        Build, migration, API type generation, and test helpers
tests/          Integration, packaging, security, corpus, benchmark, and database fixtures
docs/           English documentation in docs/en/, Indonesian documentation in docs/
```

## Security

HeemalScan is a security product, so its trust boundaries are documented explicitly:

- **Dashboard and API:** HTTPS, `Secure`/`HttpOnly`/`SameSite` cookies, CSRF protection, Argon2id password hashing, TOTP MFA with one-time recovery codes, server-side RBAC, and target-scoped capabilities.
- **Agent communication:** outbound-only mTLS with per-install CA, certificate rotation and revocation, and target allowlisting.
- **Isolation:** workers run with dedicated UID/GID, cgroup v2 limits, Landlock, and seccomp; project code is not executed during scanning.
- **Integrity:** signed rule/update packages, encrypted `age` backups with SHA-256 manifests, signed upgrades with pre-upgrade snapshots, and Ed25519 licensing keys kept on the publisher side.
- **Data handling:** secret values are masked in evidence and logs; full source stays on the agent host and only minimum evidence is synced; dashboard uploads use private staging; the dashboard has no analytics or third-party runtime assets.

Some boundaries are intentionally explicit: quarantine does not stop an already-running process, application-layer audit is not tamper-proof against a database administrator, and the repository's bundled hash catalog contains no real malware hashes; releases attach a signed catalog built from the free CC0-1.0 Aprensec feed, and operators can import their own verified sources with `catalog add` or `catalog fetch`. See the [Architecture guide](docs/en/ARCHITECTURE.md) and [Validation record](docs/en/VALIDATION.md) for details.

To report a vulnerability, please follow [SECURITY.md](SECURITY.md) and avoid opening a public issue with exploit details.

## Project status

- **Version:** `0.10.0` (MVP implementation covering HS001–HS036).
- **Validated on:** Ubuntu 26.04 LTS amd64 VMs plus amd64/arm64 builds (arm64 basic QEMU smoke checks), and Debian 13 amd64 VMs, including package lifecycle, backup/restore, upgrade/rollback, parallel scans, race-enabled Go test binaries, HS026 security suites, and online OVAL advisory refresh. See [docs/en/VALIDATION.md](docs/en/VALIDATION.md) for the exact evidence and remaining gaps.
- **Known limitations:**
  - The hash-signature catalog import/distribution path is ready, including `catalog fetch` and a signed release catalog for the free CC0-1.0 Aprensec feed, but the bundled catalog inside the repository contains no real malware hashes; fixtures use synthetic hashes.
  - Online advisory refresh is opt-in and requires network access; offline signed packages are also supported.
  - One organization per central installation; Ubuntu 26.04 (amd64/arm64) and Debian 13 (amd64) are validated lifecycle targets. RPM packages are tested for package installation and binaries in a Fedora 43 container; full Fedora/RHEL systemd lifecycle validation and other Linux distributions remain follow-up work.

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and the [changelog](CHANGELOG.md) before opening a pull request. In short:

1. Open an issue to discuss significant changes first.
2. Keep changes consistent with the existing package structure and security model.
3. Run `npm run check` and relevant Linux/VM tests before submitting; see the [test suite index](tests/README.md) for available suites.
4. Never commit real malware samples, private keys, production credentials, or customer data; use synthetic fixtures in `tests/`.

By contributing, you agree that your contributions are licensed under the Apache License 2.0, consistent with [LICENSE](LICENSE). Community participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

HeemalScan is licensed under the **Apache License 2.0**. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party components and their licenses are listed in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) and [docs/en/DEPENDENCIES.md](docs/en/DEPENDENCIES.md).
