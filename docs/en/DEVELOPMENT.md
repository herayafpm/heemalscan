# HeemalScan Development

> [Bahasa Indonesia](../DEVELOPMENT.md) | **English**

Foundation mode provides a local dashboard, status API, health endpoints, and both native and Linux amd64 builds. Use the [authentication guide](AUTHENTICATION.md) to run account mode with PostgreSQL and HTTPS. Without PostgreSQL, the protection status is `not_active`; once PostgreSQL, TLS, agents, and targets are configured, the status changes to `per_target` according to each target's policy.

## Toolchain

- Go 1.27 with project toolchain 1.27.4, downloaded automatically by Go if not yet available.
- Node.js 22.22.1, npm 11.12.1; the Node version is recorded in `.node-version`.
- React 19.3.1, TypeScript 7.1.2, and Vite 8.4.6, locked via package-lock.json.
- Account mode uses pgx for PostgreSQL and golang.org/x/crypto for Argon2id. Foundation mode runs without PostgreSQL.

Check lint and build compatibility before bumping the pinned versions.

## Dependency installation and checks

Run from the project root:

```sh
npm ci
npm run check
```

`check` builds the frontend, checks formatting, runs go vet/ESLint/TypeScript, runs Go, frontend, and Node script tests (`sbom`, `refresh-aprensec`, `apt-repo`), builds seven native executables (`server`, `worker`, `agent`, `quarantine`, `advisory`, `backup`, `upgrade`), and performs an HTTP smoke test on a temporary port. The smoke test shuts down its own server when finished. The three issuer executables are built separately via `build:issuer` / `build:issuer:linux`.

The dashboard is embedded into the server executable with Go embed. Therefore the frontend must be built before running `go test`, `go run`, or `go build` directly on a clean checkout. The npm build/check/test commands already handle that prerequisite.

## Running locally

Two-terminal development mode:

```sh
npm run build:web
npm run dev:server
```

In the second terminal:

```sh
npm run dev
```

Open http://127.0.0.1:5173. Vite proxies `/api` and `/health` to the backend at 127.0.0.1:8080. The frontend updates automatically; the backend needs to be restarted after Go changes. No credentials are required for this development mode.

To check the build result actually served by Go:

```sh
npm run build
```

On Windows:

```powershell
.\dist\win32-x64\heemalscan-server.exe
```

On Linux amd64 after a native build:

```sh
./dist/linux-x64/heemalscan-server
```

Open http://127.0.0.1:8080. The dashboard is embedded in the executable. Use `--listen 127.0.0.1:8090` to change the dashboard port and Ctrl+C to stop it. Use the [agent HTTPS listener](AGENT-ENROLLMENT.md) for machine-to-machine communication.

## Linux build target

```sh
npm run build:linux
```

Artifacts are in `dist/linux-amd64/` and, for `npm run build:linux:arm64`, in `dist/linux-arm64/`. Go uses GOOS=linux, GOARCH=amd64 or arm64, CGO_ENABLED=0 only during the build process; the user's environment is not permanently changed. Artifacts are not release-signed in HS001. SHA256SUMS only helps check local integrity, not issuer authenticity.

Customer builds contain the server, agent, worker, quarantine helper, advisory package utility, backup, and upgrade. The license CLI, issuer activation service, and `heemalscan-update-package` are built via `npm run build:issuer` for the development platform, `npm run build:issuer:linux` for Linux amd64, or `npm run build:issuer:linux:arm64` for Linux arm64. Issuer Linux builds are stored in `dist/issuer/linux-amd64/` or `dist/issuer/linux-arm64/`. Distribute artifacts from each build's `SHA256SUMS` list. `npm run sbom` generates CycloneDX/SPDX SBOMs from the built binaries, and `npm run apt:repo -- --out DIR --gpg-home GNUPGHOME dist/deb dist/deb-arm64` builds a signed APT repository. [Agent enrollment](AGENT-ENROLLMENT.md) · [Update packages](DATABASE-API.md#signed-update-packages)

## Status and health

| Endpoint | Foundation behavior |
| --- | --- |
| GET /health/live | 200 when the process is serving HTTP |
| GET /health/ready | 200 if the database and queue are accessible. Foundation mode returns 503. |
| GET /api/v1/system/status | Version, components, check time, and `protection` (`not_active` in foundation mode, `per_target` after agents and targets are active) |
| GET / | Dashboard summary |
| GET /setup | Installation readiness, without configuration mutation |

Liveness checks the HTTP process. Readiness checks the database and queue. The dashboard displays protection status separately.

## Maintenance commands

| Command | Purpose |
| --- | --- |
| npm run format | gofmt and Prettier on source/build config |
| npm run format:check | Format check without modifying files |
| npm run lint | go vet, ESLint, and type checking |
| npm test | Go and frontend unit tests (`node --test`), building the frontend if not yet available |
| npm run smoke | Smoke test of the already built native binaries |
| npm run check | Full validation: API contract, frontend build, format, lint, Go/frontend unit tests, native build, smoke test |
| npm run build:linux | Linux amd64 build |
| npm run build:linux:arm64 | Linux arm64 build |
| npm run package:deb | amd64 `.deb` package from `dist/linux-amd64` |
| npm run package:deb:arm64 | arm64 `.deb` package from `dist/linux-arm64` |
| npm run package:rpm | x86_64 `.rpm` package from `dist/linux-amd64` |
| npm run package:rpm:aarch64 | aarch64 `.rpm` package from `dist/linux-arm64` |
| npm run sbom | CycloneDX/SPDX SBOMs in `dist/sbom/` |
| npm run build:issuer:linux | Linux amd64 build for the issuer CLI, activation service, and package modifier |
| npm run build:issuer:linux:arm64 | Linux arm64 build for the issuer CLI, activation service, and package modifier |

CI push/PR (`.github/workflows/ci.yml`) runs on an Ubuntu 24.04 runner with PostgreSQL 16 and has passed since commit `151a2c8` (1 December 2026). That CI checks the API contract, frontend build, format, lint, unit tests, race detector, Linux amd64 build, issuer build, `.deb` packages, checksums, and migration and HTTPS integration tests. The 24.04 runner is not a replacement for the release gate: the `Release gate Ubuntu 26.04` workflow (`.github/workflows/release-gate.yml`) is run manually (`workflow_dispatch`) or via a release tag on an Ubuntu 26.04 runner with PostgreSQL 18 to repeat the same checks as a gate before distribution. The `tests/security` suite, VM-based `tests/packaging` suite, sandbox corpus, and benchmark remain run manually on an Ubuntu 26.04 VM/WSL according to their respective runbooks. Tags matching `v*` also trigger `Release gate Ubuntu 26.04`, while publishing a GitHub Release triggers `.github/workflows/release.yml` to build, sign `SHA256SUMS` with Sigstore, create provenance attestations, and attach `.deb` packages, issuer binaries, license files, and `SHA256SUMS` to the release. The `.github/workflows/codeql.yml` workflow runs CodeQL analysis for Go and JavaScript/TypeScript.

## Development limits and security

The dashboard listens on the loopback IP. The separate agent listener uses HTTPS and can be enabled on an address reachable from the VPS. Account mode requires HTTPS and a certificate matching the dashboard address. Private key files, agent identities, build binaries, and node_modules are ignored by Git. Use dedicated keys for fixtures.

Defaults from `config/defaults.example.json` are included at build time. Use the [settings page or API](CONFIGURATION.md) to change overrides in PostgreSQL. The agent queue, quarantine helper, systemd units, and installer are documented in their respective guides.
