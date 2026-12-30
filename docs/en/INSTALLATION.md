# HeemalScan Native Installation

> [Bahasa Indonesia](../INSTALLATION.md) | **English**

The central and agent packages are intended for Ubuntu Server 26.04 LTS and Debian 13 on amd64 and arm64 with systemd, cgroup v2 (`cpu`, `memory`, `pids`), and Landlock ABI 6. The central server requires PostgreSQL 15 or newer. Every package and state volume requires at least 1 GiB and 10% free space. Plan separate space for PostgreSQL, uploads, and quarantine according to your quota. [Ubuntu 26.04 release](https://documentation.ubuntu.com/release-notes/26.04/)

## Prepare packages

Use artifacts from a trusted distribution channel. Match the `SHA256SUMS` received through that channel. GitHub releases for `v*` tags include `.deb` packages for amd64 and arm64, Linux amd64 issuer binaries, `LICENSE`, `NOTICE`, CycloneDX and SPDX SBOMs, the signed Aprensec hash catalog (`heemalscan-malware-hashes.hsupdate`), feed metadata, the public key `heemalscan-update-1.pem`, the APT keyring, `SHA256SUMS`, the Sigstore signature `SHA256SUMS.sigstore.json`, and GitHub provenance attestations as release assets built by the [`release.yml`](../../.github/workflows/release.yml) workflow. For internal builds, run `npm run build:linux` then `npm run package:deb` on Linux with Node.js and `dpkg-deb`; for arm64 run `npm run build:linux:arm64` and `npm run package:deb:arm64`. The outputs are in `dist/deb` (amd64) and `dist/deb-arm64` (arm64). The application version `0.10.0` becomes Debian version `0.10.0`. Release SBOMs are generated with `npm run sbom` and written to `dist/sbom/`.

```sh
sha256sum -c --strict SHA256SUMS
sudo apt install ./heemalscan-server_0.10.0_amd64.deb
```

Verify the Sigstore signature and provenance attestation (requires `cosign` and the GitHub CLI):

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/herayafpm/heemalscan/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
gh attestation verify heemalscan-server_0.10.0_amd64.deb --repo herayafpm/heemalscan
```

Release SBOMs are available as `heemalscan-0.10.0.cdx.json` (CycloneDX 1.5) and `heemalscan-0.10.0.spdx.json` (SPDX 2.3). They list the Go modules linked into the release binaries and the npm packages locked in `package-lock.json`, including declared licenses for npm packages and licenses read from the local Go module cache where the module ships a `LICENSE` file. `npm run sbom:validate` checks generated documents against the upstream CycloneDX 1.5 and SPDX 2.3 JSON schemas stored under `scripts/schemas/`; `npm run check` also runs the schema tests.

### APT repository

Releases are also published to the APT repository at `https://herayafpm.github.io/heemalscan` for `amd64` and `arm64`. The archive key is available as `heemalscan-archive-keyring.asc` on that site and in the release assets.

```sh
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://herayafpm.github.io/heemalscan/heemalscan-archive-keyring.asc |
  sudo gpg --dearmor -o /etc/apt/keyrings/heemalscan.gpg
echo 'deb [signed-by=/etc/apt/keyrings/heemalscan.gpg] https://herayafpm.github.io/heemalscan stable main' |
  sudo tee /etc/apt/sources.list.d/heemalscan.list
sudo apt update
sudo apt install heemalscan-server heemalscan-agent
```

The repository contains the latest release only and can be verified with that key; individual `.deb` packages remain available in every GitHub release.

### RPM packages (Fedora/RHEL-compatible)

Release assets also include `heemalscan-server` and `heemalscan-agent` RPM packages for `x86_64` and `aarch64`:

```sh
sudo dnf install ./heemalscan-server-0.10.0-1.x86_64.rpm \
  ./heemalscan-agent-0.10.0-1.x86_64.rpm
```

Service names, system accounts, configuration directories, and binary paths match the Debian packages. Prepare PostgreSQL and TLS with the same steps above using the appropriate Fedora package locations. Package installation, account/directory creation, and binaries were tested in a Fedora 43 container. The full lifecycle (preflight, local TLS, PostgreSQL, systemd, signed catalog E2E, dashboard upload, agent heartbeat, parallel scans, reinstall, and remove) passed on disposable Fedora Cloud 43 and Rocky Linux 10 x86_64 KVM VMs with SELinux enforcing; aarch64 RPMs are built, container-tested, and smoke-tested, while a full aarch64 RPM VM lifecycle and other RHEL-compatible distributions have not been validated yet.

Installation provides the binary, service account, private directories, and systemd units. The admin starts the service after setup. The central package uses the database chosen by the admin. The agent package pulls `git` and `openssh-client`/`openssh-clients` dependencies for Git repository integration; SSH scanning also requires a `known_hosts` file configured through `HEEMALSCAN_GIT_KNOWN_HOSTS` in `/etc/heemalscan-agent/service.env`.

## Standalone central server

For a new local PostgreSQL, install `postgresql` from the Ubuntu repositories. Use the following commands to create a regular role and a dedicated database. Choose a long random password. If an application instance or database already exists, use the established connection and follow the migration procedure for that installation.

```sh
sudo apt install postgresql
sudo -u postgres createuser --pwprompt heemalscan
sudo -u postgres createdb --owner=heemalscan heemalscan
PGHOST=127.0.0.1 PGUSER=heemalscan PGDATABASE=heemalscan PGSSLMODE=disable \
  psql -X -W -v ON_ERROR_STOP=1 -f /usr/share/heemalscan-server/migrate.sql
sudo heemalscan-server-admin init --local-tls
sudo sh -c 'umask 077; set -C; > /etc/heemalscan-server/db.env'
sudoedit /etc/heemalscan-server/db.env
```

Fill `db.env` with a single line `HEEMALSCAN_DATABASE_URL=postgresql://heemalscan:KATA_SANDI@127.0.0.1:5432/heemalscan?sslmode=disable`. Encode special password characters as URL components. Store `db.env` and `auth.env` with mode `0600 root:root`. `init` creates authentication keys and installation PKI once. For local HTTPS, `init --local-tls` also creates certificates for `localhost`, `127.0.0.1`, and `::1`. Copy only `local-ca.crt` to admin devices through a trusted channel and trust that CA for HeemalScan. The temporary HTTPS CA key is discarded after issuance. To replace the local certificate before its one-year validity period, prepare a new TLS pair and distribute the CA that signs it if it changes.

```sh
sudo heemalscan-server-admin preflight
sudo systemctl enable --now heemalscan-server.service
sudo curl --fail --cacert /etc/heemalscan-server/tls/local-ca.crt https://127.0.0.1:8080/health/ready
sudo heemalscan-server-admin issue-bootstrap
```

Open `https://127.0.0.1:8080/siapkan`, enter the one-time token, create a password, set up TOTP, then save the recovery codes. For remote admin access use the tunnel `ssh -N -L 8080:127.0.0.1:8080 operator@pusat`. `preflight` checks the availability of the dashboard and agent addresses while the central server is stopped, disk space, cgroup and Landlock support, and the service account's access to TLS and PKI. After the central server is running, check `/health/ready` and `journalctl -u heemalscan-server`.

## Central server for multiple VPSs

1. Run `sudo heemalscan-server-admin init`. Install the HTTPS certificate or certificate chain as `/etc/heemalscan-server/tls/server.crt`. Install the private key as `server.key` with mode `0640` and owner `root:heemalscan-server`. The certificate must cover the DNS name or IP of the agent listener and the address the admin uses for the dashboard.
2. Edit `/etc/heemalscan-server/service.env`. Use `HEEMALSCAN_AGENT_LISTEN=10.0.0.5:8443` with the central server's private IP. Restrict the agent port to the private network or managed VPS addresses. The dashboard listener uses the loopback IP.
3. For PostgreSQL on another host, use `sslmode=verify-full` in the URL and give the central account read access to the PostgreSQL CA. Use the same TLS configuration when running `psql` from the operator account. Use a `db.env` that points to the same database as the migrations.
4. Install the issuer public key received through a trusted channel as `/etc/heemalscan-server/license-trust/ID.pem`. Install a separate key for update packages as `/etc/heemalscan-server/update-trust/ID.pem`. The files must be readable by the central account and writable only by root. If using an HTTPS activation service, set `HEEMALSCAN_LICENSE_ORIGIN`. Use `license-ca.crt` if the issuer uses a private CA. Run preflight while the central server is stopped, then start the service and activate the license. `sudo heemalscan-server-admin license-binding` displays the public identity required by the issuer.

`HEEMALSCAN_UPLOAD_MAX_MIB` and `HEEMALSCAN_UPLOAD_QUOTA_MIB` set the central upload limits, with defaults of 100 MiB per file and 1024 MiB in total. To fetch OSV advisories automatically, set `HEEMALSCAN_ADVISORY_ONLINE=true`. Apply changes by restarting the central unit. [License activation](DATABASE-API.md#license-activation-and-agent-quota) · [Signed update packages](DATABASE-API.md#signed-update-packages)

## Install the agent

Prepare the packages as for a standalone central host. In multi-VPS mode, run the following steps on each VPS.

```sh
sudo apt install ./heemalscan-agent_0.10.0_amd64.deb
sudo install -m 0644 /path/kunci-penerbit.pem /etc/heemalscan-agent/penerbit.pem
sudo install -m 0644 /path/ca-https-pusat.crt /etc/heemalscan-agent/ca-https-pusat.crt
```

The CA command is required when the central server's HTTPS certificate uses a private CA. On a standalone host with local TLS, get `local-ca.crt` from the central TLS directory. From the dashboard, activate the license then create a one-time token in **Server & agent**. Run the commands in Bash and authenticate `sudo` before entering the token. Unset the variable after enrollment.

```bash
sudo -v
read -rsp 'Token enrollment: ' enrollment_token
printf '\n'
printf '%s\n' "$enrollment_token" | sudo heemalscan-agent-admin enroll \
  --server https://pusat.example.internal:8443 \
  --server-ca /etc/heemalscan-agent/ca-https-pusat.crt \
  --license-trust penerbit=/etc/heemalscan-agent/penerbit.pem
unset enrollment_token
sudo systemctl enable --now heemalscan-agent.service
```

For a central server with a public CA, omit `--server-ca`. Use `https://127.0.0.1:8443` when a standalone agent runs on the same host as the central server. Include `--update-trust ID=/path/pembaruan.pem` during enrollment or run `sync` with that option after the agent is stopped. `heemalscan-agent-admin` runs subcommands with the same account and state as the service. The agent worker settings are in `/etc/heemalscan-agent/service.env`.

Give the `heemalscan-agent` account read and traverse permission on target folders and transit on parent paths. Give the `heemalscan-worker` account traverse permission on directories and read permission on scanned files. Use ACLs that also apply to new files if autoscan is required. After creating a target proposal in the dashboard, stop the agent and use `sudo heemalscan-agent-admin approve-target --target UUID --root /srv/proyek`, then start it again. The controller is given the capability to change UID and GID to run isolated workers. The separate quarantine helper account requires file and directory permissions according to the approved target.

To enable quarantine on the agent, install the operator-validated manifest at `/etc/heemalscan-agent/quarantine/targets.json` with ownership `root:heemalscan-quarantine` and mode `0640`. Run `sudo systemctl start heemalscan-quarantine` and restart the agent. Review the write permission and hold directory requirements on the target filesystem before enabling the quarantine policy. [Targets, ACLs, and quarantine helper](TARGET-SANDBOX.md)

## Reinstall, remove, and purge

- Reinstalling the same version preserves configuration, keys, database, and agent state. `apt install --reinstall ./PAKET.deb` stops the package services before replacing the binaries. Start the required units again and check health afterwards. SQL migrations are run with an explicit command.
- `sudo apt remove heemalscan-agent` or `sudo apt remove heemalscan-server` stops and disables the package units. Configuration and state remain in `/etc/heemalscan-{server,agent}` and `/var/lib/heemalscan-{server,agent}` according to the removed package.
- `sudo apt purge heemalscan-agent` or `sudo apt purge heemalscan-server` removes that package's local configuration and state directories. This includes identities, keys, and quarantine blobs in the related package. The package checks for mounts on or inside those directories and requires them to be unmounted first. Back up required data and finish holding files on project filesystems before purging. Databases, PostgreSQL roles, service accounts referenced by ACLs, and project files are handled separately by the admin.

If scheduled backup is already active, restart the timer after reinstalling. The backup guide covers testing restore to a clean host and recovering quarantine state. Use the upgrade procedure to change application versions. [Backup and restore](BACKUP-RESTORE.md) · [Signed upgrade](UPGRADE.md)

## Run package tests

Prepare a fresh Ubuntu 26.04 or Debian 13 amd64 VM with PostgreSQL, Python 3, curl, git, and OpenSSH client/server. Copy both `.deb` files, the `heemalscan-license-issuer` and `heemalscan-update-package` Linux binaries, and the contents of `tests/packaging/` to the VM. The test creates a fixture database, issues a temporary trial license, imports a signed synthetic signature catalog, exercises systemd, and tests the remove and purge operations. With `HEEMALSCAN_TEST_GIT=1` it also runs local HTTPS and SSH Git servers, history and commit SHA scans, a synthetic malicious repository, known_hosts through the UI lease, and a signed GitHub webhook with replay protection. Use a VM that is genuinely prepared to be discarded.

```sh
sudo bash lifecycle.sh --disposable-vm \
  heemalscan-server_0.10.0_amd64.deb \
  heemalscan-agent_0.10.0_amd64.deb \
  heemalscan-license-issuer \
  heemalscan-update-package
```

Reproducible helpers in `tests/packaging/` cover the additional release checks:

- `deb-container.sh [amd64|arm64]` installs the built `.deb` packages in a disposable Ubuntu 26.04 container, checks binaries, accounts, units, and `service.env` permissions, then purges them (requires Docker).
- `rpm-container.sh [x86_64|aarch64]` builds the RPMs and runs `dnf install`, binary, account, unit, permission, and `rpm -e` checks in a disposable Fedora 43 container (requires Docker).
- `apt-upgrade-vm.sh CLOUD_IMAGE OLD_SERVER_DEB OLD_AGENT_DEB NEW_VERSION [REPO_URL]` boots a fresh Ubuntu cloud VM under KVM, installs the old packages, configures the signed APT repository, and verifies the upgrade to `NEW_VERSION` (requires `/dev/kvm`, QEMU, cloud-localds, SSH, and the repository to already contain the new version).
- `rpm-vm-run.sh FEDORA_CLOUD_IMAGE` boots a disposable Fedora Cloud VM under KVM and runs `rpm-lifecycle.sh` (install, preflight, local TLS, PostgreSQL, systemd, signed catalog E2E, runtime, reinstall, remove, manual purge). It requires `/dev/kvm`, QEMU, cloud-localds, SSH, and built x86_64 RPMs.
- `arm64-qemu-smoke.sh` checks built arm64/aarch64 artifacts and runs `--version`, protocol/spool version, and selected Go unit tests under `qemu-aarch64-static` when a native arm64 runner is unavailable.
