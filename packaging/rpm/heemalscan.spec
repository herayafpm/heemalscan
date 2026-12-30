%global debug_package %{nil}
%global _build_id_links none

Name: heemalscan
Version: %{hs_version}
Release: %{hs_release}
Summary: Self-hosted file and server security platform
License: Apache-2.0
URL: https://github.com/herayafpm/heemalscan
AutoReqProv: no

%description
HeemalScan is a self-hosted security platform for scanning files and project
directories, monitoring Linux servers, quarantining malware, and managing
vulnerabilities. This package contains the server and agent subpackages.

%prep
%build
%install
rm -rf %{buildroot}
mkdir -p %{buildroot}
cp -a %{hs_stage}/. %{buildroot}/

%package server
Summary: HeemalScan central server, dashboard, and upload worker
Requires: systemd
Requires: openssl
Requires: postgresql
Requires: ca-certificates
Requires: util-linux
Requires(pre): shadow-utils

%description server
HeemalScan central server with HTTPS dashboard, API, PostgreSQL-backed job
queue, isolated upload worker, and signed update support.

%pre server
set -eu
if [ ! -r /etc/os-release ]; then
    echo 'HeemalScan requires a Fedora/RHEL-compatible Linux distribution.' >&2
    exit 1
fi
. /etc/os-release
case "${ID:-}" in
    fedora|rhel|centos|rocky|almalinux) ;;
    *)
        echo 'HeemalScan RPM requires a Fedora/RHEL-compatible Linux distribution.' >&2
        exit 1
        ;;
esac
case "$(uname -m)" in
    x86_64|aarch64) ;;
    *)
        echo 'HeemalScan RPM requires x86_64 or aarch64.' >&2
        exit 1
        ;;
esac
for path in /usr /etc /var/lib; do
    [ -d "$path" ] || continue
    if ! LC_ALL=C df -Pk -- "$path" | awk 'NR == 2 { ok = ($4 >= 1048576 && $4 >= $2 / 10) } END { exit !ok }'; then
        echo "Insufficient space (need 1 GiB and 10% free) on $path." >&2
        exit 1
    fi
done

%post server
set -eu
nologin=$(command -v nologin || echo /sbin/nologin)
ensure_group() {
    getent group "$1" >/dev/null || groupadd --system "$1"
}
ensure_user() {
    ensure_group "$1"
    getent passwd "$1" >/dev/null || useradd --system --gid "$1" --home-dir /nonexistent --shell "$nologin" --no-create-home "$1"
}
ensure_dir() {
    install -d -m "$1" -o "$2" -g "$3" -- "$4"
}
ensure_group heemalscan-server
ensure_user heemalscan-server
ensure_user heemalscan-upload
ensure_dir 0750 root heemalscan-server /etc/heemalscan-server
ensure_dir 0750 root heemalscan-server /etc/heemalscan-server/tls
ensure_dir 0750 root heemalscan-server /etc/heemalscan-server/license-trust
ensure_dir 0750 root heemalscan-server /etc/heemalscan-server/update-trust
ensure_dir 0751 root root /var/lib/heemalscan-server
ensure_dir 0700 heemalscan-server heemalscan-server /var/lib/heemalscan-server/uploads
settings=/etc/heemalscan-server/service.env
if [ ! -e "$settings" ]; then
    install -m 0640 -o root -g heemalscan-server /usr/share/heemalscan-server/service.env "$settings"
fi
if [ "$(stat -c %%a:%%U:%%G -- "$settings")" != "640:root:heemalscan-server" ]; then
    echo "Service configuration must be 0640 root:heemalscan-server: $settings" >&2
    exit 1
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi

%preun server
set -eu
if [ -d /run/systemd/system ]; then
    systemctl stop heemalscan-server-backup.timer heemalscan-server-backup.service heemalscan-server.service || true
    if [ "${1:-0}" = 0 ]; then
        systemctl disable heemalscan-server-backup.timer heemalscan-server.service || true
    fi
fi

%postun server
set -eu
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi

%files server
/usr/bin/heemalscan-server
/usr/bin/heemalscan-server-admin
/usr/bin/heemalscan-advisory
%dir /usr/libexec/heemalscan-server
/usr/libexec/heemalscan-server/worker
/usr/libexec/heemalscan-server/backup
/usr/libexec/heemalscan-server/backup-control
/usr/libexec/heemalscan-server/upgrade
/usr/libexec/heemalscan-server/upgrade-control
/usr/libexec/heemalscan-server/launch
/usr/libexec/heemalscan-server/worker-pool
%dir /usr/share/heemalscan-server
/usr/share/heemalscan-server/service.env
/usr/share/heemalscan-server/protocol-version
/usr/share/heemalscan-server/migrate.sql
/usr/share/heemalscan-server/migration-plan.json
%dir /usr/share/doc/heemalscan-server
/usr/share/doc/heemalscan-server/copyright
/usr/share/doc/heemalscan-server/LICENSE
/usr/share/doc/heemalscan-server/NOTICE
/usr/share/doc/heemalscan-server/INSTALLATION.md
/usr/share/doc/heemalscan-server/BACKUP-RESTORE.md
/usr/share/doc/heemalscan-server/UPGRADE.md
/usr/lib/systemd/system/heemalscan-server.service
/usr/lib/systemd/system/heemalscan-server-backup.service
/usr/lib/systemd/system/heemalscan-server-backup.timer

%package agent
Summary: HeemalScan Linux agent, isolated worker, and quarantine helper
Requires: systemd
Requires: util-linux
Requires: git
Requires: openssh-clients
Requires(pre): shadow-utils

%description agent
HeemalScan Linux agent with outbound mTLS, persistent SQLite queue,
isolated worker sandbox, and quarantine helper.

%pre agent
set -eu
if [ ! -r /etc/os-release ]; then
    echo 'HeemalScan requires a Fedora/RHEL-compatible Linux distribution.' >&2
    exit 1
fi
. /etc/os-release
case "${ID:-}" in
    fedora|rhel|centos|rocky|almalinux) ;;
    *)
        echo 'HeemalScan RPM requires a Fedora/RHEL-compatible Linux distribution.' >&2
        exit 1
        ;;
esac
case "$(uname -m)" in
    x86_64|aarch64) ;;
    *)
        echo 'HeemalScan RPM requires x86_64 or aarch64.' >&2
        exit 1
        ;;
esac
for path in /usr /etc /var/lib; do
    [ -d "$path" ] || continue
    if ! LC_ALL=C df -Pk -- "$path" | awk 'NR == 2 { ok = ($4 >= 1048576 && $4 >= $2 / 10) } END { exit !ok }'; then
        echo "Insufficient space (need 1 GiB and 10% free) on $path." >&2
        exit 1
    fi
done

%post agent
set -eu
nologin=$(command -v nologin || echo /sbin/nologin)
ensure_group() {
    getent group "$1" >/dev/null || groupadd --system "$1"
}
ensure_user() {
    ensure_group "$1"
    getent passwd "$1" >/dev/null || useradd --system --gid "$1" --home-dir /nonexistent --shell "$nologin" --no-create-home "$1"
}
ensure_dir() {
    install -d -m "$1" -o "$2" -g "$3" -- "$4"
}
ensure_group heemalscan-agent
ensure_user heemalscan-agent
ensure_user heemalscan-worker
ensure_group heemalscan-quarantine
ensure_user heemalscan-quarantine
ensure_dir 0750 root heemalscan-agent /etc/heemalscan-agent
ensure_dir 0750 root heemalscan-quarantine /etc/heemalscan-agent/quarantine
ensure_dir 0751 root root /var/lib/heemalscan-agent
ensure_dir 0700 heemalscan-agent heemalscan-agent /var/lib/heemalscan-agent/identity
ensure_dir 0700 heemalscan-quarantine heemalscan-quarantine /var/lib/heemalscan-agent/quarantine
settings=/etc/heemalscan-agent/service.env
if [ ! -e "$settings" ]; then
    install -m 0640 -o root -g heemalscan-agent /usr/share/heemalscan-agent/service.env "$settings"
fi
if [ "$(stat -c %%a:%%U:%%G -- "$settings")" != "640:root:heemalscan-agent" ]; then
    echo "Service configuration must be 0640 root:heemalscan-agent: $settings" >&2
    exit 1
fi
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi

%preun agent
set -eu
if [ -d /run/systemd/system ]; then
    systemctl stop heemalscan-agent-backup.timer heemalscan-agent-backup.service heemalscan-agent.service heemalscan-quarantine.service || true
    if [ "${1:-0}" = 0 ]; then
        systemctl disable heemalscan-agent-backup.timer heemalscan-agent.service heemalscan-quarantine.service || true
    fi
fi

%postun agent
set -eu
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi

%files agent
/usr/bin/heemalscan-agent
/usr/bin/heemalscan-agent-admin
/usr/bin/heemalscan-quarantine
%dir /usr/libexec/heemalscan-agent
/usr/libexec/heemalscan-agent/worker
/usr/libexec/heemalscan-agent/backup
/usr/libexec/heemalscan-agent/backup-control
/usr/libexec/heemalscan-agent/upgrade
/usr/libexec/heemalscan-agent/upgrade-control
/usr/libexec/heemalscan-agent/launch
/usr/libexec/heemalscan-agent/worker-pool
/usr/libexec/heemalscan-agent/quarantine-launch
%dir /usr/share/heemalscan-agent
/usr/share/heemalscan-agent/service.env
/usr/share/heemalscan-agent/spool-version
%dir /usr/share/doc/heemalscan-agent
/usr/share/doc/heemalscan-agent/copyright
/usr/share/doc/heemalscan-agent/LICENSE
/usr/share/doc/heemalscan-agent/NOTICE
/usr/share/doc/heemalscan-agent/INSTALLATION.md
/usr/share/doc/heemalscan-agent/BACKUP-RESTORE.md
/usr/share/doc/heemalscan-agent/UPGRADE.md
/usr/lib/systemd/system/heemalscan-agent.service
/usr/lib/systemd/system/heemalscan-agent-backup.service
/usr/lib/systemd/system/heemalscan-agent-backup.timer
/usr/lib/systemd/system/heemalscan-quarantine.service
