#!/bin/bash
set -euo pipefail

cd -- "$(dirname -- "$0")/../.."
repo=$(pwd)
arch=${1:-$(uname -m)}
case "$arch" in
    x86_64|aarch64) ;;
    *) echo 'Gunakan arsitektur x86_64 atau aarch64.' >&2; exit 2 ;;
esac
engine=${HEEMALSCAN_CONTAINER_ENGINE:-docker}
image=${HEEMALSCAN_RPM_TEST_IMAGE:-fedora:43}
command -v "$engine" >/dev/null || { echo "Container engine tidak tersedia: $engine" >&2; exit 2; }

bash scripts/build-rpm.sh "$arch" >/dev/null
if [[ "$arch" == x86_64 ]]; then
    output="$repo/dist/rpm"
else
    output="$repo/dist/rpm-$arch"
fi
# shellcheck disable=SC2016 # variabel diperluas di dalam container, bukan di host
"$engine" run --rm -v "$output:/rpms:ro" "$image" bash -c '
set -euo pipefail
dnf install -y /rpms/heemalscan-server-*.rpm /rpms/heemalscan-agent-*.rpm >/dev/null
heemalscan-server --version
heemalscan-agent --version
test "$(heemalscan-server --protocol-version)" = 1
test "$(heemalscan-agent --spool-version)" = 10
id heemalscan-server >/dev/null
id heemalscan-agent >/dev/null
id heemalscan-worker >/dev/null
id heemalscan-quarantine >/dev/null
test "$(stat -c %a:%U:%G /etc/heemalscan-server/service.env)" = "640:root:heemalscan-server"
test "$(stat -c %a:%U:%G /etc/heemalscan-agent/service.env)" = "640:root:heemalscan-agent"
test -f /usr/lib/systemd/system/heemalscan-server.service
test -f /usr/lib/systemd/system/heemalscan-agent.service
rpm -q heemalscan-server heemalscan-agent
rpm -e heemalscan-server heemalscan-agent
test ! -e /usr/bin/heemalscan-server
test ! -e /usr/bin/heemalscan-agent
test -f /etc/heemalscan-server/service.env
echo "PASS: instalasi, verifikasi, dan uninstall RPM di container uji."
'
