#!/bin/bash
set -euo pipefail

cd -- "$(dirname -- "$0")/../.."
repo=$(pwd)
arch=${1:-$(dpkg --print-architecture)}
case "$arch" in
    amd64) input="$repo/dist/deb" ;;
    arm64) input="$repo/dist/deb-arm64" ;;
    *) echo 'Gunakan arsitektur amd64 atau arm64.' >&2; exit 2 ;;
esac
engine=${HEEMALSCAN_CONTAINER_ENGINE:-docker}
image=${HEEMALSCAN_DEB_TEST_IMAGE:-ubuntu:26.04}
command -v "$engine" >/dev/null || { echo "Container engine tidak tersedia: $engine" >&2; exit 2; }
shopt -s nullglob
packages=("$input"/heemalscan-server_*.deb "$input"/heemalscan-agent_*.deb)
shopt -u nullglob
[[ ${#packages[@]} == 2 ]] || { echo "Bangun paket .deb $arch terlebih dahulu di $input." >&2; exit 2; }
for package in "${packages[@]}"; do
    [[ $(dpkg-deb -f "$package" Architecture) == "$arch" ]] ||
        { echo "Arsitektur paket tidak cocok: $package" >&2; exit 2; }
done
# shellcheck disable=SC2016 # variabel diperluas di dalam container, bukan di host
"$engine" run --rm -v "$input:/pkgs:ro" "$image" bash -c '
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update >/dev/null
apt-get install -y /pkgs/heemalscan-server_*.deb /pkgs/heemalscan-agent_*.deb >/dev/null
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
dpkg-query -W heemalscan-server heemalscan-agent
apt-get purge -y heemalscan-server heemalscan-agent >/dev/null
test ! -e /usr/bin/heemalscan-server
test ! -e /usr/bin/heemalscan-agent
test ! -e /etc/heemalscan-server
test ! -e /etc/heemalscan-agent
echo "PASS: instalasi, verifikasi, dan purge paket .deb di container uji."
'
