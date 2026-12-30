#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "$0")/../.."
for command in qemu-aarch64-static go rpm dpkg-deb sha256sum; do
    command -v "$command" >/dev/null || { echo "Perintah tidak tersedia: $command" >&2; exit 2; }
done
for binary in dist/linux-arm64/heemalscan-server dist/linux-arm64/heemalscan-agent \
    dist/issuer/linux-arm64/heemalscan-update-package; do
    [[ -x "$binary" ]] || { echo "Bangun artefak dulu: $binary" >&2; exit 2; }
done

qemu-aarch64-static dist/linux-arm64/heemalscan-server --version | grep -F '"arch":"arm64"' >/dev/null
qemu-aarch64-static dist/linux-arm64/heemalscan-agent --version | grep -F '"arch":"arm64"' >/dev/null
qemu-aarch64-static dist/issuer/linux-arm64/heemalscan-update-package --version | grep -F '"arch":"arm64"' >/dev/null
test "$(qemu-aarch64-static dist/linux-arm64/heemalscan-server --protocol-version)" = 1
test "$(qemu-aarch64-static dist/linux-arm64/heemalscan-agent --spool-version)" = 10

for package in dist/deb-arm64/*.deb; do
    [[ $(dpkg-deb -f "$package" Architecture) == arm64 ]]
done
for package in dist/rpm-aarch64/*.rpm; do
    [[ $(rpm -qp --qf '%{ARCH}' "$package") == aarch64 ]]
done

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export GOOS=linux GOARCH=arm64 CGO_ENABLED=0
for pkg in sigcatalog updatepkg detect licensing; do
    go test -c -o "$work/$pkg.test" "./internal/$pkg"
    qemu-aarch64-static "$work/$pkg.test" -test.count=1 >"$work/$pkg.log" 2>&1 || {
        tail -n 30 "$work/$pkg.log" >&2
        exit 1
    }
    echo "$pkg ARM64 PASS"
done
echo 'ARM64 qemu-user smoke dan unit test terpilih lulus.'
