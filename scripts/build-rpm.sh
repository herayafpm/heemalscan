#!/bin/bash
set -euo pipefail

cd -- "$(dirname -- "$0")/.."
arch=${1:-x86_64}
case "$arch" in
    x86_64) goarch=amd64 ;;
    aarch64) goarch=arm64 ;;
    *) echo 'Arsitektur harus x86_64 atau aarch64.' >&2; exit 2 ;;
esac
input=$(realpath "dist/linux-$goarch")
output=$(realpath -m "$(if [[ "$arch" == x86_64 ]]; then echo dist/rpm; else echo "dist/rpm-$arch"; fi)")
source_dir=$(realpath packaging/deb)
spec_dir=$(realpath packaging/rpm)
for command in node rpmbuild rpm sha256sum; do command -v "$command" >/dev/null; done
(cd "$input"; sha256sum -c --strict SHA256SUMS)

version=$(node --input-type=module -e 'import { readFileSync } from "node:fs"; process.stdout.write(JSON.parse(readFileSync("package.json")).version)')
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
    echo 'Versi aplikasi bukan SemVer.' >&2
    exit 1
fi
rpm_version=${version/-/\~}
host_arch=$(uname -m)
binary_value() {
    local role=$1 flag=$2
    if [[ "$arch" == "$host_arch" ]]; then
        "$input/heemalscan-$role" "$flag"
        return
    fi
    if command -v qemu-aarch64-static >/dev/null 2>&1; then
        qemu-aarch64-static "$input/heemalscan-$role" "$flag"
        return
    fi
    node --input-type=module - "$flag" <<'JS'
import { readFileSync } from 'node:fs'
const flag = process.argv[2]
const [file, name] =
  flag === '--protocol-version'
    ? ['internal/agentlink/protocol.go', 'ProtocolVersion']
    : ['internal/agentclient/spool.go', 'SpoolSchema']
const match = readFileSync(file, 'utf8').match(
  new RegExp(`const ${name}\\s*=\\s*(?:"([^"]+)"|([0-9]+))`),
)
if (!match) throw new Error(`Konstanta ${name} tidak ditemukan`)
process.stdout.write(`${match[1] ?? match[2]}\n`)
JS
}
for component in server agent; do
    if [[ "$host_arch" == "$arch" ]]; then
        version_json=$("$input/heemalscan-$component" --version)
        if [[ "$version_json" != *"\"version\":\"$version\""* ]]; then
            echo "Jalankan build Linux $goarch untuk versi aplikasi ini." >&2
            exit 1
        fi
    elif command -v file >/dev/null; then
        file_info=$(file -b "$input/heemalscan-$component")
        wanted='ARM aarch64'
        if [[ "$arch" == x86_64 ]]; then wanted='x86-64'; fi
        if [[ "$file_info" != *"$wanted"* ]]; then
            echo "Binary $component bukan ELF $arch." >&2
            exit 1
        fi
    fi
done

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
stage="$work/stage"
mkdir -p "$stage/usr/bin" "$stage/usr/lib/systemd/system" "$work/rpmbuild"
for role in server agent; do
    name="heemalscan-$role"
    lib="$stage/usr/libexec/$name"
    share="$stage/usr/share/$name"
    doc="$stage/usr/share/doc/$name"
    install -d -m 0755 "$lib" "$share" "$doc"
    install -m 0644 "$source_dir/$role/"*.service "$source_dir/$role/"*.timer "$stage/usr/lib/systemd/system/"
    install -m 0644 "$source_dir/$role/service.env" "$share/service.env"
    install -m 0644 "$source_dir/worker-pool" "$lib/worker-pool"
    install -m 0755 "$source_dir/$role/launch" "$lib/launch"
    install -m 0755 "$source_dir/$role/admin" "$stage/usr/bin/$name-admin"
    install -m 0755 "$input/$name" "$stage/usr/bin/$name"
    install -m 0755 "$input/heemalscan-worker" "$lib/worker"
    install -m 0755 "$input/heemalscan-backup" "$lib/backup"
    install -m 0755 "$source_dir/backup-control" "$lib/backup-control"
    install -m 0755 "$input/heemalscan-upgrade" "$lib/upgrade"
    install -m 0755 "$source_dir/upgrade-control" "$lib/upgrade-control"
    case "$role" in
        server)
            install -m 0755 "$input/heemalscan-advisory" "$stage/usr/bin/heemalscan-advisory"
            binary_value server --protocol-version > "$share/protocol-version"
            node scripts/migrate.mjs --emit-sql > "$share/migrate.sql"
            node scripts/migrate.mjs --emit-plan > "$share/migration-plan.json"
            ;;
        agent)
            install -m 0755 "$input/heemalscan-quarantine" "$stage/usr/bin/heemalscan-quarantine"
            install -m 0755 "$source_dir/agent/quarantine-launch" "$lib/quarantine-launch"
            binary_value agent --spool-version > "$share/spool-version"
            ;;
    esac
    install -m 0644 "$input/THIRD-PARTY-NOTICES.txt" "$doc/copyright"
    install -m 0644 LICENSE NOTICE "$doc/"
    install -m 0644 docs/INSTALLATION.md docs/BACKUP-RESTORE.md docs/UPGRADE.md "$doc/"
    chmod 0644 "$share/"*
done

rpmbuild -bb "$spec_dir/heemalscan.spec" \
    --target "$arch" \
    --define "_topdir $work/rpmbuild" \
    --define "_target_cpu $arch" \
    --define "_target_platform $arch-linux" \
    --define "hs_version $rpm_version" \
    --define "hs_release 1" \
    --define "hs_arch $arch" \
    --define "hs_stage $stage" >/dev/null

mkdir -p "$output"
rm -f "$output"/heemalscan-*.rpm "$output/SHA256SUMS"
for item in "$work"/rpmbuild/RPMS/"$arch"/heemalscan-*.rpm; do
    cp -- "$item" "$output/"
done
(cd "$output"; sha256sum heemalscan-*.rpm > SHA256SUMS)
for rpmfile in "$output"/heemalscan-*.rpm; do
    rpm -qp --qf '%{NAME} %{VERSION}-%{RELEASE}.%{ARCH}\n' "$rpmfile"
done
echo "Paket RPM tersedia di $output"
