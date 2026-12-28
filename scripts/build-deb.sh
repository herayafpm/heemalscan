#!/bin/bash
set -euo pipefail

cd -- "$(dirname -- "$0")/.."
input=$(realpath dist/linux-amd64)
output=$(realpath -m dist/deb)
source_dir=$(realpath packaging/deb)
for command in node dpkg dpkg-deb sha256sum; do command -v "$command" >/dev/null; done
(cd "$input"; sha256sum -c --strict SHA256SUMS)

version=$(node --input-type=module -e 'import { readFileSync } from "node:fs"; process.stdout.write(JSON.parse(readFileSync("package.json")).version)')
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]; then
    echo 'Versi aplikasi bukan SemVer.' >&2
    exit 1
fi
for component in server agent; do
    if ! "$input/heemalscan-$component" --version | grep -Fq "\"version\":\"$version\""; then
        echo 'Jalankan npm run build:linux untuk versi aplikasi ini.' >&2
        exit 1
    fi
done
debian_version="${version/-/\~}"
dpkg --validate-version "$debian_version"

mkdir -p -- "$output"
work=$(mktemp -d)
publishing=$(mktemp -d "$output/.build.XXXXXX")
trap 'rm -rf -- "$work" "$publishing"' EXIT
deb_files=()
for role in server agent; do
    name="heemalscan-$role"
    stage="$work/$name"
    lib="$stage/usr/libexec/$name"
    share="$stage/usr/share/$name"
    install -d -m 0755 "$stage/DEBIAN" "$stage/usr/bin" "$stage/usr/lib/systemd/system" \
        "$stage/usr/share/doc/$name" "$share" "$lib"
    for script in preinst postinst prerm postrm; do
        install -m 0755 "$source_dir/$script" "$stage/DEBIAN/$script"
    done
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
    "$input/$name" --protocol-version > "$share/protocol-version"
    chmod 0644 "$share/protocol-version"
    install -m 0644 "$input/THIRD-PARTY-NOTICES.txt" "$stage/usr/share/doc/$name/copyright"
    install -m 0644 LICENSE "$stage/usr/share/doc/$name/LICENSE"
    install -m 0644 NOTICE "$stage/usr/share/doc/$name/NOTICE"
    install -m 0644 docs/INSTALLATION.md "$stage/usr/share/doc/$name/INSTALLATION.md"
    install -m 0644 docs/BACKUP-RESTORE.md "$stage/usr/share/doc/$name/BACKUP-RESTORE.md"
    install -m 0644 docs/UPGRADE.md "$stage/usr/share/doc/$name/UPGRADE.md"

    depends='adduser, systemd (>= 254), util-linux, ca-certificates'
    if [[ "$role" == server ]]; then
        depends+=', openssl, postgresql-client'
        description='HeemalScan central dashboard, API and isolated upload worker'
        install -m 0755 "$input/heemalscan-advisory" "$stage/usr/bin/heemalscan-advisory"
        node scripts/migrate.mjs --emit-sql > "$share/migrate.sql"
        node scripts/migrate.mjs --emit-plan > "$share/migration-plan.json"
        chmod 0644 "$share/migrate.sql"
        chmod 0644 "$share/migration-plan.json"
    else
        description='HeemalScan Linux agent, isolated worker and quarantine helper'
        install -m 0755 "$input/heemalscan-quarantine" "$stage/usr/bin/heemalscan-quarantine"
        install -m 0755 "$source_dir/agent/quarantine-launch" "$lib/quarantine-launch"
        "$input/$name" --spool-version > "$share/spool-version"
        chmod 0644 "$share/spool-version"
    fi
    size=$(du -sk "$stage/usr" | cut -f1)
    cat > "$stage/DEBIAN/control" <<EOF
Package: $name
Version: $debian_version
Architecture: amd64
Section: admin
Priority: optional
Maintainer: HeemalScan <49826694+herayafpm@users.noreply.github.com>
Depends: $depends
Installed-Size: $size
Description: $description
EOF
    artifact="${name}_${debian_version}_amd64.deb"
    dpkg-deb --build --root-owner-group "$stage" "$work/$artifact"
    deb_files+=("$artifact")
done
(cd "$work"; sha256sum "${deb_files[@]}" > SHA256SUMS)
cp -- "${deb_files[@]/#/$work/}" "$work/SHA256SUMS" "$publishing/"
for file in "${deb_files[@]}" SHA256SUMS; do mv -T -- "$publishing/$file" "$output/$file"; done
echo "Paket tersedia di $output"
