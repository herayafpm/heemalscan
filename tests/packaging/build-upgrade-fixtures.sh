#!/bin/bash
set -euo pipefail

if [[ $# != 1 || ! -d "$1" ]]; then
    echo 'Gunakan build-upgrade-fixtures.sh DIREKTORI_KELUARAN.' >&2
    exit 2
fi
output=$(realpath -- "$1")
cd -- "$(dirname -- "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
input=$(realpath dist/deb)
baseline=0.11.0
baseline_patch=${baseline##*.}
fixture_version() {
    printf '%s.%d' "${baseline%.*}" "$((baseline_patch + $1))"
}
fixture_binaries=${HEEMALSCAN_FIXTURE_BINARIES:-$work/bin}
if [[ -z ${HEEMALSCAN_FIXTURE_BINARIES:-} ]]; then
    mkdir "$fixture_binaries"
    for version in 1 2; do
        for component in server agent backup upgrade; do
            if [[ "$version" == 2 && "$component" != server ]]; then continue; fi
            CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
                -ldflags "-s -w -X github.com/herayafpm/heemalscan/internal/buildinfo.Version=$(fixture_version "$version")-dev" \
                -o "$fixture_binaries/$component-$version" "./cmd/$component"
        done
    done
fi
stage="$work/package"
sql_root="$work/sql"
mkdir -p "$sql_root/scripts" "$sql_root/migrations"
cp scripts/migrate.mjs "$sql_root/scripts/"
cp migrations/*.sql "$sql_root/migrations/"
# Migrasi fixture selalu menyusul migrasi terakhir repo agar urutan tetap valid saat migrasi baru ditambahkan.
last=$(find migrations -maxdepth 1 -name '[0-9][0-9][0-9][0-9]_*.sql' -printf '%f\n' | sort | tail -n 1)
base=$((10#${last:0:4}))
printf '%s\n' "$base" > "$output/migration-base"
printf '%s\n' 'SELECT pg_sleep(12);' 'CREATE INDEX upgrade_fixture_idx ON jobs(status);' > "$sql_root/migrations/$(printf '%04d' $((base + 1)))_upgrade_fixture.sql"

make_deb() {
    local role=$1 version=$2 name=$3 share
    rm -rf -- "$stage"
    dpkg-deb --raw-extract "$input/heemalscan-${role}_${baseline}_amd64.deb" "$stage"
    sed -i "s/^Version:.*/Version: $(fixture_version "$version")~dev/" "$stage/DEBIAN/control"
    install -m 0755 "$fixture_binaries/$role-$version" "$stage/usr/bin/heemalscan-$role"
    if [[ "$version" == 1 ]]; then
        install -m 0755 "$fixture_binaries/backup-1" "$stage/usr/libexec/heemalscan-$role/backup"
        install -m 0755 "$fixture_binaries/upgrade-1" "$stage/usr/libexec/heemalscan-$role/upgrade"
    fi
    if [[ "$role" == server ]]; then
        share="$stage/usr/share/heemalscan-server"
        node "$sql_root/scripts/migrate.mjs" --emit-plan > "$share/migration-plan.json"
        node "$sql_root/scripts/migrate.mjs" --emit-sql > "$share/migrate.sql"
        if [[ "$name" == bad-migration ]]; then sed -i '/^COMMIT;$/i SELECT 1 / 0;' "$share/migrate.sql"; fi
        if [[ "$name" == bad-health ]]; then
            sed -i 's|^ExecStart=.*|ExecStart=/usr/bin/false|' "$stage/usr/lib/systemd/system/heemalscan-server.service"
        fi
    fi
    dpkg-deb -Zgzip -z1 --build --root-owner-group "$stage" "$work/$name.deb"
    cp -- "$work/$name.deb" "$output/$name.deb"
}

make_deb agent 1 next-agent
make_deb server 1 next-server
make_deb server 1 bad-migration
printf '%s\n' 'CREATE INDEX upgrade_fixture_available_idx ON jobs(available_at);' > "$sql_root/migrations/$(printf '%04d' $((base + 2)))_upgrade_fixture_health.sql"
make_deb server 2 bad-health
