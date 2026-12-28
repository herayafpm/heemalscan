#!/usr/bin/env bash
# Membangun binary uji -race untuk seluruh paket Go yang memiliki test.
set -euo pipefail

if (( $# != 1 )); then
    echo 'Gunakan: bash tests/security/build-race-fixtures.sh OUTPUT_DIR' >&2
    exit 2
fi
if ! command -v go >/dev/null || ! command -v gcc >/dev/null; then
    echo 'Diperlukan Go dan gcc untuk membangun fixture -race.' >&2
    exit 2
fi
mkdir -p -- "$1"
out=$(realpath -- "$1")
cd -- "$(dirname -- "$0")/../.."
: > "$out/names.txt"
for pkg in $(go list ./...); do
    case "$pkg" in
        *node_modules*|github.com/herayafpm/heemalscan/web) continue ;;
    esac
    counts=$(go list -f '{{len .TestGoFiles}} {{len .XTestGoFiles}}' "$pkg")
    if [[ "$counts" == "0 0" ]]; then continue; fi
    name=${pkg#github.com/herayafpm/heemalscan/}
    name=${name//\//_}
    name=${name:-root}
    go test -race -c -o "$out/$name.test" "$pkg"
    echo "$name" >> "$out/names.txt"
done
echo "Fixture -race tersedia di $out"
