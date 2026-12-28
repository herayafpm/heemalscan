#!/usr/bin/env bash
set -euo pipefail

if (( $# != 1 )); then
  echo 'Usage: bash tests/security/build.sh OUTPUT_DIR' >&2
  exit 2
fi

mkdir -p -- "$1"
out=$(realpath -- "$1")
cd -- "$(dirname -- "$0")/../.."
export GOOS=linux
export GOARCH="${GOARCH:-$(go env GOARCH)}"
export CGO_ENABLED=0

for component in agent worker; do
  go build -o "$out/heemalscan-$component" "./cmd/$component"
done
for suite in server advisories agentclient workerbox targetwatch quarantineipc filepipe detect backup licensing licensing/issuer updatepkg notify; do
  go test -c -o "$out/${suite##*/}.test" "./internal/$suite"
done
node scripts/migrate.mjs --emit-sql > "$out/migrate.sql"
