#!/usr/bin/env bash
set -euo pipefail

if (( $# != 1 || EUID != 0 )); then
  echo 'Usage: sudo bash tests/security/run.sh LINUX_FIXTURE_DIR' >&2
  exit 2
fi

build=$(realpath -- "$1")
pg=$(pg_config --bindir)
work=$(mktemp -d /var/tmp/hs026.XXXXXXXX)
cgroup=
cross_mounted=false
cleanup() {
  local status=$?
  if [[ -n $cgroup ]]; then
    rmdir -- "$cgroup" || status=1
  fi
  if "$cross_mounted" && ! umount -- "$work/cross"; then
    echo "Unmount failed; fixture retained at $work" >&2
    exit 1
  fi
  if [[ -f $work/pg/postmaster.pid ]] &&
    ! runuser -u postgres -- "$pg/pg_ctl" -D "$work/pg" -m immediate -w stop >/dev/null; then
    echo "PostgreSQL did not stop; fixture retained at $work" >&2
    exit 1
  fi
  rm -rf -- "$work" || status=1
  exit "$status"
}
trap cleanup EXIT

# The IPC test starts the fixture executable under separate UIDs.
chmod 0711 "$work"
install -d -m 0755 "$work/bin"
install -d -m 0700 "$work/tmp" "$work/cross"
install -d -m 0700 -o postgres -g postgres "$work/pg" "$work/socket"
for binary in heemalscan-agent heemalscan-worker server.test advisories.test agentclient.test workerbox.test targetwatch.test \
  quarantineipc.test filepipe.test detect.test backup.test licensing.test issuer.test updatepkg.test notify.test; do
  install -m 0755 -- "$build/$binary" "$work/bin/$binary"
done

candidate=/sys/fs/cgroup/${work##*/}
mkdir -- "$candidate"
cgroup=$candidate
printf '+cpu +memory +pids\n' > "$cgroup/cgroup.subtree_control"
mount -t tmpfs -o mode=0700,size=1536m,nosuid,nodev,noexec tmpfs "$work/cross"
cross_mounted=true

# Use a private Unix socket and a fresh PostgreSQL cluster for the suite.
unset PGHOST PGHOSTADDR PGPORT PGUSER PGDATABASE PGOPTIONS PGSERVICE PGSERVICEFILE PGSSLMODE PGPASSWORD PGCLIENTENCODING
runuser -u postgres -- "$pg/initdb" -D "$work/pg" --auth-local=trust --auth-host=reject --encoding=UTF8 --no-locale >/dev/null
runuser -u postgres -- "$pg/pg_ctl" -D "$work/pg" -o "-c listen_addresses='' -c unix_socket_directories=$work/socket" \
  -l "$work/pg/server.log" -w start >/dev/null
db=(--host="$work/socket" --username=postgres --no-password)
"$pg/createdb" "${db[@]}" hs026_template
"$pg/psql" "${db[@]}" --no-psqlrc --quiet --set=ON_ERROR_STOP=1 --dbname=hs026_template --file="$build/migrate.sql"

export TMPDIR="$work/tmp"
export HEEMALSCAN_TEST_CGROUP_PARENT="$cgroup"
export HEEMALSCAN_TEST_QUARANTINE_CROSS_DIR="$work/cross"
export HEEMALSCAN_TEST_PRIVILEGED_LINUX=1
export HEEMALSCAN_TEST_AGENT_BIN="$work/bin/heemalscan-agent"
export HEEMALSCAN_TEST_WORKER_BIN="$work/bin/heemalscan-worker"

run_suite() {
  local binary=$1
  shift
  printf '\n=== %s %s ===\n' "$binary" "$*"
  "$work/bin/$binary" -test.v -test.count=1 "$@" | tee "$work/suite.log"
  if ! grep -q '^=== RUN ' "$work/suite.log" || grep -q -- '--- SKIP:' "$work/suite.log"; then
    echo "Required coverage missing in $binary" >&2
    return 1
  fi
}

for test in Auth AgentIdentity DashboardUploads SignedUpdates VulnerabilityMatching OutboundNotifications; do
  name="hs026_${test,,}"
  "$pg/createdb" "${db[@]}" --template=hs026_template "$name"
  HEEMALSCAN_TEST_DATABASE_URL="postgresql:///$name?host=$work/socket&user=postgres&sslmode=disable" \
    run_suite server.test -test.run "^Test${test}OverHTTPSWithPostgres$"
done
"$pg/createdb" "${db[@]}" --template=hs026_template hs026_advisories
HEEMALSCAN_TEST_ADVISORY_DATABASE_URL="postgresql:///hs026_advisories?host=$work/socket&user=postgres&sslmode=disable" \
  run_suite advisories.test -test.run '^Test(Advisory|IndependentAdvisory)'
if [[ -n ${HEEMALSCAN_TEST_ONLINE_ADVISORIES:-} ]]; then
  "$pg/createdb" "${db[@]}" --template=hs026_template hs026_osv
  HEEMALSCAN_TEST_ADVISORY_DATABASE_URL="postgresql:///hs026_osv?host=$work/socket&user=postgres&sslmode=disable" \
    run_suite advisories.test -test.run '^TestOfficialOSVRefreshWithPostgres$'
fi
for suite in agentclient workerbox targetwatch quarantineipc filepipe detect backup licensing issuer updatepkg notify; do
  run_suite "$suite.test"
done
printf '\nHS026 security and failure fixtures passed.\n'
