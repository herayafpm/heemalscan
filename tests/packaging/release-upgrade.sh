#!/bin/bash
set -euo pipefail
umask 0077

if [[ $# != 9 || $1 != --disposable-vm || $EUID != 0 ]]; then
    echo 'Gunakan sebagai root pada VM Ubuntu 26.04 baru: release-upgrade.sh --disposable-vm OLD_SERVER OLD_AGENT NEW_SERVER NEW_AGENT EXPECTED_OLD EXPECTED_NEW ISSUER UPDATE_PACKAGE' >&2
    exit 2
fi
old_server=$(realpath -- "$2")
old_agent=$(realpath -- "$3")
new_server=$(realpath -- "$4")
new_agent=$(realpath -- "$5")
expected_old=$6
expected_new=$7
issuer=$(realpath -- "$8")
update_package=$(realpath -- "$9")
test_dir=$(dirname -- "$(realpath -- "$0")")
[[ $(dpkg-deb -f "$old_server" Package) == heemalscan-server ]]
[[ $(dpkg-deb -f "$old_agent" Package) == heemalscan-agent ]]
[[ $(dpkg-deb -f "$new_server" Package) == heemalscan-server ]]
[[ $(dpkg-deb -f "$new_agent" Package) == heemalscan-agent ]]
for path in /etc/heemalscan-{server,agent} /var/lib/heemalscan-{server,agent}; do
    [[ ! -e "$path" && ! -L "$path" ]] || { echo "Fixture memerlukan host baru: $path" >&2; exit 2; }
done
for role in server agent; do
    ! dpkg-query -s "heemalscan-$role" >/dev/null 2>&1 || { echo 'Hapus instalasi fixture sebelumnya.' >&2; exit 2; }
done
export DEBIAN_FRONTEND=noninteractive
systemctl start postgresql.service
password=$(openssl rand -hex 24)
printf '%s\n' "CREATE ROLE heemalscan_release_upgrade LOGIN PASSWORD '$password';" \
    'CREATE DATABASE heemalscan_release_upgrade OWNER heemalscan_release_upgrade;' |
    runuser -u postgres -- psql -Xq -v ON_ERROR_STOP=1 -d postgres
apt-get install -y "$old_server" "$old_agent"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
chmod 0700 "$work"
server=/etc/heemalscan-server
agent=/etc/heemalscan-agent
read -r web_port agent_port < <(python3 - <<'PY'
import socket
with socket.socket() as web, socket.socket() as agent:
    for listener in (web, agent):
        listener.bind(("127.0.0.1", 0))
    print(web.getsockname()[1], agent.getsockname()[1])
PY
)
sed -i -e "s/^HEEMALSCAN_LISTEN=.*/HEEMALSCAN_LISTEN=127.0.0.1:$web_port/" \
    -e "s/^HEEMALSCAN_AGENT_LISTEN=.*/HEEMALSCAN_AGENT_LISTEN=127.0.0.1:$agent_port/" "$server/service.env"
export PGHOST=127.0.0.1 PGUSER=heemalscan_release_upgrade PGDATABASE=heemalscan_release_upgrade PGSSLMODE=disable PGPASSWORD="$password"
psql -Xq -v ON_ERROR_STOP=1 -f /usr/share/heemalscan-server/migrate.sql
printf 'HEEMALSCAN_DATABASE_URL=postgresql://%s:%s@127.0.0.1:5432/%s?sslmode=disable\n' \
    "$PGUSER" "$password" "$PGDATABASE" > "$server/db.env"
unset password
heemalscan-server-admin init --local-tls
psql -Xq -v ON_ERROR_STOP=1 -c 'CREATE TABLE release_upgrade_sentinel (note text); INSERT INTO release_upgrade_sentinel VALUES ('\''preserved'\'');'
[[ $(psql -XqAt -c 'SELECT max(version) FROM heemalscan.schema_migrations') == 31 ]]

openssl genpkey -algorithm Ed25519 -out "$work/license.key"
openssl pkey -in "$work/license.key" -pubout -out "$work/license.pem"
openssl genpkey -algorithm Ed25519 -out "$work/update.key"
openssl pkey -in "$work/update.key" -pubout -out "$work/update.pem"
install -m 0644 "$work/license.pem" "$server/license-trust/fixture.pem"
install -m 0644 "$work/license.pem" "$agent/fixture.pem"
install -m 0644 "$server/tls/local-ca.crt" "$agent/ca.crt"
install -m 0644 "$work/update.pem" "$server/update-trust/fixture.pem"
install -m 0644 "$work/update.pem" "$agent/update.pem"
recipient=$(heemalscan-server-admin backup keygen "$work/recovery.key")
for role in server agent; do
    install -d -m 0700 "$work/snapshots-$role"
    printf 'HEEMALSCAN_BACKUP_DIR=%s/snapshots-%s\nHEEMALSCAN_BACKUP_RECIPIENTS=%s\n' "$work" "$role" "$recipient" > "/etc/heemalscan-$role/backup.env"
    chmod 0600 "/etc/heemalscan-$role/backup.env"
done
heemalscan-server-admin preflight
ready_url="https://127.0.0.1:$web_port/health/ready"
status_url="https://127.0.0.1:$web_port/api/v1/system/status"
wait_ready() {
    systemctl enable --now heemalscan-server.service
    for ((attempt=0; attempt<60; attempt++)); do
        if curl --noproxy '*' -fsS --cacert "$server/tls/local-ca.crt" "$ready_url" >/dev/null 2>&1; then return 0; fi
        sleep 0.5
    done
    journalctl -u heemalscan-server.service --no-pager -n 40 >&2
    return 1
}
wait_ready
[[ $(dpkg-query -W -f='${Version}' heemalscan-server) == "$expected_old" ]]
[[ $(dpkg-query -W -f='${Version}' heemalscan-agent) == "$expected_old" ]]
curl --noproxy '*' -fsS --cacert "$server/tls/local-ca.crt" "$status_url" | grep -q "\"version\":\"$expected_old\""
echo "PASS: paket rilis $expected_old terpasang, database bermigrasi ke 0031, dan server sehat."

"$issuer" issue --registry "$work/issuer.sqlite" --private-key "$work/license.key" --key-id fixture \
    --binding "$(heemalscan-server-admin license-binding)" --customer-id release-upgrade --plan trial \
    --out "$work/release.license" --feature paid_rules --feature paid_software >/dev/null
bootstrap=$(heemalscan-server-admin issue-bootstrap | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
python3 "$test_dir/release-upgrade-runtime.py" "$bootstrap" "$work/release.license" \
    "https://127.0.0.1:$web_port" "https://127.0.0.1:$agent_port" \
    "$server/tls/local-ca.crt" "$agent/ca.crt"
systemctl enable --now heemalscan-agent.service
for ((attempt=0; attempt<60; attempt++)); do
    if [[ -f /run/heemalscan-agent/maintenance-ready ]] && systemctl is-active --quiet heemalscan-agent.service; then break; fi
    sleep 0.5
done
systemctl is-active --quiet heemalscan-agent.service

sign_deb() {
    "$update_package" pack --kind software --channel "$1-linux-amd64" --version "$2" --serial "$3" \
        --minimum-engine "$4" --released-at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --provenance release/upgrade --key-id fixture --private-key "$work/update.key" \
        --payload "$5" --out "$work/$6.hsupdate"
}
sign_deb server "$expected_old" 1 "$expected_old" "$old_server" previous-server
sign_deb agent "$expected_old" 1 "$expected_old" "$old_agent" previous-agent
sign_deb server "$expected_new" 2 "$expected_old" "$new_server" candidate-server
sign_deb agent "$expected_new" 2 "$expected_old" "$new_agent" candidate-agent

heemalscan-server-admin upgrade apply --candidate "$work/candidate-server.hsupdate" \
    --previous "$work/previous-server.hsupdate" --drain-timeout 30s > "$work/server-upgrade.json"
heemalscan-agent-admin upgrade apply --candidate "$work/candidate-agent.hsupdate" \
    --previous "$work/previous-agent.hsupdate" --drain-timeout 30s > "$work/agent-upgrade.json"
[[ $(dpkg-query -W -f='${Version}' heemalscan-server) == "$expected_new" ]]
[[ $(dpkg-query -W -f='${Version}' heemalscan-agent) == "$expected_new" ]]
curl --noproxy '*' -fsS --cacert "$server/tls/local-ca.crt" "$status_url" | grep -q "\"version\":\"$expected_new\""
[[ $(psql -XqAt -c 'SELECT max(version) FROM heemalscan.schema_migrations') -ge 32 ]]
[[ $(psql -XqAt -c "SELECT count(*) FROM heemalscan.schema_migrations WHERE name='0032_rubygems_advisories.sql'") == 1 ]]
[[ $(psql -XqAt -c 'SELECT note FROM release_upgrade_sentinel') == preserved ]]
[[ $(psql -XqAt -c "SELECT count(*) FROM heemalscan.advisory_sources WHERE name='osv-rubygems'") == 1 ]]
[[ $(psql -XqAt -c "SELECT package_key FROM heemalscan.advisory_lookup_keys('[{\"package\":{\"ecosystem\":\"RubyGems\",\"name\":\"rack\",\"purl\":\"pkg:gem/rack\"}}]'::jsonb)") == rack ]]
systemctl is-active --quiet heemalscan-server.service
systemctl is-active --quiet heemalscan-agent.service
echo "PASS: upgrade rilis $expected_old -> $expected_new menjaga data, menerapkan migrasi 0032, dan server/agent tetap sehat."
