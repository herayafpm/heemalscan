#!/bin/bash
set -euo pipefail
umask 0077

if [[ $# != 4 || $1 != --disposable-vm || $EUID != 0 ]]; then
    echo 'Gunakan sebagai root pada VM Ubuntu 26.04 baru: restore-host.sh --disposable-vm BUNDLE SERVER.deb AGENT.deb' >&2
    exit 2
fi
bundle=$(realpath -- "$2")
server_deb=$(realpath -- "$3")
agent_deb=$(realpath -- "$4")
test_dir=$(dirname -- "$(realpath -- "$0")")
for path in /etc/heemalscan-{server,agent} /var/lib/heemalscan-{server,agent}; do
    [[ ! -e "$path" && ! -L "$path" ]] || { echo "Fixture memerlukan host baru: $path" >&2; exit 2; }
done
export DEBIAN_FRONTEND=noninteractive
systemctl start postgresql.service
password=$(openssl rand -hex 24)
printf '%s\n' "CREATE ROLE heemalscan_package_newhost LOGIN PASSWORD '$password';" \
    'CREATE DATABASE heemalscan_package_newhost OWNER heemalscan_package_newhost;' |
    runuser -u postgres -- psql -Xq -v ON_ERROR_STOP=1 -d postgres
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
printf 'HEEMALSCAN_DATABASE_URL=postgresql://heemalscan_package_newhost:%s@127.0.0.1:5432/heemalscan_package_newhost?sslmode=disable\n' \
    "$password" > "$work/db.env"
apt-get install -y "$server_deb" "$agent_deb"
heemalscan-server-admin backup restore "$work/db.env" --archive "$bundle/server.hsbackup" --identity "$bundle/key-new" \
    --sha256 "$(cat "$bundle/server.sha256")"
heemalscan-agent-admin backup restore --archive "$bundle/agent.hsbackup" --identity "$bundle/key-new" \
    --sha256 "$(cat "$bundle/agent.sha256")"

read -r HEEMALSCAN_FIXTURE_WEB_PORT HEEMALSCAN_FIXTURE_AGENT_PORT < "$bundle/ports"
export HEEMALSCAN_FIXTURE_WEB_PORT HEEMALSCAN_FIXTURE_AGENT_PORT
if [[ -f "$bundle/git" ]]; then export HEEMALSCAN_TEST_GIT=1; fi
ca=/etc/heemalscan-server/tls/local-ca.crt
systemctl start heemalscan-server.service
for ((attempt=0; attempt<40; attempt++)); do
    if curl --noproxy '*' -fsS --cacert "$ca" "https://127.0.0.1:$HEEMALSCAN_FIXTURE_WEB_PORT/health/ready" >/dev/null 2>&1; then break; fi
    sleep 0.5
done
python3 "$test_dir/recovered.py" "$bundle/recovery-fixture.json" "$ca"
heemalscan-agent-admin heartbeat

read -r object checksum < <(python3 - "$bundle/recovery-fixture.json" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    data = json.load(f)
    print(data["object_id"], data["digest"])
PY
)
database_digest=$(PGPASSWORD="$password" psql -h 127.0.0.1 -U heemalscan_package_newhost -d heemalscan_package_newhost \
    -XqAt -v ON_ERROR_STOP=1 -c "select encode(sha256,'hex') from heemalscan.quarantine_items")
[[ "$database_digest" == "$checksum" ]]
blob="/var/lib/heemalscan-agent/quarantine/$object.blob"
[[ $(sha256sum "$blob" | cut -d ' ' -f1) == "$checksum" && $(stat -c '%U:%a' "$blob") == heemalscan-quarantine:600 ]]
if [[ ${HEEMALSCAN_TEST_GIT:-} == 1 ]]; then
    git_sql() {
        PGPASSWORD="$password" psql -h 127.0.0.1 -U heemalscan_package_newhost -d heemalscan_package_newhost \
            -XqAt -v ON_ERROR_STOP=1 -c "$1"
    }
    [[ $(git_sql 'select count(*) from heemalscan.git_repositories') -ge 2 ]]
    [[ $(git_sql 'select count(*) from heemalscan.git_credentials') -ge 2 ]]
    [[ $(git_sql 'select count(*) from heemalscan.git_agent_known_hosts') -ge 1 ]]
    [[ $(git_sql 'select count(*) from heemalscan.git_repository_scans') -ge 5 ]]
    [[ $(git_sql "select count(*) from heemalscan.git_webhook_deliveries where outcome='retried'") -ge 1 ]]
    [[ $(git_sql "select count(*) from heemalscan.git_repository_findings where status='reviewed'") -ge 1 ]]
    [[ $(git_sql "select count(*) from heemalscan.git_remediation_plans where status='planned'") -ge 1 ]]
    [[ $(git_sql 'select count(*) from heemalscan.git_blob_cache') -ge 1 ]]
fi
[[ ! -e /srv/heemalscan-package-fixture ]]
echo 'PASS: pemulihan lintas host dengan role database baru, login, lisensi, mTLS, metadata, dan blob karantina.'
