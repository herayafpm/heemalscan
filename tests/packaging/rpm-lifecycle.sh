#!/bin/bash
set -euo pipefail
umask 0077
reject() {
    if "$@"; then
        echo "Perintah seharusnya ditolak: $1" >&2
        return 1
    fi
}

if [[ $# != 5 || $1 != --disposable-vm || $EUID != 0 ]]; then
    echo 'Gunakan sebagai root pada VM Fedora/RHEL-compatible baru: rpm-lifecycle.sh --disposable-vm SERVER.rpm AGENT.rpm ISSUER UPDATE_PACKAGE' >&2
    exit 2
fi
server_rpm=$(realpath -- "$2")
agent_rpm=$(realpath -- "$3")
issuer=$(realpath -- "$4")
update_package=$(realpath -- "$5")
test_dir=$(dirname -- "$(realpath -- "$0")")
[[ $(rpm -qp --qf '%{NAME}' "$server_rpm") == heemalscan-server ]]
[[ $(rpm -qp --qf '%{NAME}' "$agent_rpm") == heemalscan-agent ]]
[[ -d /run/systemd/system ]] || { echo 'VM harus menjalankan systemd.' >&2; exit 2; }
# shellcheck source=/dev/null
. /etc/os-release
case "${ID:-}" in
    fedora|rhel|centos|rocky|almalinux) ;;
    *) echo "Distribusi tidak didukung: ${ID:-tidak diketahui}" >&2; exit 2 ;;
esac
for path in /etc/heemalscan-{server,agent} /var/lib/heemalscan-{server,agent} /srv/heemalscan-package-fixture; do
    [[ ! -e "$path" && ! -L "$path" ]] || { echo "Fixture memerlukan host baru: $path" >&2; exit 2; }
done
for role in server agent; do
    ! rpm -q "heemalscan-$role" >/dev/null 2>&1 || { echo 'Hapus instalasi fixture sebelumnya.' >&2; exit 2; }
done

if [[ ! -f /var/lib/pgsql/data/PG_VERSION ]]; then
    postgresql-setup --initdb >/dev/null
fi
pg_hba=/var/lib/pgsql/data/pg_hba.conf
temporary=$(mktemp)
{
    printf 'host all all 127.0.0.1/32 scram-sha-256\n'
    cat "$pg_hba"
} >"$temporary"
install -m 0600 -o postgres -g postgres "$temporary" "$pg_hba"
rm -f "$temporary"
systemctl enable --now postgresql.service
password=$(openssl rand -hex 24)
printf '%s\n' "CREATE ROLE heemalscan_package_fixture LOGIN PASSWORD '$password';" \
    'CREATE DATABASE heemalscan_package_fixture OWNER heemalscan_package_fixture;' |
    runuser -u postgres -- psql -Xq -v ON_ERROR_STOP=1 -d postgres

dnf install -y "$server_rpm" "$agent_rpm"
reject systemctl is-active --quiet heemalscan-server.service
reject systemctl is-active --quiet heemalscan-agent.service
systemd-analyze verify heemalscan-server.service heemalscan-agent.service heemalscan-quarantine.service

server=/etc/heemalscan-server
agent=/etc/heemalscan-agent
server_state=/var/lib/heemalscan-server
agent_state=/var/lib/heemalscan-agent
read -r HEEMALSCAN_FIXTURE_WEB_PORT HEEMALSCAN_FIXTURE_AGENT_PORT < <(python3 - <<'PY'
import socket
with socket.socket() as web, socket.socket() as agent:
    for listener in (web, agent):
        listener.bind(("127.0.0.1", 0))
    print(web.getsockname()[1], agent.getsockname()[1])
PY
)
export HEEMALSCAN_FIXTURE_WEB_PORT HEEMALSCAN_FIXTURE_AGENT_PORT
sed -i -e "s/^HEEMALSCAN_LISTEN=.*/HEEMALSCAN_LISTEN=127.0.0.1:$HEEMALSCAN_FIXTURE_WEB_PORT/" \
    -e "s/^HEEMALSCAN_AGENT_LISTEN=.*/HEEMALSCAN_AGENT_LISTEN=127.0.0.1:$HEEMALSCAN_FIXTURE_AGENT_PORT/" "$server/service.env"
ready_url="https://127.0.0.1:$HEEMALSCAN_FIXTURE_WEB_PORT/health/ready"
export PGHOST=127.0.0.1 PGUSER=heemalscan_package_fixture PGDATABASE=heemalscan_package_fixture PGSSLMODE=disable PGPASSWORD="$password"
psql -Xq -v ON_ERROR_STOP=1 -f /usr/share/heemalscan-server/migrate.sql
psql -Xq -v ON_ERROR_STOP=1 -f /usr/share/heemalscan-server/migrate.sql
printf 'HEEMALSCAN_DATABASE_URL=postgresql://%s:%s@127.0.0.1:5432/%s?sslmode=disable\n' \
    "$PGUSER" "$password" "$PGDATABASE" > "$server/db.env"
unset password
heemalscan-server-admin init --local-tls
record=$(sha256sum "$server/auth.env" "$server/pki/installation.key" "$server/tls/server.crt")
heemalscan-server-admin init --local-tls
printf '%s\n' "$record" | sha256sum -c --strict
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
openssl genpkey -algorithm Ed25519 -out "$work/signing.key"
openssl pkey -in "$work/signing.key" -pubout -out "$work/signing.pem"
install -m 0644 "$work/signing.pem" "$server/license-trust/fixture.pem"
install -m 0644 "$work/signing.pem" "$agent/fixture.pem"
install -m 0644 "$server/tls/local-ca.crt" "$agent/ca.crt"
openssl genpkey -algorithm Ed25519 -out "$work/update.key"
openssl pkey -in "$work/update.key" -pubout -out "$work/update.pem"
install -m 0644 "$work/update.pem" "$server/update-trust/fixture.pem"
install -m 0644 "$work/update.pem" "$agent/update.pem"
"$issuer" issue --registry "$work/issuer.sqlite" --private-key "$work/signing.key" --key-id fixture \
    --binding "$(heemalscan-server-admin license-binding)" --customer-id package-fixture --plan trial \
    --out "$work/fixture.license" --feature paid_rules >/dev/null
fixture_hash=$(printf "<?php echo 'HeemalScan package fixture';\n" | sha256sum | cut -d' ' -f1)
"$update_package" catalog add --registry "$work/catalog.hsreg" --source aprensec \
    --category malware --severity high --family aprensec.fixture --sha256 "$fixture_hash" >/dev/null
"$update_package" catalog build --version 2026.12.28 --out "$work/malware-hashes.txt" \
    "$work/catalog.hsreg" >/dev/null
"$update_package" pack --kind signatures --channel malware-hashes --version 2026.12.28 \
    --serial 1 --minimum-engine 0.1.0-dev \
    --released-at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --provenance fixture/aprensec \
    --key-id fixture --private-key "$work/update.key" \
    --payload "$work/malware-hashes.txt" --out "$work/catalog.hsupdate" >/dev/null
export HEEMALSCAN_TEST_CATALOG="$work/catalog.hsupdate"
heemalscan-server-admin preflight

start_center() {
    systemctl enable --now heemalscan-server.service
    for ((attempt=0; attempt<40; attempt++)); do
        if curl --noproxy '*' -fsS --cacert "$server/tls/local-ca.crt" "$ready_url" >/dev/null 2>&1; then return 0; fi
        sleep 0.5
    done
    journalctl -u heemalscan-server.service --no-pager -n 40 >&2
    return 1
}
start_center
reject curl --noproxy '*' -fsS "$ready_url" >/dev/null 2>&1
reject heemalscan-server-admin preflight

install -d -m 0755 /srv/heemalscan-package-fixture
test -z "$(find /srv/heemalscan-package-fixture -mindepth 1 -maxdepth 1 -print -quit)"
read -r device inode < <(stat -c '%d %i' /srv/heemalscan-package-fixture)
printf '{"targets":[{"target_id":"00000000-0000-4000-8000-000000000001","root_path":"/srv/heemalscan-package-fixture","device":%s,"inode":%s}]}\n' \
    "$device" "$inode" > "$agent/quarantine/targets.json"
chown root:heemalscan-quarantine "$agent/quarantine/targets.json"
chmod 0640 "$agent/quarantine/targets.json"
systemctl start heemalscan-quarantine.service
for ((attempt=0; attempt<20; attempt++)); do
    [[ ! -S /run/heemalscan-quarantine/helper.sock ]] || break
    sleep 0.2
done
[[ $(stat -c '%a:%U:%G' /run/heemalscan-quarantine/helper.sock) == 660:heemalscan-quarantine:heemalscan-agent ]]
heemalscan-server-admin issue-bootstrap | python3 "$test_dir/runtime.py" "$work/fixture.license"
[[ $(stat -c '%a:%U:%G' "$agent_state/identity/identity.json") == 600:heemalscan-agent:heemalscan-agent ]]
systemctl is-active --quiet heemalscan-agent.service
agent_identity() {
    python3 - "$agent_state/identity/identity.json" <<'PY'
import hashlib, json, sys
with open(sys.argv[1]) as state_file:
    state = json.load(state_file)
    print(hashlib.sha256((state["agent_id"] + state["key"]).encode()).hexdigest())
PY
}
identity=$(agent_identity)

printf '# existing setting\n' >> "$agent/service.env"
printf 'server fixture\n' > "$server_state/existing"
printf 'agent fixture\n' > "$agent_state/identity/existing"
chown heemalscan-agent:heemalscan-agent "$agent_state/identity/existing"
psql -Xq -v ON_ERROR_STOP=1 -c 'CREATE TABLE package_fixture (test text); INSERT INTO package_fixture VALUES ('\''retained'\'');'
dnf reinstall -y "$server_rpm" "$agent_rpm"
printf '%s\n' "$record" | sha256sum -c --strict
[[ $(agent_identity) == "$identity" && -s "$agent_state/identity/queue.sqlite" ]]
grep -qx '# existing setting' "$agent/service.env"
grep -qx 'agent fixture' "$agent_state/identity/existing"
grep -qx 'server fixture' "$server_state/existing"
start_center
systemctl start heemalscan-agent.service

dnf remove -y heemalscan-server heemalscan-agent
[[ -f "$agent_state/identity/existing" && -f "$server_state/existing" && -f "$server/auth.env" ]]
[[ ! -e /usr/bin/heemalscan-server && ! -e /usr/bin/heemalscan-agent ]]
[[ ! -e /etc/systemd/system/multi-user.target.wants/heemalscan-server.service ]]
reject systemctl is-active --quiet heemalscan-server.service
reject systemctl is-active --quiet heemalscan-agent.service
reject systemctl is-active --quiet heemalscan-quarantine.service

# RPM removal keeps configuration and state; manual purge mirrors dpkg purge checks.
rm -rf -- "$agent" "$server" "$agent_state" "$server_state"
[[ ! -e "$agent" && ! -e "$server" && ! -e "$agent_state" && ! -e "$server_state" ]]
[[ $(psql -XqAt -v ON_ERROR_STOP=1 -c 'select test from package_fixture') == retained ]]
[[ $(psql -XqAt -v ON_ERROR_STOP=1 -c 'select max(version) from heemalscan.schema_migrations') -ge 15 ]]
echo 'PASS: instalasi RPM, preflight, TLS, PostgreSQL, systemd, katalog, pemasangan ulang, remove, dan purge manual.'
