#!/usr/bin/env bash
set -euo pipefail
umask 077
if (( $# != 1 )); then
  echo 'Usage: bash tests/benchmark/prepare-center.sh FIXTURE_DIR' >&2
  exit 2
fi
lab=$(realpath -- "$1")
cd -- "$(dirname -- "$0")/../.."
[[ -f $lab/ready && ! -e $lab/license.key ]]
sshvm=(ssh -p "$(cat "$lab/0/port")" -i "$lab/ssh" -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=5
  -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$lab/known" ubuntu@127.0.0.1)
[[ $("${sshvm[@]}" hostname) == heemalscan-bench-0 ]]
install -m0755 dist/issuer/linux-amd64/{heemalscan-license-issuer,heemalscan-update-package} "$lab/"
openssl genpkey -algorithm Ed25519 -out "$lab/license.key"
openssl pkey -in "$lab/license.key" -pubout -out "$lab/license.pem"
openssl genpkey -algorithm Ed25519 -out "$lab/update.key"
openssl pkey -in "$lab/update.key" -pubout -out "$lab/update.pem"
openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -sha256 -days 7 \
  -subj '/CN=HeemalScan benchmark CA' -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
  -addext 'keyUsage=critical,keyCertSign' -keyout "$lab/tls-ca.key" -out "$lab/tls-ca.crt"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -subj '/CN=heemalscan-benchmark' \
  -keyout "$lab/server.key" -out "$lab/server.csr"
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
  'extendedKeyUsage=serverAuth' 'subjectAltName=IP:127.0.0.1,IP:10.127.27.1' > "$lab/tls.extensions"
openssl x509 -req -in "$lab/server.csr" -CA "$lab/tls-ca.crt" -CAkey "$lab/tls-ca.key" \
  -days 7 -sha256 -extfile "$lab/tls.extensions" -out "$lab/server.crt"

pass_file=$(mktemp "$lab/pg-pass.XXXXXXXX")
openssl rand -hex 24 > "$pass_file"
"${sshvm[@]}" sudo bash -s <<'GUEST'
set -euo pipefail
systemctl start postgresql.service
heemalscan-server-admin init
sed -i 's/^HEEMALSCAN_AGENT_LISTEN=.*/HEEMALSCAN_AGENT_LISTEN=10.127.27.1:8443/' /etc/heemalscan-server/service.env
GUEST
for name in server.crt server.key; do
  "${sshvm[@]}" "sudo install -m 0640 -o root -g heemalscan-server /dev/stdin /etc/heemalscan-server/tls/$name" < "$lab/$name"
done
for category in license update; do
  "${sshvm[@]}" "sudo install -m 0644 /dev/stdin /etc/heemalscan-server/$category-trust/fixture.pem" < "$lab/$category.pem"
done
{
  printf 'CREATE ROLE heemalscan_bench LOGIN PASSWORD '\''%s'\'';\n' "$(cat "$pass_file")"
  printf 'CREATE DATABASE heemalscan_bench OWNER heemalscan_bench;\n'
} | "${sshvm[@]}" sudo runuser -u postgres -- psql -Xq -v ON_ERROR_STOP=1 -d postgres
{
  printf 'HEEMALSCAN_DATABASE_URL=postgresql://heemalscan_bench:%s@127.0.0.1:5432/heemalscan_bench?sslmode=disable\n' "$(cat "$pass_file")"
} | "${sshvm[@]}" sudo install -m 0600 /dev/stdin /etc/heemalscan-server/db.env
rm -f -- "$pass_file"
"${sshvm[@]}" sudo bash -s <<'GUEST'
set -euo pipefail
source /etc/heemalscan-server/db.env
psql "$HEEMALSCAN_DATABASE_URL" -Xq -v ON_ERROR_STOP=1 -f /usr/share/heemalscan-server/migrate.sql
heemalscan-server-admin preflight
systemctl start heemalscan-server.service
GUEST
binding=$("${sshvm[@]}" sudo heemalscan-server-admin license-binding)
expires=$(date -u -d '+7 days' +%FT%TZ)
"$lab/heemalscan-license-issuer" issue --registry "$lab/license.sqlite" --private-key "$lab/license.key" \
  --key-id fixture --binding "$binding" --customer-id benchmark-fixture --plan subscription --max-agents 5 \
  --updates-until "$expires" --expires-at "$expires" --feature paid_rules --out "$lab/fixture.license" >/dev/null
python3 -B - "$lab" <<'PY'
import hashlib, json, sys
from pathlib import Path
lab = Path(sys.argv[1])
sys.path.insert(0, str(Path('tests/benchmark').resolve()))
from probe import MARKER, MARKER_MIB
rules = json.loads(Path('internal/detect/baseline.json').read_text())
rules['version'] = '1.0.27'
rules['rules'].append(dict(id='fixture.hs027.sha256', kind='sha256', sha256=hashlib.sha256(MARKER).hexdigest(),
    category='malware', severity='critical', confidence='high', action='quarantine_candidate', evidence='hs027_synthetic'))
(lab / 'rules.json').write_text(json.dumps(rules, separators=(',', ':')))
rules['version'] = '1.0.28'
rules['rules'].append(dict(id='fixture.hs027.sha256_mib', kind='sha256', sha256=hashlib.sha256(MARKER_MIB).hexdigest(),
    category='malware', severity='critical', confidence='high', action='quarantine_candidate', evidence='hs027_synthetic'))
(lab / 'quarantine-rules.json').write_text(json.dumps(rules, separators=(',', ':')))
PY
"$lab/heemalscan-update-package" pack --kind rules --channel baseline --version 1.0.27 --serial 1 \
  --released-at "$(date -u +%FT%TZ)" --minimum-engine 0.1.0-dev --provenance tests/benchmark/hs027 \
  --key-id fixture --payload "$lab/rules.json" --private-key "$lab/update.key" --out "$lab/fixture.hsupdate"
"$lab/heemalscan-update-package" pack --kind rules --channel baseline --version 1.0.28 --serial 2 \
  --released-at "$(date -u +%FT%TZ)" --minimum-engine 0.1.0-dev --provenance tests/benchmark/hs027 \
  --key-id fixture --payload "$lab/quarantine-rules.json" --private-key "$lab/update.key" --out "$lab/quarantine.hsupdate"
"${sshvm[@]}" sudo heemalscan-server-admin issue-bootstrap > "$lab/bootstrap.json"
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
"${sshvm[@]}" -o ExitOnForwardFailure=yes -M -S "$lab/dashboard.sock" -L "127.0.0.1:$port:127.0.0.1:8080" -fN
printf 'https://127.0.0.1:%s\n' "$port" > "$lab/dashboard"
curl -fsS --cacert "$lab/tls-ca.crt" "$(cat "$lab/dashboard")/health/ready" >/dev/null
printf 'Center ready\n'
