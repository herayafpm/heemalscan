#!/bin/bash
# Memvalidasi jalur dpkg manual: agent berskema spool 8 dimigrasikan ke skema 10.
set -euo pipefail

if [[ $# -ne 3 || $EUID -ne 0 ]]; then
    echo 'Gunakan sebagai root: tests/packaging/vm-spool-migration.sh CLOUD_IMAGE OLD_AGENT_DEB NEW_AGENT_DEB' >&2
    exit 2
fi
image=$(realpath -- "$1")
old=$(realpath -- "$2")
new=$(realpath -- "$3")
port=${HEEMALSCAN_VM_SSH_PORT:-2248}
for command in qemu-system-x86_64 qemu-img cloud-localds ssh ssh-keygen scp; do
    command -v "$command" >/dev/null || { echo "Perintah tidak tersedia: $command" >&2; exit 2; }
done
[[ -r /dev/kvm ]] || { echo 'KVM tidak tersedia.' >&2; exit 2; }

work=$(mktemp -d /var/tmp/heemalscan-spool-vm.XXXXXXXX)
status=1
cleanup() {
    if [[ -f "$work/qemu.pid" ]]; then kill "$(cat "$work/qemu.pid")" 2>/dev/null || true; fi
    if [[ $status == 0 ]]; then rm -rf -- "$work"; else echo "VM gagal; disk disimpan di $work" >&2; fi
}
trap cleanup EXIT
cd -- "$work"
ssh-keygen -q -t ed25519 -N '' -f key
qemu-img create -q -f qcow2 -F qcow2 -b "$image" disk.qcow2 16G
cat > user-data <<EOF
#cloud-config
users:
  - name: tester
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $(cat key.pub)
package_update: false
EOF
printf 'instance-id: heemalscan-spool-vm\nlocal-hostname: heemalscan-spool-vm\n' > meta-data
cloud-localds seed.iso user-data meta-data
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 \
    -drive file=disk.qcow2,if=virtio -drive file=seed.iso,if=virtio,format=raw \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-net-pci,netdev=n0 \
    -serial file:serial.log -monitor none -display none -daemonize -pidfile qemu.pid

vm() {
    ssh -q -i "$work/key" -p "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=5 tester@127.0.0.1 "$@"
}
ready=false
for ((attempt = 0; attempt < 120; attempt++)); do
    if vm 'cloud-init status --wait >/dev/null 2>&1; true' 2>/dev/null; then ready=true; break; fi
    sleep 5
done
"$ready" || { echo 'VM tidak siap dalam 10 menit.' >&2; exit 1; }
vm 'head -n 1 /etc/os-release; uname -r'
scp -q -i "$work/key" -P "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$old" tester@127.0.0.1:/home/tester/old.deb
scp -q -i "$work/key" -P "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$new" tester@127.0.0.1:/home/tester/new.deb
vm 'sudo bash -s' <<'EOF'
set -euo pipefail
cd /home/tester
sudo DEBIAN_FRONTEND=noninteractive dpkg -i old.deb >/dev/null || sudo apt-get install -f -y
[[ $(/usr/bin/heemalscan-agent --spool-version) == 8 ]]
install -d -m 0700 state
cat > state/identity.json <<'JSON'
{"server":"https://127.0.0.1:1","agent_id":"11111111-1111-4111-8111-111111111111","agent_ca":"","certificate":"","key":"","heartbeat_sequence":0}
JSON
chmod 0600 state/identity.json
set +e
/usr/bin/heemalscan-agent sync --state-dir "$PWD/state" >/tmp/old-sync.log 2>&1
set -e
python3 - <<'PY'
import sqlite3
db = sqlite3.connect('state/queue.sqlite')
assert db.execute('PRAGMA user_version').fetchone()[0] == 8, 'old package did not create schema 8'
assert db.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='lease'").fetchone()[0] == 1
print('old schema 8 queue created')
PY
sudo DEBIAN_FRONTEND=noninteractive dpkg -i new.deb >/dev/null
[[ $(/usr/bin/heemalscan-agent --spool-version) == 10 ]]
set +e
/usr/bin/heemalscan-agent sync --state-dir "$PWD/state" >/tmp/new-sync.log 2>&1
set -e
python3 - <<'PY'
import sqlite3
db = sqlite3.connect('state/queue.sqlite')
assert db.execute('PRAGMA user_version').fetchone()[0] == 10, 'new package did not migrate to schema 10'
assert db.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='leases'").fetchone()[0] == 1
assert db.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='lease'").fetchone()[0] == 0
assert db.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='git_blob_cache'").fetchone()[0] == 1
print('PASS: dpkg manual path migrates agent spool schema 8 to 10')
PY
EOF
vm 'sudo systemctl poweroff' || true
status=0
