#!/bin/bash
# Menjalankan suite keamanan HS026 pada VM KVM sekali pakai dari cloud image Ubuntu 26.04.
set -euo pipefail

if [[ $# -ne 2 || $EUID -ne 0 ]]; then
    echo 'Gunakan sebagai root: tests/security/vm-run.sh CLOUD_IMAGE FIXTURE_DIR' >&2
    exit 2
fi
image=$(realpath -- "$1")
fixtures=$(realpath -- "$2")
repo=$(realpath -- "$(dirname -- "$0")/../..")
port=${HEEMALSCAN_VM_SSH_PORT:-2236}
for command in qemu-system-x86_64 qemu-img cloud-localds ssh ssh-keygen tar; do
    command -v "$command" >/dev/null || { echo "Perintah tidak tersedia: $command" >&2; exit 2; }
done
[[ -r /dev/kvm ]] || { echo 'KVM tidak tersedia.' >&2; exit 2; }
for binary in server.test advisories.test agentclient.test workerbox.test targetwatch.test quarantineipc.test filepipe.test detect.test backup.test licensing.test issuer.test updatepkg.test notify.test heemalscan-agent heemalscan-worker migrate.sql; do
    [[ -f "$fixtures/$binary" ]] || { echo "Fixture tidak lengkap: $fixtures/$binary" >&2; exit 2; }
done

work=$(mktemp -d /var/tmp/heemalscan-security-vm.XXXXXXXX)
status=1
cleanup() {
    if [[ -f "$work/qemu.pid" ]]; then kill "$(cat "$work/qemu.pid")" 2>/dev/null || true; fi
    if [[ $status == 0 ]]; then
        rm -rf -- "$work"
    else
        echo "VM gagal; log serial dan disk disimpan di $work" >&2
    fi
}
trap cleanup EXIT
cd -- "$work"
ssh-keygen -q -t ed25519 -N '' -f key
qemu-img create -q -f qcow2 -F qcow2 -b "$image" disk.qcow2 24G
cat > user-data <<EOF
#cloud-config
users:
  - name: tester
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys:
      - $(cat key.pub)
package_update: true
packages: [postgresql, python3, curl, openssl, util-linux]
EOF
printf 'instance-id: heemalscan-security-vm\nlocal-hostname: heemalscan-security-vm\n' > meta-data
cloud-localds seed.iso user-data meta-data
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 3072 \
    -drive file=disk.qcow2,if=virtio -drive file=seed.iso,if=virtio,format=raw \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:$port-:22" -device virtio-net-pci,netdev=n0 \
    -serial file:serial.log -monitor none -display none -daemonize -pidfile qemu.pid

vm() {
    ssh -q -i "$work/key" -p "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o ConnectTimeout=5 tester@127.0.0.1 "$@"
}
ready=false
for ((attempt = 0; attempt < 120; attempt++)); do
    if vm 'cloud-init status --wait >/dev/null 2>&1; test -d /sys/fs/cgroup; test -x /usr/bin/psql' 2>/dev/null; then
        ready=true
        break
    fi
    sleep 5
done
"$ready" || { echo 'VM tidak siap dalam 10 menit.' >&2; exit 1; }
vm 'head -n 1 /etc/os-release; uname -r; psql --version'
vm 'if ! command -v pg_config >/dev/null; then sudo apt-get update -qq && (sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postgresql-server-dev-all || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postgresql-server-dev-18); fi; pg_config --bindir'

tar -C "$fixtures" -cf - . | vm 'mkdir -p ~/fixtures && tar -C ~/fixtures -xf -'
tar -C "$repo/tests/security" -cf - . | vm 'mkdir -p ~/tests-security && tar -C ~/tests-security -xf -'
online=
if [[ -n ${HEEMALSCAN_TEST_ONLINE_ADVISORIES:-} ]]; then
    online="HEEMALSCAN_TEST_ONLINE_ADVISORIES=$HEEMALSCAN_TEST_ONLINE_ADVISORIES"
fi
vm "sudo env $online bash ~/tests-security/run.sh ~/fixtures"
vm 'sudo systemctl poweroff' || true
status=0
