#!/bin/bash
# Menjalankan seluruh binary uji -race pada VM KVM sekali pakai Ubuntu 26.04.
set -euo pipefail

if [[ $# -ne 2 || $EUID -ne 0 ]]; then
    echo 'Gunakan sebagai root: tests/security/vm-race.sh CLOUD_IMAGE RACE_FIXTURE_DIR' >&2
    exit 2
fi
image=$(realpath -- "$1")
fixtures=$(realpath -- "$2")
port=${HEEMALSCAN_VM_SSH_PORT:-2247}
for command in qemu-system-x86_64 qemu-img cloud-localds ssh ssh-keygen tar; do
    command -v "$command" >/dev/null || { echo "Perintah tidak tersedia: $command" >&2; exit 2; }
done
[[ -r /dev/kvm ]] || { echo 'KVM tidak tersedia.' >&2; exit 2; }
[[ -r "$fixtures/names.txt" ]] || { echo "Fixture tidak lengkap: $fixtures/names.txt" >&2; exit 2; }

work=$(mktemp -d /var/tmp/heemalscan-race-vm.XXXXXXXX)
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
package_update: true
packages: [python3, curl, openssl]
EOF
printf 'instance-id: heemalscan-race-vm\nlocal-hostname: heemalscan-race-vm\n' > meta-data
cloud-localds seed.iso user-data meta-data
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 4096 \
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
tar -C "$fixtures" -cf - . | vm 'mkdir -p ~/race && tar -C ~/race -xf -'
vm 'sudo bash -s' <<'EOF'
set -euo pipefail
cd /home/tester/race
chmod -R a+rx /home/tester/race
while read -r name; do
    echo "=== $name ==="
    "/home/tester/race/$name.test" -test.count=1 -test.timeout=120s
done < names.txt
echo 'PASS: semua uji race Go lulus pada VM Ubuntu 26.04.'
EOF
vm 'sudo systemctl poweroff' || true
status=0
