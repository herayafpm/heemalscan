#!/bin/bash
# Menjalankan rpm-lifecycle.sh pada VM KVM Fedora sekali pakai.
set -euo pipefail

if [[ $# != 1 || $EUID != 0 ]]; then
    echo 'Gunakan sebagai root: rpm-vm-run.sh FEDORA_CLOUD_IMAGE' >&2
    exit 2
fi
image=$(realpath -- "$1")
repo=$(realpath -- "$(dirname -- "$0")/../..")
port=${HEEMALSCAN_VM_SSH_PORT:-2239}
for command in qemu-system-x86_64 qemu-img cloud-localds ssh ssh-keygen tar; do
    command -v "$command" >/dev/null || { echo "Perintah tidak tersedia: $command" >&2; exit 2; }
done
[[ -r /dev/kvm ]] || { echo 'KVM tidak tersedia.' >&2; exit 2; }
shopt -s nullglob
server_rpms=("$repo"/dist/rpm/heemalscan-server-*.x86_64.rpm)
agent_rpms=("$repo"/dist/rpm/heemalscan-agent-*.x86_64.rpm)
shopt -u nullglob
[[ ${#server_rpms[@]} == 1 && ${#agent_rpms[@]} == 1 ]] ||
    { echo 'Bangun paket RPM x86_64 terlebih dahulu.' >&2; exit 2; }
for file in dist/issuer/linux-amd64/heemalscan-license-issuer dist/issuer/linux-amd64/heemalscan-update-package; do
    [[ -f "$repo/$file" ]] || { echo "Bangun artefak dulu: $file" >&2; exit 2; }
done

work=$(mktemp -d /var/tmp/heemalscan-rpm-vm.XXXXXXXX)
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
EOF
printf 'instance-id: heemalscan-rpm-vm\nlocal-hostname: heemalscan-rpm-vm\n' > meta-data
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
    if vm 'cloud-init status --wait >/dev/null 2>&1; command -v dnf >/dev/null' 2>/dev/null; then
        ready=true
        break
    fi
    sleep 5
done
"$ready" || { echo 'VM tidak siap dalam 10 menit.' >&2; exit 1; }
vm 'head -n 1 /etc/os-release; uname -r; getenforce 2>/dev/null || true'
vm 'sudo dnf install -y postgresql-server postgresql python3 curl openssl tar >/tmp/dnf-install.log 2>&1 || { tail -n 40 /tmp/dnf-install.log; exit 1; }'

files=(tests/packaging dist/rpm dist/issuer/linux-amd64/heemalscan-license-issuer dist/issuer/linux-amd64/heemalscan-update-package)
tar -C "$repo" -cf - "${files[@]}" | vm 'mkdir -p ~/hs && tar -C ~/hs -xf -'
vm "cd ~/hs && sudo bash tests/packaging/rpm-lifecycle.sh --disposable-vm \
    ${server_rpms[0]#"$repo/"} ${agent_rpms[0]#"$repo/"} \
    dist/issuer/linux-amd64/heemalscan-license-issuer dist/issuer/linux-amd64/heemalscan-update-package"
vm 'sudo systemctl poweroff' || true
status=0
