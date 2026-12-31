#!/bin/bash
# Menjalankan lifecycle.sh pada VM KVM sekali pakai yang dibuat dari cloud image Ubuntu 26.04.
# lifecycle.sh memasang paket ke sistem dan mode upgrade tidak membersihkannya, jadi jangan
# menjalankannya langsung pada host pengembangan.
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 || $EUID != 0 ]]; then
    echo 'Gunakan sebagai root: vm-run.sh CLOUD_IMAGE [DIREKTORI_FIXTURE_UPGRADE]' >&2
    exit 2
fi
image=$(realpath -- "$1")
fixtures=${2:+$(realpath -- "$2")}
repo=$(realpath -- "$(dirname -- "$0")/../..")
port=${HEEMALSCAN_VM_SSH_PORT:-2235}
for command in qemu-system-x86_64 qemu-img cloud-localds ssh ssh-keygen tar; do
    command -v "$command" >/dev/null || { echo "Perintah tidak tersedia: $command" >&2; exit 2; }
done
[[ -r /dev/kvm ]] || { echo 'KVM tidak tersedia.' >&2; exit 2; }
for file in dist/deb/heemalscan-server_0.17.0_amd64.deb dist/deb/heemalscan-agent_0.17.0_amd64.deb \
    dist/issuer/linux-amd64/heemalscan-license-issuer dist/issuer/linux-amd64/heemalscan-update-package; do
    [[ -f "$repo/$file" ]] || { echo "Bangun artefak dulu: $file" >&2; exit 2; }
done
if [[ -n $fixtures ]]; then
    [[ -f "$fixtures/migration-base" && -x "$fixtures/heemalscan-update-package" ]] ||
        { echo 'Direktori fixture harus berisi hasil build-upgrade-fixtures.sh dan heemalscan-update-package.' >&2; exit 2; }
fi

work=$(mktemp -d /var/tmp/heemalscan-vm.XXXXXXXX)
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
packages: [postgresql, python3, curl, openssl, git, openssh-client, openssh-server]
EOF
printf 'instance-id: heemalscan-vm\nlocal-hostname: heemalscan-vm\n' > meta-data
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
    if vm 'cloud-init status --wait >/dev/null 2>&1; test -x /usr/bin/psql' 2>/dev/null; then
        ready=true
        break
    fi
    sleep 5
done
"$ready" || { echo 'VM tidak siap dalam 10 menit.' >&2; exit 1; }
vm 'head -n 1 /etc/os-release; uname -r; psql --version'

files=(tests/packaging dist/deb dist/issuer/linux-amd64/heemalscan-license-issuer dist/issuer/linux-amd64/heemalscan-update-package)
tar -C "$repo" -cf - "${files[@]}" | vm 'mkdir -p ~/hs && tar -C ~/hs -xf -'
upgrade=
if [[ -n $fixtures ]]; then
    tar -C "$fixtures" -cf - . | vm 'mkdir -p ~/upgrade && tar -C ~/upgrade -xf -'
    # $HOME sengaja diperluas di VM, bukan di host.
    # shellcheck disable=SC2016
    upgrade='HEEMALSCAN_TEST_UPGRADE=$HOME/upgrade'
fi
backup=
if [[ ${HEEMALSCAN_TEST_BACKUP:-} == 1 ]]; then backup='HEEMALSCAN_TEST_BACKUP=1'; fi
git_test=
if [[ ${HEEMALSCAN_TEST_GIT:-} == 1 ]]; then git_test='HEEMALSCAN_TEST_GIT=1'; fi
vm "cd ~/hs && sudo env $upgrade $backup $git_test bash tests/packaging/lifecycle.sh --disposable-vm \
    dist/deb/heemalscan-server_0.17.0_amd64.deb dist/deb/heemalscan-agent_0.17.0_amd64.deb \
    dist/issuer/linux-amd64/heemalscan-license-issuer dist/issuer/linux-amd64/heemalscan-update-package"
vm 'sudo systemctl poweroff' || true
status=0
