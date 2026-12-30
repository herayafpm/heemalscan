#!/bin/bash
# Menguji upgrade rilis nyata di VM KVM sekali pakai, misalnya paket v0.13.0 ke v0.14.0.
set -euo pipefail

if [[ $# != 3 || $EUID != 0 ]]; then
    echo 'Gunakan sebagai root: release-upgrade-vm.sh CLOUD_IMAGE DIREKTORI_PAKET_LAMA DIREKTORI_PAKET_BARU' >&2
    exit 2
fi
image=$(realpath -- "$1")
old_dir=$(realpath -- "$2")
new_dir=$(realpath -- "$3")
repo=$(realpath -- "$(dirname -- "$0")/../..")
port=${HEEMALSCAN_VM_SSH_PORT:-2235}
for command in qemu-system-x86_64 qemu-img cloud-localds ssh ssh-keygen tar dpkg-deb; do
    command -v "$command" >/dev/null || { echo "Perintah tidak tersedia: $command" >&2; exit 2; }
done
[[ -r /dev/kvm ]] || { echo 'KVM tidak tersedia.' >&2; exit 2; }
old_server=$(find "$old_dir" -maxdepth 1 -name 'heemalscan-server_*_amd64.deb' -print -quit)
old_agent=$(find "$old_dir" -maxdepth 1 -name 'heemalscan-agent_*_amd64.deb' -print -quit)
new_server=$(find "$new_dir" -maxdepth 1 -name 'heemalscan-server_*_amd64.deb' -print -quit)
new_agent=$(find "$new_dir" -maxdepth 1 -name 'heemalscan-agent_*_amd64.deb' -print -quit)
issuer=$(find "$new_dir" -maxdepth 1 -name 'heemalscan-license-issuer' -print -quit)
update_package=$(find "$new_dir" -maxdepth 1 -name 'heemalscan-update-package' -print -quit)
for file in "$old_server" "$old_agent" "$new_server" "$new_agent" "$issuer" "$update_package"; do
    [[ -n $file && -f $file ]] || { echo 'Paket .deb server/agent serta issuer/update-package diperlukan.' >&2; exit 2; }
done
old_version=$(dpkg-deb -f "$old_server" Version)
new_version=$(dpkg-deb -f "$new_server" Version)
[[ $(dpkg-deb -f "$old_agent" Version) == "$old_version" && $(dpkg-deb -f "$new_agent" Version) == "$new_version" ]]
[[ $old_version != "$new_version" ]]

work=$(mktemp -d /var/tmp/heemalscan-release-upgrade.XXXXXXXX)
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
printf 'instance-id: heemalscan-release-upgrade\nlocal-hostname: heemalscan-release-upgrade\n' > meta-data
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
tar -C "$repo" -cf - tests/packaging/release-upgrade.sh tests/packaging/release-upgrade-runtime.py | vm 'mkdir -p ~/hs && tar -C ~/hs -xf -'
tar -C "$old_dir" -cf - . | vm 'mkdir -p ~/old && tar -C ~/old -xf -'
tar -C "$new_dir" -cf - . | vm 'mkdir -p ~/new && tar -C ~/new -xf -'
vm "chmod +x ~/new/heemalscan-license-issuer ~/new/heemalscan-update-package && sudo bash ~/hs/tests/packaging/release-upgrade.sh --disposable-vm \
    ~/old/$(basename "$old_server") ~/old/$(basename "$old_agent") \
    ~/new/$(basename "$new_server") ~/new/$(basename "$new_agent") \
    '$old_version' '$new_version' ~/new/heemalscan-license-issuer ~/new/heemalscan-update-package"
vm 'sudo systemctl poweroff' || true
status=0
