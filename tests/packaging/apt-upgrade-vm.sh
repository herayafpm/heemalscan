#!/bin/bash
set -euo pipefail

if [[ $# -lt 4 || $# -gt 5 || $EUID != 0 ]]; then
    echo 'Gunakan sebagai root: apt-upgrade-vm.sh CLOUD_IMAGE OLD_SERVER_DEB OLD_AGENT_DEB NEW_VERSION [REPO_URL]' >&2
    exit 2
fi
image=$(realpath -- "$1")
old_server=$(realpath -- "$2")
old_agent=$(realpath -- "$3")
new_version=$4
repo_url=${5:-https://herayafpm.github.io/heemalscan}
[[ "$new_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'NEW_VERSION bukan SemVer.' >&2; exit 2; }
[[ "$repo_url" =~ ^https://[A-Za-z0-9._/-]+$ ]] || { echo 'REPO_URL harus HTTPS tanpa query.' >&2; exit 2; }
repo=$(realpath -- "$(dirname -- "$0")/../..")
keyring="$repo/packaging/apt/heemalscan-archive-keyring.asc"
for command in qemu-system-x86_64 qemu-img cloud-localds ssh ssh-keygen tar; do
    command -v "$command" >/dev/null || { echo "Perintah tidak tersedia: $command" >&2; exit 2; }
done
[[ -r /dev/kvm ]] || { echo 'KVM tidak tersedia.' >&2; exit 2; }

port=${HEEMALSCAN_VM_SSH_PORT:-2238}
work=$(mktemp -d /var/tmp/heemalscan-apt-upgrade.XXXXXXXX)
status=1
cleanup() {
    if [[ -f "$work/qemu.pid" ]]; then kill "$(cat "$work/qemu.pid")" 2>/dev/null || true; fi
    if [[ $status == 0 ]]; then rm -rf -- "$work"; else echo "VM gagal; disimpan di $work" >&2; fi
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
packages: [ca-certificates, openssl, postgresql-client, adduser, gnupg]
EOF
printf 'instance-id: heemalscan-apt-upgrade\nlocal-hostname: heemalscan-apt-upgrade\n' > meta-data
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
    if vm 'cloud-init status --wait >/dev/null 2>&1; command -v gpg >/dev/null && command -v psql >/dev/null' 2>/dev/null; then
        ready=true
        break
    fi
    sleep 5
done
"$ready" || { echo 'VM tidak siap.' >&2; exit 1; }
mkdir -p "$work/payload"
cp "$old_server" "$work/payload/old-server.deb"
cp "$old_agent" "$work/payload/old-agent.deb"
cp "$keyring" "$work/payload/heemalscan-archive-keyring.asc"
tar -C "$work/payload" -cf - . | vm 'mkdir -p ~/upgrade && tar -C ~/upgrade -xf -'
vm "sudo env NEW_VERSION='$new_version' REPO_URL='$repo_url' bash -s" <<'EOF'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
cd /home/tester/upgrade
apt-get update
apt-get install -y ./old-server.deb ./old-agent.deb
install -d -m 0755 /etc/apt/keyrings
gpg --batch --yes --dearmor < heemalscan-archive-keyring.asc > /etc/apt/keyrings/heemalscan.gpg
echo "deb [signed-by=/etc/apt/keyrings/heemalscan.gpg] $REPO_URL stable main" > /etc/apt/sources.list.d/heemalscan.list
apt-get update
apt-get install -y heemalscan-server heemalscan-agent
[[ $(dpkg-query -W -f='${Version}' heemalscan-server) == "$NEW_VERSION" ]]
[[ $(dpkg-query -W -f='${Version}' heemalscan-agent) == "$NEW_VERSION" ]]
heemalscan-server --version | grep -F "\"version\":\"$NEW_VERSION\"" >/dev/null
heemalscan-agent --version | grep -F "\"version\":\"$NEW_VERSION\"" >/dev/null
EOF
echo "PASS: upgrade APT ke $new_version dari $repo_url."
vm 'sudo systemctl poweroff' || true
status=0
