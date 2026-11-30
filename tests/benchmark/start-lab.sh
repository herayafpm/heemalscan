#!/usr/bin/env bash
set -euo pipefail
umask 077

if (( $# != 3 )); then
  echo 'Usage: bash tests/benchmark/start-lab.sh VERIFIED_UBUNTU_IMAGE NEW_FIXTURE_DIR POSTGRES_DEB_DIR' >&2
  exit 2
fi
base=$(realpath -- "$1")
lab=$(realpath -m -- "$2")
packages=$(realpath -- "$3")
mkdir -m 0700 -- "$lab"
cd -- "$(dirname -- "$0")/../.."

cleanup() {
  local pid
  for pidfile in "$lab"/*/qemu.pid; do
    if [[ -f $pidfile ]] && read -r pid < "$pidfile" && [[ $pid =~ ^[0-9]+$ ]] &&
      grep -Fzxq -- "$pidfile" "/proc/$pid/cmdline" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
    fi
  done
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$lab/input/pg"
install -m 0644 dist/deb/heemalscan-{server,agent}_*_amd64.deb "$lab/input/"
install -m 0644 "$packages/"*.deb "$lab/input/pg/"
genisoimage -quiet -R -V HS027 -o "$lab/input.iso" "$lab/input"
ssh-keygen -q -t ed25519 -N '' -f "$lab/ssh"
port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
group_port=$(port)

for node in {0..5}; do
  directory=$lab/$node
  mkdir "$directory"
  memory=2048
  if (( node == 0 )); then memory=4096; fi
  ssh_port=$(port)
  printf '%s\n' "$ssh_port" > "$directory/port"
  mac=$(printf '52:54:00:27:00:%02x' "$node")
  cat > "$directory/cloud.yaml" <<EOF
#cloud-config
ssh_authorized_keys:
  - $(cat "$lab/ssh.pub")
package_update: false
package_upgrade: false
EOF
  printf 'instance-id: heemalscan-bench-%s\nlocal-hostname: heemalscan-bench-%s\n' "$node" "$node" > "$directory/metadata"
  cloud-localds "$directory/seed.img" "$directory/cloud.yaml" "$directory/metadata"
  qemu-img create -q -F qcow2 -f qcow2 -b "$base" "$directory/guest.qcow2" 24G
  qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m "$memory" -display none -monitor none -daemonize \
    -pidfile "$directory/qemu.pid" -serial "file:$directory/serial.log" \
    -nic "user,restrict=on,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$ssh_port-:22" \
    -netdev "socket,id=mesh,mcast=239.192.27.93:$group_port,localaddr=127.0.0.1" -device "virtio-net-pci,netdev=mesh,mac=$mac" \
    -drive "if=virtio,file=$directory/guest.qcow2,format=qcow2" \
    -drive "if=virtio,file=$directory/seed.img,format=raw,readonly=on" -cdrom "$lab/input.iso"
  printf 'VM %s booting (%s MiB)\n' "$node" "$memory"
done

configure() {
  local node=$1
  local -a sshvm=(ssh -p "$(cat "$lab/$node/port")" -i "$lab/ssh" -o BatchMode=yes -o IdentitiesOnly=yes
    -o ConnectTimeout=2 -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$lab/known" ubuntu@127.0.0.1)
  for ((attempt=0; attempt<60; attempt++)); do
    if "${sshvm[@]}" true 2>/dev/null; then break; fi
    sleep 2
  done
  "${sshvm[@]}" sudo bash -s -- "$node" <<'GUEST'
set -euo pipefail
node=$1
mac=$(printf '52:54:00:27:00:%02x' "$node")
for file in /sys/class/net/*/address; do
  if [[ $(cat "$file") == "$mac" ]]; then interface=$(basename "$(dirname "$file")"); break; fi
done
ip link set "$interface" up
ip addr add "10.127.27.$((node+1))/24" dev "$interface"
mkdir -p /mnt/hs027
mount -o ro /dev/disk/by-label/HS027 /mnt/hs027
export DEBIAN_FRONTEND=noninteractive
if (( node == 0 )); then
  dpkg -i /mnt/hs027/pg/*.deb /mnt/hs027/heemalscan-server*.deb
else
  dpkg -i /mnt/hs027/heemalscan-agent*.deb
fi
uname -r
GUEST
}

pids=()
for node in {0..5}; do
  configure "$node" > "$lab/$node/configure.log" 2>&1 &
  pids+=("$!")
done
status=0
for node in {0..5}; do
  if wait "${pids[$node]}"; then printf 'VM %s ready\n' "$node"; else tail -n 25 "$lab/$node/configure.log"; status=1; fi
done
(( status == 0 ))
touch "$lab/ready"
printf 'Lab ready at %s\n' "$lab"
while [[ ! -f $lab/stop ]]; do sleep 5; done
