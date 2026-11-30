#!/usr/bin/env bash
set -euo pipefail

if (( $# != 2 || EUID != 0 )); then
  printf 'Usage: sudo bash tests/corpus/sandbox.sh WORKER_BIN AGENTCLIENT_TEST_BIN\n' >&2
  exit 2
fi

work=$(mktemp -d /var/tmp/heemalscan-corpus.XXXXXXXX)
cgroup=
cleanup() {
  rm -f -- "$work/heemalscan-worker" "$work/agentclient.test"
  rmdir -- "$work"
  if [[ -n $cgroup ]]; then
    rmdir -- "$cgroup"
  fi
}
trap cleanup EXIT

install -m 0755 -- "$1" "$work/heemalscan-worker"
install -m 0755 -- "$2" "$work/agentclient.test"
candidate=/sys/fs/cgroup/${work##*/}
mkdir -- "$candidate"
cgroup=$candidate
printf '+cpu +memory +pids\n' > "$cgroup/cgroup.subtree_control"

# Use the disk-backed workspace for fixtures so a small /tmp tmpfs does not trip the reserve.
TMPDIR="$work" HEEMALSCAN_TEST_WORKER_BIN="$work/heemalscan-worker" \
  HEEMALSCAN_TEST_CGROUP_PARENT="$cgroup" \
  "$work/agentclient.test" -test.run '^TestDetectionCorpus$' -test.v
