#!/usr/bin/env bash
# Re-record traces: all of them, or only those named, e.g. benign/c_build.
# Each workload runs in its own throwaway container. There is no network unless
# a workload's first line asks for it, so attack emulations only reach loopback.
set -euo pipefail
cd "$(dirname "$0")"
docker build -q -t sentinel-chain-recorder . >/dev/null
record() {
  set -euo pipefail
  local kind=$1 name=$2
  local network=none
  if [ "$(head -1 "$kind/$name.sh")" = "# network: yes" ]; then network=bridge; fi
  # Without SYS_PTRACE strace cannot read the argv of a process that changed
  # credentials, which is most of what a package manager runs.
  docker run --rm --cap-add SYS_PTRACE --network "$network" --hostname "$name" -v "$PWD:/w:ro" \
    sentinel-chain-recorder bash /w/in_container.sh "$kind/$name.sh" \
    | python3 strace_to_events.py "$name" | gzip -9n > "traces/$kind.$name.part"
  mv "traces/$kind.$name.part" "traces/$kind.$name.jsonl.gz"
  echo "$kind/$name: $(zcat "traces/$kind.$name.jsonl.gz" | wc -l) execs"
}
export -f record
[ $# -gt 0 ] || set -- benign/*.sh attack/*.sh
for f in "$@"; do echo "$(dirname "$f") $(basename "$f" .sh)"; done \
  | xargs -P 4 -L 1 bash -c 'record "$0" "$1"'
