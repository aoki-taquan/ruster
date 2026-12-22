#!/usr/bin/env bash
# Runs every netns test on AF_XDP and on AF_PACKET and says which failed. What a
# failed test printed is kept in a directory named at the end.
# Run as root, after `cargo build`:  sudo scripts/netns-all.sh [target/debug]
set -uo pipefail
bin=${1:-target/debug}
here=$(dirname "$(realpath "$0")")
failed=()
logs=$(mktemp -d /tmp/ruster-netns-all.XXXXXX)
for backend in af-xdp af-packet; do
  for test in "$here"/netns-*.sh; do
    name=$(basename "$test" .sh)
    [[ "$name" == netns-all ]] && continue
    log=$logs/$backend-$name.log
    FE_BACKEND=$backend bash "$test" "$bin" >"$log" 2>&1
    status=$?
    if (( status == 0 )); then
      rm -f "$log"
      echo "pass  $backend $name"
    elif (( status == 77 )); then
      # The software it needs is not there (BIRD_RS for bird-rs).
      rm -f "$log"
      echo "skip  $backend $name"
    else
      echo "FAIL  $backend $name"
      failed+=("$backend $name")
    fi
  done
done
# The skeleton again with two forwarding workers on two queues, pinned and
# polling.
log=$logs/af-xdp-netns-skeleton-2-workers.log
if FE_BACKEND=af-xdp FE_WORKERS=2 FE_EXTRA="--cpus 0,1 --busy-poll" bash "$here/netns-skeleton.sh" "$bin" >"$log" 2>&1; then
  rm -f "$log"
  echo "pass  af-xdp netns-skeleton (2 workers)"
else
  echo "FAIL  af-xdp netns-skeleton (2 workers)"
  failed+=("af-xdp netns-skeleton (2 workers)")
fi
(( ${#failed[@]} == 0 )) || { echo "failed: ${failed[*]} (what they printed: $logs)"; exit 1; }
rmdir "$logs"
echo "all passed"
