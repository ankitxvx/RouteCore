#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
bin=${ROUTECORE_BIN:-build/routecore}
export ROUTECORE_SOCKET="routecore-demo-$$"
pids=()
cleanup() {
  for pid in "${pids[@]}"; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
  done
}
trap cleanup EXIT
if [[ ${1:-} == --explain ]]; then
  ROUTECORE_SOCKET="$ROUTECORE_SOCKET-preferred" "$bin" run examples/peer.conf &
  preferred=$!
  pids+=("$preferred")
  ROUTECORE_SOCKET="$ROUTECORE_SOCKET-backup" "$bin" run examples/backup.conf &
  pids+=("$!")
  "$bin" run examples/dual-peer.conf &
  pids+=("$!")

  wait_for_paths() {
    local result
    for _ in {1..80}; do
      result=$("$bin" show bgp explain 198.51.100.42 2>/dev/null) || result=""
      if [[ $result == *"candidates $1 "* && $result == *"Primary  $2 "* ]]; then
        printf '%s\n' "$result"
        return
      fi
      sleep 0.1
    done
    echo "Expected $1 paths with primary $2. Check ports 11790–11792." >&2
    return 1
  }
  echo "Both peers advertise 198.51.100.0/24"
  wait_for_paths 2 127.0.0.2
  echo "Stopping the preferred peer"
  kill "$preferred"
  wait "$preferred"
  pids=("${pids[@]:1}")
  wait_for_paths 1 127.0.0.3
  exit 0
fi
ROUTECORE_SOCKET="$ROUTECORE_SOCKET-peer" "$bin" run examples/peer.conf &
pids+=("$!")
"$bin" run examples/routecore.conf &
pids+=("$!")
for _ in {1..60}; do
  if "$bin" show bgp routes 2>/dev/null | grep -q '198.51.100.0/24'; then
    "$bin" show bgp summary
    "$bin" show bgp routes
    "$bin" show statistics
    exit 0
  fi
  sleep 0.1
done
echo "No route learned. Check loopback ports 11790 and 11791." >&2
exit 1
