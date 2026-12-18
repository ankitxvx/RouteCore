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
