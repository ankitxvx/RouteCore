#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
args=(--net)
if [[ $EUID != 0 ]]; then
  args+=(--user --map-root-user)
fi
exec unshare "${args[@]}" bash -ec '
  ip link set lo up
  export ROUTECORE_ISOLATED=1
  exec python3 -m pytest -q tests "$@"
' _ "$@"
