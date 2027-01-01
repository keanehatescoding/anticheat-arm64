#!/bin/bash
# privsep_test.sh — the restricted parser processes (#180), for real.
# Needs root, to have privileges to give up, but no kernel module:
#
#   make privsep-test daemon mock && sudo ./test/privsep_test.sh
#
# Runs test/privsep_test, then checks that the daemon binary itself
# uses such processes.
set -u

cd "$(dirname "$0")/.." || exit 1

if [ "$(id -u)" -ne 0 ]; then
    echo "privsep_test.sh must run as root" >&2
    exit 1
fi

./test/privsep_test || exit 1

dir=$(mktemp -d /tmp/ac_privsep_cli_XXXXXX) || exit 1
trap 'rm -rf "$dir"' EXIT
# As installed: other users, and so the restricted processes, can't read it.
install -m 0711 anticheat "$dir/anticheat" || exit 1
echo '{"layer":{"name":"VK_LAYER_AC_CLI","library_path":"/ac-cli.so"}}' > "$dir/a.json"

# The CLI scans itself: after `exec` this pid is the scanner. "required" means
# that it can't have parsed the manifest without a worker.
# shellcheck disable=SC2016
out=$(env LD_PRELOAD="$PWD/test/libmock_anticheat.so" AC_MOCK_ROOT=1 \
          AC_MOCK_STATE="$dir/state" AC_PRIVSEP=required \
          VK_IMPLICIT_LAYER_PATH="$dir" \
          VK_LAYER_PATH=/ac-cli-layers AC_CLI="$dir/anticheat" \
          bash -c 'exec "$AC_CLI" scan --pid $BASHPID --check-implicit-layers --check-hooks --check-preload --check-vklayers' 2>&1)
rc=$?
if [ "$rc" -eq 0 ] &&
   grep -qF "manifests parsed in: restricted process, required" <<< "$out" &&
   grep -qF "symbols parsed in: restricted process, required" <<< "$out" &&
   [ "$(grep -cF "Environment read in: restricted process, required" <<< "$out")" -eq 2 ] &&
   grep -qF "libmock_anticheat.so" <<< "$out" &&
   grep -qF "/ac-cli-layers" <<< "$out" &&
   grep -qF "VK_LAYER_AC_CLI -> /ac-cli.so" <<< "$out" &&
   ! grep -qF "inconclusive" <<< "$out"; then
    echo "PASS: ./anticheat parses in restricted processes"
else
    echo "FAIL: ./anticheat did not use a restricted process (rc=$rc):"
    printf '%s\n' "$out"
    exit 1
fi
