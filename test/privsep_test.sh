#!/bin/bash
# privsep_test.sh — the restricted manifest parser process (#180), for real.
# Needs root, to have privileges to give up, but no kernel module:
#
#   make vklayer-privsep-test daemon mock && sudo ./test/privsep_test.sh
#
# Runs test/vklayer_privsep_test, then checks that the daemon binary itself
# parses a manifest in such a process.
set -u

cd "$(dirname "$0")/.." || exit 1

if [ "$(id -u)" -ne 0 ]; then
    echo "privsep_test.sh must run as root" >&2
    exit 1
fi

./test/vklayer_privsep_test || exit 1

dir=$(mktemp -d /tmp/ac_privsep_cli_XXXXXX) || exit 1
trap 'rm -rf "$dir"' EXIT
echo '{"name":"VK_LAYER_AC_CLI","library_path":"/ac-cli.so"}' > "$dir/a.json"

# The CLI scans itself: after `exec` this pid is the scanner. "required" means
# that it can't have parsed the manifest without a worker.
# shellcheck disable=SC2016
out=$(env LD_PRELOAD="$PWD/test/libmock_anticheat.so" AC_MOCK_ROOT=1 \
          AC_MOCK_STATE="$dir/state" AC_PRIVSEP=required \
          VK_IMPLICIT_LAYER_PATH="$dir" \
          bash -c 'exec ./anticheat scan --pid $BASHPID --check-implicit-layers' 2>&1)
rc=$?
if [ "$rc" -eq 0 ] &&
   grep -qF "parsed in: restricted process, required" <<< "$out" &&
   grep -qF "VK_LAYER_AC_CLI -> /ac-cli.so" <<< "$out" &&
   ! grep -qF "inconclusive" <<< "$out"; then
    echo "PASS: ./anticheat parses manifests in a restricted process"
else
    echo "FAIL: ./anticheat did not use a restricted process (rc=$rc):"
    printf '%s\n' "$out"
    exit 1
fi
