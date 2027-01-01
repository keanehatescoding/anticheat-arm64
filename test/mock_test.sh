#!/bin/bash
# mock_test.sh — run the daemon CLI end-to-end against a userspace mock of
# /dev/anticheat (test/libmock_anticheat.so via LD_PRELOAD).
#
# Exercises every command and code path without a kernel module or root:
#   status, protect/list/unprotect, scan (+hash baselines), syscalls
#   (clean AND compromised), modules (hidden module detection), vmcheck
#   (DMI, needs no mock -- see its own section below), events,
#   lock/unlock, and the monitoring daemon (incl. graceful SIGTERM exit).
#
# Build:  make test-mock
set -u

cd "$(dirname "$0")/.." || exit 1

export LD_PRELOAD="$PWD/test/libmock_anticheat.so"
export AC_MOCK_ROOT=1
export AC_MOCK_STATE="/tmp/ac_mock_state_$$"
export AC_BASELINE_DIR="/tmp/ac_baselines_$$"
# The mock only pretends to be root, so the restricted parser processes
# can't start here; test/privsep_test.sh covers them.
export AC_PRIVSEP=off

FAIL=0

pass() { printf '  \033[1;32mPASS\033[0m  %s\n' "$*"; }
fail() { printf '  \033[1;31mFAIL\033[0m  %s\n' "$*"; FAIL=1; }

# expect_rc <desc> <want_rc> <cmd...>
expect_rc() {
    local desc="$1" want="$2"; shift 2
    "$@" >/dev/null 2>&1
    local rc=$?
    if [ "$rc" -eq "$want" ]; then pass "$desc (rc=$rc)"; else fail "$desc (want rc=$want, got $rc)"; fi
}

# expect_out <desc> <needle> <cmd...>
expect_out() {
    local desc="$1" needle="$2"; shift 2
    local out
    out=$("$@" 2>&1)
    if printf '%s' "$out" | grep -qF "$needle"; then
        pass "$desc"
    else
        fail "$desc (missing '$needle'); output: $(printf '%s' "$out" | head -2)"
    fi
}

rm -f "$AC_MOCK_STATE"
mkdir -p "$AC_BASELINE_DIR"

# scan + hash the anticheat binary *itself*: after `exec`, the process is the
# scanner, so /proc/PID/mem is readable without ptrace privileges (yama scope).
# $BASHPID must expand inside the daemon's eval'd context, not here
# shellcheck disable=SC2016
SELFSCAN='exec ./anticheat scan --pid $BASHPID'

echo "== basic CLI =="
expect_rc  "help"                     0 ./anticheat help
expect_rc  "unknown command"          1 ./anticheat bogus

echo "== status =="
expect_rc  "status"                   0 ./anticheat status
expect_out "status: version"          "version"        ./anticheat status
expect_out "status: no missed probes"  "fork probe misses : 0" ./anticheat status
expect_out "status: missed fork probes" "fork probe misses : 3" env AC_MOCK_KRETPROBE_MISSED=1 ./anticheat status
expect_out "status: missed exec probes" "exec probe misses : 2" env AC_MOCK_KRETPROBE_MISSED=1 ./anticheat status

echo "== protect / list / unprotect =="
expect_rc  "protect --pid \$\$"        0 ./anticheat protect --pid $$
expect_out "list shows pid"            "$$"             ./anticheat list
expect_out "list shows jit=no by default" "jit=no"      ./anticheat list
expect_rc  "unprotect (before jit re-protect)" 0 ./anticheat unprotect --pid $$
expect_rc  "protect --pid \$\$ --jit"  0 ./anticheat protect --pid $$ --jit
expect_out "list shows jit=yes"        "jit=yes"        ./anticheat list
expect_rc  "re-protect --pid \$\$ (drop --jit)" 0 ./anticheat protect --pid $$
expect_out "list updates jit=no on re-protect" "jit=no" ./anticheat list
expect_rc  "protect --comm bash"      0 ./anticheat protect --comm bash
expect_rc  "unprotect"                0 ./anticheat unprotect --pid $$

echo "== protect --comm: exe-basename precision (issue #69) =="
# pid_of_comm() now prefers matching /proc/<pid>/exe's basename (the
# executable's real, untruncated name) over the raw /proc/<pid>/comm
# string (silently truncated by the kernel to TASK_COMM_LEN-1 = 15
# chars), falling back to the comm string only when /proc/<pid>/exe isn't
# usable. Exercise both paths against real background processes -- this
# scans the real /proc, not the mocked ioctl ABI, so it needs actual
# pids on disk, not just mock state.
AC_TESTBIN_DIR=$(mktemp -d "${TMPDIR:-/tmp}/ac_testbin.XXXXXX") || exit 1
# Resolve to an absolute PHYSICAL path before any fixture starts: the kernel
# reports /proc/<pid>/exe from the resolved filesystem path, so a TMPDIR like
# "/tmp/." or one that goes through a symlink would otherwise never string-
# match what readlink returns, and a perfectly healthy fixture would be
# rejected by the readiness check below. On failure, don't leak the dir.
AC_TESTBIN_REAL=$(cd "$AC_TESTBIN_DIR" && pwd -P) || { rm -rf "$AC_TESTBIN_DIR"; exit 1; }
AC_TESTBIN_DIR=$AC_TESTBIN_REAL

# Copy bash to $AC_TESTBIN_DIR/$1 and run the copy in the background (pid in
# AC_SPAWNPID) as a process that just waits on a sleep child. A copy of
# /bin/sleep is NOT usable here: it may be a multi-call binary (e.g. uutils
# coreutils) that picks its applet from its own name and dies with "unknown
# program '<copy name>'", so the process never lives long enough to match.
# bash does not dispatch on its name. comm and /proc/<pid>/exe come from the
# copied file's real name, which is what these tests exercise. Returns 0 only
# once the pid has actually exec'd the copy (so callers never race the exec),
# and 1 -- with the process reaped and AC_SPAWNPID cleared -- if it never does.
ac_spawn_named_copy() {
    # Cleared up front so a failed setup never leaves a stale (or unset,
    # under set -u) AC_SPAWNPID for the caller to read.
    AC_SPAWNPID=""
    cp "$BASH" "$AC_TESTBIN_DIR/$1" || return 1
    chmod +x "$AC_TESTBIN_DIR/$1" || return 1
    # `; :` stops bash exec'ing sleep in place, so the copy stays the exe.
    "$AC_TESTBIN_DIR/$1" -c 'sleep 30; :' &
    AC_SPAWNPID=$!
    for _ in $(seq 1 50); do
        [ "$(readlink "/proc/$AC_SPAWNPID/exe" 2>/dev/null)" = "$AC_TESTBIN_DIR/$1" ] && return 0
        sleep 0.1
    done
    # Never saw the copy become the exe (e.g. a noexec temp dir: cp and chmod
    # succeed but the exec fails). Success is ONLY a matching readlink above;
    # reap whatever was started and fail, so no caller accepts a dead fixture.
    ac_kill_spawn "$AC_SPAWNPID"
    AC_SPAWNPID=""
    return 1
}
# Fixture setup failure is fatal, but must not leak the temp dir: report it,
# remove the dir, and bail before anything reads AC_SPAWNPID.
ac_spawn_or_die() {
    ac_spawn_named_copy "$1" && [ -n "$AC_SPAWNPID" ] && return 0
    echo "FAIL fixture setup: could not create/start $AC_TESTBIN_DIR/$1" >&2
    rm -rf "$AC_TESTBIN_DIR"
    exit 1
}
ac_kill_spawn() {
    pkill -P "$1" 2>/dev/null
    kill "$1" 2>/dev/null
    { wait "$1"; } 2>/dev/null
}

# > 15 chars, so the old comm-string-only match couldn't have found this
# pid at all (comm would read back truncated) -- only the exe-basename
# match can.
AC_LONGNAME="ac69-exe-match-longname-$$"
ac_spawn_or_die "$AC_LONGNAME"
AC_LONGPID=$AC_SPAWNPID
expect_rc  "protect --comm matches full (>15-char) exe basename" 0 \
    ./anticheat protect --comm "$AC_LONGNAME"
expect_out "list shows exe-basename-matched pid" "$AC_LONGPID" ./anticheat list
./anticheat unprotect --pid "$AC_LONGPID" >/dev/null 2>&1
ac_kill_spawn "$AC_LONGPID"

# <= 15 chars, then the backing file is deleted while the process keeps
# running: /proc/<pid>/exe now resolves to "... (deleted)", which
# exe_path_matches() deliberately treats as unusable -- this must fall
# back to the original /proc/<pid>/comm string match, not fail outright.
AC_SHORTNAME="ac69delfb$$"
AC_SHORTNAME="${AC_SHORTNAME:0:15}"
# ac_spawn_or_die waits for the child to actually exec the copied
# binary before we delete it out from under it -- deleting too early can
# still catch it mid-fork, in which case /proc/<pid>/exe would resolve to
# nothing (ENOENT) instead of "... (deleted)", and the fallback-to-comm-
# string assertion below would flake intermittently.
ac_spawn_or_die "$AC_SHORTNAME"
AC_DELPID=$AC_SPAWNPID
rm -f "$AC_TESTBIN_DIR/$AC_SHORTNAME"
expect_rc  "protect --comm falls back to comm string (exe deleted)" 0 \
    ./anticheat protect --comm "$AC_SHORTNAME"
expect_out "list shows comm-fallback-matched pid" "$AC_DELPID" ./anticheat list
./anticheat unprotect --pid "$AC_DELPID" >/dev/null 2>&1
ac_kill_spawn "$AC_DELPID"

rm -rf "$AC_TESTBIN_DIR"

echo "== protect --comm: loader/interpreter exe (issue #107) =="
# Under FEX/box64, Wine/Proton or a #! launcher, /proc/<pid>/exe names the
# loader (FEXInterpreter, wine64-preloader, bash) while comm carries the
# game's name. A bash that renames its own comm and then sits in `wait`
# reproduces that: exe=.../bash, comm=NAME. A short NAME must still match;
# a 15-char NAME (possibly a truncated prefix) must not match via comm.
ac_comm_proc() {
    bash -c 'printf %s "$1" > /proc/$$/comm; sleep 30 & wait' _ "$1" &
    AC_COMMPID=$!
    for _ in $(seq 1 50); do
        [ "$(cat "/proc/$AC_COMMPID/comm" 2>/dev/null)" = "$1" ] && break
        sleep 0.1
    done
}
ac_comm_proc_kill() {
    pkill -P "$AC_COMMPID" 2>/dev/null
    kill "$AC_COMMPID" 2>/dev/null
    wait "$AC_COMMPID" 2>/dev/null
}

AC_LOADERNAME="ac107g$$"
AC_LOADERNAME="${AC_LOADERNAME:0:14}"
ac_comm_proc "$AC_LOADERNAME"
expect_rc  "protect --comm matches comm when exe is a loader" 0 \
    ./anticheat protect --comm "$AC_LOADERNAME"
expect_out "list shows loader-exe comm-matched pid" "$AC_COMMPID" ./anticheat list
./anticheat unprotect --pid "$AC_COMMPID" >/dev/null 2>&1
ac_comm_proc_kill

AC_TRUNCNAME="ac107-trunc-$$-xxxxxx"
AC_TRUNCNAME="${AC_TRUNCNAME:0:15}"
ac_comm_proc "$AC_TRUNCNAME"
expect_rc  "protect --comm rejects 15-char comm when exe mismatches" 1 \
    ./anticheat protect --comm "$AC_TRUNCNAME"
ac_comm_proc_kill

echo "== protect: kernel-thread rejection (issue #69) =="
# The real module now rejects PF_KTHREAD tasks in ac_add_prot_task(); the
# mock mirrors that with a userspace analog (empty /proc/<pid>/cmdline --
# see is_kthread_like() in mock_anticheat.c) so this end-to-end path is
# covered without root or a loaded module. kthreadd is the ancestor of
# every kernel thread and always has an empty cmdline, so it's a stable,
# always-present stand-in target.
AC_KPID=$(pgrep -x kthreadd 2>/dev/null | head -1)
if [ -n "$AC_KPID" ] && [ -r "/proc/$AC_KPID/cmdline" ]; then
    expect_rc "protect --pid <kernel thread> is rejected" 1 \
        ./anticheat protect --pid "$AC_KPID"
else
    echo "  (skipped: kthreadd not found/readable on this system)"
fi

echo "== scan (VMA + RWX) =="
expect_rc  "scan --pid \$\$"           0 ./anticheat scan --pid $$
expect_out "scan summary"              "VMA(s)"         ./anticheat scan --pid $$

echo "== memory-integrity baselines (self-scan) =="
expect_rc  "scan --hash"              0 bash -c "$SELFSCAN --hash"
expect_rc  "scan --hash --save"       0 bash -c "$SELFSCAN --hash --save"
expect_rc  "scan --hash --check"      0 bash -c "$SELFSCAN --hash --check"
expect_out "baseline matches"          "matches baseline" bash -c "$SELFSCAN --hash --check"
expect_rc  "scan --hash --save --check rejected" 1 bash -c "$SELFSCAN --hash --save --check"
expect_rc  "scan --save without --hash rejected" 1 bash -c "$SELFSCAN --save"
expect_rc  "scan --check without --hash rejected" 1 bash -c "$SELFSCAN --check"

echo "== syscall integrity (clean + compromised) =="
expect_rc  "syscalls clean"           0 ./anticheat syscalls
expect_out "syscalls OK message"       "no hooks detected" ./anticheat syscalls
expect_out "syscalls: boot baseline shown" "boot baseline" ./anticheat syscalls
expect_rc  "syscalls compromised -> rc 2" 2 env AC_MOCK_HOOKED=1 ./anticheat syscalls
expect_out "syscalls alert"            "COMPROMISED"    env AC_MOCK_HOOKED=1 ./anticheat syscalls

echo "== syscall integrity: in-text redirect baseline (#63) =="
expect_rc  "syscalls redirected -> rc 2" 2 env AC_MOCK_REDIRECT=1 ./anticheat syscalls
expect_out "syscalls redirect alert"   "COMPROMISED"    env AC_MOCK_REDIRECT=1 ./anticheat syscalls
expect_out "syscalls redirect count"   "redirected       : 1" env AC_MOCK_REDIRECT=1 ./anticheat syscalls
expect_out "syscalls checksum mismatch" "MISMATCH"      env AC_MOCK_REDIRECT=1 ./anticheat syscalls

echo "== syscall integrity: checksum-only mismatch (#63 review fix) =="
# Handler churn that flips the whole-table checksum without tripping any
# per-slot hook/redirect counter (e.g. a slot going non-zero -> 0) must
# still be reported as COMPROMISED with a non-zero exit code, not silently
# swallowed by a verdict that only looks at out->hooked/out->redirected.
expect_rc  "syscalls checksum-only -> rc 2" 2 env AC_MOCK_CHECKSUM_ONLY=1 ./anticheat syscalls
expect_out "syscalls checksum-only alert" "COMPROMISED"  env AC_MOCK_CHECKSUM_ONLY=1 ./anticheat syscalls
expect_out "syscalls checksum-only mismatch shown" "MISMATCH" env AC_MOCK_CHECKSUM_ONLY=1 ./anticheat syscalls
expect_out "syscalls checksum-only hooked/redirected both zero" "hooked           : 0" env AC_MOCK_CHECKSUM_ONLY=1 ./anticheat syscalls

echo "== syscall integrity: AArch32 compat table (#114) =="
# A hook that touches only compat_sys_call_table leaves every native-table
# number clean, so each of these fails if the verdict ignores c.compat.
expect_out "syscalls: compat table shown" "compat (AArch32) syscall table @" ./anticheat syscalls
expect_rc  "syscalls compat hooked -> rc 2" 2 env AC_MOCK_COMPAT_HOOKED=1 ./anticheat syscalls
expect_out "syscalls compat hook alert" "syscall hooks present" env AC_MOCK_COMPAT_HOOKED=1 ./anticheat syscalls
expect_rc  "syscalls compat redirected -> rc 2" 2 env AC_MOCK_COMPAT_REDIRECT=1 ./anticheat syscalls
expect_out "syscalls compat redirect alert" "in-text syscall redirect" env AC_MOCK_COMPAT_REDIRECT=1 ./anticheat syscalls
expect_rc  "syscalls compat checksum-only -> rc 2" 2 env AC_MOCK_COMPAT_CHECKSUM_ONLY=1 ./anticheat syscalls
expect_out "syscalls compat checksum-only alert" "checksum mismatch" env AC_MOCK_COMPAT_CHECKSUM_ONLY=1 ./anticheat syscalls
expect_rc  "syscalls: no CONFIG_COMPAT is clean" 0 env AC_MOCK_COMPAT=absent ./anticheat syscalls
expect_out "syscalls: no CONFIG_COMPAT stated" "without CONFIG_COMPAT" env AC_MOCK_COMPAT=absent ./anticheat syscalls
expect_out "syscalls: unlocated compat table stated" "NOT LOCATED" env AC_MOCK_COMPAT=unlocated ./anticheat syscalls
expect_out "syscalls: probe scan section shown" "probes on syscall entries" ./anticheat syscalls

echo "== hidden module detection =="
expect_rc  "modules -> rc 2 (hidden)" 2 ./anticheat modules
expect_out "modules: hidden count"     "hidden modules: 1" ./anticheat modules
expect_out "modules: hidden name"      "hidden_rootkit" ./anticheat modules
# Reverse direction (#114): nothing live in /sys/module is absent from the
# (mock) kernel list, which is built from the same host. The daemon treats an
# unreadable sysfs directory (containers with a masked/absent /sys/module) or
# an out-of-step module list as inconclusive rather than clean, so accept that
# explicit verdict too -- only an actual "unlisted modules: N>0" finding is a
# failure here. Asserting the exact "unlisted modules: 0" line unconditionally
# made this test fail on any host without /sys/module mounted.
mods_out=$(./anticheat modules 2>&1)
if printf '%s' "$mods_out" | grep -qE 'unlisted modules: [1-9]'; then
    fail "modules: /sys/module cross-check found unlisted modules"
elif printf '%s' "$mods_out" | grep -qF "unlisted modules: 0"; then
    pass "modules: /sys/module cross-check clean"
elif printf '%s' "$mods_out" | grep -qF "result inconclusive"; then
    pass "modules: /sys/module cross-check inconclusive (sysfs unavailable or module list out of step)"
else
    fail "modules: /sys/module cross-check produced no verdict"
fi

echo "== vmcheck =="
# Pure userspace DMI reads -- doesn't touch /dev/anticheat at all,
# so this needs no mock and its outcome (hypervisor detected or not)
# genuinely depends on whatever machine runs this test. Assert structure
# (exits 0, prints the expected header) rather than a specific outcome,
# which would be wrong on a bare-metal dev machine and right in CI (a
# virtualized GitHub Actions runner) or vice versa.
expect_rc  "vmcheck"                  0 ./anticheat vmcheck
expect_out "vmcheck header"            "VM/hypervisor check:" ./anticheat vmcheck
expect_out "vmcheck DMI line"          "DMI/SMBIOS strings"   ./anticheat vmcheck

echo "== events =="
# Drain the queue first: protect/scan/syscalls sections above queue dozens
# of events into the mock's 64-slot ring, so without this the ATTACK
# open's own PTRACE is dropped at push time (ring full) and the grep
# below fails on stale state rather than on daemon behavior.
./anticheat events >/dev/null 2>&1
expect_out "events: ptrace denied"     "PTRACE-DENIED"  env AC_MOCK_ATTACK=1 ./anticheat events
expect_out "events: info"              "INFO"           ./anticheat events

echo "== lock / unlock =="
expect_rc  "lock"                     0 ./anticheat lock
expect_out "status: locked"            "locked            : 1" ./anticheat status
expect_rc  "unlock"                   0 ./anticheat unlock
expect_out "status: unlocked"          "locked            : 0" ./anticheat status

echo "== error paths =="
expect_rc  "scan without --pid"       1 ./anticheat scan
expect_rc  "protect without args"     1 ./anticheat protect

echo "== daemon/module ABI version handshake =="
# Matching version: the daemon's compiled-in AC_IOCTL_VERSION vs. what the
# mock reports (default, unmodified) -- start must get past the handshake
# and into its normal run loop, so a short foreground run that exits
# cleanly on SIGTERM proves the check didn't reject a healthy pairing.
out=$(timeout -k 2 --preserve-status 2 ./anticheat start --foreground 2>&1)
rc=$?
if [ "$rc" -eq 0 ]; then pass "start: matching version proceeds"; else fail "start: matching version (rc=$rc)"; fi

# Mismatched version: die() fires before any fork, so this returns
# immediately with no timeout needed -- a hang here would itself be a bug.
# The expected daemon-side version is read from anticheat.h rather than
# hardcoded, so this doesn't silently go stale the next time
# AC_IOCTL_VERSION is bumped.
daemon_ioctl_version=$(sed -n 's/^#define AC_IOCTL_VERSION \([0-9]\+\)/\1/p' src/anticheat.h)
case "$daemon_ioctl_version" in
    ''|*[!0-9]*)
        echo "mock_test.sh: couldn't extract a numeric AC_IOCTL_VERSION from src/anticheat.h" >&2
        exit 1
        ;;
esac
expect_rc  "start: mismatched version fails fast" 1 \
    env AC_MOCK_VERSION=99 ./anticheat start --foreground
expect_out "start: mismatched version error names both versions" \
    "version mismatch" env AC_MOCK_VERSION=99 ./anticheat start --foreground
expect_out "start: mismatched version error names daemon's version" \
    "AC_IOCTL_VERSION=$daemon_ioctl_version" env AC_MOCK_VERSION=99 ./anticheat start --foreground
expect_out "start: mismatched version error names module's version" \
    "version=99" env AC_MOCK_VERSION=99 ./anticheat start --foreground
expect_out "start: mismatched version error refuses to start" \
    "refusing to start" env AC_MOCK_VERSION=99 ./anticheat start --foreground

echo "== monitoring daemon (start --foreground) =="
# --preserve-status: report the command's own exit status; a clean exit after
# SIGTERM is rc=0, a hang is caught by -k (SIGKILL -> 137).
out=$(timeout -k 2 --preserve-status 4 env AC_MOCK_ATTACK=1 ./anticheat start --foreground 2>&1)
rc=$?
if [ "$rc" -eq 0 ]; then pass "start: clean exit on SIGTERM"; else fail "start (rc=$rc)"; fi
if printf '%s' "$out" | grep -q "PTRACE-DENIED"; then
    pass "start: PTRACE alert logged"
else
    fail "start: no PTRACE alert"
fi
if printf '%s' "$out" | grep -q "hidden from /proc/modules"; then
    pass "start: hidden-module alert"
else
    fail "start: no hidden-module alert"
fi

# Syscall-hook alerts should be logged once per rising edge (via the ring
# drain), not once per 5s poll -- see #52. The daemon's periodic syscall
# check runs immediately, then again every 5s, so a 7s run crosses that
# second poll with margin. A single CRIT line here proves the alert both
# fires end-to-end through the ring AND stays deduplicated across more
# than one poll -- a 4s run would exit before the second poll and pass
# even if the old per-poll re-emit regressed.
hooked_out=$(timeout -k 2 --preserve-status 7 \
    env AC_MOCK_HOOKED=1 ./anticheat start --foreground 2>&1)
hooked_crit_count=$(printf '%s' "$hooked_out" | grep -c "SYSCALL-HOOK")
if [ "$hooked_crit_count" -eq 1 ]; then
    pass "start: syscall-hook alert logged exactly once"
else
    fail "start: expected exactly 1 SYSCALL-HOOK log line, got $hooked_crit_count"
fi

# Same rising-edge dedup proof as above, for the boot-baseline in-text
# redirect check (AC_EV_SYSCALL_REDIRECT, #63) -- distinct event type from
# SYSCALL-HOOK, so this also proves the two aren't conflated.
redirect_out=$(timeout -k 2 --preserve-status 7 \
    env AC_MOCK_REDIRECT=1 ./anticheat start --foreground 2>&1)
redirect_crit_count=$(printf '%s' "$redirect_out" | grep -c "SYSCALL-REDIRECT")
if [ "$redirect_crit_count" -eq 1 ]; then
    pass "start: syscall-redirect alert logged exactly once"
else
    fail "start: expected exactly 1 SYSCALL-REDIRECT log line, got $redirect_crit_count"
fi

# checksum_mismatch has no matching kernel event (see #63 review fix), so
# unlike the two cases above this dedup is entirely daemon-side, in
# check_syscalls_periodic()'s own rising-edge state -- a distinct code
# path from the ring-drain dedup exercised above, so it needs its own
# proof of both "fires at all" and "stays deduplicated across polls".
checksum_out=$(timeout -k 2 --preserve-status 7 \
    env AC_MOCK_CHECKSUM_ONLY=1 ./anticheat start --foreground 2>&1)
checksum_crit_count=$(printf '%s' "$checksum_out" | grep -c "checksum mismatch")
if [ "$checksum_crit_count" -eq 1 ]; then
    pass "start: checksum-only mismatch alert logged exactly once"
else
    fail "start: expected exactly 1 checksum mismatch log line, got $checksum_crit_count"
fi

# Same rising-edge proof for the hidden-module check (#108): the mock
# always injects one module hidden from /proc/modules, so without dedup
# the 10s poll would re-report at LOG_CRIT on every tick. A 12s run
# crosses the second poll with margin -- exactly 1 line proves the
# persistent module is reported once, then stays suppressed.
hidden_out=$(timeout -k 2 --preserve-status 12 \
    ./anticheat start --foreground 2>&1)
hidden_crit_count=$(printf '%s' "$hidden_out" | grep -c "hidden from /proc/modules")
if [ "$hidden_crit_count" -eq 1 ]; then
    pass "start: hidden-module alert logged exactly once across polls"
else
    fail "start: expected exactly 1 hidden-module log line, got $hidden_crit_count"
fi

# The compat table's per-slot events come through the same ring (#114):
# one line, on the rising edge, naming the compat table.
compat_out=$(timeout -k 2 --preserve-status 7 \
    env AC_MOCK_COMPAT_HOOKED=1 ./anticheat start --foreground 2>&1)
compat_crit_count=$(printf '%s' "$compat_out" | grep -c "SYSCALL-HOOK.*compat_syscall")
if [ "$compat_crit_count" -eq 1 ]; then
    pass "start: compat syscall-hook alert logged exactly once"
else
    fail "start: expected exactly 1 compat SYSCALL-HOOK log line, got $compat_crit_count"
fi

# ...and its checksum-only case is daemon-side, like the native one.
compat_sum_out=$(timeout -k 2 --preserve-status 7 \
    env AC_MOCK_COMPAT_CHECKSUM_ONLY=1 ./anticheat start --foreground 2>&1)
compat_sum_count=$(printf '%s' "$compat_sum_out" | grep -c "compat syscall table checksum mismatch")
if [ "$compat_sum_count" -eq 1 ]; then
    pass "start: compat checksum-only mismatch alert logged exactly once"
else
    fail "start: expected exactly 1 compat checksum mismatch log line, got $compat_sum_count"
fi

# Ring-overflow visibility (#109): AC_MOCK_FLOOD overflows the mock ring
# once, so the first drain carries a nonzero el.dropped. The monitor
# loop must log that loss at WARNING (never CRIT -- it must not
# auto-file into the ban pipeline), exactly once for the one overflow.
flood_out=$(timeout -k 2 --preserve-status 4 \
    env AC_MOCK_FLOOD=1 ./anticheat start --foreground 2>&1)
flood_warn_count=$(printf '%s' "$flood_out" | grep -c "event ring dropped")
if [ "$flood_warn_count" -eq 1 ]; then
    pass "start: ring-overflow warning logged exactly once"
else
    fail "start: expected exactly 1 ring-overflow warning, got $flood_warn_count"
fi

# Missed-kretprobe visibility (#115): the mock reports a constant nonzero
# fork_missed/exec_missed, so the monitor must warn once per counter on
# its first status poll and not again on the next one (7s spans two 5s
# polls). prctl_missed stays 0 and must not warn at all.
missed_out=$(timeout -k 2 --preserve-status 7 \
    env AC_MOCK_KRETPROBE_MISSED=1 ./anticheat start --foreground 2>&1)
missed_fork=$(printf '%s' "$missed_out" | grep -c "missed 3 fork return probe")
missed_exec=$(printf '%s' "$missed_out" | grep -c "missed 2 exec return probe")
missed_prctl=$(printf '%s' "$missed_out" | grep -c "prctl return probe")
if [ "$missed_fork" -eq 1 ] && [ "$missed_exec" -eq 1 ] && [ "$missed_prctl" -eq 0 ]; then
    pass "start: missed fork/exec kretprobe warnings logged exactly once"
else
    fail "start: expected 1 fork, 1 exec, 0 prctl missed-probe warnings, got $missed_fork/$missed_exec/$missed_prctl"
fi
quiet_out=$(timeout -k 2 --preserve-status 2 ./anticheat start --foreground 2>&1)
if printf '%s' "$quiet_out" | grep -q "return probe"; then
    fail "start: missed-probe warning with all counters at zero"
else
    pass "start: no missed-probe warning when nothing was missed"
fi

echo "== daemon log / pid files (#79) =="
AC_RUNDIR=$(mktemp -d "${TMPDIR:-/tmp}/ac_run.XXXXXX") || exit 1

expect_rc  "start: unknown option rejected" 1 ./anticheat start --bogus
expect_rc  "start: --log-file without a path rejected" 1 ./anticheat start --log-file
expect_rc  "start: relative --log-file rejected" 1 \
    ./anticheat start --log-file rel.log
expect_rc  "start: relative AC_LOG_FILE rejected" 1 \
    env AC_LOG_FILE=rel.log ./anticheat start
expect_rc  "start: relative --pid-file rejected" 1 \
    ./anticheat start --foreground --pid-file rel.pid
expect_rc  "start: unwritable log file fails before forking" 1 \
    ./anticheat start --log-file "$AC_RUNDIR/missing-dir/ac.log" \
    --pid-file "$AC_RUNDIR/unused.pid"

# O_NOFOLLOW: a symlink at either path is refused instead of followed.
ln -s "$AC_RUNDIR/target" "$AC_RUNDIR/link"
expect_out "start: symlinked --pid-file refused" "is a symlink" \
    ./anticheat start --foreground --pid-file "$AC_RUNDIR/link"
expect_out "start: symlinked --log-file refused" "is a symlink" \
    ./anticheat start --log-file "$AC_RUNDIR/link" --pid-file "$AC_RUNDIR/unused.pid"
if [ ! -e "$AC_RUNDIR/target" ]; then
    pass "start: symlink target left untouched"
else
    fail "start: symlink target was created through the link"
fi

# A pid file that can't be written (ftruncate() fails on a char device)
# must fail `start` in both modes rather than report a usable pid.
expect_rc  "start --foreground: unwritable pid file fails start" 1 \
    ./anticheat start --foreground --pid-file /dev/full
out=$(./anticheat start --log-file "$AC_RUNDIR/full.log" --pid-file /dev/full 2>&1)
rc=$?
if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -q "cannot write pid file" \
   && ! printf '%s' "$out" | grep -q "daemon started"; then
    pass "start (background): unwritable pid file fails start"
else
    fail "start (background): unwritable pid file (rc=$rc): $out"
fi

# Foreground + explicit --pid-file: written with the daemon's own pid,
# locked against a second daemon, removed on clean SIGTERM shutdown.
fg_pidfile="$AC_RUNDIR/fg.pid"
./anticheat start --foreground --pid-file "$fg_pidfile" >/dev/null 2>&1 &
fg_pid=$!
for _ in $(seq 50); do [ -s "$fg_pidfile" ] && break; sleep 0.1; done
if [ "$(cat "$fg_pidfile" 2>/dev/null)" = "$fg_pid" ]; then
    pass "start --foreground --pid-file: pid file holds the daemon's pid"
else
    fail "start --foreground --pid-file: want '$fg_pid', got '$(cat "$fg_pidfile" 2>/dev/null)'"
fi
expect_out "start: second daemon on a locked pid file refused" \
    "already running" ./anticheat start --foreground --pid-file "$fg_pidfile"
expect_out "start: refusal names the running daemon's pid" \
    "by pid $fg_pid" ./anticheat start --foreground --pid-file "$fg_pidfile"
kill -TERM "$fg_pid"; wait "$fg_pid"; rc=$?
if [ "$rc" -eq 0 ] && [ ! -e "$fg_pidfile" ]; then
    pass "start: pid file removed on clean shutdown"
else
    fail "start: clean shutdown (rc=$rc, pid file exists: $([ -e "$fg_pidfile" ] && echo yes || echo no))"
fi

# A pid file left behind by a crash is unlocked, so it must not block
# the next start.
echo 999999 > "$fg_pidfile"
out=$(timeout -k 2 --preserve-status 2 ./anticheat start --foreground --pid-file "$fg_pidfile" 2>&1)
rc=$?
if [ "$rc" -eq 0 ]; then pass "start: stale unlocked pid file reused"; else fail "start: stale pid file (rc=$rc): $out"; fi

# Background mode: `start` returns only once the pid file already holds
# the daemon pid it prints, and output goes to the chosen log file
# (AC_MOCK_ATTACK gives it a PTRACE-DENIED event to write there).
bg_pidfile="$AC_RUNDIR/bg.pid"
bg_log="$AC_RUNDIR/bg.log"
# umask 077: the daemon must still create the log 0640 (README), not
# inherit a restrictive umask -- pin it rather than depend on the host's.
out=$(umask 077; env AC_MOCK_ATTACK=1 AC_LOG_FILE="$bg_log" ./anticheat start --pid-file "$bg_pidfile" 2>&1)
rc=$?
bg_pid=$(printf '%s' "$out" | sed -n 's/.*started (pid \([0-9]*\)).*/\1/p')
if [ "$rc" -eq 0 ] && [ -n "$bg_pid" ] && [ "$(cat "$bg_pidfile" 2>/dev/null)" = "$bg_pid" ]; then
    pass "start (background): pid file matches printed pid on return"
else
    fail "start (background): rc=$rc out='$out' pidfile='$(cat "$bg_pidfile" 2>/dev/null)'"
fi
if [ -f "$bg_log" ] && [ "$(stat -c %a "$bg_log")" = "640" ]; then
    pass "start (background): AC_LOG_FILE created with mode 0640"
else
    fail "start (background): log file missing or wrong mode ($(stat -c %a "$bg_log" 2>/dev/null))"
fi
for _ in $(seq 50); do grep -q "PTRACE-DENIED" "$bg_log" 2>/dev/null && break; sleep 0.1; done
if grep -q "PTRACE-DENIED" "$bg_log" 2>/dev/null; then
    pass "start (background): daemon output lands in the log file"
else
    fail "start (background): no PTRACE-DENIED event in $bg_log"
fi
# The daemon isn't our child (double fork), so once it exits it can sit
# as a zombie until whatever adopted it reaps it -- and kill -0 still
# succeeds on a zombie. Count a zombie as stopped.
proc_running() {
    local st
    st=$(sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f1)
    [ -n "$st" ] && [ "$st" != Z ]
}
if [ -n "$bg_pid" ]; then
    kill -TERM "$bg_pid" 2>/dev/null
    for _ in $(seq 50); do proc_running "$bg_pid" || break; sleep 0.1; done
fi
if [ -n "$bg_pid" ] && ! proc_running "$bg_pid" && [ ! -e "$bg_pidfile" ]; then
    pass "start (background): SIGTERM stops daemon and removes pid file"
else
    fail "start (background): daemon still running or pid file left behind"
    [ -n "$bg_pid" ] && kill -KILL "$bg_pid" 2>/dev/null
fi
rm -rf "$AC_RUNDIR"

# Where manifests, ELF symbols and environments are parsed (#180). Without real root no
# restricted process can start, which is what "auto" and "required" are for.
if [ "$(awk '/^Uid:/ { print $2 }' /proc/self/status)" -ne 0 ]; then
    echo "== AC_PRIVSEP without a working parser process =="
    vkdir=$(mktemp -d /tmp/ac_mock_vk_XXXXXX)
    echo '{"layer":{"name":"VK_LAYER_AC_MOCK","library_path":"/ac.so"}}' > "$vkdir/a.json"
    vkscan() {
        # shellcheck disable=SC2016
        env AC_PRIVSEP="$1" VK_IMPLICIT_LAYER_PATH="$vkdir" \
            bash -c 'exec ./anticheat scan --pid $BASHPID --check-implicit-layers'
    }
    expect_out "off: parses in-process"        "VK_LAYER_AC_MOCK -> /ac.so" vkscan off
    expect_out "auto: falls back"              "VK_LAYER_AC_MOCK -> /ac.so" vkscan auto
    expect_out "auto: warns about it"          "own privileges" vkscan auto
    expect_out "unknown value: means auto"     "own privileges" vkscan bogus
    expect_out "required: is inconclusive"     "inconclusive: the restricted process that reads the environment failed" vkscan required
    if vkscan required 2>&1 | grep -qF "VK_LAYER_AC_MOCK"; then
        fail "required: parsed the manifest anyway"
    else
        pass "required: does not parse the manifest"
    fi
    rm -rf "$vkdir"
    # shellcheck disable=SC2329 # expect_out calls it
    hookscan() {
        # shellcheck disable=SC2016
        env AC_PRIVSEP="$1" \
            bash -c 'exec ./anticheat scan --pid $BASHPID --check-hooks'
    }
    expect_out "off: symbols in-process"       "symbols parsed in: this process, AC_PRIVSEP=off" hookscan off
    expect_out "auto: symbols fall back"       "symbols parsed in: this process, as a restricted one" hookscan auto
    expect_out "required: symbols don't"       "symbols parsed in: restricted process, required" hookscan required
    # shellcheck disable=SC2329 # expect_out calls it
    envscan() {
        # shellcheck disable=SC2016
        env AC_PRIVSEP="$1" VK_LAYER_PATH=/ac-mock-layers \
            bash -c 'exec ./anticheat scan --pid $BASHPID --check-vklayers'
    }
    expect_out "off: environ in-process"       "Environment read in: this process, AC_PRIVSEP=off" envscan off
    expect_out "auto: environ falls back"      "VK_LAYER_PATH=/ac-mock-layers" envscan auto
    expect_out "required: environ is inconclusive" "the restricted process for it failed or can't be used" envscan required
fi

echo
if [ "$FAIL" -eq 0 ]; then
    printf '\033[1;32mALL MOCK TESTS PASSED\033[0m\n'
else
    printf '\033[1;31mSOME MOCK TESTS FAILED\033[0m\n'
fi
exit "$FAIL"
