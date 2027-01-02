#!/bin/bash
# kasan_boot_test.sh -- boots a KASAN + lockdep instrumented linux-6.12
# kernel in a VM (via virtme-ng), loads the real anticheat.ko into it,
# exercises the daemon CLI plus the real (non-safe-mode) ioctl fuzz
# harness against the real /dev/anticheat, and fails if the console/
# dmesg output shows a KASAN report, a lockdep splat, or any oops/
# warning/general-protection-fault during the run.
#
# This is the "real" run test/ioctl_fuzz.c's own header comment and
# README's "ioctl fuzzing" section describe as the one that actually
# closes the kernel-assurance gap: CI's per-push dry run only proves the
# harness itself is correct against the mock, which has none of a real
# kernel's copy_from_user()/access_ok() to stress.
#
# Needs: a Linux host, ideally with KVM available (falls back to much
# slower QEMU/TCG software emulation if not -- see
# .github/workflows/kasan-boot.yml, which runs this nightly rather than
# per-push for exactly that reason: GitHub-hosted runners don't reliably
# offer /dev/kvm), virtme-ng ("pipx install virtme-ng" -- recent distros
# mark the system Python as externally-managed, so plain `pip install`
# outside a venv typically fails), qemu-system-aarch64, aarch64-linux-gnu-gcc
# when building on a non-ARM host (native build needs no cross toolchain),
# and the usual kernel
# build deps (bc flex bison libelf-dev libssl-dev dwarves).
#
# Run locally: ./scripts/kasan_boot_test.sh
# Override the fuzz run via environment: IOCTL_FUZZ_ITERATIONS=2000
# IOCTL_FUZZ_SEED=$(date +%s) ./scripts/kasan_boot_test.sh -- the fixed
# defaults below keep a bare local invocation reproducible; the nightly
# workflow passes a fresh seed each run instead, so repeated nightly
# runs accumulate coverage rather than re-fuzzing the identical sequence
# forever.
# Scratch space: the kernel tree is built under ${TMPDIR:-/tmp}; set
# TMPDIR to a disk-backed directory on hosts where /tmp is a small
# tmpfs, which a KASAN build will otherwise fill.
# Cross-arch rootfs reuse: AC_ARM64_ROOT=/path/to/arm64-chroot reuses a
# prepared Ubuntu arm64 tree instead of downloading a fresh cloud image
# every run (vng uses the dir as-is when it already exists). Needed on
# hosts without passwordless sudo, which vng's own provisioning requires.
# Persistent kernel build: AC_KASAN_CACHE=/path keeps the configured
# linux-$KVER tree there across runs instead of under the throwaway
# $WORKDIR, so after the first ~30 min build each run is an incremental
# `make` plus the boot. The tree is reconfigured from scratch whenever the
# config fragment below changes. scripts/test-local.sh (and the git hooks
# that call it) use this; CI doesn't set it and keeps building fresh.
set -euo pipefail

cd "$(dirname "$0")/.." || exit 1
REPO_ROOT="$PWD"

IOCTL_FUZZ_ITERATIONS="${IOCTL_FUZZ_ITERATIONS:-300}"
IOCTL_FUZZ_SEED="${IOCTL_FUZZ_SEED:-20260819}"
if ! [[ "$IOCTL_FUZZ_ITERATIONS" =~ ^[1-9][0-9]*$ && "$IOCTL_FUZZ_SEED" =~ ^[0-9]+$ ]]; then
    echo "IOCTL_FUZZ_ITERATIONS must be a positive integer and IOCTL_FUZZ_SEED a non-negative integer (got ITERATIONS=$IOCTL_FUZZ_ITERATIONS SEED=$IOCTL_FUZZ_SEED)" >&2
    exit 2
fi

KVER=6.12
# ${TMPDIR:-/tmp}, not a hardcoded /tmp: the full KASAN kernel tree
# built below wants tens of GB, and on a host whose /tmp is a small
# RAM-backed tmpfs (systemd's default on several distros) that build
# both runs out of space and competes for RAM with itself. Honouring
# TMPDIR lets such a host point the build at real disk without editing
# this script; CI's disk-backed /tmp is unaffected either way.
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/ac_kasan_boot.XXXXXXXX")"
KDIR="$WORKDIR/linux-$KVER"
if [ -n "${AC_KASAN_CACHE:-}" ]; then
    mkdir -p "$AC_KASAN_CACHE"
    AC_KASAN_CACHE="$(cd "$AC_KASAN_CACHE" && pwd)"
    KDIR="$AC_KASAN_CACHE/linux-$KVER"
    # One run at a time per cache: two concurrent `make`s in the same
    # tree (e.g. a push hook and a manual run) corrupt each other's build.
    exec 8>"$AC_KASAN_CACHE/.lock"
    if ! flock -n 8; then
        echo "== waiting for another run holding $AC_KASAN_CACHE =="
        flock 8
    fi
fi
# Written directly here, not under $WORKDIR: the EXIT trap below deletes
# $WORKDIR on every exit path, including a mid-run cancellation (CI's
# timeout-minutes, or a local Ctrl-C) -- a log that only reached its
# final home via a post-vng `cp` would be lost in exactly the cases
# where the partial output matters most for diagnosis.
# PID suffix so concurrent invocations (local run + CI, future parallel
# matrix) don't overwrite each other's console log mid-write.
CONSOLE_LOG="$REPO_ROOT/kasan-console-$$.log"

# $WORKDIR holds the vng-provisioned arm64 chroot, which vng creates
# through sudo (see the --root note at the vng invocation below). An
# unprivileged `rm -rf` therefore fails with EPERM on most of that tree
# -- /dev nodes, /etc, /root, /sys -- and two things follow that both
# bit a real CI run:
#
#   1. This is an EXIT trap, and in bash the exit status of the last
#      command run inside an EXIT trap becomes the script's exit status.
#      A bare `rm -rf` returning 1 silently overwrote the verdict, so a
#      run that printed PASS still failed the job. The status is
#      captured first and re-exited explicitly, making the dmesg grep
#      the only thing that can decide this script's exit code -- which
#      is what the pass/fail comment below already claims.
#   2. Removal still has to actually happen, or every run leaks a ~1 GiB
#      chroot into $TMPDIR. Retry through sudo, non-interactively, so a
#      host without passwordless sudo warns instead of blocking on a
#      password prompt at exit.
#
# AC_ARM64_ROOT trees live outside $WORKDIR by construction and are
# deliberately left alone -- reuse across runs is their whole point.
cleanup() {
    local status=$?
    if [ -d "$WORKDIR" ] && ! rm -rf "$WORKDIR" 2>/dev/null; then
        # -n goes on the removal itself, never on a separate probe:
        # sudo policy is per-command, so a `sudo -n true` that succeeds
        # says nothing about whether `sudo rm` is allowed without a
        # password, and the credential cache can expire between the two
        # calls regardless. A prompt reached from here would hang the
        # job at exit with no tty to answer it; -n makes sudo fail fast
        # instead, and the warning below reports what was left behind.
        if command -v sudo >/dev/null 2>&1; then
            sudo -n rm -rf "$WORKDIR" 2>/dev/null || true
        fi
        if [ -d "$WORKDIR" ]; then
            echo "warning: could not remove $WORKDIR (root-owned chroot); remove it manually" >&2
        fi
    fi
    exit $status
}
trap cleanup EXIT

# .ac_extracted is written only after tar finishes, so an extract cut
# short (Ctrl-C, full disk) is redone rather than reused half-populated.
if [ -f "$KDIR/.ac_extracted" ]; then
    echo "== reusing cached linux-$KVER at $KDIR =="
else
echo "== fetching linux-$KVER =="
rm -rf "$KDIR"
./scripts/fetch-kernel-source.sh "$KVER" "$(dirname "$KDIR")"
touch "$KDIR/.ac_extracted"
fi

echo "== configuring: defconfig + KASAN/lockdep debug fragment =="
# ARM64-only project (x86-64 lives in the sibling anticheat_x86-64
# repo): always build an arm64 tree. On a non-ARM host that means
# cross-compiling (needs aarch64-linux-gnu-gcc); natively on ARM64 the
# empty prefix is a plain native build. Exported so every make below --
# including the module/daemon builds further down -- inherits it.
KARCH=arm64
CROSS_COMPILE=
case "$(uname -m)" in
    aarch64|arm64) ;;
    *)             CROSS_COMPILE=aarch64-linux-gnu- ;;
esac
export ARCH="$KARCH" CROSS_COMPILE

# Generic KASAN (not SW/HW tags -- this targets a plain QEMU guest with
# no MTE/tag-capable hardware involved) + full lockdep validation.
# CONFIG_FRAME_WARN=0 because KASAN's redzones legitimately inflate stack
# frame sizes past the default warning threshold; that's expected
# instrumentation overhead, not a bug in this module's own code.
#
# KPROBES/KRETPROBES: arm64 defconfig leaves them off, and without them
# every probe (ptrace/process_vm/prctl/exec/fork) and the kallsyms-based
# syscall-table lookup fail with -EOPNOTSUPP. The module still loads, so
# earlier runs "passed" with enforcement entirely inert (found via the
# #116 ptracer check). The gate after boot also rejects a 0-kprobe load.
#
# scripts/config, not scripts/kconfig/merge_config.sh: the same tool
# ci.yml's own module job already uses (for MODULE_SIG/MODULE_SIG_SHA256)
# and has a real, verified-working track record in this exact CI
# environment. merge_config.sh's own internal `make ... alldefconfig`
# step failed here ("No rule to make target 'alldefconfig'") on a real
# run -- not worth chasing when there's already a proven alternative.
CONFIG_FRAGMENT=(
    --enable KASAN
    --enable KASAN_GENERIC
    --enable KASAN_INLINE
    --enable LOCKDEP
    --enable PROVE_LOCKING
    --enable DEBUG_ATOMIC_SLEEP
    --enable KPROBES
    --enable KRETPROBES
    --set-val FRAME_WARN 0
)
# A cached tree is reconfigured only when the fragment (or KARCH) changed
# since it was last configured; a fresh tree has no stamp and always is.
CONFIG_STAMP="$(printf '%s\n' "$KARCH" "${CONFIG_FRAGMENT[@]}" | sha256sum | cut -d' ' -f1)"
if [ -f "$KDIR/.config" ] && [ "$(cat "$KDIR/.ac_config_stamp" 2>/dev/null)" = "$CONFIG_STAMP" ]; then
    echo "== config fragment unchanged; keeping $KDIR/.config =="
else
    make -C "$KDIR" defconfig
    "$KDIR/scripts/config" --file "$KDIR/.config" "${CONFIG_FRAGMENT[@]}"
    make -C "$KDIR" olddefconfig
    echo "$CONFIG_STAMP" > "$KDIR/.ac_config_stamp"
fi

# scripts/config --enable doesn't fail the build if a requested symbol
# silently didn't stick (e.g. a missing dependency) -- verify explicitly
# rather than discovering a plain, uninstrumented boot later via absence
# of any KASAN output at all.
for sym in CONFIG_KASAN CONFIG_KASAN_GENERIC CONFIG_LOCKDEP CONFIG_PROVE_LOCKING \
           CONFIG_KPROBES CONFIG_KRETPROBES; do
    grep -qx "${sym}=y" "$KDIR/.config" || {
        echo "FATAL: $sym did not stick after olddefconfig -- see $KDIR/.config" >&2
        exit 1
    }
done

echo "== building the kernel (full build, not modules_prepare -- slow unless cached) =="
make -C "$KDIR" -j"$(nproc)" all

echo "== building anticheat.ko against this tree =="
make -C "$REPO_ROOT" KDIR="$KDIR" module
test -s "$REPO_ROOT/anticheat.ko"

# Positive control for the module walk. The gate below is a dmesg grep
# for sanitizer findings, which only ever proves the walk didn't *fault*
# -- an ac_module_sane() that rejected every candidate unconditionally
# would sail through it while silently disabling the hidden-module
# detector entirely. A real CI run showed exactly that blind spot:
# "0 modules in kernel list", because the walk skips THIS_MODULE and
# anticheat.ko was the only module loaded, so the whole detector was
# being exercised against an empty list.
#
# Loading one throwaway module before anticheat gives the walk
# something it is *required* to find, turning "didn't crash" into
# "didn't crash and still works". Generated here rather than committed
# as a source file: it is scaffolding for this script alone, and
# $WORKDIR is already mapped into the guest as $GUEST_WORK.
echo "== building the positive-control module =="
mkdir -p "$WORKDIR/dummy"
cat > "$WORKDIR/dummy/ac_dummy.c" <<'DUMMY_EOF'
// SPDX-License-Identifier: GPL-2.0 OR MIT
/* Positive control for scripts/kasan_boot_test.sh: a module that does
 * nothing except exist, so the anticheat module walk has a non-empty
 * list to find. Deliberately trivial -- it must not itself be capable
 * of tripping the sanitizer gate.
 */
#include <linux/module.h>
#include <linux/kernel.h>

static int __init ac_dummy_init(void)
{
	pr_info("ac_dummy: positive control loaded\n");
	return 0;
}

static void __exit ac_dummy_exit(void)
{
	pr_info("ac_dummy: positive control unloaded\n");
}

module_init(ac_dummy_init);
module_exit(ac_dummy_exit);
MODULE_LICENSE("Dual MIT/GPL");
MODULE_DESCRIPTION("KASAN boot test positive control");
DUMMY_EOF
printf 'obj-m := ac_dummy.o\n' > "$WORKDIR/dummy/Makefile"
make -C "$KDIR" M="$WORKDIR/dummy" modules
test -s "$WORKDIR/dummy/ac_dummy.ko"

echo "== building userspace (daemon + ioctl_fuzz) =="
# Cross-built when the guest differs from the host: these binaries execute
# *inside* the arm64 VM below, so host-cc output (x86_64 on an x86_64 build
# machine) would die there with "cannot execute binary file". Same CC=
# override ci.yml's own aarch64 cross-build check already uses; empty on a
# native ARM64 host (plain gcc). Command-line only, deliberately not
# exported: the environment would leak into the module build above, where
# an explicit CC overrides the Makefile's own Kbuild toolchain detection.
# Remove first: switching CC (host cc vs ${CROSS_COMPILE}gcc across runs)
# doesn't invalidate make's timestamps, so a stale binary for the wrong
# arch would otherwise survive and die in the guest with "cannot execute
# binary file" -- seen in a real run, where an x86_64 ioctl_fuzz from an
# earlier host build was reused. Both are gitignored build artifacts.
rm -f "$REPO_ROOT/anticheat" "$REPO_ROOT/test/ioctl_fuzz" "$REPO_ROOT/test/ptracer_nominate_test"
make -C "$REPO_ROOT" CC="${CROSS_COMPILE}gcc" CFLAGS="-O2 -Wall -Wextra -Werror" daemon ioctl-fuzz ptracer-nominate-test

# Guest-side paths and rootfs (see the vng invocation below for why):
# with a --root chroot the guest cannot see host paths, so the repo and
# the payload dir are mapped to fixed guest locations via
# --rodir guestpath=hostpath, and the payload below runs from $GUEST_REPO.
# The guest paths reuse /mnt and /srv: both exist empty in the Ubuntu
# cloud image, which matters -- virtme-init's rodir setup does
# `mkdir -p` for missing mountpoints, and as guest-root mapped to the
# unprivileged host user it cannot create directories under a root-owned
# chroot (which is also what vng's own provisioning produces), so any
# path needing creation would fail the mount and hang the boot.
GUEST_REPO="/mnt"
GUEST_WORK="/srv"
# Fresh arm64 chroot per run under $WORKDIR (auto-removed by the EXIT
# trap); set AC_ARM64_ROOT to reuse a prepared tree instead.
ROOTDIR="${AC_ARM64_ROOT:-$WORKDIR/arm64-root}"
ROOT_RELEASE="noble"

echo "== writing in-VM payload =="
PAYLOAD="$WORKDIR/in_vm_payload.sh"
cat > "$PAYLOAD" <<PAYLOAD_EOF
#!/bin/bash
# Runs as root inside the guest. $GUEST_REPO/$GUEST_WORK here are the
# *guest-side* paths mapped by the vng invocation's --rodir flags below.
#
# -x only, deliberately not -e: this module's own CLI legitimately
# returns nonzero for informational-not-broken outcomes (ENODEV when
# kprobe-based syscall-table discovery doesn't land one, a nonzero
# hidden-module/hook count when the detector fires, etc.) -- confirmed
# against real runs, where treating those as fatal aborted the payload
# before the real ioctl fuzz run or the dmesg dump ever executed. That
# matches this script's own stated pass/fail philosophy below: the
# dmesg grep is the gate, not any individual command's exit code (same
# reasoning ioctl_fuzz.c's own header comment already gives for why its
# exit code isn't the fuzz-harness gate either). Only insmod/rmmod get
# an explicit fatal check -- those failing means the payload itself is
# broken, not that the module reported something.
set -x
cd "$GUEST_REPO" || exit 1

# Loaded before anticheat so it is already in the kernel's module list
# when the walk runs, and stays loaded across the fuzz run below.
insmod $GUEST_WORK/dummy/ac_dummy.ko || { echo "AC_KASAN_BOOT: insmod ac_dummy failed"; exit 1; }

# KASAN_INLINE makes .text far larger than usual, so the scan's default
# 32MB window doesn't reach sys_call_table from the read handler here.
# Size ac_scan_window from the real distance in /proc/kallsyms. The module
# still has to find the table by its own scan, starting from a read
# handler that is only 4-byte aligned (#113). The last 12 hex digits keep
# the arithmetic inside a signed 64-bit shell integer.
SCT=\$(awk '\$3 == "sys_call_table" { print \$1; exit }' /proc/kallsyms)
RH=\$(awk '\$3 == "__arm64_sys_read" { print \$1; exit }' /proc/kallsyms)
WIN=33554432
if [ -n "\$SCT" ] && [ -n "\$RH" ]; then
    D=\$(( 0x\${SCT#????} - 0x\${RH#????} ))
    [ "\$D" -lt 0 ] && D=\$(( -D ))
    WIN=\$(( (D / 1048576 + 2) * 1048576 ))
    [ "\$WIN" -lt 33554432 ] && WIN=33554432
fi
echo "AC_KASAN_BOOT: sys_call_table=\$SCT __arm64_sys_read=\$RH ac_scan_window=\$WIN"

insmod ./anticheat.ko ac_verbose=1 ac_scan_window=\$WIN || { echo "AC_KASAN_BOOT: insmod failed"; exit 1; }
sleep 0.3

# The module must report no lost defense on this kernel: its load-time
# self-test passed, and it said so without [DEGRADED]. Tracing off, so the
# trace can't print text that the host-side checks look for.
set +x
load_log=\$(dmesg | grep "anticheat: ")
if printf '%s\n' "\$load_log" | grep -q "anticheat: self-test passed" &&
    printf '%s\n' "\$load_log" | grep "anticheat: loaded (" | grep -qv "DEGRADED"; then
    echo "AC_KASAN_BOOT: load self-test ok"
else
    printf '%s\n' "\$load_log" | grep -E "DEGRADED|not located|self-test|loaded \("
    echo "AC_KASAN_BOOT: load self-test FAIL"
fi
set -x

./anticheat status
echo "AC_KASAN_BOOT: status exited \$?"

# Same smoke sequence diag.sh already uses interactively: protect a
# throwaway child, exercise the read paths, unprotect, before moving on
# to the actual fuzz stress below.
sleep 300 &
V=\$!
./anticheat protect --pid "\$V"
echo "AC_KASAN_BOOT: protect exited \$?"
sleep 0.3
./anticheat list
echo "AC_KASAN_BOOT: list exited \$?"
./anticheat events
echo "AC_KASAN_BOOT: events exited \$?"
./anticheat syscalls
echo "AC_KASAN_BOOT: syscalls exited \$?"
./anticheat scan --pid \$\$
echo "AC_KASAN_BOOT: scan exited \$?"
# The positive-control assertion. Emitted as a marker line because the
# host-side gate's only view into the guest is the console log.
MODS_OUT=\$(./anticheat modules 2>&1)
MODS_RC=\$?
echo "\$MODS_OUT"
echo "AC_KASAN_BOOT: modules exited \$MODS_RC"
if echo "\$MODS_OUT" | grep -qE '^[[:space:]]+ac_dummy[[:space:]]'; then
    echo "AC_KASAN_BOOT: POSITIVE CONTROL OK (module walk found ac_dummy)"
else
    echo "AC_KASAN_BOOT: POSITIVE CONTROL FAILED (module walk did not find ac_dummy)"
fi
./anticheat vmcheck
echo "AC_KASAN_BOOT: vmcheck exited \$?"
./anticheat unprotect --pid "\$V"
echo "AC_KASAN_BOOT: unprotect exited \$?"
kill "\$V" 2>/dev/null

# PR_SET_PTRACER crash-reporter exemption (#116): the helper forks
# children that ptrace it, so this also drives ac_prctl_pre() and the
# nomination refcounting under KASAN/lockdep. It blocks on stdin until
# protected; a FIFO stands in for bash's coproc (this payload runs under
# /bin/sh). The guest's root (and so /tmp) is a read-only 9p mount;
# virtme mounts a tmpfs on /run, so the FIFO lives there.
PT_DIR=\$(mktemp -d /run/ac_ptracer.XXXXXX) && mkfifo "\$PT_DIR/in" || {
    echo "AC_KASAN_BOOT: PTRACER CHECK FAILED (no writable dir for the FIFO)"
    PT_DIR=
}
if [ -n "\$PT_DIR" ]; then
./test/ptracer_nominate_test <"\$PT_DIR/in" >"\$PT_DIR/out" 2>&1 &
PT_PID=\$!
exec 9>"\$PT_DIR/in"
for _ in \$(seq 50); do grep -q '^PID ' "\$PT_DIR/out" && break; sleep 0.1; done
PT_TARGET=\$(awk '/^PID /{print \$2}' "\$PT_DIR/out")
./anticheat protect --pid "\$PT_TARGET"
echo "AC_KASAN_BOOT: ptracer protect exited \$?"
echo go >&9
exec 9>&-
wait "\$PT_PID"
cat "\$PT_DIR/out"
PT_EVENTS=\$(./anticheat events 2>&1)
if awk '/^RESULT/{want = (\$2 == "nominated") ? "allowed" : "denied"; n++; if (\$3 != want) bad++; names[\$2]++}
        END {exit !(n == 4 && !bad && names["nominated"] == 1 && names["none"] == 1 &&
                    names["any"] == 1 && names["cleared"] == 1)}' "\$PT_DIR/out" &&
   grep -q '^DONE' "\$PT_DIR/out" &&
   echo "\$PT_EVENTS" | grep -q 'PR_SET_PTRACER_ANY ignored'; then
    echo "AC_KASAN_BOOT: PTRACER CHECK OK"
elif grep -q '^SKIP' "\$PT_DIR/out"; then
    echo "AC_KASAN_BOOT: PTRACER CHECK FAILED (skipped: yama ptrace_scope=3 in the guest)"
else
    echo "AC_KASAN_BOOT: PTRACER CHECK FAILED (see RESULT lines above)"
fi
rm -rf "\$PT_DIR"
fi

echo "AC_KASAN_BOOT: running the real ioctl fuzz harness (full pointer-corruption fuzzing, no safe-pointers-only)"
./test/ioctl_fuzz $IOCTL_FUZZ_ITERATIONS $IOCTL_FUZZ_SEED
echo "AC_KASAN_BOOT: ioctl_fuzz exited \$? (informational -- see its own header comment on why this isn't the pass/fail gate)"

rmmod anticheat || { echo "AC_KASAN_BOOT: rmmod failed"; exit 1; }
rmmod ac_dummy || { echo "AC_KASAN_BOOT: rmmod ac_dummy failed"; exit 1; }

# vng's --exec channel only carries this script's own stdout/stderr, not
# the guest kernel's printk/dmesg ring buffer -- confirmed against a real
# run, where the captured console log contained this script's own trace
# and nothing else, meaning the BUG:/KASAN:/lockdep grep below was
# silently checking an empty haystack. Dump the ring buffer explicitly so
# it actually reaches $CONSOLE_LOG via the host-side tee.
echo "AC_KASAN_BOOT: dumping kernel ring buffer"
dmesg

echo "AC_KASAN_BOOT: payload complete"
PAYLOAD_EOF
chmod +x "$PAYLOAD"

echo "== booting via virtme-ng =="
# --memory bumped from vng's own default: KASAN's shadow memory roughly
# doubles effective memory pressure, and a too-small guest failing to
# boot at all would otherwise look identical to a genuine hang.
#
# `|| true`: vng's own exit code isn't the pass/fail signal here (same
# reasoning as the ioctl_fuzz harness's own exit code below) -- under
# `set -e`/pipefail a nonzero here would abort the script immediately,
# before the real grep-based checks below ever run. tee already writes
# $CONSOLE_LOG directly at its final ($REPO_ROOT) location as output
# arrives, so a cancellation partway through still leaves a real partial
# log on disk -- see the CONSOLE_LOG assignment above for why that's not
# just under $WORKDIR.
#
# --arch arm64, always: this is now an ARM64-only tree (see the KARCH
# block above), so the kernel just built under $KDIR is always an arm64
# tree regardless of host. vng infers the target arch from the *host*
# machine when --arch is omitted, not from the kernel tree it's handed --
# confirmed against a real run on an x86_64 runner, where the omission
# made it try (and fail: "cannot find qemu for x86_64") to boot with
# qemu-system-x86_64, which this script never installs. Note the value is
# `arm64`, not `aarch64`: vng takes Debian-style arch names (amd64, arm64,
# armhf, ...) -- `aarch64` is rejected with "unsupported architecture"
# and the guest never boots, which then surfaces misleadingly as the
# "payload never reported completion" FAIL below.
#
# --force-9p: vng prefers virtiofs for the guest root whenever a
# virtiofsd binary exists on the host, booting with root=ROOTFS
# rootfstype=virtiofs. The kernel built above is a plain defconfig plus
# the KASAN/lockdep fragment, and arm64 defconfig has CONFIG_VIRTIO_FS
# unset with CONFIG_FUSE_FS=m -- so that root simply cannot be mounted:
# "VFS: Cannot open root device \"ROOTFS\" ... error -19", then a panic
# in prepare_namespace() before init ever runs. Confirmed on a real run
# on a host with /usr/bin/virtiofsd installed. CI never hit this only
# because GitHub runners ship no virtiofsd and vng therefore fell back
# to 9p, which arm64 defconfig does build in (CONFIG_9P_FS=y,
# CONFIG_NET_9P_VIRTIO=y). Forcing 9p makes every host take the
# transport this kernel can actually mount, and makes a local run match
# CI's exactly. (Enabling FUSE_FS=y/VIRTIO_FS=y in the fragment above
# would be the faster-but-divergent alternative: virtiofs beats 9p under
# TCG, at the cost of local and CI runs no longer booting alike.)
#
# --verbose: this is what puts the *kernel console* into $CONSOLE_LOG.
# virtme only wires the console to the caller's stdout when fds 0/1/2
# are all reopenable via /proc/self/fd; the `| tee` below makes fd 1 a
# pipe, which fails that check (O_RDWR on a pipe), so without --verbose
# virtme takes its fallback path and sends the console to /dev/null,
# capturing only the payload's own stdout. That is not a theoretical
# loss: a boot that panics before the payload runs then leaves a
# completely empty log, while the FAIL below still tells the reader to
# go read it -- observed exactly once, and it cost a full rebuild to
# diagnose. With --verbose the fallback uses a stdio chardev for the
# console instead, so console and payload output both reach the tee.
#
# --append kasan_multi_shot: KASAN's report_enabled() (mm/kasan/report.c)
# is one-shot by default -- after the first report it silently drops
# every later one. For a 300-iteration fuzz run that means one early
# finding masks everything the rest of the run would have caught, and
# the grep below would report a single bug where there may be several.
#
# --root/--root-release: --arch on a non-ARM host additionally requires a
# chroot ("--arch used without --root", same never-boots outcome).
# $ROOTDIR doesn't exist on a fresh run, so vng provisions it from
# Ubuntu's arm64 cloud image for $ROOT_RELEASE (needs sudo, same as the
# CI job's apt step); an existing dir (see AC_ARM64_ROOT above) is used
# as-is. --rodir guestpath=hostpath maps the repo and payload dir to the
# fixed guest paths the payload runs from -- bare --rodir paths must live
# inside the chroot and are rejected otherwise.
vng --arch arm64 --root "$ROOTDIR" --root-release "$ROOT_RELEASE" \
    --force-9p --verbose --append kasan_multi_shot \
    --rodir "$GUEST_REPO=$REPO_ROOT" --rodir "$GUEST_WORK=$WORKDIR" \
    --run "$KDIR" --memory 3072M --exec "$GUEST_WORK/in_vm_payload.sh" 2>&1 | tee "$CONSOLE_LOG" || true

if ! grep -q "AC_KASAN_BOOT: payload complete" "$CONSOLE_LOG"; then
    echo "FAIL: payload never reported completion -- boot, insmod, or the in-VM script likely crashed/hung before finishing. See $CONSOLE_LOG." >&2
    exit 1
fi

echo "== checking captured console output for KASAN/lockdep/oops findings =="
# Pass/fail is this grep, not the ioctl_fuzz harness's own exit code --
# consistent with that harness's own header comment: its exit code only
# reflects whether *userspace* survived, not the kernel.
if grep -qE 'BUG:|KASAN:|WARNING:|Call Trace:|INFO: possible circular locking dependency|INFO: suspicious RCU usage|general protection fault|Oops:' "$CONSOLE_LOG"; then
    echo "FAIL: kernel-side finding detected in the console log above." >&2
    exit 1
fi

# Second gate, independent of the sanitizer grep above. That grep can
# only fail a walk that faults; it passes a walk that quietly finds
# nothing, which is what a regression in ac_module_sane()'s accept
# conditions would produce. Checked in both directions: an explicit
# FAILED marker, and an absent OK marker (payload died before reaching
# the assertion, ac_dummy never loaded, guest never booted) -- so the
# gate cannot be satisfied by the check simply not running.
if grep -q 'AC_KASAN_BOOT: POSITIVE CONTROL FAILED' "$CONSOLE_LOG"; then
    echo "FAIL: module walk did not find ac_dummy. The walk ran without faulting," >&2
    echo "      but found nothing it was required to find -- the hidden-module" >&2
    echo "      detector is disabled, not merely quiet. See the console log above." >&2
    exit 1
fi
if ! grep -q 'AC_KASAN_BOOT: POSITIVE CONTROL OK' "$CONSOLE_LOG"; then
    echo "FAIL: positive-control marker absent from the console log. The payload" >&2
    echo "      did not reach the module-walk assertion, so a clean sanitizer" >&2
    echo "      grep above proves nothing. See the console log above." >&2
    exit 1
fi

# The module loads (and the checks above can pass) even when no probe
# registered; that's a run that exercised none of the enforcement paths.
if grep -qE 'anticheat: loaded \(.*, 0 kprobes' "$CONSOLE_LOG"; then
    echo "FAIL: anticheat.ko loaded with 0 kprobes -- enforcement was inert for" >&2
    echo "      this whole run (kernel built without CONFIG_KPROBES?)." >&2
    exit 1
fi

# The syscall-table integrity check is silently disabled when the scan
# misses (#113 was exactly that: a 4-mod-8 start that could never match).
if ! grep -q 'AC_KASAN_BOOT: syscalls exited 0' "$CONSOLE_LOG"; then
    echo "FAIL: 'anticheat syscalls' did not exit 0 -- the syscall table was" >&2
    echo "      not located, so the integrity check was off. See the" >&2
    echo "      'syscall table not found' line in $CONSOLE_LOG." >&2
    exit 1
fi

# The module must have loaded with every defense active. A missing marker
# fails as well.
if ! grep -q "AC_KASAN_BOOT: load self-test ok" "$CONSOLE_LOG"; then
    echo "FAIL: the module loaded DEGRADED, or its load-time self-test didn't pass. See $CONSOLE_LOG." >&2
    exit 1
fi

# Same for the AArch32 table (#114): arm64 defconfig sets CONFIG_COMPAT, so
# a run that prints anything but a located compat table means the search
# missed and 32-bit syscall hooks went unchecked -- which 'syscalls' still
# exits 0 for, hence the separate gate.
if ! grep -q 'compat (AArch32) syscall table @' "$CONSOLE_LOG"; then
    echo "FAIL: compat_sys_call_table was not located -- see the 'compat syscall" >&2
    echo "      table' lines in $CONSOLE_LOG." >&2
    exit 1
fi

# The /sys/module reverse cross-check (#114) on a real kernel: nothing in
# this VM is hidden, so any other count is a false positive (the first
# version reported anticheat.ko itself here).
if ! grep -q 'unlisted modules: 0' "$CONSOLE_LOG"; then
    echo "FAIL: 'anticheat modules' did not report 'unlisted modules: 0' -- see" >&2
    echo "      the 'MISSING FROM THE KERNEL MODULE LIST' lines in $CONSOLE_LOG." >&2
    exit 1
fi

if ! grep -q 'AC_KASAN_BOOT: PTRACER CHECK OK' "$CONSOLE_LOG"; then
    echo "FAIL: PR_SET_PTRACER exemption check (#116) did not pass: the nominated" >&2
    echo "      child must be allowed to ptrace/process_vm its protected parent, and" >&2
    echo "      un-nominated, PR_SET_PTRACER_ANY and cleared cases denied. See the" >&2
    echo "      RESULT lines in the console log above." >&2
    exit 1
fi

echo "PASS: kernel survived the real ioctl fuzz harness + CLI exercise under KASAN+lockdep with no findings"
echo "      (module walk verified against a live positive control;"
echo "       PR_SET_PTRACER exemption allowed/denied as expected)"
