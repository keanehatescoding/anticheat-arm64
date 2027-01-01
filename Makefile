# kernel-anticheat: kernel module + userspace daemon
#
#   make            build both
#   make module     build anticheat.ko only
#   make daemon     build the userspace binary only
#   make clean
#   sudo make install         (binary -> /usr/local/sbin, module -> /lib/modules/.../extra,
#                              systemd unit -> /usr/local/lib/systemd/system, logrotate -> /etc/logrotate.d)
#   sudo make uninstall
#   make DESTDIR=/tmp/stage install   (staged/packaging install -- skips depmod, no root needed)
#   make install-deck         (SteamOS / immutable distros — see below, run WITHOUT sudo)
#   make uninstall-deck
#
# Kernel module build requires linux headers for the running kernel:
#   /lib/modules/$(uname -r)/build
#
# For a distro with automatic kernel-update rebuilds and Secure Boot signing,
# use DKMS instead of `make install` — see scripts/dkms-install.sh.
#
# `install`/`uninstall` write to /usr/local and /lib/modules, which is fine
# on a normal distro but is read-only (or wiped on the next OTA update) on
# SteamOS and other immutable/atomic-image systems. `install-deck` instead
# stages everything under a user-writable directory and loads the module
# with plain `insmod` (which only needs a valid .ko for the running kernel,
# unlike `modprobe`, which needs /lib/modules to be writable and depmod'd).
# This does NOT survive a kernel update by itself — rebuild and reload after
# one, since DKMS's auto-rebuild-on-kernel-postinst hook assumes a distro
# where /lib/modules is writable.

KVER ?= $(shell uname -r)
KDIR ?= /lib/modules/$(KVER)/build
PWD  := $(shell pwd)
CC   ?= gcc
CFLAGS ?= -O2 -Wall -Wextra
LDFLAGS ?=
DECK_PREFIX ?= $(HOME)/.local/share/anticheat

# If the running kernel was built with clang/LLVM, build the module with
# the same toolchain (Kbuild flags are not compatible with gcc).
# Prefer $(KDIR)/.config (authoritative); some minimal/embedded
# headers packages omit it or ship it unreadable, in which case grep
# quietly fails and the old single-check logic silently defaulted to gcc
# -- surfacing later as an opaque `Invalid module format` at insmod time.
# /proc/version is only a fallback for the running kernel itself: for a
# different target (KDIR override) the host's version string says nothing
# about the target, so warn and require an explicit LLVM=1/CC=... instead.
# CONFIG_CC_IS_CLANG covers only the C compiler -- a kernel can pair clang
# with GNU as/ld, where full LLVM=1 (llvm-as/ld) would pick the wrong
# binutils -- so select LLVM=1 only for a fully-LLVM target (CC+AS+LD all
# LLVM) and pass CC=clang alone for a mixed toolchain. The /proc/version
# fallback is compiler-only too (it names the CC, never AS/LD), so it also
# selects CC=clang only; pass LLVM=1 explicitly for a known full-LLVM
# target. Explicit LLVM=/CC= on the command line or environment always
# wins over auto-detection.
AC_KCONFIG_READABLE := $(shell test -r "$(KDIR)/.config" && echo 1 || echo 0)
AC_CC_CLANG := $(shell grep -q '^CONFIG_CC_IS_CLANG=y' "$(KDIR)/.config" 2>/dev/null && echo 1 || echo 0)
AC_AS_LLVM := $(shell grep -q '^CONFIG_AS_IS_LLVM=y' "$(KDIR)/.config" 2>/dev/null && echo 1 || echo 0)
AC_LD_LLD := $(shell grep -q '^CONFIG_LD_IS_LLD=y' "$(KDIR)/.config" 2>/dev/null && echo 1 || echo 0)
AC_PROC_CLANG := $(shell grep -q 'clang version' /proc/version 2>/dev/null && echo 1 || echo 0)
AC_RUNNING_KDIR := /lib/modules/$(shell uname -r)/build
AC_IS_RUNNING := $(shell test "$(KDIR)" = "$(AC_RUNNING_KDIR)" && echo 1 || echo 0)
# An explicit CC=... (command line or environment) is authoritative: skip
# LLVM auto-detection entirely so CC=gcc can never end up paired with
# LLVM binutils, and forward it as a Kbuild command-line variable (an
# environment-only CC would be inheritable but overridable inside Kbuild).
AC_CC_EXPLICIT := $(if $(filter command\ line environment,$(origin CC)),1,0)
ifeq ($(origin LLVM),undefined)
ifeq ($(AC_CC_EXPLICIT),0)
ifeq ($(AC_CC_CLANG),1)
ifeq ($(AC_AS_LLVM),1)
ifeq ($(AC_LD_LLD),1)
LLVM := 1
else
AC_KBUILD_CC := clang
endif
else
AC_KBUILD_CC := clang
endif
else ifeq ($(AC_KCONFIG_READABLE),0)
ifeq ($(AC_IS_RUNNING),1)
ifeq ($(AC_PROC_CLANG),1)
AC_KBUILD_CC := clang
else
$(warning $(KDIR)/.config not readable and /proc/version does not mention clang -- defaulting to gcc; if the running kernel was built with clang, the module may fail to load with 'Invalid module format')
endif
else
$(warning $(KDIR)/.config not readable and KDIR does not target the running kernel ($(AC_RUNNING_KDIR)) -- cannot infer the target toolchain from host /proc/version; pass LLVM=1 (full LLVM) or CC=clang (mixed clang/GNU) explicitly if the target kernel was built with clang)
endif
endif
endif
endif
# Effective CC for the recursive Kbuild call: explicit user CC wins,
# otherwise the mixed-toolchain fallback (if any). Passed as a command-line
# variable so Kbuild cannot override it.
AC_MODULE_CC := $(if $(filter 1,$(AC_CC_EXPLICIT)),$(CC),$(AC_KBUILD_CC))

obj-m += anticheat.o
anticheat-objs := src/anticheat_module.o src/sha256.o

all: module daemon

module:
	$(MAKE) -C "$(KDIR)" M="$(PWD)" LLVM=$(LLVM) $(if $(AC_MODULE_CC),CC="$(AC_MODULE_CC)") modules

# Sources the daemon links besides anticheat_daemon.c, for it and for the
# tests that include that file.
DAEMON_LIB_SRCS := src/sha256.c src/ac_worker.c
DAEMON_DEPS := src/anticheat_daemon.c $(DAEMON_LIB_SRCS) src/sha256.h src/ac_worker.h src/anticheat.h

daemon: $(DAEMON_DEPS)
	$(CC) $(CFLAGS) -o anticheat src/anticheat_daemon.c $(DAEMON_LIB_SRCS) $(LDFLAGS)

mock: test/libmock_anticheat.so

test/libmock_anticheat.so: test/mock_anticheat.c src/anticheat.h
	$(CC) $(CFLAGS) -fPIC -shared -o $@ $< -ldl $(LDFLAGS)

# real (non-mock) live test helper: proves ac_ioctl() rechecks
# CAP_SYS_ADMIN by opening /dev/anticheat as root, dropping privileges,
# and confirming the ioctl is rejected. Needs the module loaded and root
# to run -- see test.sh.
priv-drop-test: test/priv_drop_test

test/priv_drop_test: test/priv_drop_test.c src/anticheat.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# render-hook live test helper: self-hooks vkQueuePresentKHR in its own
# process (harmless -- the patched bytes are never called) so `scan
# --check-hooks` has a real, known-tampered target to detect. Needs root
# to run the scan against it (uses the device) -- see test.sh.
render-hook-test: test/render_hook_test

test/render_hook_test: test/render_hook_test.c src/anticheat.h
	$(CC) $(CFLAGS) -o $@ $< -ldl $(LDFLAGS)

# mount-namespace live test helper: dlopen()s an explicit path inside a
# private mount namespace test.sh sets up, so the render-hook check's
# /proc/<pid>/root/ resolution can be proven against a real target whose
# view of a path differs from the host's. Needs root (mount namespaces,
# the module) -- see test.sh.
mount-ns-test: test/mount_ns_probe

test/mount_ns_probe: test/mount_ns_probe.c
	$(CC) $(CFLAGS) -o $@ $< -ldl $(LDFLAGS)

# anon-exec/JIT-allowlist live test helper: on SIGUSR1, maps one new
# anonymous executable page in itself (the same signal a JIT or injected
# shellcode produces) so the --jit allowlist's severity-downgrade path
# can be proven against a real, controllable growth event. Needs root to
# run the scan against it -- see test.sh.
anon-exec-test: test/anon_exec_test

test/anon_exec_test: test/anon_exec_test.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# thread-exit-migration live test helper: single leader thread + one
# worker, protected by the leader's tid, then the leader alone exits via
# pthread_exit() while the worker keeps running -- exercises
# ac_exit_pre()'s registry-migration path (ac_replace_prot_task()). Needs
# root and the module loaded -- see test.sh.
thread-exit-migration-test: test/thread_exit_migration_test

test/thread_exit_migration_test: test/thread_exit_migration_test.c src/anticheat.h
	$(CC) $(CFLAGS) -pthread -o $@ $< $(LDFLAGS)

# thread-spawn-after-protect live test helper: a pthread_create() by an
# already-protected thread must not get its own registry slot -- exercises
# ac_clone_ret()'s CLONE_THREAD dedup (guards against duplicate registry
# entries / AC_PROT_MAX exhaustion). Needs root and the module loaded --
# see test.sh.
thread-spawn-after-protect-test: test/thread_spawn_after_protect_test

test/thread_spawn_after_protect_test: test/thread_spawn_after_protect_test.c src/anticheat.h
	$(CC) $(CFLAGS) -pthread -o $@ $< $(LDFLAGS)

# ptracer-nominate live test helper: a protected process's
# prctl(PR_SET_PTRACER, child) must let that child ptrace/process_vm it
# (crash reporters, issue #116), while an un-nominated child,
# PR_SET_PTRACER_ANY, and a cleared nomination stay denied. Needs root
# and the module loaded -- see test.sh.
ptracer-nominate-test: test/ptracer_nominate_test

test/ptracer_nominate_test: test/ptracer_nominate_test.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# ioctl fuzz harness: hammers every AC_IOCTL_* with malformed sizes,
# boundary values, and null/wild/unmapped pointers -- the actual attack
# surface any local process holding an open fd can reach. Against the
# mock this only proves the harness itself doesn't crash (see its own
# header comment); the real run is against a loaded module, as root,
# watching dmesg -- see README's "ioctl fuzzing" section.
ioctl-fuzz: test/ioctl_fuzz

test/ioctl_fuzz: test/ioctl_fuzz.c src/anticheat.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# 32-bit control-device layout contract (#80): AArch32 layout of
# AC_IOCTL_SCAN_GET plus the native->compat conversion the module's
# .compat_ioctl uses. Pure userspace; the module itself isn't built here.
compat-ioctl-layout-test: test/compat_ioctl_layout_test
	./test/compat_ioctl_layout_test

test/compat_ioctl_layout_test: test/compat_ioctl_layout_test.c src/anticheat.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# baseline-file unit test (#51): pulls anticheat_daemon.c in directly (no
# kernel/mock scan involved -- baseline_save_record()/baseline_load_records()/
# baseline_find_record() are pure file I/O) and proves a second (inode,
# offset) segment saved to the same path's baseline file doesn't clobber
# the first. See test/baseline_test.c.
baseline-test: test/baseline_test
	./test/baseline_test

test/baseline_test: test/baseline_test.c $(DAEMON_DEPS)
	$(CC) $(CFLAGS) -o $@ test/baseline_test.c $(DAEMON_LIB_SRCS) $(LDFLAGS)

# ac_report() HTTP status-line parsing unit test (#57): pulls
# anticheat_daemon.c in directly and proves ac_http_status_code() decides
# success/failure from the status line only, not a substring match on the
# raw response, and rejects a malformed status code (e.g. a leading sign).
# See test/ac_report_status_test.c.
ac-report-status-test: test/ac_report_status_test
	./test/ac_report_status_test

test/ac_report_status_test: test/ac_report_status_test.c $(DAEMON_DEPS)
	$(CC) $(CFLAGS) -o $@ test/ac_report_status_test.c $(DAEMON_LIB_SRCS) $(LDFLAGS)

# ac_report() AC_REPORT_URL parsing unit test (#67): pulls
# anticheat_daemon.c in directly and proves ac_report_parse_url() accepts
# both the existing "host:port" TCP form and the new "unix:///path"
# AF_UNIX form, and rejects a malformed/oversized one. See
# test/ac_report_url_test.c; the real AF_UNIX connect()/send()/recv()
# path this feeds is exercised against a real server in
# server/test_server.sh's --unix-socket block instead.
ac-report-url-test: test/ac_report_url_test
	./test/ac_report_url_test

test/ac_report_url_test: test/ac_report_url_test.c $(DAEMON_DEPS)
	$(CC) $(CFLAGS) -o $@ test/ac_report_url_test.c $(DAEMON_LIB_SRCS) $(LDFLAGS)

# ac_report() plaintext-key delivery guard test: remote plain-HTTP refusal,
# exact "1" override, unix bypass, warn-once, no failure-state change, and
# network stubbed at link time so no test credentials can be sent.
ac-report-guard-test: test/ac_report_guard_test
	./test/ac_report_guard_test

test/ac_report_guard_test: test/ac_report_guard_test.c $(DAEMON_DEPS)
	$(CC) $(CFLAGS) -o $@ test/ac_report_guard_test.c $(DAEMON_LIB_SRCS) $(LDFLAGS) \
		-Wl,--wrap=socket -Wl,--wrap=connect -Wl,--wrap=send -Wl,--wrap=sendto -Wl,--wrap=sendmsg

# ac_report() report-path stall bounds unit test (#9): pulls
# anticheat_daemon.c in directly and proves the shared absolute connect
# budget measures remaining time correctly, the consecutive-failure
# circuit breaker trips only at the threshold and only while its monotonic
# cooldown still has time left, and the failure/success counters arm and
# clear it. See test/ac_report_cooldown_test.c.
ac-report-cooldown-test: test/ac_report_cooldown_test
	./test/ac_report_cooldown_test

test/ac_report_cooldown_test: test/ac_report_cooldown_test.c $(DAEMON_DEPS)
	$(CC) $(CFLAGS) -o $@ test/ac_report_cooldown_test.c $(DAEMON_LIB_SRCS) $(LDFLAGS)

# daemon numeric-limits unit test (#83 + #85): pulls anticheat_daemon.c in
# directly (no kernel/mock scan involved) and proves pid_of_comm()
# returns the true match total past its `max` (so `protect --comm` can
# warn about a truncated set instead of reporting partial success) and
# ac_clamp_event_count() bounds a module-supplied GET_EVENTS count to
# AC_MAX_EVENTS (including the past-INT_MAX values the old
# `(int)el.count` loop bound turned into a silent no-op). The #83 half
# spawns real sleeper processes against the real /proc, like
# mock_test.sh's issue-#69 block; the #85 half is pure function calls.
# See test/daemon_limits_test.c.
# daemon event/report-reliability unit test (#108 + #109 + #110): pulls
# anticheat_daemon.c in directly (no kernel/mock scan involved) and
# proves hidden_modules_rising_edge() reports a hidden-module
# transition once (re-arms on clean, ignores inconclusive walks),
# ring_drop_delta() reports newly-dropped ring events across drains
# (including a counter reset), ac_report_delivered() counts only 2xx as
# delivered, ac_parse_retry_after() honors the delta-seconds hint, and
# the real ac_report() increments the breaker on a loopback 429 and
# resets it on a 200. See test/daemon_reporting_test.c.
daemon-reporting-test: test/daemon_reporting_test
	./test/daemon_reporting_test

test/daemon_reporting_test: test/daemon_reporting_test.c $(DAEMON_DEPS)
	$(CC) $(CFLAGS) -o $@ test/daemon_reporting_test.c $(DAEMON_LIB_SRCS) $(LDFLAGS)

daemon-limits-test: test/daemon_limits_test
	./test/daemon_limits_test

test/daemon_limits_test: test/daemon_limits_test.c $(DAEMON_DEPS)
	$(CC) $(CFLAGS) -o $@ test/daemon_limits_test.c $(DAEMON_LIB_SRCS) $(LDFLAGS)

# syscall-entry probe scan + /sys/module cross-check unit test (#114):
# pulls anticheat_daemon.c in directly and feeds the kprobes-list and
# enabled_functions parsers canned text, and the reverse module
# cross-check a fake /sys/module tree. See test/integrity_scan_test.c.
integrity-scan-test: test/integrity_scan_test
	./test/integrity_scan_test

# Truncated /proc/<pid>/environ still reports matched variables (#172):
# execs /bin/sleep with an oversized environment and reads it back.
environ-read-test: test/environ_read_test
	./test/environ_read_test

test/environ_read_test: test/environ_read_test.c $(DAEMON_DEPS)
	$(CC) $(CFLAGS) -o $@ test/environ_read_test.c $(DAEMON_LIB_SRCS) $(LDFLAGS)

# Implicit Vulkan-layer scan can't be made inconclusive or silently
# incomplete by the target (#171): execs /bin/sleep with crafted layer
# search paths and runs the real scan against it.
implicit-layer-scan-test: test/implicit_layer_scan_test
	./test/implicit_layer_scan_test

test/implicit_layer_scan_test: test/implicit_layer_scan_test.c $(DAEMON_DEPS)
	$(CC) $(CFLAGS) -o $@ test/implicit_layer_scan_test.c $(DAEMON_LIB_SRCS) $(LDFLAGS)

# The restricted parser processes (#180), for real: needs root to give
# up privileges, so it is not part of `make ci`, whose jobs run without root.
# CI's `privsep` job runs it, through test/privsep_test.sh.
privsep-test: test/privsep_test

test/privsep_test: test/privsep_test.c $(DAEMON_DEPS)
	$(CC) $(CFLAGS) -o $@ test/privsep_test.c $(DAEMON_LIB_SRCS) $(LDFLAGS)

implicit-layer-baseline-test: test/implicit_layer_baseline_test
	./test/implicit_layer_baseline_test

test/implicit_layer_baseline_test: test/implicit_layer_baseline_test.c $(DAEMON_DEPS)
	$(CC) $(CFLAGS) -o $@ test/implicit_layer_baseline_test.c $(DAEMON_LIB_SRCS) $(LDFLAGS)

test/integrity_scan_test: test/integrity_scan_test.c $(DAEMON_DEPS)
	$(CC) $(CFLAGS) -o $@ test/integrity_scan_test.c $(DAEMON_LIB_SRCS) $(LDFLAGS)

# run the daemon CLI against the userspace mock (no kernel module, no root)
test-mock: mock daemon
	./test/mock_test.sh

# Point git at the tracked hooks in .githooks/: pre-commit runs `make ci`,
# pre-push runs the real-module test when module/harness files changed
# (native on aarch64, an arm64 QEMU VM on x86_64). See scripts/test-local.sh.
hooks:
	git config core.hooksPath .githooks
	@echo "hooks enabled (.githooks/); disable with: git config --unset core.hooksPath"

# CI entry point: the full no-root userspace gate -- the same gate CI's
# `userspace` job runs (that job is a thin wrapper: toolchain installs, then
# `make ci`). Keep them in sync: NEVER add a CI userspace step the `ci`
# target doesn't cover, or contributors get a green `make ci` locally and a
# red PR (#77). The kernel module build needs real kernel headers and is
# exercised separately in CI against a prepared kernel tree.
#
# Graceful degradation, local-only: the aarch64 cross-build and shellcheck
# are skipped with a warning when the tool isn't installed (CI installs both
# first, so the gate still enforces them there); the git-dependent checks
# are skipped outside a git checkout. Everything else fails the target.
ci:
	$(MAKE) clean
# Compile check that the portable daemon still builds for the ARM64 target
# it ships for. `rm` afterwards so the native build below rebuilds a
# runnable ./anticheat (make doesn't track CFLAGS, so without this the
# cross-built binary would survive and fail with an exec-format error).
	@set -eu; \
	if command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then \
		rc=0; \
		$(MAKE) CC=aarch64-linux-gnu-gcc CFLAGS="-O2 -Wall -Wextra -Werror" daemon || rc=$$?; \
		if [ "$$rc" -eq 0 ]; then file anticheat | grep -q 'aarch64\|ARM aarch64' || rc=$$?; fi; \
		rm -f anticheat; \
		if [ "$$rc" -ne 0 ]; then echo "error: aarch64 cross-build failed (exit $$rc)"; exit "$$rc"; fi; \
	else \
		echo "warning: aarch64-linux-gnu-gcc not installed -- skipping aarch64 cross-build (CI enforces it)"; \
	fi
	$(MAKE) CFLAGS="-O2 -Wall -Wextra -Werror" daemon mock baseline-test ac-report-status-test ac-report-url-test ac-report-guard-test ac-report-cooldown-test daemon-limits-test daemon-reporting-test integrity-scan-test implicit-layer-baseline-test implicit-layer-scan-test environ-read-test compat-ioctl-layout-test
	./test/mock_test.sh
	$(MAKE) CFLAGS="-O2 -Wall -Wextra -Werror" priv-drop-test render-hook-test mount-ns-test ioctl-fuzz
# Dry run only -- against the mock, not a real kernel module: proves the
# harness itself doesn't crash, not that the kernel survives malformed
# input. IOCTL_FUZZ_SAFE_POINTERS_ONLY=1 because the mock is plain
# userspace with no copy_from_user()/access_ok() of its own. The real run
# is root + loaded module + full pointer fuzzing (see README).
	LD_PRELOAD="$(PWD)/test/libmock_anticheat.so" AC_MOCK_ROOT=1 AC_MOCK_STATE="/tmp/ac_mock_fuzz_state_ci" IOCTL_FUZZ_SAFE_POINTERS_ONLY=1 ./test/ioctl_fuzz 1000 20260818
	./server/test_server.sh
	python3 server/test_ratelimiter_unit.py
	python3 server/test_request_framing_unit.py
	python3 server/test_store_db_hygiene_unit.py
	python3 server/test_store_retention_unit.py
# A rebase, auto-fix commit, or artifact re-download can silently drop a
# script's mode from 100755 to 100644 -- catch it here, in the same gate
# the contributor runs, rather than whichever scheduled workflow happens
# to exec the script next.
	@set -eu; \
	if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then \
		git ls-files '*.sh' '.githooks/*' | { fail=0; \
			while IFS= read -r f; do \
				if [ ! -x "$$f" ]; then \
					echo "error: executable bit missing on $$f (mode $$(stat -c%a "$$f"))"; \
					fail=1; \
				fi; \
			done; \
			exit $$fail; }; \
		if command -v shellcheck >/dev/null 2>&1; then \
			git ls-files '*.sh' '.githooks/*' | xargs shellcheck; \
		else \
			echo "warning: shellcheck not installed -- skipping shell checks (CI enforces them)"; \
		fi; \
		$(MAKE) ci-aur-check; \
	else \
		echo "warning: not a git checkout -- skipping executable-bit, shellcheck, and AUR metadata checks"; \
	fi
	$(MAKE) ci-actions-pin-check

# Every third-party `uses:` in a workflow must name a full 40-hex commit
# SHA, not a tag (see issues #39, #90): a tag is mutable, so `@v7` runs
# whatever the action's owner -- or whoever compromises them -- points it
# at next, with this repo's token and artifacts. #39 pinned checkout and
# left ten lines floating; this keeps the next `uses:` line from
# regressing. Local actions (`./path`) have no ref to pin and are exempt.
# Flow-style steps (`- { uses: ... }`) and quoted keys (`"uses":`) are
# matched too. Comments are
# stripped first and every `uses:` on a line must pass on its own, so a
# pinned ref in a trailing comment or a second key cannot vouch for a
# floating one.
# Keep the trailing `# vX.Y.Z` comment -- Dependabot rewrites both.
ci-actions-pin-check:
	@set -eu; \
	fail=0; \
	for f in .github/workflows/*.yml .github/workflows/*.yaml; do \
		[ -f "$$f" ] || continue; \
		bad="$$(sed -E 's/(^|[[:space:]])#.*$$//' "$$f" \
			| grep -nE '^[[:space:]]*(-[[:space:]]+)?["'"'"']?uses["'"'"']?[[:space:]]*:|[{,][[:space:]]*["'"'"']?uses["'"'"']?[[:space:]]*:' \
			| sed -E 's/["'"'"']?uses["'"'"']?[[:space:]]*:[[:space:]]*["'"'"']?(\.\/[^[:space:],}]*|[^@[:space:]]+@[0-9a-f]{40})["'"'"']?([[:space:],}]|$$)/\2/g' \
			| grep -E '["'"'"']?uses["'"'"']?[[:space:]]*:' || true)"; \
		if [ -n "$$bad" ]; then \
			printf '%s\n' "$$bad" | while IFS=: read -r line rest; do \
				echo "::error file=$$f,line=$$line::action not pinned to a full commit SHA:$$rest"; \
			done; \
			fail=1; \
		fi; \
	done; \
	exit $$fail

# Packaging version consistency (see issues #46, #91): packaging/aur/.SRCINFO is a
# checked-in, hand-regenerated copy of PKGBUILD metadata (makepkg
# --printsrcinfo), so it drifts silently -- arch = x86_64 survived the
# ARM64-only port long after PKGBUILD moved to aarch64. A stale .SRCINFO
# publishes the wrong architecture to AUR, and the version cross-checks below
# catch the RELEASING.md "must move together" bump landing in only one place.
# RELEASING.md names dkms.conf PACKAGE_VERSION + MODULE_VERSION as the primary
# pair, with PKGBUILD pkgver plus the Debian changelog and Fedora spec kept in
# step at release time -- so all five are compared here, not just AUR vs DKMS.
# Textual comparison only: no makepkg/namcap needed, and no
# network (the sha256sums SKIP placeholder stays legitimate until v<pkgver>
# is actually tagged). Part of `make ci`, the single place the userspace
# gate is written down (#77).
#
# GITHUB_REPOSITORY names this repo's slug in CI. Locally that variable is
# unset, and the origin remote of a fork checkout names the contributor's
# fork -- which the AUR source entry must NOT match -- so there is no
# reliable local source for the canonical slug. When unset, only the
# source-URL pin is skipped (with a warning); the file-consistency checks
# still run. Set GITHUB_REPOSITORY=owner/repo explicitly to enforce the pin
# locally.
# The SKIP guard below anchors to the assignment line: prose in PKGBUILD
# quotes sha256sums=('SKIP') as an example and must not keep the check red
# after RELEASING.md step 7 pins the real post-tag checksum.
ci-aur-check:
	@set -eu; \
	pkgbase="$$(sed -n 's/^pkgbase=//p' packaging/aur/PKGBUILD)"; \
	pkgver="$$(sed -n 's/^pkgver=//p' packaging/aur/PKGBUILD)"; \
	pkgrel="$$(sed -n 's/^pkgrel=//p' packaging/aur/PKGBUILD)"; \
	pkgarch="$$(sed -n "s/^arch=('\(.*\)')/\1/p" packaging/aur/PKGBUILD)"; \
	fail=0; \
	for field in "pkgver = $$pkgver" "pkgrel = $$pkgrel" "arch = $$pkgarch"; do \
		if ! grep -qF "$$field" packaging/aur/.SRCINFO; then \
			echo "::error file=packaging/aur/.SRCINFO::missing '$$field' -- regenerate with 'makepkg --printsrcinfo > .SRCINFO'"; \
			fail=1; \
		fi; \
		done; \
	src_raw="$$(sed -n 's/^source=("\(.*\)")$$/\1/p' packaging/aur/PKGBUILD)"; \
	src_expanded="$$(printf '%s\n' "$$src_raw" | sed -e 's/\$$pkgbase/'"$$pkgbase"'/g' -e 's/\$${pkgver}/'"$$pkgver"'/g' -e 's/\$$pkgver/'"$$pkgver"'/g')"; \
	if ! grep -qF "source = $$src_expanded" packaging/aur/.SRCINFO; then \
		echo "::error file=packaging/aur/.SRCINFO::source entry out of sync -- expected 'source = $$src_expanded'"; \
		fail=1; \
	fi; \
	src_url="$$(printf '%s\n' "$$src_expanded" | sed -n 's/.*:://p')"; \
	repo="$${GITHUB_REPOSITORY:-}"; \
	if [ -n "$$repo" ]; then \
		case "$$src_url" in \
			"https://github.com/$$repo/archive/"*) ;; \
			*) echo "::error file=packaging/aur/PKGBUILD::source URL '$$src_url' does not point at this repo ($$repo) -- first AUR publish would 404"; fail=1;; \
		esac; \
	else \
		echo "warning: GITHUB_REPOSITORY unset -- skipping source-URL pin (set GITHUB_REPOSITORY=owner/repo to enforce it locally)"; \
	fi; \
	dkmsver="$$(sed -n 's/^PACKAGE_VERSION="\(.*\)"/\1/p' dkms.conf)"; \
	if [ "$$pkgver" != "$$dkmsver" ]; then \
		echo "::error file=packaging/aur/PKGBUILD::pkgver=$$pkgver disagrees with dkms.conf PACKAGE_VERSION=$$dkmsver (RELEASING.md: bump together)"; \
		fail=1; \
	fi; \
	modver="$$(sed -n 's/^MODULE_VERSION("\(.*\)");/\1/p' src/anticheat_module.c)"; \
	if [ "$$modver" != "$$dkmsver" ]; then \
		echo "::error file=src/anticheat_module.c::MODULE_VERSION=$$modver disagrees with dkms.conf PACKAGE_VERSION=$$dkmsver (RELEASING.md: bump together)"; \
		fail=1; \
	fi; \
	debver="$$(sed -n 's/^hypranticheat (\([^-)]*\).*/\1/p' packaging/debian/changelog | head -n 1)"; \
	if [ "$$debver" != "$$dkmsver" ]; then \
		echo "::error file=packaging/debian/changelog::version=$$debver disagrees with dkms.conf PACKAGE_VERSION=$$dkmsver (RELEASING.md: bump together)"; \
		fail=1; \
	fi; \
	specver="$$(sed -n 's/^Version:[[:space:]]*\(.*\)/\1/p' packaging/fedora/hypranticheat.spec)"; \
	if [ "$$specver" != "$$dkmsver" ]; then \
		echo "::error file=packaging/fedora/hypranticheat.spec::Version=$$specver disagrees with dkms.conf PACKAGE_VERSION=$$dkmsver (RELEASING.md: bump together)"; \
		fail=1; \
	fi; \
	if grep -q "^sha256sums=('SKIP')" packaging/aur/PKGBUILD && git tag --list "v$$pkgver" | grep -q .; then \
		echo "::error file=packaging/aur/PKGBUILD::v$$pkgver is tagged but sha256sums is still SKIP -- do the post-tag in-repo checksum step in RELEASING.md (step 7): download the release tarball and pin its sha256 in packaging/aur/PKGBUILD and .SRCINFO (issue #46)"; \
		fail=1; \
	fi; \
	exit $$fail

clean:
	@if [ -d "$(KDIR)" ]; then $(MAKE) -C "$(KDIR)" M="$(PWD)" clean; fi
	rm -f anticheat test/libmock_anticheat.so test/priv_drop_test test/render_hook_test test/mount_ns_probe test/anon_exec_test test/thread_exit_migration_test test/thread_spawn_after_protect_test test/ptracer_nominate_test test/ioctl_fuzz test/baseline_test test/ac_report_status_test test/ac_report_url_test test/ac_report_cooldown_test test/daemon_limits_test test/daemon_reporting_test test/integrity_scan_test test/implicit_layer_baseline_test test/implicit_layer_scan_test test/privsep_test test/environ_read_test test/compat_ioctl_layout_test

# 0711, not 0755: when a process cannot read the file it runs, execve sets
# its dumpable flag to fs.suid_dumpable instead of 1. The restricted parser
# processes re-exec this binary as uid 65534, so with that sysctl at 0 (the
# kernel's default) or 2, no other unprivileged process of that uid can attach
# to one while it starts. With it at 1 the mode does not help (#180).
install: all
	@if [ -z "$(DESTDIR)" ] && [ "$$(id -u)" -ne 0 ]; then echo "error: 'make install' writes to /usr/local and /lib/modules -- run as root, or set DESTDIR= for a staged/packaging install"; exit 1; fi
	install -D -m 0711 anticheat "$(DESTDIR)/usr/local/sbin/anticheat"
	install -D -m 0644 anticheat.ko "$(DESTDIR)/lib/modules/$(KVER)/extra/anticheat.ko"
	install -d -m 0755 "$(DESTDIR)/var/lib/anticheat/baselines"
	# The packaged unit runs /usr/bin/anticheat; this install puts the
	# binary in /usr/local/sbin, so rewrite ExecStart to match.
	install -d -m 0755 "$(DESTDIR)/usr/local/lib/systemd/system"
	sed 's|^ExecStart=/usr/bin/anticheat |ExecStart=/usr/local/sbin/anticheat |' \
		packaging/systemd/anticheat.service > "$(DESTDIR)/usr/local/lib/systemd/system/anticheat.service"
	chmod 0644 "$(DESTDIR)/usr/local/lib/systemd/system/anticheat.service"
	@grep -q '^ExecStart=/usr/local/sbin/anticheat ' "$(DESTDIR)/usr/local/lib/systemd/system/anticheat.service" || \
		{ echo "error: ExecStart rewrite in anticheat.service didn't match -- update the sed above"; exit 1; }
	# Config file: only installed the first time, so re-running
	# `make install` doesn't clobber local edits.
	@if [ ! -e "$(DESTDIR)/etc/logrotate.d/anticheat" ]; then \
		install -D -m 0644 packaging/logrotate/anticheat "$(DESTDIR)/etc/logrotate.d/anticheat"; fi
	@if [ -z "$(DESTDIR)" ]; then depmod -a; else echo "DESTDIR staged install -- skipping depmod -a (packaging must run depmod in postinst)"; fi
	@if [ -z "$(DESTDIR)" ] && command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload || true; fi
	@echo "installed. load with: sudo modprobe anticheat  (or insmod ./anticheat.ko)"
	@echo "run the daemon under systemd with: sudo systemctl enable --now anticheat"

uninstall:
	@if [ -z "$(DESTDIR)" ] && [ "$$(id -u)" -ne 0 ]; then echo "error: 'make uninstall' removes from /usr/local and /lib/modules -- run as root, or set DESTDIR= to match the staged install"; exit 1; fi
	rm -f "$(DESTDIR)/usr/local/sbin/anticheat"
	rm -f "$(DESTDIR)/lib/modules/$(KVER)/extra/anticheat.ko"
	rm -f "$(DESTDIR)/usr/local/lib/systemd/system/anticheat.service"
	# Only remove the logrotate config if it's still exactly what
	# `make install` ships -- install never overwrites an existing one,
	# so a locally edited (or pre-existing) file isn't ours to delete.
	@f="$(DESTDIR)/etc/logrotate.d/anticheat"; \
	if [ -e "$$f" ]; then \
		if cmp -s packaging/logrotate/anticheat "$$f"; then rm -f "$$f"; \
		else echo "leaving locally modified $$f in place -- remove it by hand if you no longer want it"; fi; \
	fi
	@if [ -z "$(DESTDIR)" ]; then depmod -a; fi
	@if [ -z "$(DESTDIR)" ] && command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload || true; fi

# SteamOS / immutable-distro install: everything lives under $(DECK_PREFIX)
# (default: ~/.local/share/anticheat), which survives OTA image updates
# because it's in the user's home, not the read-only system image. No
# /lib/modules write, no depmod — the module is loaded directly by path.
# Run install-deck as your own user, NOT under sudo: DECK_PREFIX defaults
# from $(HOME), so sudo would resolve it to /root/.local/share/anticheat
# instead of your home. Only the later `insmod` step needs root.
install-deck: all
	@if [ "$$(id -u)" -eq 0 ]; then echo "warning: running install-deck as root installs under $(DECK_PREFIX) -- under sudo this is root's HOME, not yours; run as your own user instead unless that is what you want"; fi
	install -D -m 0711 anticheat "$(DECK_PREFIX)/bin/anticheat"
	install -D -m 0644 anticheat.ko "$(DECK_PREFIX)/anticheat.ko"
	install -d -m 0755 "$(DECK_PREFIX)/baselines"
	@echo "installed under $(DECK_PREFIX)"
	@echo "load with: sudo insmod $(DECK_PREFIX)/anticheat.ko"
	@echo "run the daemon with: sudo AC_BASELINE_DIR=$(DECK_PREFIX)/baselines $(DECK_PREFIX)/bin/anticheat start"

uninstall-deck:
	rm -rf "$(DECK_PREFIX)"

.PHONY: all module daemon hooks mock test-mock priv-drop-test render-hook-test mount-ns-test thread-exit-migration-test thread-spawn-after-protect-test ptracer-nominate-test ioctl-fuzz baseline-test ac-report-status-test ac-report-url-test ac-report-cooldown-test daemon-limits-test daemon-reporting-test integrity-scan-test implicit-layer-baseline-test implicit-layer-scan-test privsep-test environ-read-test compat-ioctl-layout-test ci ci-aur-check ci-actions-pin-check clean install uninstall install-deck uninstall-deck
