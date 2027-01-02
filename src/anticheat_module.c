// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * anticheat_module.c — kernel-mode anticheat engine.
 *
 * Defensive security instrumentation only.  Provides:
 *
 *  1. Syscall-table discovery + integrity checking (detects syscall hooks
 *     pointing outside the core kernel text, i.e. classic rootkits), plus a
 *     boot-time checksum of every handler address that also catches an
 *     in-text redirect (e.g. sys_read -> sys_write), which the range check
 *     alone can't see (see #63).
 *  2. Kernel module enumeration (userspace cross-checks /proc/modules to
 *     detect modules hidden from procfs).
 *  3. Protected process registry; protection is inherited by forked children.
 *  4. ptrace interception: attach/debug requests against protected processes
 *     are neutralised (request argument rewritten to an invalid value, so
 *     the syscall fails with -EIO and has no side effects) and, per policy,
 *     the offending tracer is SIGKILLed from a workqueue. process_vm_readv/
 *     writev against a protected process -- the standard ptrace-free way to
 *     read/write another process's memory -- gets the same treatment (pid
 *     argument rewritten to -1, so the syscall fails with -ESRCH before
 *     touching the target's memory).
 *  5. execve / exit monitoring of protected processes (kprobes).
 *  6. VMA-level memory scanning (RWX "code cave" detection, plus anonymous
 *     executable mappings -- catches the write-then-mprotect(R-X) injection
 *     pattern that RWX-only detection misses).
 *  7. Event ring buffer consumed by the userspace daemon via ioctls.
 *
 * All symbol resolution is done through kprobes (kallsyms_lookup_name is not
 * exported on modern kernels); nothing relies on /proc/kallsyms content.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/mmu_notifier.h>
#include <linux/vmalloc.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include <linux/jiffies.h>
#include <linux/string.h>
#include <linux/dcache.h>
#include <linux/version.h>
#include <linux/timekeeping.h>
#include <linux/workqueue.h>
#include <linux/mempool.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/ptrace.h>
#include <linux/prctl.h>
#include <linux/err.h>
#include <linux/bitops.h>
#include <asm/unistd.h>

#include "anticheat.h"
#include "sha256.h"

#ifndef __NR_syscalls
# define __NR_syscalls 512
#endif

/* Slot count of compat_sys_call_table. Before 6.11 <asm/unistd.h> has it
 * as __NR_compat_syscalls; since arm64 moved to generated syscall tables
 * it is __NR_compat32_syscalls in a header of its own. Left undefined on
 * a kernel without CONFIG_COMPAT, which has no such table. */
#ifdef CONFIG_COMPAT
# if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 11, 0)
#  include <asm/unistd_compat_32.h>
# endif
# if defined(__NR_compat32_syscalls)
#  define AC_NR_COMPAT __NR_compat32_syscalls
# elif defined(__NR_compat_syscalls)
#  define AC_NR_COMPAT __NR_compat_syscalls
# endif
#endif

/* ------------------------------------------------------------------ */
/* ARM64-only: this module targets AArch64 exclusively (x86-64 lives in */
/* the sibling anticheat_x86-64 repo). Fail loudly anywhere else rather */
/* than silently building against the wrong syscall-wrapper symbols.   */
/* ------------------------------------------------------------------ */
#ifndef CONFIG_ARM64
# error "anticheat: ARM64 (AArch64) only -- build against an arm64 kernel tree (ARCH=arm64)"
#endif

/*
 * Syscall-wrapper symbols probed below: native __arm64_sys_* plus the
 * 32-bit compat __arm64_compat_sys_* entries. Probe registration itself
 * is still tolerant: ac_register_kprobes() logs (but tolerates) any
 * symbol the running kernel doesn't have, e.g. a compat entry on a
 * kernel built without CONFIG_COMPAT.
 */
# define AC_SYM_SYS_READ         "__arm64_sys_read"
# define AC_SYM_SYS_WRITE        "__arm64_sys_write"
# define AC_SYM_PTRACE           "__arm64_sys_ptrace"
# define AC_SYM_PTRACE32         "__arm64_compat_sys_ptrace"
# define AC_SYM_PVM_READV        "__arm64_sys_process_vm_readv"
# define AC_SYM_PVM_READV32      "__arm64_compat_sys_process_vm_readv"
# define AC_SYM_PVM_WRITEV       "__arm64_sys_process_vm_writev"
# define AC_SYM_PVM_WRITEV32     "__arm64_compat_sys_process_vm_writev"
# define AC_SYM_EXECVE           "__arm64_sys_execve"
# define AC_SYM_EXECVEAT         "__arm64_sys_execveat"
# define AC_SYM_EXECVE32         "__arm64_compat_sys_execve"
# define AC_SYM_EXECVEAT32       "__arm64_compat_sys_execveat"
/* prctl(2) has no compat variant: the arm64 compat syscall table points
 * at the native wrapper too, so this one probe covers both ABIs. */
# define AC_SYM_PRCTL            "__arm64_sys_prctl"

/*
 * Unpack syscall arguments inside the ptrace/process_vm kprobe
 * pre-handlers. The probed wrappers all take
 * `const struct pt_regs *regs`: the wrapper's pt_regs pointer arrives
 * in x0 (regs->regs[0]), and both native and compat wrappers unpack
 * args from args->regs[0]/regs[1] (arg0/arg1) -- the compat entry uses
 * the same pt_regs layout, only with compat-sized types.
 */
static inline struct pt_regs *ac_frame_regs(struct pt_regs *regs)
{
    return (struct pt_regs *)regs->regs[0];
}
static inline unsigned long ac_frame_arg(struct pt_regs *args, int n)
{
    return args->regs[n];
}
static inline void ac_frame_set_arg(struct pt_regs *args, int n,
                                    unsigned long val)
{
    args->regs[n] = (u64)val;
}

/* forward declarations */
static void ac_emit(unsigned int type, int pid, const char *comm,
                    const char *fmt, ...);
/* Kernels that have WQ_PERCPU (6.17 and later) want it, or WQ_UNBOUND, named:
 * newer ones print a WARNING (which taints the kernel, and panics it with
 * panic_on_warn) if neither is, and later ones then pick WQ_UNBOUND. Older
 * ones are per-CPU without a flag. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
#define AC_WQ_PERCPU WQ_PERCPU
#else
#define AC_WQ_PERCPU 0
#endif

/* Defined in the kill-from-workqueue section below; the mm-registration
 * deferral in the protected-process registry (see AC_PROT_RESERVED and
 * ac_schedule_prot_add()/ac_schedule_prot_rekey() further down) needs it
 * declared this early since it queues work from kprobe/kretprobe context
 * too, for the same reason ac_schedule_kill() does. */
static struct workqueue_struct *ac_wq;

/* Backing pools for the three deferred-work request structs allocated from
 * kprobe/kretprobe (atomic) context: struct ac_prot_add_req (fork-inherit/
 * exec-rekey registration, further down), struct ac_prot_release_req
 * (mmu_notifier cleanup for an organically-exited mm, in the registry
 * section below), and struct ac_kill_req (SIGKILL delivery for ptrace /
 * process_vm offenders, see ac_schedule_kill()). A plain
 * kmalloc(GFP_ATOMIC) there can fail under memory pressure -- silently
 * dropping any of these requests isn't just a missed event:
 * dropping an add/rekey leaves a should-be-protected mm unregistered
 * (ptrace/process_vm defenses would let an attacker through), dropping a
 * release leaks the slot's mmu_notifier registration and its mm_count
 * reference permanently, and dropping a kill lets the offending process
 * keep running as though enforcement happened. mempool_alloc() falls back
 * to a small pre-reserved pool instead of returning NULL there, the
 * standard kernel pattern for atomic-context allocations that must not
 * fail. The prot pools are sized to AC_PROT_MAX: that many concurrent
 * in-flight requests already implies as many address spaces are
 * mid-transition, which is the same order of magnitude the registry
 * itself is bounded to. Kill requests are one per concurrent attack, so a
 * smaller AC_KILL_MAX reserve is plenty -- each entry is just a work item
 * plus a pid reference. */
static mempool_t *ac_prot_add_pool;
static mempool_t *ac_prot_release_pool;
/* Pre-reserved kill requests in flight at once; see the pool comment above.
 * Tiny entries (one work_struct + one pid reference each), so even the full
 * reserve is negligible next to the prot pools. */
#define AC_KILL_MAX 16
static mempool_t *ac_kill_pool;
/* Total SIGKILL deliveries dropped because even the kill reserve was
 * exhausted. atomic_t: ac_schedule_kill() runs in kprobe (atomic) context,
 * so no locking -- and every drop is also reported via pr_warn_ratelimited()
 * (dmesg) and an AC_EV_INFO event (userspace ring), so this counter's job
 * is just to keep the running total visible in the dmesg line itself. */
static atomic_t ac_kill_dropped = ATOMIC_INIT(0);

/* ------------------------------------------------------------------ */
/* safe kernel reads                                                   */
/* ------------------------------------------------------------------ */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 13, 0)
# define ac_kread(dst, src, n) copy_from_kernel_nofault((dst), (src), (n))
#else
# include <asm/uaccess.h>
# define ac_kread(dst, src, n) probe_kernel_read((dst), (src), (n))
#endif

/* ------------------------------------------------------------------ */
/* policy / parameters                                                 */
/* ------------------------------------------------------------------ */
static unsigned int ac_policy = 0x1;   /* bit0: SIGKILL a process that attacks a
                                         * protected proc via ptrace or
                                         * process_vm_readv/writev */
module_param(ac_policy, uint, 0600);
MODULE_PARM_DESC(ac_policy, "policy bitmask: bit0 = kill ptrace/process_vm offenders");

static bool ac_verbose = true;
module_param(ac_verbose, bool, 0600);
MODULE_PARM_DESC(ac_verbose, "print extra diagnostics");

/* ------------------------------------------------------------------ */
/* symbol resolution via kprobes                                       */
/* ------------------------------------------------------------------ */
static unsigned long ac_lookup(const char *name)
{
    struct kprobe kp = { .symbol_name = name };
    unsigned long addr = 0;

    if (register_kprobe(&kp) == 0) {
        addr = (unsigned long)kp.addr;
        unregister_kprobe(&kp);
    }
    return addr;
}

/* Normalize a kprobe-reported address to the start of the function.
 * On ARM64 the kprobe reports the function start directly, so this is
 * a passthrough (kept as a function so callers stay readable). */
static unsigned long ac_normalize_func(unsigned long addr)
{
    return addr;
}

/* Scan window for ac_find_syscall_table(), in bytes, applied both forward
 * from _etext and backward from the read handler.  Tunable without a
 * rebuild for unusual kernel layouts (large debug/KASAN images can push
 * the table further from _etext than the default covers).  Clamped in
 * ac_find_syscall_table() so a stray value can't turn a boot-time scan
 * into a hang.  See #93. */
static unsigned long ac_scan_window = 0x2000000UL;   /* 32 MB */
module_param(ac_scan_window, ulong, 0600);
MODULE_PARM_DESC(ac_scan_window, "syscall table scan window in bytes (forward and backward; default 32MB)");

static unsigned long ac_stext;
static unsigned long ac_etext;
static unsigned long ac_text_end;   /* upper bound for "core kernel text" */

static bool ac_module_sane(const struct module *m);   /* fwd decl */

static void ac_resolve_text_bounds(void)
{
    ac_stext = ac_lookup("_stext");
    if (!ac_stext)
        ac_stext = ac_lookup("_text");
    ac_etext = ac_lookup("_etext");
    if (!ac_etext)
        ac_etext = ac_lookup("_sinittext");

    if (ac_etext)
        ac_text_end = ac_etext;
    else if (ac_stext)
        ac_text_end = ac_stext + 0x20000000UL;   /* generous image bound */
}

/* ------------------------------------------------------------------ */
/* module list walking (kernel-internal list; module_mutex is not      */
/* exported, so we walk with preemption disabled — best effort)        */
/* ------------------------------------------------------------------ */
static bool ac_addr_in_module(unsigned long addr)
{
    struct module *m;
    bool found = false;

    preempt_disable();
    list_for_each_entry(m, &THIS_MODULE->list, list) {
        if (ac_module_sane(m) && within_module_core(addr, m)) {
            found = true;
            break;
        }
    }
    preempt_enable();
    return found;
}

static bool ac_in_core_text(unsigned long addr)
{
    if (!ac_stext || !ac_text_end)
        return false;
    if (addr < ac_stext || addr >= ac_text_end)
        return false;
    if (ac_addr_in_module(addr))
        return false;
    return true;
}

static unsigned long ac_anchor;   /* known-good syscall handler (read) */

/* Bounds-free handler sanity check: the address must live outside every
 * loaded module and within a sane window around a known-good handler.
 * (Exact _stext/_etext are preferred when kprobe-able, but are section
 * labels and may not be; this window is the fallback.) */
static bool ac_plausible_handler(unsigned long e, unsigned long anchor)
{
    if (!e)
        return false;
    if (ac_addr_in_module(e))
        return false;
    return e > anchor - 0x4000000UL && e < anchor + 0x4000000UL;
}

static bool ac_entry_bad(unsigned long e)
{
    if (ac_stext && ac_text_end)
        return !ac_in_core_text(e);
    return !ac_plausible_handler(e, ac_anchor);
}

/* One [start, end) core range per live module, snapshotted once per
 * ac_check_syscalls() pass (see below). ac_entry_bad() used to do its own
 * preempt_disable() + full module-list walk for every one of up to
 * __NR_syscalls table entries, all serialized behind ac_syscall_check_lock
 * with no cond_resched() -- up to 512 preempt-disabled walks per
 * CHECK_SYSCALLS ioctl. The snapshot moves that to a single walk; the
 * per-entry test then scans private ranges with no list traversal and no
 * preemption juggling. Ranges cover every core mem type (min base to max
 * end), matching within_module_core()'s scope, under the same
 * ac_module_sane() guard the per-entry walk uses. A module loading or
 * unloading mid-pass simply lands in the next pass, same staleness the
 * old per-entry walk already had between its first and last entry.
 * Truncation is reported, not hidden: if more recordable modules exist
 * than fit, the snapshot would silently exempt the omitted ones from the
 * module-membership test -- in the anchor-window fallback path that turns
 * a hook into a pass -- so the caller must discard the snapshot and use
 * the per-entry walk for that pass instead. */
struct ac_mod_range {
    unsigned long start;
    unsigned long end;
};

static unsigned int ac_snapshot_mod_ranges(struct ac_mod_range *ranges,
                                           unsigned int cap, bool *truncated)
{
    struct module *m;
    unsigned int n = 0;

    *truncated = false;

    preempt_disable();
    list_for_each_entry(m, &THIS_MODULE->list, list) {
        unsigned long lo = -1UL, hi = 0;

        if (!ac_module_sane(m))
            continue;
        for_class_mod_mem_type(type, core) {
            unsigned long b = (unsigned long)m->mem[type].base;
            unsigned long sz = m->mem[type].size;

            if (!b || !sz)
                continue;
            if (b < lo)
                lo = b;
            if (b + sz > hi)
                hi = b + sz;
        }
        if (hi <= lo)
            continue;
        if (n >= cap) {
            /* A recordable module had to be dropped: flag the snapshot
             * incomplete (see above) and stop -- the caller disables it
             * for this pass. Checked here, after the sanity/range work,
             * so only a genuinely omitted module triggers it, not mere
             * list length. */
            *truncated = true;
            break;
        }
        ranges[n].start = lo;
        ranges[n].end = hi;
        n++;
    }
    preempt_enable();
    return n;
}

static bool ac_addr_in_ranges(unsigned long addr,
                              const struct ac_mod_range *ranges,
                              unsigned int n)
{
    unsigned int i;

    for (i = 0; i < n; i++) {
        if (addr >= ranges[i].start && addr < ranges[i].end)
            return true;
    }
    return false;
}

/* Snapshot-backed variants of ac_in_core_text()/ac_plausible_handler()/
 * ac_entry_bad() above: identical decisions, but the module-membership
 * test runs against the pass snapshot instead of walking the live list. */
static bool ac_in_core_text_snapshot(unsigned long addr,
                                     const struct ac_mod_range *ranges,
                                     unsigned int n)
{
    if (!ac_stext || !ac_text_end)
        return false;
    if (addr < ac_stext || addr >= ac_text_end)
        return false;
    if (ac_addr_in_ranges(addr, ranges, n))
        return false;
    return true;
}

static bool ac_plausible_handler_snapshot(unsigned long e, unsigned long anchor,
                                          const struct ac_mod_range *ranges,
                                          unsigned int n)
{
    if (!e)
        return false;
    if (ac_addr_in_ranges(e, ranges, n))
        return false;
    return e > anchor - 0x4000000UL && e < anchor + 0x4000000UL;
}

static bool ac_entry_bad_snapshot(unsigned long e,
                                  const struct ac_mod_range *ranges,
                                  unsigned int n)
{
    if (ac_stext && ac_text_end)
        return !ac_in_core_text_snapshot(e, ranges, n);
    return !ac_plausible_handler_snapshot(e, ac_anchor, ranges, n);
}

/* ------------------------------------------------------------------ */
/* syscall table discovery                                             */
/* ------------------------------------------------------------------ */
static unsigned long ac_syscall_table;

/*
 * Locate sys_call_table without kallsyms_lookup_name:
 *  - resolve the read/write handler addresses via kprobes
 *    (__arm64_sys_read/__arm64_sys_write -- see AC_SYM_SYS_* above),
 *  - scan the kernel image for an 8-byte slot equal to the read handler,
 *  - verify the write handler sits at table[__NR_write] and that most
 *    entries are real core-text handlers. __NR_read/__NR_write come from
 *    <asm/unistd.h> (63/64 on ARM64), so the base arithmetic below needs
 *    no special-casing.
 */
/* Minimum plausible-handler count for ac_table_plausible(): three
 * quarters of the table's slots, capped at the historical 400, so a
 * legitimately smaller table isn't rejected for simply being smaller. */
static unsigned int ac_plausible_threshold(unsigned int nr)
{
    unsigned int t = nr * 3U / 4U;

    if (t > 400)
        t = 400;
    return t;
}

static bool ac_table_plausible(unsigned long base, unsigned long anchor,
                               unsigned int nr)
{
    unsigned int i, valid = 0;
    unsigned int threshold = ac_plausible_threshold(nr);

    for (i = 0; i < nr; i++) {
        unsigned long e = 0;

        if (ac_kread(&e, (void *)(base + i * sizeof(e)), sizeof(e)))
            continue;
        if (!e)
            continue;
        if (ac_plausible_handler(e, anchor) && ++valid >= threshold)
            return true;
    }
    if (ac_verbose)
        pr_info("plausibility for base=0x%lx: valid=%u (need %u)\n",
                base, valid, threshold);
    return valid >= threshold;
}

/* Once a table is found, derive core-text bounds from its (plausible)
 * entries so the integrity check can classify entries even when the
 * _stext/_etext kprobe lookups failed. Called for the native table and
 * then the compat one: a bound that was derived (not looked up) is
 * widened by the second call, since the compat-only handlers need not lie
 * between the lowest and highest native ones -- the net/compat.c socket
 * calls link in after every native handler, and were reported as hooks
 * when only the native table fed these bounds. */
static bool ac_stext_derived, ac_text_end_derived;

static void ac_derive_bounds(unsigned long base, unsigned long anchor,
                             unsigned int nr)
{
    unsigned int i;
    unsigned long lo = 0, hi = 0;

    for (i = 0; i < nr; i++) {
        unsigned long e = 0;

        if (ac_kread(&e, (void *)(base + i * sizeof(e)), sizeof(e)))
            continue;
        if (!ac_plausible_handler(e, anchor))
            continue;
        if (!lo || e < lo)
            lo = e;
        if (e > hi)
            hi = e;
    }
    if (lo && hi) {
        lo &= ~0x1FFFFFUL;                       /* 2 MB round down */
        hi = (hi + 0x1FFFFFUL) & ~0x1FFFFFUL;    /* 2 MB round up */
        if (!ac_stext || (ac_stext_derived && lo < ac_stext)) {
            ac_stext = lo;
            ac_stext_derived = true;
        }
        if (!ac_text_end || (ac_text_end_derived && hi > ac_text_end)) {
            ac_text_end = hi;
            ac_text_end_derived = true;
        }
        if (ac_stext_derived || ac_text_end_derived)
            pr_info("derived text bounds: stext=0x%lx end=0x%lx\n",
                    ac_stext, ac_text_end);
    }
}

/* Tunable window (#93); clamp so a stray value can't turn a boot-time
 * scan into a hang (1 MB min, 256 MB max). */
static unsigned long ac_clamped_scan_window(void)
{
    unsigned long win = ac_scan_window;

    if (!win || win < 0x100000UL || win > 0x10000000UL) {
        pr_warn("ac_scan_window=0x%lx out of range, using 32MB default\n",
                ac_scan_window);
        win = 0x2000000UL;
    }
    return win;
}

static unsigned long ac_find_syscall_table(void)
{
    unsigned long rh, wh, lo, hi, addr, base, v1, v2;
    unsigned long raw_rh, raw_wh, win;
    unsigned int partial = 0;
    unsigned long first_partial = 0;

    raw_rh = ac_lookup(AC_SYM_SYS_READ);
    raw_wh = ac_lookup(AC_SYM_SYS_WRITE);
    rh = ac_normalize_func(raw_rh);
    wh = ac_normalize_func(raw_wh);
    if (ac_verbose)
        pr_info("lookup %s=0x%lx->0x%lx %s=0x%lx->0x%lx\n",
                AC_SYM_SYS_READ, raw_rh, rh, AC_SYM_SYS_WRITE, raw_wh, wh);
    if (!rh || !wh)
        return 0;

    win = ac_clamped_scan_window();

    /* Primary window: from the end of .text forward.  The table
     * lives in .rodata right after .text. */
    lo = ac_etext ? ac_etext : (ac_stext ? ac_stext : rh);
    /* The table's slots are 8-byte aligned, but a function (rh) need only
     * be 4-byte aligned on arm64; stepping 8 bytes from a 4-mod-8 start
     * would straddle every slot and never match (#113). */
    lo &= ~(sizeof(unsigned long) - 1);
    hi = lo + win;
    if (ac_verbose)
        pr_info("table scan window [0x%lx, 0x%lx) (win=0x%lx)\n",
                lo, hi, win);

    for (addr = lo; addr < hi; addr += sizeof(unsigned long)) {
        if (ac_kread(&v1, (void *)addr, sizeof(v1)))
            continue;
        if (v1 != rh)
            continue;
        if (!first_partial)
            first_partial = addr;
        partial++;
        base = addr - __NR_read * sizeof(unsigned long);
        if (ac_kread(&v2, (void *)(base + __NR_write * sizeof(unsigned long)),
                     sizeof(v2)))
            continue;
        if (ac_verbose)
            pr_info("candidate addr=0x%lx base=0x%lx v2=0x%lx\n",
                    addr, base, v2);
        if (v2 == wh && ac_table_plausible(base, rh, __NR_syscalls)) {
            ac_anchor = rh;
            ac_derive_bounds(base, rh, __NR_syscalls);
            return base;
        }
    }

    /* Fallback: backward scan from the read handler.  Rarely taken (the
     * table is normally right after .text), so mirror the forward window
     * rather than skimping on it: some layouts place the table below the
     * first handler. */
    {
        unsigned long lo_b = rh > win ? rh - win : sizeof(unsigned long);

        /* aligned down for the same reason as lo above (#113) */
        for (addr = rh & ~(sizeof(unsigned long) - 1); ;
             addr -= sizeof(unsigned long)) {
            if (ac_kread(&v1, (void *)addr, sizeof(v1)) == 0 &&
                v1 == rh) {
                if (!first_partial)
                    first_partial = addr;
                partial++;
                base = addr - __NR_read * sizeof(unsigned long);
                if (ac_kread(&v2,
                             (void *)(base + __NR_write *
                                      sizeof(unsigned long)),
                             sizeof(v2)) == 0) {
                    if (ac_verbose)
                        pr_info("fallback candidate addr=0x%lx base=0x%lx v2=0x%lx\n",
                                addr, base, v2);
                    if (v2 == wh && ac_table_plausible(base, rh, __NR_syscalls)) {
                        ac_anchor = rh;
                        ac_derive_bounds(base, rh, __NR_syscalls);
                        return base;
                    }
                }
            }
            if (addr < lo_b + sizeof(unsigned long))
                break;
        }
    }
    /* Both scans failed: say why, not just "not located" (#91/#93).
     * Zero partial matches means the normalized handler value never
     * appeared at all -- suspect ac_normalize_func() on this kernel
     * layout.  Non-zero partials with no plausible table means the
     * value was seen but the write-slot/plausibility check rejected
     * every candidate -- suspect an unusual table position outside the
     * window (try ac_scan_window=...) rather than normalization. */
    pr_warn("syscall table not found: rh=0x%lx (raw 0x%lx) wh=0x%lx (raw 0x%lx) fwd=[0x%lx,0x%lx) bwd=0x%lx bytes partial=%u%s; try ac_scan_window=<bytes> if the table lies further out\n",
            rh, raw_rh, wh, raw_wh, lo, hi, win, partial,
            partial ? ", first partial match" : ", no read-handler value seen");
    if (partial)
        pr_warn("first partial read-handler match at 0x%lx\n",
                first_partial);
    return 0;
}

#ifdef AC_NR_COMPAT
/* AArch32 EABI syscall numbers. Userspace ABI, so the same on every
 * kernel; spelled out here because <asm/unistd.h> has renamed its own
 * names for them (__NR_compat_* / __NR_compat32_*) across releases. */
#define AC_COMPAT_NR_READ    3
#define AC_COMPAT_NR_WRITE   4
#define AC_COMPAT_NR_EXECVE  11

/* Is `addr` the read slot of compat_sys_call_table? read and write have no
 * compat variant, so the compat table reuses the native wrappers for them
 * -- which also makes the native table's own read/write pair look like a
 * candidate. execve does have one (AC_SYM_EXECVE32) and only the compat
 * table points at it, so it is what tells the two apart. */
static bool ac_compat_table_at(unsigned long addr, unsigned long rh,
                               unsigned long wh, unsigned long ex)
{
    unsigned long v, base;

    if (ac_kread(&v, (void *)addr, sizeof(v)) || v != rh)
        return false;
    base = addr - AC_COMPAT_NR_READ * sizeof(v);
    if (ac_kread(&v, (void *)(base + AC_COMPAT_NR_WRITE * sizeof(v)),
                 sizeof(v)) || v != wh)
        return false;
    if (ac_kread(&v, (void *)(base + AC_COMPAT_NR_EXECVE * sizeof(v)),
                 sizeof(v)) || v != ex)
        return false;
    return ac_table_plausible(base, rh, AC_NR_COMPAT);
}

/*
 * Locate compat_sys_call_table (#114). Both tables are const arrays in
 * .rodata, so this searches outward from the native one -- past its end
 * first, then below its start -- over the same ac_scan_window. Needs the
 * native table: without it there is no anchor and no starting point.
 */
static unsigned long ac_find_compat_table(void)
{
    unsigned long native = ac_syscall_table;
    unsigned long rh = ac_anchor, wh, ex, win, addr, lo, hi;
    const unsigned long slot = sizeof(unsigned long);

    if (!native)
        return 0;
    wh = ac_normalize_func(ac_lookup(AC_SYM_SYS_WRITE));
    ex = ac_normalize_func(ac_lookup(AC_SYM_EXECVE32));
    if (!wh || !ex) {
        pr_warn("compat syscall table not searched: %s=0x%lx %s=0x%lx\n",
                AC_SYM_SYS_WRITE, wh, AC_SYM_EXECVE32, ex);
        return 0;
    }
    win = ac_clamped_scan_window();

    lo = native + __NR_syscalls * slot;
    hi = lo + win;
    for (addr = lo; addr < hi; addr += slot) {
        if (ac_compat_table_at(addr, rh, wh, ex))
            goto found;
        if (!(addr & 0xFFFFFUL))
            cond_resched();
    }

    lo = native > win ? native - win : slot;
    for (addr = native - slot; addr >= lo; addr -= slot) {
        if (ac_compat_table_at(addr, rh, wh, ex))
            goto found;
        if (!(addr & 0xFFFFFUL))
            cond_resched();
    }
    pr_warn("compat syscall table not found within 0x%lx bytes of the native table at 0x%lx; try ac_scan_window=<bytes>\n",
            win, native);
    return 0;

found:
    addr -= AC_COMPAT_NR_READ * slot;
    ac_derive_bounds(addr, rh, AC_NR_COMPAT);
    return addr;
}
#endif /* AC_NR_COMPAT */

/* ------------------------------------------------------------------ */
/* watched syscall tables                                              */
/*                                                                      */
/* The native sys_call_table and, on a CONFIG_COMPAT kernel, the       */
/* AArch32 compat_sys_call_table (#114): this module already treats    */
/* 32-bit tasks as in scope (it probes the __arm64_compat_sys_*        */
/* wrappers), so a hook installed only in the compat table must not    */
/* pass unexamined. Both get the same three checks below.              */
/* ------------------------------------------------------------------ */
struct ac_tbl {
    const char *name;          /* event text prefix */
    unsigned long base;        /* 0 until located */
    unsigned int nr;           /* slots */
    /* Boot-time handler-address baseline (#63), see below. */
    unsigned long *baseline;
    char baseline_hex[65];
    bool baseline_ready;
    /* Set for slot i once baseline[i] holds a value ac_kread() actually
     * returned for it (at boot, or backfilled below) -- including a
     * successful read of 0, which is why this is a separate bitmap rather
     * than just testing baseline[i] for truthiness: a failed read is also
     * stored as 0, and the two must not be conflated (see
     * ac_check_table()'s "read_ok" handling below). */
    unsigned long *captured;
    /* Per-slot "already reported" state so a persistent hook is emitted
     * once on the rising edge instead of on every AC_IOCTL_CHECK_SYSCALLS
     * call (the daemon polls this every 5s); see #52. */
    unsigned long *hooked;
    /* Per-slot rising-edge state for AC_EV_SYSCALL_REDIRECT, same
     * rationale as `hooked` above (avoid re-emitting every 5s poll). */
    unsigned long *redirect;
};

/* What one ac_check_table() pass found. */
struct ac_tbl_result {
    unsigned int total;        /* non-NULL entries */
    unsigned int hooked;       /* entries outside core kernel text */
    unsigned int redirected;   /* in-text handler swaps since the baseline */
    char baseline_sha256[65];
    char current_sha256[65];
};

#define AC_DEFINE_TBL(var, tblname, slots)                              \
    static unsigned long var##_baseline[slots];                         \
    static unsigned long var##_captured[BITS_TO_LONGS(slots)];          \
    static unsigned long var##_hooked[BITS_TO_LONGS(slots)];            \
    static unsigned long var##_redirect[BITS_TO_LONGS(slots)];          \
    static struct ac_tbl var = {                                        \
        .name = tblname,                                                \
        .nr = slots,                                                    \
        .baseline = var##_baseline,                                     \
        .captured = var##_captured,                                     \
        .hooked = var##_hooked,                                         \
        .redirect = var##_redirect,                                     \
    }

AC_DEFINE_TBL(ac_native_tbl, "syscall", __NR_syscalls);
#ifdef AC_NR_COMPAT
AC_DEFINE_TBL(ac_compat_tbl, "compat_syscall", AC_NR_COMPAT);
#endif

/* ------------------------------------------------------------------ */
/* boot-time syscall-handler-address baseline (#63)                    */
/*                                                                      */
/* The range check (ac_entry_bad() / ac_tbl.hooked) only ever asks     */
/* "does this entry still point inside core kernel text" -- by design  */
/* it can't see a hook that redirects one in-text handler to another   */
/* (e.g. sys_read -> sys_write), which is explicitly out of scope per  */
/* THREAT_MODEL.md's "Within-core-kernel-text redirects" note. This    */
/* snapshot closes that specific gap: capture every handler address    */
/* once, at module load, checksum it, and on every later check compare */
/* both the whole-table checksum and each individual slot against that */
/* baseline. A slot whose address changed while still passing the      */
/* core-text check is exactly the redirect case the range check can't  */
/* catch on its own.                                                   */
/* ------------------------------------------------------------------ */
/* Serializes ac_check_syscalls() below: AC_IOCTL_CHECK_SYSCALLS is called
 * with no per-fd state, so the periodic monitor-loop caller and an
 * on-demand `anticheat syscalls` caller (or several of the latter) can
 * run concurrently. Without this, two callers racing a slot whose boot
 * capture failed could each pass the "not yet captured" check and
 * backfill baseline[i] from a different live read -- if an attacker
 * redirects that slot between the two reads, the redirected address can
 * win the race and become the trusted baseline. The lock covers the whole
 * read-backfill-hash-bitmap sequence per call, for every table, not just
 * the backfill, since baseline_hex is rewritten in place and an unlocked
 * reader (the result's strscpy()) could otherwise observe it mid-update.
 */
static DEFINE_MUTEX(ac_syscall_check_lock);

/* Called once per table from ac_init(), after it is located. A read
 * failure on any individual slot leaves that slot uncaptured (0, bit
 * clear in `captured`) rather than aborting the whole baseline --
 * ac_check_table() below backfills such a slot from the first later
 * successful read, so a boot-time hiccup on one slot only narrows
 * (doesn't defeat) redirect detection for it. */
static void ac_capture_syscall_baseline(struct ac_tbl *t, unsigned long base)
{
    unsigned int i;

    if (!base)
        return;
    t->base = base;

    for (i = 0; i < t->nr; i++) {
        unsigned long e = 0;

        if (!ac_kread(&e, (void *)(base + i * sizeof(e)), sizeof(e)))
            __set_bit(i, t->captured);   /* a successful read of 0 still
                                          * counts */
        else
            e = 0;
        t->baseline[i] = e;
    }
    ac_sha256_hex(t->baseline, t->nr * sizeof(*t->baseline), t->baseline_hex);
    t->baseline_ready = true;
    if (ac_verbose)
        pr_info("%s handler baseline captured: sha256=%s\n",
                t->name, t->baseline_hex);
}

/* One table's pass. Caller holds ac_syscall_check_lock; `ranges` is the
 * pass's module snapshot, or NULL to walk the live list per entry. */
static void ac_check_table(struct ac_tbl *t, struct ac_tbl_result *r,
                           const struct ac_mod_range *ranges,
                           unsigned int nranges)
{
    unsigned long base = t->base;
    unsigned int i;
    ac_sha256_ctx hash;
    uint8_t digest[32];

    memset(r, 0, sizeof(*r));
    ac_sha256_init(&hash);
    for (i = 0; i < t->nr; i++) {
        unsigned long e = 0;
        bool bad, read_ok, have_baseline;

        read_ok = !ac_kread(&e, (void *)(base + i * sizeof(e)), sizeof(e));
        have_baseline = t->baseline_ready && test_bit(i, t->captured);

        if (!read_ok) {
            /* Nothing was actually observed this round. 0 is itself a
             * value a slot could legitimately hold (see ac_tbl.captured's
             * comment), so hashing a fabricated 0 here would let a
             * transient ac_kread() failure masquerade as a real handler
             * change and manufacture a false checksum-only compromise
             * report. Fall back to whatever's already trusted for this
             * slot instead, so an unobserved slot's contribution to the
             * whole-table hash reads as "unchanged". */
            e = have_baseline ? t->baseline[i] : 0;
        }
        ac_sha256_update(&hash, &e, sizeof(e));
        /* Sleepable context (mutex, not spinlock): yield periodically so a
         * 512-entry scan doesn't monopolize the CPU or stall other
         * syscall-check callers queued on the mutex. Placed here, before
         * the continue paths below, so every slot hits it. */
        if ((i & 15) == 15)
            cond_resched();

        if (!read_ok) {
            /* Leave the redirect/hooked bitmaps and the backfill state
             * exactly as they were -- clearing either here would both
             * hide a condition that's still there and, on the next
             * successful read of an unchanged-but-still-flagged slot,
             * re-trigger the event via the rising-edge checks below,
             * defeating the once-per-transition dedup. */
            continue;
        }

        if (t->baseline_ready) {
            if (!have_baseline) {
                /* Boot-time capture never got a reading for this slot
                 * (ac_table_plausible() already validated hundreds of
                 * other entries, so this is a narrow per-slot hiccup, not
                 * a misidentified table). Adopt this first later reading
                 * -- including a legitimate 0 -- as the baseline now
                 * instead of leaving the slot permanently exempt from
                 * redirect detection; this only narrows, same as the
                 * already-accepted pre-snapshot-redirect gap in
                 * THREAT_MODEL.md, the window in which a redirect
                 * installed before the backfill would be captured as
                 * "normal". */
                t->baseline[i] = e;
                __set_bit(i, t->captured);
                ac_sha256_hex(t->baseline, t->nr * sizeof(*t->baseline),
                              t->baseline_hex);
                clear_bit(i, t->redirect);
            } else if (e != t->baseline[i]) {
                if (ranges ? !ac_entry_bad_snapshot(e, ranges, nranges) :
                             !ac_entry_bad(e)) {
                    /* still inside core text but a different handler than
                     * what was there at boot -- the in-text-redirect case. */
                    r->redirected++;
                    if (!test_and_set_bit(i, t->redirect))
                        ac_emit(AC_EV_SYSCALL_REDIRECT, 0, "?",
                                "%s[%u] handler changed 0x%lx -> 0x%lx (still core text)",
                                t->name, i, t->baseline[i], e);
                } else {
                    clear_bit(i, t->redirect);
                }
            } else {
                clear_bit(i, t->redirect);
            }
        }

        if (!e)
            continue;
        r->total++;
        bad = ranges ? ac_entry_bad_snapshot(e, ranges, nranges) :
                       ac_entry_bad(e);
        if (bad) {
            r->hooked++;
            if (!test_and_set_bit(i, t->hooked))
                ac_emit(AC_EV_SYSCALL_HOOK, 0, "?",
                        "%s[%u] -> 0x%lx outside core kernel text",
                        t->name, i, e);
        } else {
            clear_bit(i, t->hooked);
        }
    }
    if (t->baseline_ready)
        strscpy(r->baseline_sha256, t->baseline_hex,
                sizeof(r->baseline_sha256));   /* after the loop: reflects
                                                * any backfill above */
    ac_sha256_final(&hash, digest);
    ac_sha256_hex_digest(digest, r->current_sha256);
}

static int ac_check_syscalls(struct ac_syscall_check *out)
{
    struct ac_tbl_result res;
    struct ac_mod_range *ranges;
    unsigned int nranges = 0;

    memset(out, 0, sizeof(*out));
    out->table_addr = ac_native_tbl.base;
    if (!ac_native_tbl.base)
        return -ENODEV;   /* table not located at load time; not an I/O fault */

    out->nr_syscalls = ac_native_tbl.nr;
    out->baseline_ready = ac_native_tbl.baseline_ready;

    /* One preempt-disabled module-list walk per CHECK_SYSCALLS call, not one
     * per table entry (see ac_snapshot_mod_ranges() above). Falls back to
     * the per-entry walk if the allocation fails -- or if the snapshot was
     * truncated, when more recordable modules exist than fit: a partial
     * snapshot would silently exempt the omitted modules (a hook hiding in
     * one passes the fallback proximity check), which is worse than the
     * slower complete walk. Either way correctness never depends on the
     * snapshot. Allocated before the lock so a sleeping allocator doesn't
     * extend the mutex hold time. */
    ranges = kvmalloc_array(AC_MAX_MODS, sizeof(*ranges), GFP_KERNEL);
    mutex_lock(&ac_syscall_check_lock);
    if (ranges) {
        bool truncated = false;

        nranges = ac_snapshot_mod_ranges(ranges, AC_MAX_MODS, &truncated);
        if (truncated) {
            kvfree(ranges);
            ranges = NULL;
        }
    }

    ac_check_table(&ac_native_tbl, &res, ranges, nranges);
    out->total = res.total;
    out->non_text = res.hooked;
    out->hooked = res.hooked;
    out->redirected = res.redirected;
    strscpy(out->baseline_sha256, res.baseline_sha256,
            sizeof(out->baseline_sha256));
    strscpy(out->current_sha256, res.current_sha256,
            sizeof(out->current_sha256));
    out->checksum_mismatch = ac_native_tbl.baseline_ready &&
        strcmp(out->current_sha256, out->baseline_sha256) != 0;

#ifdef AC_NR_COMPAT
    if (ac_compat_tbl.base) {
        struct ac_compat_syscall_check *c = &out->compat;

        ac_check_table(&ac_compat_tbl, &res, ranges, nranges);
        c->state = AC_COMPAT_TABLE_CHECKED;
        c->table_addr = ac_compat_tbl.base;
        c->nr_syscalls = ac_compat_tbl.nr;
        c->total = res.total;
        c->hooked = res.hooked;
        c->redirected = res.redirected;
        strscpy(c->baseline_sha256, res.baseline_sha256,
                sizeof(c->baseline_sha256));
        strscpy(c->current_sha256, res.current_sha256,
                sizeof(c->current_sha256));
        c->checksum_mismatch =
            strcmp(c->current_sha256, c->baseline_sha256) != 0;
    } else {
        out->compat.state = AC_COMPAT_TABLE_NOT_LOCATED;
    }
#elif defined(CONFIG_COMPAT)
    /* The table exists but this build could not size it: say so rather
     * than report "no compat table". */
    out->compat.state = AC_COMPAT_TABLE_NOT_LOCATED;
#endif
    mutex_unlock(&ac_syscall_check_lock);
    kvfree(ranges);

    /* Native table only, as before: the compat verdict is in out->compat. */
    out->ok = (out->hooked == 0);
    return 0;
}

/* ------------------------------------------------------------------ */
/* event ring buffer                                                   */
/* ------------------------------------------------------------------ */
#define AC_RING_SIZE 256

static struct ac_event ac_ring[AC_RING_SIZE];
static unsigned int ac_ring_head, ac_ring_tail, ac_ring_count;
static DEFINE_SPINLOCK(ac_ring_lock);
static unsigned int ac_dropped;
static unsigned int ac_last_hook_count;
/* Monotonic count of events ever removed from the ring, by *any* means
 * (overflow eviction below, ac_drain_events(), or ac_commit_events()).
 * Lets ac_commit_events() tell "already removed by a racing eviction
 * since the matching ac_peek_events()" apart from "still present, safe
 * to remove" -- see the pairing's comment below for why a plain
 * remove-n-oldest is wrong. */
static u64 ac_ring_removed;
/* Serializes the whole peek -> copy_to_user() -> commit sequence for
 * AC_IOCTL_GET_EVENTS so two overlapping callers can't both peek the
 * same entries and then each independently decide it's safe to commit
 * them -- ac_ring_removed alone only protects against ac_emit()'s
 * eviction racing a single GET_EVENTS call, not two GET_EVENTS calls
 * racing each other. */
static DEFINE_MUTEX(ac_get_events_lock);
/* Woken any time ac_emit() pushes a new entry, so AC_IOCTL_GET_EVENTS can
 * block until the ring is actually non-empty instead of polling on a
 * fixed cadence (see the wait in its ioctl handler below). Only ever
 * used to wake blocked GET_EVENTS callers -- it carries no data of its
 * own, ac_ring_lock/ac_ring_count remain the source of truth. */
static DECLARE_WAIT_QUEUE_HEAD(ac_event_wq);

static void ac_emit(unsigned int type, int pid, const char *comm,
                    const char *fmt, ...)
{
    struct ac_event *ev;
    va_list args;
    unsigned long flags;

    spin_lock_irqsave(&ac_ring_lock, flags);
    if (ac_ring_count >= AC_RING_SIZE) {
        ac_ring_tail = (ac_ring_tail + 1) % AC_RING_SIZE;
        ac_ring_count--;
        ac_dropped++;
        ac_ring_removed++;
    }
    ev = &ac_ring[ac_ring_head];
    memset(ev, 0, sizeof(*ev));
    ev->ts = ktime_get_real_fast_ns();
    ev->pid = pid;
    strscpy(ev->comm, comm ? comm : "?", sizeof(ev->comm));
    ev->type = type;
    va_start(args, fmt);
    vsnprintf(ev->data, sizeof(ev->data), fmt, args);
    va_end(args);
    ac_ring_head = (ac_ring_head + 1) % AC_RING_SIZE;
    ac_ring_count++;
    spin_unlock_irqrestore(&ac_ring_lock, flags);
    /* Outside the spinlock: wake_up_interruptible() takes its own lock
     * (the waitqueue's) and there is no ordering requirement that
     * requires holding ac_ring_lock across it -- a waiter that checks
     * ac_ring_count right after this event was already counted in will
     * always see it non-empty, whether it observes that before or after
     * this wake-up call. */
    wake_up_interruptible(&ac_event_wq);
}

static int ac_drain_events(struct ac_event_list *out)
{
    unsigned long flags;

    spin_lock_irqsave(&ac_ring_lock, flags);
    if (out) {
        out->dropped = ac_dropped;
        out->count = 0;
    }
    while (ac_ring_count > 0 && (!out || out->count < AC_MAX_EVENTS)) {
        if (out)
            out->events[out->count++] = ac_ring[ac_ring_tail];
        ac_ring_tail = (ac_ring_tail + 1) % AC_RING_SIZE;
        ac_ring_count--;
        ac_ring_removed++;
    }
    spin_unlock_irqrestore(&ac_ring_lock, flags);
    return 0;
}

/* Copies up to AC_MAX_EVENTS oldest ring entries into *out without
 * removing them from the ring, and records the current ac_ring_removed
 * value in *removed_before. Paired with ac_commit_events() below so
 * AC_IOCTL_GET_EVENTS can copy_to_user() the snapshot first and only
 * remove entries from the ring once that copy actually lands -- a
 * copy_to_user() fault must not lose events that were never successfully
 * handed to userspace. Call only while holding ac_get_events_lock. */
static void ac_peek_events(struct ac_event_list *out, u64 *removed_before)
{
    unsigned long flags;
    unsigned int idx;

    spin_lock_irqsave(&ac_ring_lock, flags);
    out->dropped = ac_dropped;
    out->count = 0;
    *removed_before = ac_ring_removed;
    idx = ac_ring_tail;
    while (out->count < ac_ring_count && out->count < AC_MAX_EVENTS) {
        out->events[out->count] = ac_ring[idx];
        idx = (idx + 1) % AC_RING_SIZE;
        out->count++;
    }
    spin_unlock_irqrestore(&ac_ring_lock, flags);
}

/* Removes the `n` entries a prior ac_peek_events() returned, now that
 * the caller has safely copied them to userspace -- *not* simply "the
 * current n oldest entries", which would be wrong if ac_emit()'s
 * overflow eviction removed some of *our* peeked entries in the
 * meantime and then new, never-copied events were appended: naively
 * removing n-oldest-now would delete those new events instead. Using
 * removed_before (recorded at peek time) to compute how many of our own
 * n entries were already evicted lets this only ever remove entries
 * this call actually copied out. Call only while holding
 * ac_get_events_lock (serializes against another GET_EVENTS's
 * peek/commit; ac_ring_lock alone only orders against ac_emit()). */
static void ac_commit_events(unsigned int n, u64 removed_before)
{
    unsigned long flags;
    u64 removed_since;
    unsigned int to_remove;

    spin_lock_irqsave(&ac_ring_lock, flags);
    removed_since = ac_ring_removed - removed_before;
    to_remove = removed_since >= n ? 0 : n - (unsigned int)removed_since;
    if (to_remove > ac_ring_count)
        to_remove = ac_ring_count;
    ac_ring_tail = (ac_ring_tail + to_remove) % AC_RING_SIZE;
    ac_ring_count -= to_remove;
    ac_ring_removed += to_remove;
    spin_unlock_irqrestore(&ac_ring_lock, flags);
}

/* ------------------------------------------------------------------ */
/* protected process registry (mm_struct-keyed; see #62 / discussion   */
/* #85 for why -- one entry per address space, torn down via an        */
/* mmu_notifier .release callback instead of tracking per-thread        */
/* task_struct exit/exec transitions.                                  */
/*                                                                      */
/* mmu_notifier_register()/_unregister() both sleep (they take          */
/* mm->mmap_lock internally), but registry mutations can also originate */
/* from kprobe/kretprobe handlers (ac_clone_ret(), the exec kretprobes  */
/* below), which run in atomic context -- same constraint documented on */
/* ac_schedule_kill() further down. Those paths never call the notifier */
/* functions directly: they hand off to ac_schedule_prot_add()/         */
/* ac_schedule_prot_rekey(), which defer the actual (un)registration to */
/* ac_wq and run in ordinary process context. AC_IOCTL_ADD_PROC/         */
/* DEL_PROC and module unload are already process context (ioctl        */
/* handler, ac_exit()), so they call ac_add_prot_mm()/ac_del_prot_mm()   */
/* synchronously.                                                       */
/* ------------------------------------------------------------------ */
#define AC_PROT_MAX 64

/* Placeholder for a slot that's in the middle of being claimed: the
 * table-scan-and-claim step (spinlock, can't sleep) and the actual
 * mmu_notifier_register() call (sleeps) can't happen atomically, so the
 * slot is marked with this sentinel while the lock is dropped for the
 * register() call, to stop a concurrent caller from claiming it too.
 * Never a real mm_struct pointer (kmalloc'd objects are never at this
 * address); every free-slot scan below naturally skips it since it's
 * neither NULL nor equal to any real mm pointer. The *dedupe* scan can't
 * just skip it the same way, though -- see .claiming below -- so it isn't
 * quite true that no special-casing is needed anywhere else. */
#define AC_PROT_RESERVED ((struct mm_struct *)1)

struct ac_prot_entry {
    struct mm_struct *mm;        /* NULL = free slot; see AC_PROT_RESERVED */
    struct mmu_notifier notifier;
    pid_t pid;                   /* display only, snapshot at register time */
    bool jit_allowed;
    /* Set under ac_prot_lock for the duration of an in-flight
     * mmu_notifier_unregister() call on this slot (ac_del_prot_mm(),
     * ac_clear_protected()) -- see those functions for why a slot can't
     * be treated as free/reusable just because .mm reads NULL or matches,
     * until that call has actually returned. */
    bool removing;
    /* Meaningful only while .mm == AC_PROT_RESERVED: the real mm this
     * slot is mid-registering for. AC_PROT_RESERVED itself carries no mm
     * identity, so without this a second ac_add_prot_mm() call for the
     * exact same mm -- e.g. two AC_IOCTL_ADD_PROC calls naming two
     * threads of one process, or one racing ac_prot_add_worker() after an
     * exec rekey -- can't see that a registration for it is already in
     * flight, and claims a second slot: two independent notifier
     * registrations for one address space, inflating ac_prot_count,
     * double-listing the pid, and leaving one still registered after
     * ac_del_prot_mm() stops at its first (and only known) match. Cleared
     * under ac_prot_lock as soon as the claim resolves (success or
     * failure), so the pointer never outlives the slot's interest in it. */
    struct mm_struct *claiming;
    /* Thread group this process nominated with prctl(PR_SET_PTRACER, pid)
     * (issue #116), or NULL. Holds its own get_pid() reference, taken and
     * swapped only under ac_prot_lock, and dropped in ac_mmu_release()
     * when the slot is cleared. A struct pid, not a pid number: the
     * nominee dying and its number being recycled by some other process
     * can't inherit the exemption, since the new process gets a new
     * struct pid. See ac_prctl_ret(). */
    struct pid *ptracer;
    char comm[AC_MAX_COMM];
};

static struct ac_prot_entry ac_prots[AC_PROT_MAX];
static DEFINE_SPINLOCK(ac_prot_lock);
static unsigned int ac_prot_count;

static struct task_struct *ac_find_task(pid_t pid)
{
    struct pid *pidp = find_get_pid(pid);
    struct task_struct *task;

    if (!pidp)
        return NULL;
    task = get_pid_task(pidp, PIDTYPE_PID);
    put_pid(pidp);
    return task;
}

/* Resolve `nr` as a pid number within the pid namespace that host-pid
 * ref_pid lives in, rather than the caller's own namespace. Lets a
 * privileged caller target a process by its in-namespace pid (e.g. a
 * sandboxed/containerized game) when it can supply some other
 * host-resolvable pid known to be in that same namespace (ref_pid).
 *
 * find_pid_ns() has no internal locking (unlike find_get_pid(), which
 * wraps rcu_read_lock() itself), and task_active_pid_ns(ref_task) is
 * only safe to read while ref_task's reference is held -- ref_task could
 * otherwise exit concurrently on another CPU. So the namespace lookup and
 * find_pid_ns() call must both happen strictly before put_task_struct().
 * The resulting struct pid is pinned with get_pid() before the RCU
 * read-side critical section ends, mirroring how find_get_pid() itself
 * pins under rcu_read_lock(). */
static struct task_struct *ac_find_task_in_ns_of(pid_t nr, pid_t ref_pid)
{
    struct task_struct *ref_task, *target;
    struct pid_namespace *ns;
    struct pid *pidp;

    ref_task = ac_find_task(ref_pid);
    if (!ref_task)
        return NULL;

    rcu_read_lock();
    ns = task_active_pid_ns(ref_task);
    pidp = ns ? find_pid_ns(nr, ns) : NULL;
    if (pidp)
        get_pid(pidp);
    rcu_read_unlock();

    put_task_struct(ref_task);
    if (!pidp)
        return NULL;

    target = get_pid_task(pidp, PIDTYPE_PID);
    put_pid(pidp);
    return target;
}

/* mmu_notifier_register() takes an mm_count reference (mmgrab()) that only
 * mmu_notifier_unregister() balances (mmdrop(), unconditionally, even if
 * ->release() already ran) -- calling it is mandatory for every successful
 * register(), not just a courtesy. ac_del_prot_mm()/ac_clear_protected()
 * provide that call for the explicit-removal case, but nothing else ever
 * will for a slot whose mm exited organically: once ac_mmu_release() below
 * clears e->mm to NULL, no future scan can ever match this slot by mm
 * pointer again to unregister it. Deferred here via ac_wq, same GFP_ATOMIC/
 * queue_work() shape as ac_schedule_kill() -- this callback must not call
 * mmu_notifier_unregister() reentrantly on itself (see ac_mmu_release()'s
 * own comment), and its calling context isn't guaranteed sleepable. The mm
 * can't be freed before the worker runs: the very mmgrab() reference this
 * is balancing is what's keeping mm_count elevated until then. */
struct ac_prot_release_req {
    struct work_struct work;
    struct ac_prot_entry *e;
    struct mm_struct *mm;
};

static void ac_prot_release_worker(struct work_struct *w)
{
    struct ac_prot_release_req *r =
        container_of(w, struct ac_prot_release_req, work);
    unsigned long flags;

    /* ->release() already ran synchronously before this worker was even
     * queued (that's how we got here), so this call's hlist_unhashed()
     * check will find it already unhashed and won't re-invoke release() --
     * it only performs the mdrop() this slot still owes. */
    mmu_notifier_unregister(&r->e->notifier, r->mm);

    spin_lock_irqsave(&ac_prot_lock, flags);
    r->e->removing = false;
    spin_unlock_irqrestore(&ac_prot_lock, flags);
    mempool_free(r, ac_prot_release_pool);
}

/* ->release() is invoked either by exit_mmap() when mm_users hits zero
 * (the normal "process actually exited" path) or synchronously from
 * within mmu_notifier_unregister() (explicit AC_IOCTL_DEL_PROC / module
 * unload / a successful exec-rekey's drop of the old entry) -- either way
 * this is the one and only place a table slot is cleared, so entry removal
 * can't race itself or be done twice. Must not call
 * mmu_notifier_unregister() synchronously from in here for the *organic*
 * case (that would reenter the generic release path we're already inside
 * of); see ac_prot_release_worker() for why and how that call still
 * happens, deferred.
 *
 * e->removing, already true here whenever ac_del_prot_mm()/
 * ac_clear_protected() is the one whose in-flight mmu_notifier_unregister()
 * call triggered this ->release() synchronously, is exactly the signal
 * needed to tell that apart from a real organic exit_mmap(): AC_EV_EXIT
 * must fire only for the latter -- the address space is still alive in
 * the former case (an operator's unprotect, module unload, or a
 * protected process re-exec'ing), so "protected process exited" would be
 * a false claim, and the caller's own in-flight unregister() call already
 * owes no further deferral (it does the mdrop() itself on return). */
static void ac_mmu_release(struct mmu_notifier *subscription,
                            struct mm_struct *mm)
{
    struct ac_prot_entry *e = container_of(subscription,
                                            struct ac_prot_entry, notifier);
    unsigned long flags;
    pid_t pid;
    char comm[AC_MAX_COMM];
    bool removed = false;
    bool caller_initiated = false;
    struct ac_prot_release_req *r;
    struct pid *ptracer = NULL;

    spin_lock_irqsave(&ac_prot_lock, flags);
    if (e->mm == mm) {
        pid = e->pid;
        strscpy(comm, e->comm, sizeof(comm));
        caller_initiated = e->removing;
        e->mm = NULL;
        ptracer = e->ptracer;
        e->ptracer = NULL;
        if (!caller_initiated)
            e->removing = true;   /* pins the slot against ac_add_prot_mm()
                                    * reuse until the deferred worker's
                                    * unregister() call actually returns */
        ac_prot_count--;
        removed = true;
    }
    spin_unlock_irqrestore(&ac_prot_lock, flags);
    put_pid(ptracer);   /* NULL-safe; no sleeping, fine in any context */
    if (!removed)
        return;

    if (caller_initiated) {
        /* ac_del_prot_mm()/ac_clear_protected() is already inside its own
         * mmu_notifier_unregister() call for this exact slot; that call
         * does the mandatory mmdrop() itself on return, so no further
         * deferral is needed here. */
        return;
    }

    ac_emit(AC_EV_EXIT, pid, comm, "protected process exited");

    /* mempool-backed, same reasoning as ac_schedule_prot_add_req() -- a
     * plain kmalloc(GFP_ATOMIC) failure here would leak this slot's
     * mm_count reference *permanently* (nothing else will ever call
     * mmu_notifier_unregister() for it, see the comment above
     * ac_prot_release_worker()) and pin the slot against reuse forever,
     * so repeated failures could eventually exhaust AC_PROT_MAX. The NULL
     * check below is defense in depth, not the expected path. */
    r = mempool_alloc(ac_prot_release_pool, GFP_ATOMIC);
    if (!r) {
        pr_err("anticheat: OOM deferring mmu_notifier cleanup for exited pid %d (%s); mm and slot leaked\n",
               pid, comm);
        return;
    }
    r->e = e;
    r->mm = mm;
    INIT_WORK(&r->work, ac_prot_release_worker);
    queue_work(ac_wq, &r->work);
}

static const struct mmu_notifier_ops ac_mmu_notifier_ops = {
    .release = ac_mmu_release,
};

/* Register `mm` (already pinned by the caller for the duration of this
 * call -- this function neither takes nor drops a reference on it) as
 * protected. Must be called from process context: mmu_notifier_register()
 * sleeps (mm->mmap_lock). Dedupes by mm pointer, same shape as the old
 * ac_add_prot_task() but keyed by address space instead of task.
 *
 * Two racing calls for the same mm (two AC_IOCTL_ADD_PROC calls naming
 * different threads of one process, or one racing ac_prot_add_worker()
 * after an exec rekey) must not both end up claiming a slot: see the
 * .claiming field's comment for why the dedupe scan checks AC_PROT_RESERVED
 * slots too, not just fully-registered ones. A slot mid-teardown
 * (.removing) is deliberately *not* treated as a dedupe match -- reporting
 * "already protected" for a registration that's about to actually vanish
 * (ac_del_prot_mm()/ac_clear_protected() completing moments later) would
 * be a false claim, so this proceeds to register a fresh one instead;
 * briefly having two independent registrations for the same mm during
 * that narrow handoff is harmless (the kernel allows it) and self-resolves
 * once the old one's teardown finishes. */
static int ac_add_prot_mm(struct mm_struct *mm, pid_t pid, const char *comm,
                           bool jit_allowed)
{
    unsigned long flags;
    int i, slot = -1;
    int ret;

    /* Kernel threads (PF_KTHREAD) never own an mm_struct (see issue #69's
     * concern about them wasting a registry slot) -- get_task_mm() already
     * returns NULL for one, so every caller here (ac_add_prot_pid(),
     * ac_clone_ret() via ac_schedule_prot_add()) bails out before ever
     * reaching this task. No separate PF_KTHREAD check is needed at the
     * mm layer. */
    spin_lock_irqsave(&ac_prot_lock, flags);
    for (i = 0; i < AC_PROT_MAX; i++) {
        if (ac_prots[i].mm == mm && !ac_prots[i].removing) {
            ac_prots[i].jit_allowed = jit_allowed;  /* updatable via re-protect */
            spin_unlock_irqrestore(&ac_prot_lock, flags);
            return 0;                                /* already protected */
        }
        if (ac_prots[i].mm == AC_PROT_RESERVED && ac_prots[i].claiming == mm) {
            /* Another caller is already mid-register for this exact mm;
             * its registration will cover it once it lands, so don't also
             * claim a second slot for it. */
            spin_unlock_irqrestore(&ac_prot_lock, flags);
            return 0;
        }
        if (!ac_prots[i].mm && !ac_prots[i].removing && slot < 0)
            slot = i;
    }
    if (slot < 0) {
        spin_unlock_irqrestore(&ac_prot_lock, flags);
        return -ENOSPC;
    }
    ac_prots[slot].mm = AC_PROT_RESERVED;
    ac_prots[slot].claiming = mm;
    spin_unlock_irqrestore(&ac_prot_lock, flags);

    /* struct mmu_notifier has no ops parameter of its own -- the caller
     * sets ->ops directly before registering. */
    ac_prots[slot].notifier.ops = &ac_mmu_notifier_ops;
    ret = mmu_notifier_register(&ac_prots[slot].notifier, mm);

    spin_lock_irqsave(&ac_prot_lock, flags);
    if (ret) {
        ac_prots[slot].mm = NULL;
        ac_prots[slot].claiming = NULL;
        spin_unlock_irqrestore(&ac_prot_lock, flags);
        return ret;
    }
    ac_prots[slot].mm = mm;
    ac_prots[slot].claiming = NULL;
    ac_prots[slot].pid = pid;
    ac_prots[slot].jit_allowed = jit_allowed;
    strscpy(ac_prots[slot].comm, comm, sizeof(ac_prots[slot].comm));
    ac_prot_count++;
    spin_unlock_irqrestore(&ac_prot_lock, flags);
    return 0;
}

static int ac_add_prot_pid(pid_t pid, pid_t ref_pid, bool jit_allowed,
                            char *comm_out)
{
    struct task_struct *t = ref_pid > 0 ? ac_find_task_in_ns_of(pid, ref_pid)
                                         : ac_find_task(pid);
    struct mm_struct *mm;
    int ret;

    if (!t)
        return -ESRCH;
    if (comm_out)
        strscpy(comm_out, t->comm, AC_MAX_COMM);
    mm = get_task_mm(t);
    if (!mm) {
        put_task_struct(t);
        return -ESRCH;  /* kernel thread, or already tearing down */
    }
    ret = ac_add_prot_mm(mm, t->pid, t->comm, jit_allowed);
    put_task_struct(t);
    mmput(mm);           /* process context (ioctl): plain mmput() is fine */
    return ret;
}

/* Unregister `mm` (caller-pinned, same convention as ac_add_prot_mm()).
 * Process context only: mmu_notifier_unregister() sleeps, and it invokes
 * ac_mmu_release() synchronously before returning, which does the actual
 * table cleanup -- so there's no separate removal step here. No-op if
 * `mm` has no registry entry (including if ac_mmu_release() already ran
 * for it concurrently, e.g. the process exited right as this was
 * called).
 *
 * The match-and-mark below has to happen in the same ac_prot_lock critical
 * section: finding slot i under the lock, dropping the lock, and only then
 * marking it as being removed would leave a window where ac_add_prot_mm()
 * can see the slot as free (once ac_mmu_release() clears it from a
 * concurrent exit_mmap()) and reinitialise ac_prots[i].notifier for an
 * unrelated mm before the mmu_notifier_unregister() call below runs --
 * which would then unregister a notifier that no longer belongs to `mm`
 * at all, corrupting whatever mm it now belongs to. Marking .removing
 * under the same lock that finds the match closes that window: it stops
 * ac_add_prot_mm() from reusing the slot (see its free-slot scan) for as
 * long as this call is in flight, regardless of whether ac_mmu_release()
 * also fires concurrently and clears .mm out from under it. */
static void ac_del_prot_mm(struct mm_struct *mm)
{
    unsigned long flags;
    int i;
    bool found = false;

    spin_lock_irqsave(&ac_prot_lock, flags);
    for (i = 0; i < AC_PROT_MAX; i++) {
        if (ac_prots[i].mm == mm && !ac_prots[i].removing) {
            ac_prots[i].removing = true;
            found = true;
            break;
        }
    }
    spin_unlock_irqrestore(&ac_prot_lock, flags);
    if (!found)
        return;

    mmu_notifier_unregister(&ac_prots[i].notifier, mm);

    spin_lock_irqsave(&ac_prot_lock, flags);
    ac_prots[i].removing = false;
    spin_unlock_irqrestore(&ac_prot_lock, flags);
}

/* Fork inheritance already extends *protection* itself to children (see
 * ac_clone_ret()); mirror that for jit_allowed too, so a legitimate
 * JIT-marked process's child processes don't generate false anon-exec
 * reports just because the flag reset to false on them.
 *
 * Dedup in ac_add_prot_mm() is by mm pointer, so there's exactly one entry
 * per address space in the steady state, and a concurrent ADD_PROC racing
 * an in-flight register for the same mm no longer creates a second one
 * either (see the .claiming field's comment). The one remaining source of
 * a transient duplicate is narrower: ac_add_prot_mm() deliberately doesn't
 * treat a slot mid-teardown (.removing) as a dedupe match, so a fresh
 * AC_IOCTL_ADD_PROC racing an in-flight ac_del_prot_mm()/
 * ac_clear_protected() for the same mm can briefly leave two entries for
 * it until the old one's teardown finishes (see ac_add_prot_mm()'s own
 * comment). AND-reduce across every matching entry, same as the old
 * task-keyed ac_task_jit_allowed(): the mm is jit_allowed only if *every*
 * entry for it agrees, failing toward the safer (more likely to report)
 * state rather than depending on scan order or which entry wins the
 * race. */
static bool ac_prot_jit_allowed_mm(struct mm_struct *mm)
{
    unsigned long flags;
    int i;
    bool jit_allowed = true;
    bool found = false;

    spin_lock_irqsave(&ac_prot_lock, flags);
    for (i = 0; i < AC_PROT_MAX; i++) {
        if (ac_prots[i].mm == mm) {
            found = true;
            jit_allowed = jit_allowed && ac_prots[i].jit_allowed;
        }
    }
    spin_unlock_irqrestore(&ac_prot_lock, flags);
    return found && jit_allowed;
}

static bool ac_is_protected_mm(struct mm_struct *mm)
{
    unsigned long flags;
    int i;
    bool prot = false;

    if (!mm)
        return false;
    spin_lock_irqsave(&ac_prot_lock, flags);
    for (i = 0; i < AC_PROT_MAX; i++) {
        if (ac_prots[i].mm == mm) {
            prot = true;
            break;
        }
    }
    spin_unlock_irqrestore(&ac_prot_lock, flags);
    return prot;
}

/* current's own mm -- reading current->mm directly (no get_task_mm()) is
 * safe since a task can't have its own ->mm concurrently freed out from
 * under itself. */
static bool ac_is_protected_current(void)
{
    return ac_is_protected_mm(current->mm);
}

/* Should current's access to task t be denied? True iff t's mm is
 * protected and current's thread group isn't the ptracer that process
 * nominated via prctl(PR_SET_PTRACER) (issue #116: in-process crash
 * reporters -- Breakpad's clone()d dump helper, a spawned
 * crashpad_handler -- ptrace their protected parent by exactly that
 * opt-in). The nomination can only come from the protected process
 * itself (see ac_prctl_entry()), so an outside cheat can't grant itself
 * this.
 *
 * AND-reduces across duplicate entries for one mm, same as
 * ac_prot_jit_allowed_mm(): during the transient double-registration
 * window a fresh entry carries no nomination, and that fails toward
 * denial.
 *
 * Keyed by t's mm rather than task/thread-group identity:
 * process_vm_readv(2)/writev(2) and ptrace(2) accept any thread ID in a
 * process, not just its tgid, and every thread shares the mm. Safe from
 * kprobe context: get_task_mm() only takes task_lock() (a spinlock) and
 * bumps mm_users, it doesn't sleep -- but the matching drop uses
 * mmput_async() rather than plain mmput(), since *that* call can run the
 * real teardown (sleeps) if it happens to be the last reference, which a
 * kprobe pre-handler must never risk. */
static bool ac_denies_access_to(struct task_struct *t)
{
    struct mm_struct *mm = get_task_mm(t);
    struct pid *me = task_tgid(current);
    unsigned long flags;
    bool prot = false, nominated = true;
    int i;

    if (!mm)
        return false;
    spin_lock_irqsave(&ac_prot_lock, flags);
    for (i = 0; i < AC_PROT_MAX; i++) {
        if (ac_prots[i].mm == mm) {
            prot = true;
            nominated = nominated && ac_prots[i].ptracer == me;
        }
    }
    spin_unlock_irqrestore(&ac_prot_lock, flags);
    mmput_async(mm);
    return prot && !nominated;
}

/* ------------------------------------------------------------------ */
/* deferred mm (un)registration -- see the block comment at the top of  */
/* the registry section above for why kprobe/kretprobe-originated        */
/* add/rekey requests can't call mmu_notifier_register()/_unregister()   */
/* directly and must hand off to ac_wq instead.                         */
/*                                                                      */
/* Known gap (tracked in issue #87, not fixed here): a child's own      */
/* exec racing ahead of its own not-yet-run fork-inherit request. If a  */
/* protected process forks and the child execs before                  */
/* ac_prot_add_worker() has dequeued and run the fork-inherit request   */
/* ac_clone_ret() queued for it, ac_exec_entry() finds current->mm not  */
/* yet in ac_prots[] (registration is still pending, not done) and      */
/* treats the child as unprotected -- it does nothing, rather than      */
/* redirecting the in-flight request to the child's new post-exec mm.   */
/* The worker then goes on to register the child's now-orphaned         */
/* pre-exec mm, which is a mostly harmless no-op (that mm has no live    */
/* task using it and organically self-releases moments later, via the   */
/* very mmput() ac_prot_add_worker() itself does once ac_add_prot_mm()   */
/* returns -- no permanent slot leak), but leaves a real, narrow window  */
/* where the freshly-exec'd child is NOT actually covered by             */
/* ptrace/process_vm defenses despite the inherit policy intending it    */
/* to be. Properly closing this needs a "pending transition" visible to  */
/* ac_exec_entry() (and ac_is_protected_mm()'s other callers) so an      */
/* exec racing an in-flight fork/rekey request can redirect it to the    */
/* live mm instead of racing past it -- a materially bigger change than  */
/* anything else in this file's mm-keyed registry, deliberately left for */
/* a follow-up rather than folded into it under time pressure.           */
/* ------------------------------------------------------------------ */
struct ac_prot_add_req {
    struct work_struct work;
    struct mm_struct *mm;        /* new mm to register; ref owned by this
                                   * request until the worker mmput()s it */
    struct mm_struct *old_mm;    /* exec-rekey only: entry to drop once mm
                                   * is registered; NULL for a plain fork-
                                   * inherit add */
    pid_t new_pid;
    char new_comm[AC_MAX_COMM];
    pid_t src_pid;                /* parent (fork) or pre-exec self (exec) */
    char src_comm[AC_MAX_COMM];
    bool jit_allowed;
};

static void ac_prot_add_worker(struct work_struct *w)
{
    struct ac_prot_add_req *r = container_of(w, struct ac_prot_add_req, work);
    int ret = ac_add_prot_mm(r->mm, r->new_pid, r->new_comm, r->jit_allowed);

    if (r->old_mm) {
        if (ret == 0) {
            ac_del_prot_mm(r->old_mm);
            ac_emit(AC_EV_EXEC, r->new_pid, r->new_comm,
                    "protected pid %d re-exec'd; protection carried to new image",
                    r->src_pid);
        } else {
            ac_emit(AC_EV_INFO, r->src_pid, r->src_comm,
                    "protected pid %d re-exec'd but NOT re-registered: %d",
                    r->src_pid, ret);
        }
        mmput(r->old_mm);
    } else {
        if (ret == 0)
            ac_emit(AC_EV_FORK, r->new_pid, r->new_comm,
                    "child of protected pid %d (%s); protection inherited",
                    r->src_pid, r->src_comm);
        else
            ac_emit(AC_EV_INFO, r->new_pid, r->new_comm,
                    "child of protected pid %d (%s) NOT protected: %d",
                    r->src_pid, r->src_comm, ret);
    }
    mmput(r->mm);
    mempool_free(r, ac_prot_add_pool);
}

static void ac_schedule_prot_add_req(struct mm_struct *mm,
                                      struct mm_struct *old_mm,
                                      pid_t new_pid, const char *new_comm,
                                      pid_t src_pid, const char *src_comm,
                                      bool jit_allowed)
{
    /* mempool_alloc() with GFP_ATOMIC falls back to ac_prot_add_pool's
     * pre-reserved elements instead of returning NULL whenever a plain
     * kmalloc(GFP_ATOMIC) would have -- see the pool's own comment for why
     * silently dropping this request (leaving a should-be-protected mm
     * unregistered) isn't acceptable here. The NULL check below is
     * defense in depth, not the expected path: it can in principle still
     * fail if more than AC_PROT_MAX requests are simultaneously
     * outstanding *and* the underlying allocator is also failing. */
    struct ac_prot_add_req *r = mempool_alloc(ac_prot_add_pool, GFP_ATOMIC);

    if (!r) {
        mmput_async(mm);
        if (old_mm)
            mmput_async(old_mm);
        return;
    }
    INIT_WORK(&r->work, ac_prot_add_worker);
    r->mm = mm;
    r->old_mm = old_mm;
    r->new_pid = new_pid;
    strscpy(r->new_comm, new_comm, sizeof(r->new_comm));
    r->src_pid = src_pid;
    strscpy(r->src_comm, src_comm, sizeof(r->src_comm));
    r->jit_allowed = jit_allowed;
    queue_work(ac_wq, &r->work);
}

/* Queue `mm` (caller's get_task_mm() reference -- handed off, always
 * consumed via mmput()/mmput_async() by the worker or on failure here) for
 * protection inherited from a fork. Callable from kretprobe context
 * (ac_clone_ret()). */
static void ac_schedule_prot_add(struct mm_struct *mm, pid_t new_pid,
                                  const char *new_comm, pid_t parent_pid,
                                  const char *parent_comm, bool jit_allowed)
{
    ac_schedule_prot_add_req(mm, NULL, new_pid, new_comm,
                              parent_pid, parent_comm, jit_allowed);
}

/* Queue a rekey from `old_mm` to `new_mm` after a protected task's
 * execve() replaced its address space. Both are caller-pinned references,
 * handed off the same way. Callable from kretprobe context (the exec
 * kretprobes below). */
static void ac_schedule_prot_rekey(struct mm_struct *old_mm,
                                    struct mm_struct *new_mm, pid_t pid,
                                    const char *comm, bool jit_allowed)
{
    ac_schedule_prot_add_req(new_mm, old_mm, pid, comm, pid, comm,
                              jit_allowed);
}

/* lock state: pinned by AC_IOCTL_LOCK (try_module_get) */
static atomic_t ac_lock_count = ATOMIC_INIT(0);

static unsigned int ac_protected_count(void)
{
    unsigned long flags;
    unsigned int n;

    spin_lock_irqsave(&ac_prot_lock, flags);
    n = ac_prot_count;
    spin_unlock_irqrestore(&ac_prot_lock, flags);
    return n;
}

static int ac_list_protected(struct ac_prot_list *out)
{
    unsigned long flags;
    unsigned int n = 0;
    int i;

    spin_lock_irqsave(&ac_prot_lock, flags);
    for (i = 0; i < AC_PROT_MAX && n < AC_MAX_PROTS; i++) {
        if (!ac_prots[i].mm || ac_prots[i].mm == AC_PROT_RESERVED)
            continue;
        out->items[n].pid = ac_prots[i].pid;
        out->items[n].jit_allowed = ac_prots[i].jit_allowed;
        strscpy(out->items[n].comm, ac_prots[i].comm,
                sizeof(out->items[n].comm));
        n++;
    }
    out->count = n;
    spin_unlock_irqrestore(&ac_prot_lock, flags);
    return 0;
}

/* ------------------------------------------------------------------ */
/* kill-from-workqueue (safe delivery from atomic kprobe context)      */
/* ------------------------------------------------------------------ */
struct ac_kill_req {
    struct work_struct work;
    struct pid *pid;
};

static void ac_kill_worker(struct work_struct *w)
{
    struct ac_kill_req *r = container_of(w, struct ac_kill_req, work);
    struct task_struct *t = get_pid_task(r->pid, PIDTYPE_PID);

    if (t) {
        pr_info("policy: SIGKILL pid %d (attacked a protected process)\n",
                t->pid);
        send_sig(SIGKILL, t, 0);
        put_task_struct(t);
    }
    put_pid(r->pid);
    mempool_free(r, ac_kill_pool);
}

static void ac_schedule_kill(struct task_struct *victim)
{
    struct ac_kill_req *r;
    int nr;

    if (!victim)
        return;
    /* mempool_alloc() with GFP_ATOMIC falls back to ac_kill_pool's
     * pre-reserved elements instead of returning NULL whenever a plain
     * kmalloc(GFP_ATOMIC) would have -- see the pool's own comment for why
     * silently dropping this request (letting an attacker survive its
     * SIGKILL) isn't acceptable here. The NULL check below is defense in
     * depth, not the expected path: it can in principle still fail if more
     * than AC_KILL_MAX kills are simultaneously outstanding *and* the
     * underlying allocator is also failing. That path stays observable:
     * a ratelimited dmesg line plus an AC_EV_INFO event, so a drop can
     * never again pass as enforcement that happened. */
    r = mempool_alloc(ac_kill_pool, GFP_ATOMIC);
    if (!r) {
        nr = task_pid_nr(victim);
        atomic_inc(&ac_kill_dropped);
        pr_warn_ratelimited("policy: dropped SIGKILL for pid %d (kill reserve exhausted, total drops %d)\n",
                            nr, atomic_read(&ac_kill_dropped));
        ac_emit(AC_EV_INFO, nr, "?",
                "policy: SIGKILL for pid %d dropped (out of memory)", nr);
        return;
    }
    INIT_WORK(&r->work, ac_kill_worker);
    r->pid = get_task_pid(victim, PIDTYPE_PID);
    queue_work(ac_wq, &r->work);
}

/* ------------------------------------------------------------------ */
/* kprobes                                                             */
/* ------------------------------------------------------------------ */
static struct kprobe ac_kp_ptrace32;

static int ac_ptrace_pre(struct kprobe *p, struct pt_regs *regs)
{
    /*
     * The probed syscall wrappers are
     * `long f(const struct pt_regs *regs)`; the kprobe's own `regs`
     * holds the wrapper's entry state, not the syscall arguments
     * themselves. ac_frame_regs()/ac_frame_arg() (see above) resolve
     * the frame pointer (x0) and argument slots (regs[0]/regs[1]) --
     * native and compat wrappers share one layout.
     */
    struct pt_regs *args = ac_frame_regs(regs);
    long request = (long)ac_frame_arg(args, 0);
    long target = (long)ac_frame_arg(args, 1);
    char tcomm[AC_MAX_COMM] = "?";
    bool deny = false, kill = false;

    if (request == PTRACE_TRACEME) {
        /* the protected process itself asks to be traced; PTRACE_TRACEME
         * ignores its arguments, so args->si holds whatever was in the
         * register — report current->pid, not stale garbage */
        if (ac_is_protected_current()) {
            strscpy(tcomm, current->comm, sizeof(tcomm));
            target = current->pid;
            deny = true;
        }
    } else if (target > 0) {
        struct task_struct *t = ac_find_task((pid_t)target);

        if (t) {
            if (ac_denies_access_to(t)) {
                strscpy(tcomm, t->comm, sizeof(tcomm));
                deny = true;
                kill = true;
            }
            put_task_struct(t);
        }
    }
    if (!deny)
        return 0;

    ac_emit(AC_EV_PTRACE, (int)target, tcomm,
            "ptrace req %ld by pid %d (%s) DENIED",
            request, current->pid, current->comm);

    if (kill && (ac_policy & 0x1))
        ac_schedule_kill(current);

    /* Neutralise the syscall: rewrite the request slot in the frame to an
     * invalid value.  ptrace() rejects unknown requests with -EIO and
     * performs no side effects, so the tracer sees a clean failure. */
    ac_frame_set_arg(args, 0, (unsigned long)-1);
    return 0;
}

/* process_vm_readv(2)/process_vm_writev(2): the standard way to read or
 * write another process's memory without ever calling ptrace(2), so the
 * ptrace kprobe above doesn't see it at all. Both syscalls take the target
 * pid as their first argument (SYSCALL_DEFINE6(process_vm_read{v,writev},
 * pid_t, pid, ...)); the native (__arm64_sys_*) and compat
 * (__arm64_compat_sys_*) entry points both unpack it from args->regs[0]
 * (see ac_frame_arg() above). */
static struct kprobe ac_kp_process_vm_readv;
static struct kprobe ac_kp_process_vm_readv32;
static struct kprobe ac_kp_process_vm_writev32;

static int ac_process_vm_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct pt_regs *args = ac_frame_regs(regs);
    pid_t target = (pid_t)ac_frame_arg(args, 0);
    struct task_struct *t;
    char tcomm[AC_MAX_COMM] = "?";
    bool protected_target;

    if (target <= 0)
        return 0;

    /* Resolve the target once and compare thread groups directly, rather
     * than comparing raw pid numbers against current->pid: current->pid is
     * this *thread's* kernel-internal id, not what a non-leader thread's
     * own getpid() returns (that's the thread-group id, current->tgid) --
     * and either can additionally differ from the raw kernel id inside a
     * nested pid namespace. A numeric self-check against current->pid
     * would therefore mis-fire for a protected process's own worker
     * thread reading its own memory: target (its getpid()) != current->pid
     * (this thread's own tid), so it would fall through to the protection
     * check below, match (same thread group), and get itself denied and,
     * per the default kill policy, SIGKILLed by its own daemon. Comparing
     * resolved task_structs sidesteps pid-namespace translation and thread
     * vs. thread-group id entirely. */
    t = ac_find_task(target);
    if (!t)
        return 0;
    if (same_thread_group(t, current)) {
        put_task_struct(t);
        return 0;
    }
    /* A nominated ptracer (see ac_denies_access_to()) is exempt here too:
     * crash reporters read the dumped process's memory this way, and
     * Yama gates process_vm_* behind the same ptrace-attach check. */
    protected_target = ac_denies_access_to(t);
    if (protected_target)
        strscpy(tcomm, t->comm, sizeof(tcomm));
    put_task_struct(t);
    if (!protected_target)
        return 0;

    ac_emit(AC_EV_PROCESS_VM, target, tcomm,
            "process_vm_%s by pid %d (%s) DENIED",
            (p == &ac_kp_process_vm_readv32 ||
             p == &ac_kp_process_vm_readv) ? "readv" : "writev",
            current->pid, current->comm);

    if (ac_policy & 0x1)
        ac_schedule_kill(current);

    /* Neutralise the syscall: rewrite the pid slot in the frame to an
     * invalid value. find_get_task_by_vpid() only runs after the iovecs
     * are parsed but before any target memory is touched, so this fails
     * cleanly with -ESRCH and never copies a single byte to/from the
     * protected process. */
    ac_frame_set_arg(args, 0, (unsigned long)-1);
    return 0;
}

/* prctl(PR_SET_PTRACER, pid) from a protected process nominates pid's
 * thread group as its ptracer, and ac_denies_access_to() then lets that
 * thread group through (issue #116). This is the standard opt-in crash
 * reporters use under Yama ptrace_scope=1: Breakpad nominates the helper
 * it clone()s to write the minidump, Crashpad the crashpad_handler it
 * spawned.
 *
 * Mirrors Yama's semantics where they're safe: pid 0 clears the
 * nomination, a pid that doesn't resolve leaves it unchanged, and it is
 * per process (not inherited by children; an exec re-registers under a
 * fresh entry without one). PR_SET_PTRACER_ANY is deliberately NOT
 * honoured -- that would open the game to every process on the system,
 * cheats included -- so it clears any earlier nomination instead, and
 * the event says so. The pid resolves in the caller's own namespace
 * (find_get_pid()), as prctl itself would.
 *
 * A kretprobe, not a plain pre-handler, so a nomination is committed
 * only once the real prctl's outcome is known: the entry handler
 * resolves the candidate into ri->data and the ret handler stores it.
 * Two outcomes commit it:
 *   0        Yama (or another LSM) accepted the nomination.
 *   -EINVAL  no LSM handles PR_SET_PTRACER, so prctl's default case
 *            rejects it. The intent is the same and Breakpad/Crashpad
 *            ignore the result, so the nomination still stands. (With
 *            Yama, -EINVAL for a pid the entry handler did resolve only
 *            means that thread group exited in between; its struct pid
 *            is never reused, so recording it grants nothing.)
 * Anything else -- -ENOMEM when Yama can't allocate the relation, or an
 * LSM refusing it -- is a genuine rejection and nothing is recorded.
 * Clearing (pid 0, or the ignored PR_SET_PTRACER_ANY) only ever narrows
 * access, so it applies whatever prctl returned. */
struct ac_prctl_data {
    struct pid *tracer;     /* referenced candidate; NULL clears */
    bool any;
};

static int ac_prctl_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ac_prctl_data *d = (struct ac_prctl_data *)ri->data;
    struct pt_regs *args = ac_frame_regs(regs);
    /* int/pid_t truncation also normalises a compat caller's
     * zero-extended 32-bit PR_SET_PTRACER_ANY (0xffffffff) to -1 */
    int option = (int)ac_frame_arg(args, 0);
    pid_t nr = (pid_t)ac_frame_arg(args, 1);

    d->tracer = NULL;
    d->any = false;
    /* nonzero return: skip the ret handler for this call entirely */
    if (option != PR_SET_PTRACER || !ac_is_protected_mm(current->mm))
        return 1;
    if (nr == (pid_t)PR_SET_PTRACER_ANY) {
        d->any = true;
    } else if (nr < 0) {
        return 1;
    } else if (nr > 0) {
        struct task_struct *t = ac_find_task(nr);

        if (!t)
            return 1;
        d->tracer = get_pid(task_tgid(t));
        put_task_struct(t);
    }
    return 0;
}

static int ac_prctl_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ac_prctl_data *d = (struct ac_prctl_data *)ri->data;
    long rc = (long)regs_return_value(regs);
    struct mm_struct *mm = current->mm;
    unsigned long flags;
    int i;

    if (d->tracer && rc != 0 && rc != -EINVAL) {
        ac_emit(AC_EV_INFO, current->tgid, current->comm,
                "PR_SET_PTRACER of pid %d failed (%ld); nomination not recorded",
                pid_nr(d->tracer), rc);
        put_pid(d->tracer);
        return 0;
    }

    spin_lock_irqsave(&ac_prot_lock, flags);
    for (i = 0; i < AC_PROT_MAX; i++) {
        if (ac_prots[i].mm == mm) {
            /* put_pid() never sleeps, so dropping the old reference
             * under the spinlock is fine */
            put_pid(ac_prots[i].ptracer);
            ac_prots[i].ptracer = get_pid(d->tracer);
        }
    }
    spin_unlock_irqrestore(&ac_prot_lock, flags);

    if (d->any)
        ac_emit(AC_EV_INFO, current->tgid, current->comm,
                "PR_SET_PTRACER_ANY ignored: protected processes accept only a specific ptracer pid");
    else if (d->tracer)
        ac_emit(AC_EV_INFO, current->tgid, current->comm,
                "nominated pid %d as ptracer (PR_SET_PTRACER); its ptrace/process_vm access is allowed",
                pid_nr(d->tracer));
    else
        ac_emit(AC_EV_INFO, current->tgid, current->comm,
                "cleared ptracer nomination (PR_SET_PTRACER 0)");
    put_pid(d->tracer);
    return 0;
}

/* Fork tracking: kretprobe on kernel_clone().  The ret handler receives the
 * new task's pid via regs_return_value().  (A plain kprobe post_handler runs
 * after the first instruction of the function, not after it returns, so it
 * cannot see the return value.) */
/* A kretprobe instance is held from entry to return, and kernel_clone()
 * sleeps -- for a vfork() until the child execs or exits. Without this
 * filter every clone on the system holds one, so a handful of unprotected
 * processes parked in vfork() exhaust maxactive and every later protected
 * fork is silently skipped (issue #115). Returning nonzero releases the
 * instance straight away and skips ac_clone_ret(), which would have
 * ignored an unprotected caller anyway. The one difference is a process
 * that becomes protected while its own clone is in flight: that child is
 * now treated as forked before protection, which it was. */
static int ac_clone_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    return ac_is_protected_current() ? 0 : 1;
}

static int ac_clone_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    long child_pid = (long)regs_return_value(regs);
    struct task_struct *child;
    struct mm_struct *child_mm;
    pid_t cpid;
    char ccomm[AC_MAX_COMM];

    if (child_pid <= 0)
        return 0;
    if (!ac_is_protected_current())
        return 0;

    child = ac_find_task((pid_t)child_pid);
    if (!child)
        return 0;

    /* CLONE_VM (e.g. pthread_create(), and vfork() until the child execs
     * or exits) makes the child share current's mm_struct pointer exactly
     * -- the registry entry for that mm already covers it, so there's
     * nothing to register. This is automatic by construction now that the
     * registry is keyed by address space: unlike the old task-keyed
     * registry, there's no separate CLONE_THREAD dedup check to
     * maintain here. Only a genuinely new mm (real fork()) needs its own
     * entry. */
    child_mm = get_task_mm(child);
    cpid = child->pid;
    strscpy(ccomm, child->comm, sizeof(ccomm));
    put_task_struct(child);
    if (!child_mm)
        return 0;                  /* kernel thread, or already gone */
    if (child_mm == current->mm) {
        mmput_async(child_mm);     /* kretprobe context: atomic, no plain mmput() */
        return 0;
    }

    /* Hands the child_mm reference off to the workqueue; released there
     * (or in ac_schedule_prot_add_req() on kmalloc failure) via
     * mmput_async(), never a plain mmput() -- this handler runs in
     * kretprobe (atomic) context, same reasoning as ac_schedule_kill().
     * The real AC_EV_FORK/AC_EV_INFO event is emitted from the worker
     * once the actual registration outcome (including -ENOSPC) is known,
     * not here -- see ac_prot_add_worker(): an event claiming inherited
     * protection before the deferred registration has even run would be
     * exactly the kind of false claim the old synchronous code's comment
     * warned about. */
    ac_schedule_prot_add(child_mm, cpid, ccomm, current->pid, current->comm,
                          ac_prot_jit_allowed_mm(current->mm));
    return 0;
}

static struct kretprobe ac_kp_clone = {
    .kp = { .symbol_name = "kernel_clone" },
    .entry_handler = ac_clone_entry,
    .handler = ac_clone_ret,
    .maxactive = 128,   /* floor; raised per CPU in ac_register_kprobes() */
};

/* execve()/execveat() tracking: a kretprobe, not a plain pre-handler.
 * Unlike the old task-keyed registry -- where task_struct identity
 * survives exec, so a protected process needed zero registry work on its
 * own execve() -- the mm-keyed registry has to actively re-key on exec,
 * since execve() replaces current->mm via exec_mmap() while current->pid
 * stays the same. Without this, re-exec of an already-protected process
 * would silently drop protection.
 *
 * entry_handler runs before exec_mmap(), in the role the old pre_handler
 * played, and pins the *old* mm if it was protected. handler (the ret
 * probe) runs after the real syscall body returns -- on a successful
 * exec that's after exec_mmap() already installed the new mm, so
 * get_task_mm(current) there returns the *new* one and the rekey can be
 * queued. On a failed exec (nonzero return), current is unchanged and
 * still owns old_mm -- nothing to rekey, just drop the pin.
 *
 * CLONE_VM without CLONE_THREAD -- vfork(), and therefore posix_spawn()/
 * system()/popen() on a libc that uses it -- makes current->mm literally
 * the still-live PARENT's mm_struct pointer until this exec (or an exit)
 * releases it back via mm_release(). If that shared mm happens to be
 * protected, that protection belongs to the parent, not to current: an
 * entry_handler here that pinned it as old_mm would have the ret probe
 * rekey/remove the PARENT's own live registry entry once this exec
 * succeeds, permanently dropping the parent's protection and logging a
 * false "protected process exited" for a process that's still running.
 * current->vfork_done is non-NULL for exactly the duration of that
 * borrowed-mm window (set at clone time, cleared by mm_release()), so
 * detecting it here and never touching old_mm/d->old_mm is what keeps the
 * parent's entry untouched -- ac_clone_ret() already decided at clone time
 * that this shared period needs no registry work of its own, and that
 * decision must hold until current gets its own independent mm.
 *
 * That still leaves the vfork child itself needing to inherit protection
 * across its own exec, the same as a plain fork()+exec() child already
 * does -- current->real_parent is exactly who that inheritance decision
 * should be attributed to, and it's safe to read without extra locking
 * here specifically because current->vfork_done being set guarantees the
 * parent is synchronously blocked waiting on this exec/exit, so it can't
 * be concurrently reaped or reparented out from under us. The entry
 * itself is queued the same way ac_clone_ret() queues a fork-inherit
 * add -- a fresh registration for the new mm, not a rekey -- since there
 * was never an old_mm entry belonging to current to remove. */
struct ac_exec_entry_data {
    struct mm_struct *old_mm;
    bool vfork_inherit;
    bool jit_allowed;              /* only meaningful if vfork_inherit */
    pid_t parent_pid;
    char parent_comm[AC_MAX_COMM];
};

static int ac_exec_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ac_exec_entry_data *d = (struct ac_exec_entry_data *)ri->data;

    d->old_mm = NULL;
    d->vfork_inherit = false;
    if (current->vfork_done) {
        if (current->mm && ac_is_protected_mm(current->mm)) {
            struct task_struct *parent;

            d->vfork_inherit = true;
            d->jit_allowed = ac_prot_jit_allowed_mm(current->mm);

            rcu_read_lock();
            parent = rcu_dereference(current->real_parent);
            d->parent_pid = parent->pid;
            strscpy(d->parent_comm, parent->comm, sizeof(d->parent_comm));
            rcu_read_unlock();
            return 0;
        }
        return 1;
    }
    if (current->mm && ac_is_protected_mm(current->mm)) {
        d->old_mm = current->mm;
        mmget(d->old_mm);
        /* AC_EV_INFO, not AC_EV_EXEC -- this fires on every attempt,
         * before the outcome (success/failure/rekey result) is known.
         * ac_exec_ret()/ac_prot_add_worker() emit the one authoritative
         * AC_EV_EXEC for this exec once that outcome actually lands, so
         * emitting it here too would double-count every successful
         * re-exec of a protected process. */
        ac_emit(AC_EV_INFO, current->pid, current->comm,
                "execve() invoked (path is a user pointer, not resolved)");
        return 0;
    }
    /* Nothing for ac_exec_ret() to do: nonzero releases the instance now
     * rather than holding it across the whole exec, so unprotected execs
     * can't exhaust maxactive for protected ones (issue #115). */
    return 1;
}

static int ac_exec_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ac_exec_entry_data *d = (struct ac_exec_entry_data *)ri->data;
    long rc = (long)regs_return_value(regs);
    struct mm_struct *new_mm;

    if (d->vfork_inherit) {
        if (rc != 0)
            return 0;   /* exec failed: still sharing the parent's mm,
                          * which the parent's own entry keeps covering */
        new_mm = get_task_mm(current);
        if (!new_mm)
            return 0;   /* shouldn't happen on a successful exec */
        ac_schedule_prot_add(new_mm, current->pid, current->comm,
                              d->parent_pid, d->parent_comm, d->jit_allowed);
        return 0;
    }

    if (!d->old_mm)
        return 0;
    if (rc != 0) {
        mmput_async(d->old_mm);   /* exec failed: current still owns old_mm */
        return 0;
    }

    new_mm = get_task_mm(current);
    if (!new_mm || new_mm == d->old_mm) {
        /* Shouldn't happen on a successful exec, but don't leak the pin or
         * attempt a same-mm "rekey" if it somehow does. */
        mmput_async(d->old_mm);
        if (new_mm)
            mmput_async(new_mm);
        return 0;
    }

    ac_schedule_prot_rekey(d->old_mm, new_mm, current->pid, current->comm,
                            ac_prot_jit_allowed_mm(d->old_mm));
    return 0;
}

static struct kretprobe ac_kp_execve = {
    .kp = { .symbol_name = AC_SYM_EXECVE },
    .entry_handler = ac_exec_entry,
    .handler = ac_exec_ret,
    .data_size = sizeof(struct ac_exec_entry_data),
    .maxactive = 64,
};
static struct kretprobe ac_kp_execveat = {
    .kp = { .symbol_name = AC_SYM_EXECVEAT },
    .entry_handler = ac_exec_entry,
    .handler = ac_exec_ret,
    .data_size = sizeof(struct ac_exec_entry_data),
    .maxactive = 64,
};
static struct kretprobe ac_kp_execve32 = {
    /* The compat entry resolves to the compat wrapper, not the unused
     * generic stub the plain SYSCALL_DEFINE also emits but that no
     * syscall table ever references -- a kprobe on the generic stub
     * would silently never fire for a real 32-bit execve() call. */
    .kp = { .symbol_name = AC_SYM_EXECVE32 },
    .entry_handler = ac_exec_entry,
    .handler = ac_exec_ret,
    .data_size = sizeof(struct ac_exec_entry_data),
    .maxactive = 64,
};
static struct kretprobe ac_kp_execveat32 = {
    .kp = { .symbol_name = AC_SYM_EXECVEAT32 },
    .entry_handler = ac_exec_entry,
    .handler = ac_exec_ret,
    .data_size = sizeof(struct ac_exec_entry_data),
    .maxactive = 64,
};

static struct kretprobe ac_kp_prctl = {
    .kp = { .symbol_name = AC_SYM_PRCTL },
    .entry_handler = ac_prctl_entry,
    .handler = ac_prctl_ret,
    .data_size = sizeof(struct ac_prctl_data),
    .maxactive = 64,
};

static struct kretprobe *ac_kretprobes[] = {
    &ac_kp_clone, &ac_kp_execve, &ac_kp_execveat,
    &ac_kp_execve32, &ac_kp_execveat32, &ac_kp_prctl,
};
static bool ac_kretp_ok[ARRAY_SIZE(ac_kretprobes)];
static unsigned int ac_kretprobes_registered;

/* Hits the kretprobe core dropped instead of running our handlers for
 * (issue #115): rp->nmissed counts calls that found no free instance,
 * kp.nmissed calls that recursed into another probe. Unlocked reads of
 * plain counters, good enough for AC_IOCTL_STATUS. */
static unsigned int ac_kretp_missed(const struct kretprobe *rp)
{
    return (unsigned int)READ_ONCE(rp->nmissed) +
           (unsigned int)READ_ONCE(rp->kp.nmissed);
}

static struct kprobe ac_kp_ptrace = {
    .symbol_name = AC_SYM_PTRACE,
    .pre_handler = ac_ptrace_pre,
};
static struct kprobe ac_kp_ptrace32 = {
    /* Same compat-wrapper reasoning as ac_kp_execve32 above. */
    .symbol_name = AC_SYM_PTRACE32,
    .pre_handler = ac_ptrace_pre,
};
static struct kprobe ac_kp_process_vm_readv = {
    .symbol_name = AC_SYM_PVM_READV,
    .pre_handler = ac_process_vm_pre,
};
static struct kprobe ac_kp_process_vm_readv32 = {
    .symbol_name = AC_SYM_PVM_READV32,
    .pre_handler = ac_process_vm_pre,
};
static struct kprobe ac_kp_process_vm_writev = {
    .symbol_name = AC_SYM_PVM_WRITEV,
    .pre_handler = ac_process_vm_pre,
};
static struct kprobe ac_kp_process_vm_writev32 = {
    .symbol_name = AC_SYM_PVM_WRITEV32,
    .pre_handler = ac_process_vm_pre,
};

static struct kprobe *ac_kprobes[] = {
    &ac_kp_ptrace, &ac_kp_ptrace32,
    &ac_kp_process_vm_readv, &ac_kp_process_vm_readv32,
    &ac_kp_process_vm_writev, &ac_kp_process_vm_writev32,
};
static bool ac_kp_ok[ARRAY_SIZE(ac_kprobes)];  /* per-slot registration state */
static unsigned int ac_kprobes_registered;     /* count, for the log line */

/*
 * Probes whose absence takes a documented defense away. They attach by
 * symbol name, so a kernel that renames or inlines one leaves the defense
 * off while the module still loads. ac_init() reports that.
 *
 * The compat entries matter only with CONFIG_COMPAT: without it there are no
 * such symbols and no 32-bit tasks. process_vm_readv/writev are the
 * exception. Their compat table entries point at the native wrappers, which
 * have a probe of their own, so those compat probes may always be missing.
 */
static const bool ac_kp_essential[ARRAY_SIZE(ac_kprobes)] = {
    true,                           /* ptrace */
    IS_ENABLED(CONFIG_COMPAT),      /* ptrace (compat) */
    true,                           /* process_vm_readv */
    false,                          /* process_vm_readv (compat) */
    true,                           /* process_vm_writev */
    false,                          /* process_vm_writev (compat) */
};
static const bool ac_kretp_essential[ARRAY_SIZE(ac_kretprobes)] = {
    true,                           /* kernel_clone: fork inheritance */
    true, true,                     /* execve, execveat: exec rekey */
    IS_ENABLED(CONFIG_COMPAT),      /* execve (compat) */
    IS_ENABLED(CONFIG_COMPAT),      /* execveat (compat) */
    true,                           /* prctl: PR_SET_PTRACER exemption */
};

/* Essential probes that failed to register. Names, not one joined string,
 * which wouldn't fit in an event. They point at the string literals in the
 * probe definitions above. */
static const char *ac_degraded_names[ARRAY_SIZE(ac_kprobes) +
                                     ARRAY_SIZE(ac_kretprobes)];
static unsigned int ac_degraded_n;

static void ac_probe_failed(const char *type, const char *name, int err,
                            bool essential)
{
    if (!essential) {
        if (ac_verbose)
            pr_info("%s %s unavailable: %d (optional)\n", type, name, err);
        return;
    }
    pr_err("%s %s FAILED to register: %d -- the defense it provides is NOT active\n",
           type, name, err);
    ac_degraded_names[ac_degraded_n++] = name;
}

static void ac_register_kprobes(void)
{
    unsigned int i;

    ac_degraded_n = 0;
    for (i = 0; i < ARRAY_SIZE(ac_kprobes); i++) {
        int ret = register_kprobe(ac_kprobes[i]);

        ac_kp_ok[i] = (ret == 0);
        if (ret == 0)
            ac_kprobes_registered++;
        else
            ac_probe_failed("kprobe", ac_kprobes[i]->symbol_name, ret,
                            ac_kp_essential[i]);
    }
    /* Only protected callers hold a kernel_clone instance (see
     * ac_clone_entry()), but each can sleep in vfork(), so scale the
     * pool with the machine as the kretprobe docs suggest. */
    ac_kp_clone.maxactive = max_t(int, ac_kp_clone.maxactive,
                                  2 * num_possible_cpus());
    for (i = 0; i < ARRAY_SIZE(ac_kretprobes); i++) {
        int ret = register_kretprobe(ac_kretprobes[i]);

        ac_kretp_ok[i] = (ret == 0);
        if (ret == 0)
            ac_kretprobes_registered++;
        else
            ac_probe_failed("kretprobe", ac_kretprobes[i]->kp.symbol_name,
                            ret, ac_kretp_essential[i]);
    }
}

static void ac_unregister_kprobes(void)
{
    unsigned int i;

    /* unregister only the probes that actually registered: a failed probe
     * (e.g. no IA32 support) must not be passed to unregister_kprobe() */
    for (i = 0; i < ARRAY_SIZE(ac_kprobes); i++)
        if (ac_kp_ok[i])
            unregister_kprobe(ac_kprobes[i]);
    ac_kprobes_registered = 0;
    memset(ac_kp_ok, 0, sizeof(ac_kp_ok));
    for (i = 0; i < ARRAY_SIZE(ac_kretprobes); i++)
        if (ac_kretp_ok[i])
            unregister_kretprobe(ac_kretprobes[i]);
    ac_kretprobes_registered = 0;
    memset(ac_kretp_ok, 0, sizeof(ac_kretp_ok));
}

/* ------------------------------------------------------------------ */
/* VMA scan (snapshot per file-description)                            */
/* ------------------------------------------------------------------ */
struct ac_fd_state {
    struct mutex lock;          /* serializes SCAN/MODS snapshot access:
                                 * a shared/dup'd fd must not race a GET
                                 * against a concurrent BEGIN/END */
    struct ac_vma_info *vmas;   /* SCAN snapshot */
    int resolved_pid;           /* host-namespace pid of the last SCAN_BEGIN
                                  * target, for ac_scan_begin.resolved_pid */
    char resolved_comm[AC_MAX_COMM]; /* comm of that target, captured while
                                  * task is still referenced -- the post-
                                  * unlock RWX/ANON_EXEC events carry this
                                  * instead of a hardcoded "?" */
    unsigned int n_vmas;
    unsigned int rwx_count;
    unsigned int exec_count;
    unsigned int anon_exec_count;
    unsigned int truncated;
    struct ac_mod_info *mods;   /* MODS snapshot */
    unsigned int n_mods;
};

static void ac_free_fd_state(struct ac_fd_state *st)
{
    if (!st)
        return;
    kvfree(st->vmas);
    kvfree(st->mods);
    kfree(st);
}

/* Guards the check-then-set of file->private_data below. Without this,
 * two threads sharing one open file description (SCM_RIGHTS, or fork()
 * without O_CLOEXEC) calling SCAN_BEGIN/MODS_BEGIN concurrently for the
 * first time on that fd can both observe private_data == NULL, both
 * allocate, and race to publish -- the loser's ac_fd_state (and its
 * kvmalloc_array'd snapshot) is silently overwritten with nothing left
 * pointing at it, a permanent kernel memory leak, and its own BEGIN's
 * result becomes unreachable via the fd's later GET calls. Global, not
 * per-file: this only serializes the rare first-BEGIN-on-an-fd moment,
 * never the SCAN/MODS hot path, which already has its own per-state
 * st->lock below. */
static DEFINE_MUTEX(ac_fd_state_alloc_lock);

static struct ac_fd_state *ac_get_fd_state(struct file *file)
{
    /* Fast path: once published below, an fd's state never changes again
     * for the life of the fd, so every BEGIN after the first on a given
     * fd -- the overwhelming majority of calls -- can skip the global
     * lock entirely instead of serializing against every other fd's
     * first BEGIN too. The acquire pairs with the release store below:
     * seeing a non-NULL pointer here also guarantees this thread observes
     * every write (kzalloc's zeroing, mutex_init()) that happened-before
     * that store, on any CPU. */
    struct ac_fd_state *st = smp_load_acquire(&file->private_data);

    if (st)
        return st;

    mutex_lock(&ac_fd_state_alloc_lock);
    st = file->private_data;
    if (!st) {
        st = kzalloc(sizeof(*st), GFP_KERNEL);
        if (st) {
            mutex_init(&st->lock);
            /* Release store: publishes the pointer only after the state
             * it points to is fully initialized, so the fast-path load
             * above can never observe a partially-initialized
             * ac_fd_state. */
            smp_store_release(&file->private_data, st);
        }
    }
    mutex_unlock(&ac_fd_state_alloc_lock);
    return st;
}

static unsigned long long ac_module_size(const struct module *mod)
{
    unsigned long long size = 0;

    for_class_mod_mem_type(type, core)
        size += mod->mem[type].size;
    return size;
}

/* A plausible module entry: LIVE with a non-zero, sane text mapping.
 * Guards the mutex-less module walk against torn/freed entries
 * (module_mutex is not exported).  A garbage entry with base=0 and a huge
 * size would otherwise make within_module_core() claim every kernel
 * address, poisoning both the hidden-module check and the syscall
 * plausibility filter.
 *
 * The harder problem this guards is not a torn entry but the list
 * sentinel: both walk sites below do
 * list_for_each_entry(m, &THIS_MODULE->list, list), which only stops
 * once it circles back to THIS_MODULE's own list node -- not the
 * kernel's real (unexported) `modules` list_head.  A full walk
 * necessarily passes through that head too, and list_for_each_entry
 * unconditionally container_of()s it into a `struct module *` as if it
 * were a real entry, even though it isn't embedded in one.  Every field
 * read off that pointer lands on whatever kernel global happens to sit
 * at the computed offset.
 *
 * This used to be filtered with is_vmalloc_addr(), on the reasoning that
 * a genuine struct module lives in its module's vmalloc'd core memory
 * while the sentinel-derived pointer lands in the kernel's
 * statically-linked image.  That reasoning does not hold on arm64:
 * KIMAGE_VADDR == MODULES_END == VMALLOC_START there, and the kernel
 * image is itself a vmalloc mapping (created by paging_init()), so
 * is_vmalloc_addr() is true for kernel .data and the sentinel sailed
 * through.  scripts/kasan_boot_test.sh reproduces it as 654
 * global-out-of-bounds reports at two sites -- the m->state read below
 * (4 bytes, attributed to module_mutex's redzone) and the
 * m->mem[MOD_TEXT].base read 448 bytes further on (8 bytes, attributed
 * to modinfo_attrs') -- both for the same pointer, &modules - 8.
 *
 * Two changes fix it for every architecture:
 *
 * 1. Read through copy_from_kernel_nofault().  Its loads come from
 *    uninstrumented inline asm with an exception-table fixup, so a bad
 *    pointer returns -EFAULT rather than oopsing, and never trips KASAN.
 *    Nothing here may dereference m directly before it has been proven
 *    to be a module.
 *
 * 2. Require the struct to be contained in its own MOD_DATA block.  A
 *    real struct module *is* that module's .gnu.linkonce.this_module
 *    section, which is SHF_ALLOC|SHF_WRITE and so laid out into MOD_DATA
 *    by layout_sections().  Self-containment is therefore an invariant
 *    of every genuine entry, and one the sentinel cannot satisfy no
 *    matter where the kernel image sits relative to the vmalloc range.
 *    It subsumes the old is_vmalloc_addr() test, which is why that test
 *    is gone rather than merely augmented.
 *
 * Note this is a containment check, not a liveness check: it says the
 * pointer is a module, not that the module cannot go away underneath us.
 * The walk is still best-effort against concurrent unload, as before. */
static bool ac_module_layout_sane(const struct module *m)
{
    unsigned long addr = (unsigned long)m;
    void *data_base, *text_base;
    unsigned int data_size, text_size;

    if (!m)
        return false;

    if (copy_from_kernel_nofault(&data_base, &m->mem[MOD_DATA].base,
                                 sizeof(data_base)) ||
        copy_from_kernel_nofault(&data_size, &m->mem[MOD_DATA].size,
                                 sizeof(data_size)))
        return false;

    /* Self-containment: decisive, and checked before anything else is
     * believed.  Overflow-safe because base+size is bounded by the
     * vmalloc allocation it describes. */
    if (!data_base || !data_size)
        return false;
    if (addr < (unsigned long)data_base ||
        addr + sizeof(*m) > (unsigned long)data_base + data_size)
        return false;

    /* m is a real struct module from here on, but it is still shared
     * with concurrent loads/unloads, so keep reading defensively. */
    if (copy_from_kernel_nofault(&text_base, &m->mem[MOD_TEXT].base,
                                 sizeof(text_base)) ||
        copy_from_kernel_nofault(&text_size, &m->mem[MOD_TEXT].size,
                                 sizeof(text_size)))
        return false;
    if (!text_base || !text_size)
        return false;
    if (text_size > 0x40000000UL)   /* > 1 GiB text: bogus */
        return false;
    return true;
}

static bool ac_module_sane(const struct module *m)
{
    enum module_state state;

    /* Layout first: it rejects the list head, whose ->state isn't one. */
    return ac_module_layout_sane(m) &&
           !copy_from_kernel_nofault(&state, &m->state, sizeof(state)) &&
           state == MODULE_STATE_LIVE;
}

static int ac_build_vma_snapshot(struct ac_fd_state *st, int pid,
                                 int ref_pid, int emit_events)
{
    struct task_struct *task;
    struct mm_struct *mm;
    struct vm_area_struct *vma;
    unsigned int n = 0;
    char *pathbuf;

    kvfree(st->vmas);
    st->vmas = NULL;
    st->n_vmas = st->rwx_count = st->exec_count = st->anon_exec_count = st->truncated = 0;
    st->resolved_pid = 0;
    st->resolved_comm[0] = '\0';

    task = ref_pid > 0 ? ac_find_task_in_ns_of(pid, ref_pid)
                        : ac_find_task(pid);
    if (!task)
        return -ESRCH;
    /* task_pid_nr(), not the caller-supplied `pid`: with ref_pid > 0,
     * `pid` is namespace-relative and meaningless for host-side
     * /proc/<pid>/... access -- the daemon needs this host pid for its
     * own --hash/--check-hooks/--check-preload/etc. work after
     * SCAN_BEGIN returns. Must be read before put_task_struct() below,
     * same reference-liveness reasoning as ac_find_task_in_ns_of()'s own
     * comment. */
    st->resolved_pid = task_pid_nr(task);
    /* Same liveness window as resolved_pid above: capture comm while `task`
     * is still referenced. The post-unlock emit loop below runs after
     * put_task_struct(), so it can't read task->comm there. get_task_comm()
     * takes task_lock() internally, keeping this consistent even against a
     * concurrent exec/comm change. */
    get_task_comm(st->resolved_comm, task);
    mm = get_task_mm(task);
    put_task_struct(task);
    if (!mm)
        return -ESRCH;

    st->vmas = kvmalloc_array(AC_MAX_VMAS, sizeof(struct ac_vma_info),
                              GFP_KERNEL);
    if (!st->vmas) {
        pr_warn("scan: kvmalloc_array(%u, %zu) failed for pid %d\n",
                AC_MAX_VMAS, sizeof(struct ac_vma_info), pid);
        mmput(mm);
        return -ENOMEM;
    }

    /* Allocated once, before mmap_read_lock(), and reused for every
     * file-backed VMA's d_path() below. A per-VMA GFP_KERNEL kmalloc while
     * holding the *target* process's mmap_read_lock is a sleeping
     * allocation under another task's lock -- a lockdep/reclaim footgun,
     * and it needlessly extends how long that lock is held on a process
     * with many VMAs. Missing this buffer just means that VMA's path is
     * left empty; it never fails the whole scan. */
    pathbuf = kmalloc(PATH_MAX, GFP_KERNEL);

    mmap_read_lock(mm);
    VMA_ITERATOR(vmi, mm, 0);
    for_each_vma(vmi, vma) {
        struct ac_vma_info *vi;
        char *p;

        if (n >= AC_MAX_VMAS) {
            st->truncated = 1;
            break;
        }
        vi = &st->vmas[n];
        memset(vi, 0, sizeof(*vi));
        vi->start = vma->vm_start;
        vi->end = vma->vm_end;
        vi->offset = (unsigned long long)vma->vm_pgoff << PAGE_SHIFT;
        vi->flags = vma->vm_flags;
        if (vma->vm_file) {
            struct file *f = vma->vm_file;

            vi->is_file = 1;
            if (f->f_inode)
                vi->inode = f->f_inode->i_ino;
            if (pathbuf) {
                p = d_path(&f->f_path, pathbuf, PATH_MAX);
                if (!IS_ERR(p))
                    strscpy(vi->path, p, sizeof(vi->path));
            }
        }
        /* Record-only while holding the target's mmap_read_lock: ac_emit()
         * takes ac_ring_lock, formats, and wakes waiters -- up to AC_MAX_VMAS
         * times per scan. Emitting under the target's lock stalls its own
         * mmap/page-fault path for the whole scan; the events go out after
         * the unlock below, replayed in VMA order from this snapshot. */
        if ((vma->vm_flags & (VM_EXEC | VM_WRITE)) == (VM_EXEC | VM_WRITE))
            st->rwx_count++;
        if (!vi->is_file && (vma->vm_flags & VM_EXEC)) {
            /* No backing file at all -- legitimate executable code is always
             * backed by a file (the binary or a shared library) via mmap.
             * Also catches shellcode written to a RW mapping and then
             * mprotect()'d to R-X, which never trips the RWX check above
             * since W and X are never both set at the same instant.
             * vdso/vvar are expected, harmless members of this set (see the
             * AC_EV_ANON_EXEC comment in anticheat.h) -- the daemon alerts
             * on new entries appearing after a process is first observed,
             * not on the raw count. */
            st->anon_exec_count++;
        }
        if (vma->vm_flags & VM_EXEC)
            st->exec_count++;
        n++;
    }
    vma_iter_invalidate(&vmi);
    mmap_read_unlock(mm);
    /* Emit after the unlock: st->vmas[] is this fd's private snapshot (held
     * under st->lock by the SCAN_BEGIN caller), so replaying it here emits
     * the same events in the same VMA order without holding the target's
     * mmap lock across up to AC_MAX_VMAS ring-buffer critical sections.
     * Attribute to st->resolved_pid, not the caller-supplied `pid`: with
     * ref_pid > 0 (`--ns-of`), `pid` is namespace-relative and names the
     * wrong process (or none) on the host side. Native scans are
     * unaffected -- pid and resolved_pid are equal there. */
    if (emit_events) {
        unsigned int i;

        for (i = 0; i < n; i++) {
            struct ac_vma_info *e = &st->vmas[i];

            if ((e->flags & (VM_EXEC | VM_WRITE)) == (VM_EXEC | VM_WRITE))
                ac_emit(AC_EV_RWX, st->resolved_pid, st->resolved_comm,
                        "RWX mapping [0x%llx-0x%llx] %s",
                        e->start, e->end,
                        e->path[0] ? e->path : "(anonymous)");
            if (!e->is_file && (e->flags & VM_EXEC))
                ac_emit(AC_EV_ANON_EXEC, st->resolved_pid,
                        st->resolved_comm,
                        "anonymous executable mapping [0x%llx-0x%llx]",
                        e->start, e->end);
        }
    }
    mmput(mm);
    kfree(pathbuf);
    st->n_vmas = n;
    return 0;
}

static int ac_build_mod_snapshot(struct ac_fd_state *st)
{
    struct module *mod;
    unsigned int n = 0;

    kvfree(st->mods);
    st->mods = NULL;
    st->n_mods = 0;

    /* Single pass with a hard cap.  module_mutex is not exported, so the
     * walk can race with concurrent load/unload (a torn entry is possible
     * but bounded; the daemon tolerates it).  A single pass avoids the
     * count/fill mismatch and the heap overflow a two-pass walk could
     * cause when the list changes between passes. */
    st->mods = kvmalloc_array(AC_MAX_MODS, sizeof(struct ac_mod_info),
                              GFP_KERNEL);
    if (!st->mods)
        return -ENOMEM;

    preempt_disable();
    list_for_each_entry(mod, &THIS_MODULE->list, list) {
        struct ac_mod_info *mi;

        if (!ac_module_sane(mod))
            continue;
        if (n >= AC_MAX_MODS)
            break;
        mi = &st->mods[n];
        /* memset first: name[]+size+state leaves 4 bytes of compiler
         * padding for 8-byte struct alignment that strscpy/direct field
         * assignment never touch. MODS_GET copies this struct to
         * userspace verbatim, so unzeroed padding is a real (if small)
         * kernel info leak -- same bug class as the GET_EVENTS fix above,
         * found by the same audit. */
        memset(mi, 0, sizeof(*mi));
        strscpy(mi->name, mod->name, sizeof(mi->name));
        mi->size = ac_module_size(mod);
        mi->state = mod->state;
        n++;
    }
    preempt_enable();
    st->n_mods = n;
    return 0;
}

/* ------------------------------------------------------------------ */
/* ioctl / misc device                                                 */
/* ------------------------------------------------------------------ */

/* Copy snapshot entry `index` of this fd's VMA scan into *out. Shared by
 * the native and compat AC_IOCTL_SCAN_GET paths so both apply the same
 * locking and bounds check. */
static int ac_scan_fetch(struct file *file, unsigned int index,
                         struct ac_vma_info *out)
{
    struct ac_fd_state *st = smp_load_acquire(&file->private_data);
    int rc = 0;

    if (!st)
        return -EINVAL;
    mutex_lock(&st->lock);
    if (index >= st->n_vmas)
        rc = -EINVAL;
    else
        *out = st->vmas[index];
    mutex_unlock(&st->lock);
    return rc;
}

static long ac_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    void __user *uarg = (void __user *)arg;
    int ret = 0;

    /* ac_open() already gated this fd to a CAP_SYS_ADMIN caller, but that
     * check ran once, for whoever called open() -- it says nothing about
     * who's calling ioctl() now. A process can legitimately open a
     * privileged fd and then drop privileges for the rest of its life (a
     * completely normal pattern), or the fd can cross a privilege boundary
     * entirely via SCM_RIGHTS or an inherited exec(). Without rechecking
     * here, whoever ends up holding the fd keeps full access -- including
     * LOCK (pin the module permanently) and ADD_PROC/DEL_PROC (rewrite
     * protection state) -- regardless of their current privilege. */
    if (!capable(CAP_SYS_ADMIN))
        return -EPERM;

    switch (cmd) {
    case AC_IOCTL_STATUS: {
        struct ac_status st;

        memset(&st, 0, sizeof(st));
        st.version = AC_IOCTL_VERSION;
        st.syscall_table_addr = ac_syscall_table;
        st.active_procs = ac_protected_count();
        st.events_dropped = READ_ONCE(ac_dropped);
        st.locked = atomic_read(&ac_lock_count) > 0 ? 1 : 0;
        st.syscall_hook_count = READ_ONCE(ac_last_hook_count);
        st.fork_missed = ac_kretp_missed(&ac_kp_clone);
        st.exec_missed = ac_kretp_missed(&ac_kp_execve) +
                         ac_kretp_missed(&ac_kp_execveat) +
                         ac_kretp_missed(&ac_kp_execve32) +
                         ac_kretp_missed(&ac_kp_execveat32);
        st.prctl_missed = ac_kretp_missed(&ac_kp_prctl);
        if (copy_to_user(uarg, &st, sizeof(st)))
            return -EFAULT;
        return 0;
    }
    case AC_IOCTL_ADD_PROC: {
        struct ac_proc_id a;

        if (copy_from_user(&a, uarg, sizeof(a)))
            return -EFAULT;
        ret = ac_add_prot_pid(a.pid, a.ref_pid, a.jit_allowed != 0, a.comm);
        if (ret == 0 && ac_verbose)
            pr_info("protected pid %d (%s)\n", a.pid, a.comm);
        return ret;
    }
    case AC_IOCTL_DEL_PROC: {
        struct ac_proc_id d;
        struct task_struct *t;
        struct mm_struct *mm;

        if (copy_from_user(&d, uarg, sizeof(d)))
            return -EFAULT;
        t = d.ref_pid > 0 ? ac_find_task_in_ns_of(d.pid, d.ref_pid)
                           : ac_find_task(d.pid);
        if (!t)
            return -ESRCH;
        mm = get_task_mm(t);
        put_task_struct(t);
        if (!mm)
            return -ESRCH;
        /* Process context (ioctl): ac_del_prot_mm() sleeps
         * (mmu_notifier_unregister()). No-op if d.pid's mm isn't
         * currently registered. */
        ac_del_prot_mm(mm);
        mmput(mm);
        return 0;
    }
    case AC_IOCTL_SCAN_BEGIN: {
        struct ac_scan_begin b;
        struct ac_fd_state *st;

        if (copy_from_user(&b, uarg, sizeof(b)))
            return -EFAULT;
        st = ac_get_fd_state(file);
        if (!st) {
            pr_warn("scan: fd state alloc failed\n");
            return -ENOMEM;
        }
        mutex_lock(&st->lock);
        ret = ac_build_vma_snapshot(st, b.pid, b.ref_pid, b.emit_events);
        if (!ret) {
            b.resolved_pid = st->resolved_pid;
            b.n_vmas = st->n_vmas;
            b.rwx_count = st->rwx_count;
            b.exec_count = st->exec_count;
            b.anon_exec_count = st->anon_exec_count;
            b.truncated = st->truncated;
        }
        mutex_unlock(&st->lock);
        if (ret) {
            pr_warn("scan: build_vma_snapshot(pid=%d) = %d\n", b.pid, ret);
            return ret;
        }
        if (copy_to_user(uarg, &b, sizeof(b)))
            return -EFAULT;
        return 0;
    }
    case AC_IOCTL_SCAN_GET: {
        struct ac_scan_get g;
        int rc;

        if (copy_from_user(&g, uarg, sizeof(g)))
            return -EFAULT;
        rc = ac_scan_fetch(file, g.index, &g.vma);
        if (rc)
            return rc;
        if (copy_to_user(uarg, &g, sizeof(g)))
            return -EFAULT;
        return 0;
    }
    case AC_IOCTL_SCAN_END: {
        struct ac_fd_state *st = smp_load_acquire(&file->private_data);

        if (st) {
            mutex_lock(&st->lock);
            kvfree(st->vmas);
            st->vmas = NULL;
            st->n_vmas = 0;
            mutex_unlock(&st->lock);
        }
        return 0;
    }
    case AC_IOCTL_CHECK_SYSCALLS: {
        struct ac_syscall_check c;

        ret = ac_check_syscalls(&c);
        if (ret)
            return ret;
        WRITE_ONCE(ac_last_hook_count, c.hooked + c.compat.hooked);
        if (copy_to_user(uarg, &c, sizeof(c)))
            return -EFAULT;
        return 0;
    }
    case AC_IOCTL_MODS_BEGIN: {
        struct ac_fd_state *st;
        unsigned int count = 0;

        st = ac_get_fd_state(file);
        if (!st)
            return -ENOMEM;
        mutex_lock(&st->lock);
        ret = ac_build_mod_snapshot(st);
        if (!ret)
            count = st->n_mods;
        mutex_unlock(&st->lock);
        if (ret)
            return ret;
        if (copy_to_user(uarg, &count, sizeof(count)))
            return -EFAULT;
        return 0;
    }
    case AC_IOCTL_MODS_GET: {
        struct ac_mod_get g;
        struct ac_fd_state *st = smp_load_acquire(&file->private_data);
        int rc = 0;

        if (copy_from_user(&g, uarg, sizeof(g)))
            return -EFAULT;
        if (!st) {
            rc = -EINVAL;
        } else {
            mutex_lock(&st->lock);
            if (g.index >= st->n_mods)
                rc = -EINVAL;
            else
                g.mod = st->mods[g.index];
            mutex_unlock(&st->lock);
        }
        if (rc)
            return rc;
        if (copy_to_user(uarg, &g, sizeof(g)))
            return -EFAULT;
        return 0;
    }
    case AC_IOCTL_MODS_END: {
        struct ac_fd_state *st = smp_load_acquire(&file->private_data);

        if (st) {
            mutex_lock(&st->lock);
            kvfree(st->mods);
            st->mods = NULL;
            st->n_mods = 0;
            mutex_unlock(&st->lock);
        }
        return 0;
    }
    case AC_IOCTL_GET_EVENTS: {
        /* kzalloc, not kmalloc: ac_drain_events() only fills events[0..count),
         * leaving events[count..AC_MAX_EVENTS) untouched. The ioctl below
         * copies the whole struct to userspace regardless of count, so an
         * un-zeroed allocation would leak whatever uninitialized kernel heap
         * data happened to be in that slab slot -- a real info-disclosure
         * bug (CWE-457/CWE-200), not just a style nit. Found during an
         * input-hardening audit of every ioctl handler, not by symptom. */
        struct ac_event_list *el = kzalloc(sizeof(*el), GFP_KERNEL);
        u64 removed_before;
        unsigned int block_ms;
        long wret;

        if (!el)
            return -ENOMEM;
        /* Only block_ms is actually read from the caller -- copy the
         * whole struct in anyway (matches every other ioctl handler's
         * copy_from_user pattern) rather than a targeted sub-field copy;
         * ac_peek_events() below fully overwrites count/dropped/events
         * regardless of whatever was in the input buffer. */
        if (copy_from_user(el, uarg, sizeof(*el))) {
            kfree(el);
            return -EFAULT;
        }
        block_ms = el->block_ms;
        if (block_ms > AC_GET_EVENTS_MAX_BLOCK_MS)
            block_ms = AC_GET_EVENTS_MAX_BLOCK_MS;

        /* Block *outside* ac_get_events_lock -- it only needs to be held
         * across the peek/copy/commit sequence below, and holding it
         * across a multi-hundred-millisecond sleep would need every
         * other concurrent GET_EVENTS caller to also block on the mutex
         * for no reason. wait_event_interruptible_timeout() re-checks
         * the condition itself on every wake-up, so this is a plain
         * racy hint, not something that needs ac_ring_lock held: the
         * actual, authoritative peek happens under the lock afterwards
         * regardless of why we stopped waiting. Deliberately the
         * *_interruptible_ variant, not a plain uninterruptible wait --
         * a caller (the daemon monitor loop) must stay killable/
         * signal-responsive while blocked here. */
        if (block_ms) {
            wret = wait_event_interruptible_timeout(ac_event_wq,
                        READ_ONCE(ac_ring_count) > 0,
                        msecs_to_jiffies(block_ms));
            if (wret < 0) {
                /* Interrupted by a signal -- propagate -ERESTARTSYS
                 * rather than silently falling through to an empty
                 * result, so the caller (and its signal handler, e.g.
                 * the daemon's SIGTERM/SIGINT stop request) actually
                 * gets to run instead of this ioctl swallowing it. */
                kfree(el);
                return (int)wret;
            }
        }

        /* Held across the full peek/copy/commit sequence: see
         * ac_get_events_lock's own comment for why ac_ring_lock alone
         * isn't enough to keep two overlapping GET_EVENTS calls from
         * both peeking and then both committing the same entries. */
        mutex_lock(&ac_get_events_lock);
        ac_peek_events(el, &removed_before);
        if (copy_to_user(uarg, el, sizeof(*el))) {
            mutex_unlock(&ac_get_events_lock);
            kfree(el);
            return -EFAULT;
        }
        ac_commit_events(el->count, removed_before);
        mutex_unlock(&ac_get_events_lock);
        kfree(el);
        return 0;
    }
    case AC_IOCTL_FLUSH_EVENTS:
        ac_drain_events(NULL);
        return 0;
    case AC_IOCTL_LIST_PROTECTED: {
        struct ac_prot_list pl;

        memset(&pl, 0, sizeof(pl));
        ret = ac_list_protected(&pl);
        if (ret)
            return ret;
        if (copy_to_user(uarg, &pl, sizeof(pl)))
            return -EFAULT;
        return 0;
    }
    case AC_IOCTL_LOCK:
        /* Pin the module until a matching UNLOCK.  The reference is taken
         * globally (not per-fd), so the pin intentionally outlives the
         * locking process (crash, kill, or a CLI that opens/closes the
         * device).  Recovery is always possible: any CAP_SYS_ADMIN caller
         * can issue UNLOCK, which balances the count and releases the
         * reference. */
        if (try_module_get(THIS_MODULE)) {
            atomic_inc(&ac_lock_count);
            return 0;
        }
        return -EBUSY;
    case AC_IOCTL_UNLOCK:
        /* atomic_dec_if_positive() makes the check-and-decrement a single
         * atomic step, so two concurrent UNLOCKs racing a single LOCK can't
         * both observe a positive count and both call module_put(). */
        if (atomic_dec_if_positive(&ac_lock_count) >= 0)
            module_put(THIS_MODULE);
        return 0;
    default:
        return -ENOTTY;
    }
}

static int ac_open(struct inode *inode, struct file *file)
{
    if (!capable(CAP_SYS_ADMIN))
        return -EPERM;
    file->private_data = NULL;
    return 0;
}

static int ac_release(struct inode *inode, struct file *file)
{
    /* Deliberately no module_put() here: the lock pin taken by
     * AC_IOCTL_LOCK is global and outlives this fd.  It is released by a
     * later AC_IOCTL_UNLOCK, which any privileged caller can issue. */
    ac_free_fd_state(file->private_data);
    file->private_data = NULL;
    return 0;
}

#ifdef CONFIG_COMPAT
/* 32-bit (AArch32) callers of the control device (#80). The detection side
 * already treats 32-bit tasks as in scope; without this every ioctl from
 * one failed with -ENOTTY before ac_ioctl() ran.
 *
 * Every command except AC_IOCTL_SCAN_GET has an identical struct layout
 * for both ABIs (all-fixed-width types), so it only needs the user
 * pointer converted via compat_ptr() -- compat_ptr_ioctl() does exactly
 * that and calls ac_ioctl(). struct ac_vma_info's native-width `flags`
 * makes SCAN_GET differ (see struct ac_scan_get32 in anticheat.h), so it
 * is translated here. The same CAP_SYS_ADMIN re-check as ac_ioctl() runs
 * first: the translated path must not be a way around it. */
static long ac_compat_ioctl(struct file *file, unsigned int cmd,
                            unsigned long arg)
{
    struct ac_scan_get32 g;
    struct ac_vma_info vma;
    void __user *uarg;
    int rc;

    if (cmd != AC_IOCTL_SCAN_GET32)
        return compat_ptr_ioctl(file, cmd, arg);

    if (!capable(CAP_SYS_ADMIN))
        return -EPERM;

    uarg = compat_ptr(arg);
    if (copy_from_user(&g, uarg, sizeof(g)))
        return -EFAULT;
    rc = ac_scan_fetch(file, g.index, &vma);
    if (rc)
        return rc;
    memset(&g.vma, 0, sizeof(g.vma));
    ac_vma_info_to32(&g.vma, &vma);
    if (copy_to_user(uarg, &g, sizeof(g)))
        return -EFAULT;
    return 0;
}
#endif /* CONFIG_COMPAT */

static const struct file_operations ac_fops = {
    .owner = THIS_MODULE,
    .open = ac_open,
    .release = ac_release,
    .unlocked_ioctl = ac_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = ac_compat_ioctl,
#endif
};

static struct miscdevice ac_misc = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = AC_DEV_NAME,
    .fops = &ac_fops,
};

/* ------------------------------------------------------------------ */
/* module lifecycle                                                    */
/* ------------------------------------------------------------------ */
/* Called from ac_exit() after ac_unregister_kprobes() and flush_workqueue()
 * (see there for why the flush must come first): no new clone/exec/ioctl
 * path can add or rekey an entry once the kprobes are gone and the
 * workqueue is drained (misc_deregister() already ran too, and .owner on
 * ac_fops means rmmod itself can't happen while any fd is open, so no
 * ioctl can be in flight either), so this only has to unwind what's
 * already there. mmu_notifier_unregister() sleeps -- module unload is
 * process context, so that's fine -- and invokes ac_mmu_release()
 * synchronously, which is what actually clears each slot and decrements
 * ac_prot_count; there's nothing left for this function to touch
 * directly.
 *
 * Marks each slot .removing under the same lock that reads it, same
 * reasoning as ac_del_prot_mm(): although nothing here can reuse a slot
 * out from under this loop (no producer of new entries is still reachable
 * at this point), a real process backing one of these mms can still exit
 * for real at the same moment, racing this function's mmu_notifier_
 * unregister() call against that mm's own exit_mmap(); marking .removing
 * costs nothing and keeps the invariant -- a slot only ever has one
 * in-flight unregister -- true everywhere, not just here by virtue of
 * unload ordering. */
static void ac_clear_protected(void)
{
    int i;

    for (i = 0; i < AC_PROT_MAX; i++) {
        unsigned long flags;
        struct mm_struct *mm = NULL;

        spin_lock_irqsave(&ac_prot_lock, flags);
        if (ac_prots[i].mm && ac_prots[i].mm != AC_PROT_RESERVED &&
            !ac_prots[i].removing) {
            mm = ac_prots[i].mm;
            ac_prots[i].removing = true;
        }
        spin_unlock_irqrestore(&ac_prot_lock, flags);

        if (!mm)
            continue;

        mmu_notifier_unregister(&ac_prots[i].notifier, mm);

        spin_lock_irqsave(&ac_prot_lock, flags);
        ac_prots[i].removing = false;
        spin_unlock_irqrestore(&ac_prot_lock, flags);
    }
}

static bool __init ac_compat_table_found(void)
{
#ifdef AC_NR_COMPAT
    return ac_compat_tbl.base != 0;
#else
    return false;
#endif
}

/* A table that was found has a baseline for each of its handlers. */
static bool __init ac_tbl_baseline_complete(const struct ac_tbl *t)
{
    return !t->base ||
           (t->baseline_ready && bitmap_full(t->captured, t->nr));
}

/*
 * Load-time self-test. Each check here stands for a detection that reports
 * "clean" when it is broken, so nothing else would show the failure. An
 * example is an ac_module_sane() that rejects every module: the
 * hidden-module check would then compare against an empty list.
 *
 * Call it after misc_register(), when everything it checks is set up. Each
 * failure goes to the kernel log and to the daemon. Returns their number.
 */
static unsigned int __init ac_self_test(void)
{
    struct module *m;
    unsigned int failed = 0, others = 0, sane = 0;

#define AC_SELF_TEST(ok, what)                                              \
    do {                                                                    \
        if (!(ok)) {                                                        \
            failed++;                                                       \
            pr_err("DEGRADED: self-test failed: %s\n", what);               \
            ac_emit(AC_EV_INFO, 0, "?",                                     \
                    "module loaded DEGRADED: self-test failed: %s", what);  \
        }                                                                   \
    } while (0)

    /* This module is certainly a real one, and it is always in the list. It
     * isn't LIVE until ac_init() returns, so check only its layout. */
    AC_SELF_TEST(ac_module_layout_sane(THIS_MODULE),
                 "module walk rejects real modules");

    /* The list's own head is always there as well, so a working walk visits
     * at least that. It can't demand a LIVE module: this one may be the
     * first that was loaded. */
    preempt_disable();
    list_for_each_entry(m, &THIS_MODULE->list, list) {
        others++;
        if (ac_module_sane(m))
            sane++;
    }
    preempt_enable();
    AC_SELF_TEST(others, "module walk visits no other entry");

    /* A missing table is reported by the caller. */
    if (ac_syscall_table) {
        AC_SELF_TEST(ac_in_core_text(ac_anchor),
                     "known syscall handler isn't classified as core text");
        /* Without _etext, a looked-up _stext gets a 512 MB placeholder for
         * the end of .text, which modules can lie in. ac_in_core_text()
         * then needs the module walk, which skips this one until it's LIVE. */
        AC_SELF_TEST((!ac_etext && !ac_text_end_derived) ||
                     ac_entry_bad((unsigned long)THIS_MODULE->mem[MOD_TEXT].base),
                     "module code is accepted as a syscall handler");
        AC_SELF_TEST(ac_tbl_baseline_complete(&ac_native_tbl),
                     "syscall handler baseline is incomplete");
#ifdef AC_NR_COMPAT
        AC_SELF_TEST(ac_tbl_baseline_complete(&ac_compat_tbl),
                     "compat syscall handler baseline is incomplete");
#endif
    }
#undef AC_SELF_TEST

    if (!failed)
        pr_info("self-test passed (%u other live modules visible)\n", sane);
    return failed;
}

static int __init ac_init(void)
{
    int ret;
    unsigned int i;
    bool degraded;

    /*
     * ac_schedule_kill() (see below) queues a tiny, non-blocking work item
     * (get_pid_task/send_sig/put_task_struct/put_pid/mempool_free — no
     * sleeping,
     * no heavy CPU use) from kprobe context, i.e. atomic context, via
     * mempool_alloc(ac_kill_pool, GFP_ATOMIC) + queue_work().
     * WQ_MEM_RECLAIM preserves
     * create_workqueue()'s guarantee of a rescuer thread so kill delivery
     * still makes forward progress under memory pressure. WQ_HIGHPRI gets
     * the kill dispatched ahead of ordinary work, which matters here since
     * this is the delivery path for terminating a process that just
     * attacked a protected one. WQ_UNBOUND is deliberately omitted rather
     * than passed: each work item is queued from the CPU that took the
     * kprobe hit, and bound (per-CPU) execution keeps that cache locality
     * without the NUMA/affinity machinery unbound queues carry, which
     * this queue has no use for. max_active 0 selects the kernel's
     * default cap (WQ_DFL_ACTIVE, 256), raising the limit from
     * create_workqueue()'s max_active of 1 -- ac_schedule_kill() allocates
     * a fresh ac_kill_req and queues it on every call, so concurrent
     * attacks can leave several kill work items in flight at once; that's
     * fine here since each one only touches its own independently-owned
     * pid, with no state shared between work items.
     */
    ac_wq = alloc_workqueue("anticheat",
                            WQ_MEM_RECLAIM | WQ_HIGHPRI | AC_WQ_PERCPU, 0);
    if (!ac_wq)
        return -ENOMEM;

    ac_prot_add_pool = mempool_create_kmalloc_pool(AC_PROT_MAX,
                                                    sizeof(struct ac_prot_add_req));
    if (!ac_prot_add_pool) {
        destroy_workqueue(ac_wq);
        return -ENOMEM;
    }
    ac_prot_release_pool = mempool_create_kmalloc_pool(AC_PROT_MAX,
                                                        sizeof(struct ac_prot_release_req));
    if (!ac_prot_release_pool) {
        mempool_destroy(ac_prot_add_pool);
        destroy_workqueue(ac_wq);
        return -ENOMEM;
    }
    ac_kill_pool = mempool_create_kmalloc_pool(AC_KILL_MAX,
                                               sizeof(struct ac_kill_req));
    if (!ac_kill_pool) {
        mempool_destroy(ac_prot_release_pool);
        mempool_destroy(ac_prot_add_pool);
        destroy_workqueue(ac_wq);
        return -ENOMEM;
    }

    ac_resolve_text_bounds();
    if (ac_verbose)
        pr_info("text bounds: stext=0x%lx etext=0x%lx\n", ac_stext, ac_etext);

    ac_syscall_table = ac_find_syscall_table();
    if (ac_syscall_table) {
        pr_info("syscall table located at 0x%lx\n", ac_syscall_table);
        ac_capture_syscall_baseline(&ac_native_tbl, ac_syscall_table);
#ifdef AC_NR_COMPAT
        {
            unsigned long compat = ac_find_compat_table();

            if (compat) {
                pr_info("compat syscall table located at 0x%lx\n", compat);
                ac_capture_syscall_baseline(&ac_compat_tbl, compat);
            } else {
                pr_warn("compat syscall table not located; AArch32 syscall hooks are not checked\n");
            }
        }
#elif defined(CONFIG_COMPAT)
        pr_warn("compat syscall table size unknown on this kernel; AArch32 syscall hooks are not checked\n");
#endif
    } else {
        pr_warn("syscall table not located; syscall integrity checks disabled\n");
    }

    ac_register_kprobes();

    ret = misc_register(&ac_misc);
    if (ret) {
        pr_err("misc_register failed: %d\n", ret);
        ac_unregister_kprobes();
        /* A clone/exec could in principle have fired between
         * ac_register_kprobes() and here and queued deferred registry
         * work; drain it before tearing the workqueue down (see the same
         * reasoning in ac_exit() below). */
        flush_workqueue(ac_wq);
        mempool_destroy(ac_kill_pool);
        mempool_destroy(ac_prot_release_pool);
        mempool_destroy(ac_prot_add_pool);
        destroy_workqueue(ac_wq);
        return ret;
    }

    /* Report every defense that isn't there, in the kernel log and to the
     * daemon. The module still loads: the remaining ones are worth having.
     * One event per probe, because an event holds AC_EVENT_DATA bytes and
     * the joined list can be longer. */
    for (i = 0; i < ac_degraded_n; i++)
        ac_emit(AC_EV_INFO, 0, "?",
                "module loaded DEGRADED (%u/%u): probe %s unavailable; corresponding defense inactive",
                i + 1, ac_degraded_n, ac_degraded_names[i]);
    degraded = ac_degraded_n;
    if (!ac_syscall_table) {
        degraded = true;
        ac_emit(AC_EV_INFO, 0, "?",
                "module loaded DEGRADED: syscall table not located; syscall integrity checks inactive");
    } else if (IS_ENABLED(CONFIG_COMPAT) && !ac_compat_table_found()) {
        degraded = true;
        ac_emit(AC_EV_INFO, 0, "?",
                "module loaded DEGRADED: compat syscall table not located; 32-bit syscall checks inactive");
    }
    if (ac_self_test())
        degraded = true;

    pr_info("loaded (policy=0x%x, %u kprobes, %u kretprobes, %u protected slots)%s\n",
            ac_policy, ac_kprobes_registered, ac_kretprobes_registered,
            AC_PROT_MAX, degraded ? " [DEGRADED]" : "");
    return 0;
}

static void __exit ac_exit(void)
{
    misc_deregister(&ac_misc);
    ac_unregister_kprobes();
    /* ac_unregister_kprobes() stops new deferred add/rekey work from being
     * queued, but doesn't wait for work already in flight (queued by a
     * clone/exec that fired moments before unload) to finish running --
     * that work calls ac_add_prot_mm()/ac_del_prot_mm(), mutating
     * ac_prots[] concurrently with ac_clear_protected() below unless it's
     * drained first. */
    flush_workqueue(ac_wq);
    ac_clear_protected();
    /* ac_clear_protected() can itself race a genuinely-live protected
     * process exiting for real at the same moment: ac_mmu_release() would
     * see the organic (non-caller-initiated) case for that slot and queue
     * an ac_prot_release_worker() onto ac_wq to finish the mmdrop() it
     * owes. destroy_workqueue() expects an already-drained queue, so flush
     * once more here to catch exactly that. */
    flush_workqueue(ac_wq);
    destroy_workqueue(ac_wq);
    /* Safe only now: mempool_destroy() requires every element already
     * returned, and the two flush_workqueue() calls above guarantee every
     * ac_prot_add_worker()/ac_prot_release_worker()/ac_kill_worker() that
     * could still be holding one has already run to completion and freed
     * it back. */
    mempool_destroy(ac_kill_pool);
    mempool_destroy(ac_prot_add_pool);
    mempool_destroy(ac_prot_release_pool);
    pr_info("unloaded\n");
}

module_init(ac_init);
module_exit(ac_exit);

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("kernel-anticheat project");
MODULE_DESCRIPTION("Kernel-mode anticheat: syscall/module integrity, "
                   "process protection, ptrace denial, RWX scan");
MODULE_VERSION("0.9.0");
