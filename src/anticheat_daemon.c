/*
 * SPDX-License-Identifier: MIT
 *
 * anticheat_daemon.c — userspace front-end for the kernel anticheat module.
 *
 * Commands:
 *   status                 module status
 *   protect --pid N        protect a running process
 *   protect --pid N --ns-of REFPID   protect a pid as seen inside the
 *                           pid namespace that host-pid REFPID lives in
 *                           (e.g. a sandboxed/containerized game whose
 *                           in-namespace pid is known but its host pid
 *                           isn't -- --comm below is usually simpler
 *                           when a comm name is available)
 *   protect --pid N --jit  mark this pid as a known JIT-using binary
 *                           (Mono/JVM/V8/...) -- anon-exec growth still
 *                           logs, at reduced severity, but isn't
 *                           auto-reported to the ban pipeline (also
 *                           works combined with --comm)
 *   protect --comm NAME    protect all processes matching NAME -- prefers
 *                           an exact /proc/<pid>/exe basename match
 *                           (untruncated), falling back to the raw,
 *                           15-char-truncated /proc/<pid>/comm string
 *                           when /proc/<pid>/exe isn't usable, or names
 *                           a loader (FEX/box64, Wine, #!) and NAME is
 *                           under 15 chars
 *   unprotect --pid N      remove protection
 *   unprotect --pid N --ns-of REFPID   remove protection from a pid as
 *                           seen inside the pid namespace that host-pid
 *                           REFPID lives in (same targeting as protect)
 *   list                   list protected processes
 *   scan --pid N           VMA scan (RWX detection)
 *   scan --pid N --ns-of REFPID   scan a pid as seen inside the pid
 *                           namespace that host-pid REFPID lives in
 *   scan --pid N --hash [--save|--check]   memory integrity baselines
 *   scan --pid N --check-hooks             Vulkan present-call hook check
 *   scan --pid N --check-preload           LD_PRELOAD check (heuristic)
 *   scan --pid N --check-vklayers          Vulkan-layer env var check (heuristic)
 *   scan --pid N --check-implicit-layers   implicit Vulkan-layer manifest check (heuristic)
 *   syscalls               verify syscall table integrity
 *   modules                list modules + detect hidden modules
 *   vmcheck                VM/hypervisor detection (heuristic, DMI)
 *   events [--watch]       dump pending security events (--watch: poll)
 *   lock | unlock          pin / unpin the kernel module
 *   start [--foreground]   monitoring daemon (poll events + periodic checks)
 *   start [--log-file PATH] [--pid-file PATH]
 *                           background mode's log file (default
 *                           $AC_LOG_FILE, else /var/log/anticheat.log)
 *                           and pid file (default /run/anticheat.pid;
 *                           none under --foreground unless given)
 *
 * Requires root (the kernel device only opens for CAP_SYS_ADMIN).
 */
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <dirent.h>
#include <ctype.h>
#include <elf.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <poll.h>
#include <pwd.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/syslog.h>
#include <sys/vfs.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <linux/limits.h>
#include <linux/magic.h>
#include <linux/openat2.h>

#include "ac_worker.h"
#include "anticheat.h"
#include "sha256.h"

#define AC_BASELINE_DIR "/var/lib/anticheat/baselines"
#define AC_HASH_CAP      (16UL * 1024 * 1024)   /* max bytes hashed per mapping */
#define AC_READ_CHUNK    (1024 * 1024)

static int dev_fd = -1;
static int g_verbose = 0;
static volatile sig_atomic_t g_stop = 0;

/* Ban-pipeline reporting (see the "server-side reporting" section below
 * for the actual implementation). Forward-declared so logmsg() -- defined
 * early, used everywhere -- can call it without moving the networking code
 * up here. */
static void ac_report(const char *event_type, const char *detail);

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */
static void die(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

/* Longest log message, including its NUL: logmsg() cuts anything longer. */
#define AC_LOGMSG_BUF 512

static void logmsg(int pri, const char *fmt, ...)
{
    va_list ap;
    char buf[AC_LOGMSG_BUF];

    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    syslog(pri, "%s", buf);
    if (pri <= LOG_WARNING || g_verbose)
        fprintf(stderr, "%s\n", buf);
    /* LOG_ALERT/LOG_CRIT are exactly the severities this file already uses
     * for genuine detections (ptrace deny, syscall hook, hidden module,
     * baseline tamper, anon-exec growth) -- LOG_WARNING/LOG_INFO are
     * operational messages (self-protect failures, startup/shutdown), not
     * violations. Reusing that existing severity split as the report
     * trigger avoids touching every call site individually. */
    if (pri <= LOG_CRIT)
        ac_report(pri <= LOG_ALERT ? "ALERT" : "CRITICAL", buf);
}

static int ac_open(void)
{
    dev_fd = open(AC_DEV_PATH, O_RDWR);
    if (dev_fd < 0)
        die("cannot open %s: %s (is the module loaded? try: sudo insmod anticheat.ko)",
            AC_DEV_PATH, strerror(errno));
    return dev_fd;
}

static void ac_close(void)
{
    if (dev_fd >= 0) {
        close(dev_fd);
        dev_fd = -1;
    }
}

static int ioctl_ok(unsigned long req, void *arg)
{
    int r = ioctl(dev_fd, req, arg);

    if (r < 0)
        fprintf(stderr, "ioctl %#lx failed: %s\n", req, strerror(errno));
    return r;
}

static const char *ev_type_str(unsigned int t)
{
    switch (t) {
    case AC_EV_FORK:        return "FORK";
    case AC_EV_EXEC:        return "EXEC";
    case AC_EV_EXIT:        return "EXIT";
    case AC_EV_PTRACE:      return "PTRACE-DENIED";
    case AC_EV_PROCESS_VM:  return "PROCESS-VM-DENIED";
    case AC_EV_SYSCALL_HOOK:return "SYSCALL-HOOK";
    case AC_EV_SYSCALL_REDIRECT: return "SYSCALL-REDIRECT";
    case AC_EV_RWX:         return "RWX";
    case AC_EV_ANON_EXEC:   return "ANON-EXEC";
    case AC_EV_INFO:        return "INFO";
    default:                return "UNKNOWN";
    }
}

static void print_event(const struct ac_event *e)
{
    time_t t = (time_t)(e->ts / 1000000000ULL);
    char ts[32];

    strftime(ts, sizeof(ts), "%H:%M:%S", localtime(&t));
    printf("%s [%s] pid=%d comm=%.*s %s\n",
           ts, ev_type_str(e->type), e->pid, AC_MAX_COMM, e->comm, e->data);
    fflush(stdout);
}

/* ------------------------------------------------------------------ */
/* command: status                                                     */
/* ------------------------------------------------------------------ */
static int cmd_status(void)
{
    struct ac_status st;

    ac_open();
    if (ioctl_ok(AC_IOCTL_STATUS, &st) < 0)
        return 1;
    printf("anticheat kernel module\n");
    printf("  version           : %llu\n", st.version);
    printf("  syscall table     : %#llx\n", st.syscall_table_addr);
    printf("  protected procs   : %u\n", st.active_procs);
    printf("  events dropped    : %u\n", st.events_dropped);
    printf("  locked            : %u\n", st.locked);
    printf("  syscall hooks     : %u (last check)\n", st.syscall_hook_count);
    printf("  fork probe misses : %u\n", st.fork_missed);
    printf("  exec probe misses : %u\n", st.exec_missed);
    printf("  prctl probe misses: %u\n", st.prctl_missed);
    ac_close();
    return 0;
}

/* ------------------------------------------------------------------ */
/* command: protect / unprotect / list                                */
/* ------------------------------------------------------------------ */
/* Returns the trimmed contents of /proc/pid/comm in buf (bufsz >=
 * AC_MAX_COMM + 1), or -1 if the pid doesn't exist / isn't readable. */
static int read_comm(int pid, char *buf, size_t bufsz)
{
    char path[64];
    int fd;
    ssize_t r;

    snprintf(path, sizeof(path), "/proc/%d/comm", pid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    r = read(fd, buf, bufsz - 1);
    close(fd);
    if (r <= 0)
        return -1;
    buf[r] = '\0';
    while (r > 0 && (buf[r - 1] == '\n' || buf[r - 1] == ' '))
        buf[--r] = '\0';
    return (int)r;
}
/* Reads /proc/<pid>/stat field 22 (starttime, in clock ticks since boot)
 * into *out; 0 on success, -1 if the pid is gone/unreadable or the line
 * doesn't parse. The comm field (field 2) is parenthesized and may itself
 * contain spaces and parens, so the fields after it are located from the
 * LAST ')' on the line, not the first. */
static int proc_starttime(int pid, unsigned long long *out)
{
    char path[64], buf[1024];
    int fd;
    ssize_t r;
    char *p;
    int i;

    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    r = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (r <= 0)
        return -1;
    buf[r] = '\0';
    p = strrchr(buf, ')');
    if (!p || p[1] != ' ')
        return -1;
    p += 2;   /* skip ") ": p now points at field 3 */
    /* starttime is field 22 -- skip fields 3..21, then read field 22. */
    for (i = 0; i < 19; i++) {
        while (*p == ' ')
            p++;
        if (*p == '\0' || *p == '\n')
            return -1;
        while (*p && *p != ' ' && *p != '\n')
            p++;
    }
    while (*p == ' ')
        p++;
    {
        char *end;
        unsigned long long v;

        errno = 0;
        v = strtoull(p, &end, 10);
        if (end == p || errno != 0)
            return -1;
        *out = v;
        return 0;
    }
}

/* Defined further down (the scan command's helpers); forward-declared here
 * so pid_of_comm() can reuse it instead of duplicating the readlink. */
static char *proc_exe_path(int pid);

/* Returns 1 if /proc/<pid>/exe's basename exactly equals `comm`, 0 if
 * /proc/<pid>/exe is readable but definitively doesn't match, or -1 if it
 * can't be used to decide at all (process gone, EACCES reading another
 * user's /proc/<pid>/exe, or a deleted/replaced binary) -- the last case
 * is the caller's cue to fall back to the /proc/<pid>/comm string
 * heuristic instead, same as before this function existed.
 *
 * /proc/<pid>/exe resolves to the executable's real, untruncated
 * basename, unlike /proc/<pid>/comm which the kernel silently truncates
 * to TASK_COMM_LEN-1 (15) characters. That's the precision win from
 * issue #69: two differently-named binaries whose comm happens to
 * truncate to the same 15 characters are indistinguishable via comm
 * alone, but not via their exe basenames -- so preferring this check
 * avoids matching and protecting an unrelated helper process that merely
 * shares a truncated comm with the intended target. */
static int exe_path_matches(int pid, const char *comm)
{
    char *link = proc_exe_path(pid);
    const char *base;
    size_t n;

    if (!link)
        return -1;

    /* The kernel suffixes a deleted or replaced backing file's target
     * with " (deleted)"; that path no longer reliably identifies what's
     * actually running (the on-disk file may be a totally different
     * binary now, or gone outright), so don't treat it as authoritative
     * -- fall back to the comm heuristic instead of risking a wrong
     * match. */
    n = strlen(link);
    if (n > 10 && strcmp(link + n - 10, " (deleted)") == 0)
        return -1;

    base = strrchr(link, '/');
    base = base ? base + 1 : link;
    return strcmp(base, comm) == 0;
}

/* Single source of truth for "does pid identify as target name `comm`",
 * shared by pid_of_comm()'s initial /proc scan and cmd_protect()'s
 * immediately-before-the-ioctl TOCTOU re-check below -- both need the
 * exact same exe-basename-preferred, comm-string-fallback logic, and
 * having the re-check apply only the old plain comm compare would silently
 * reject every pid the exe-based match found (since that match exists
 * precisely for names whose truncated comm does *not* equal `comm`).
 *
 * An exe mismatch doesn't veto a short (< 15 char) exact comm match, so
 * games run through FEX/box64, Wine/Proton or a script launcher are
 * still found (issue #107).
 *
 * Returns 1 on a match (and, if comm_out is non-NULL, copies pid's current
 * /proc/<pid>/comm string into it -- the same value that's always been
 * stored in the kernel registry's informational comm field, even when the
 * match itself was made via exe basename). Returns 0 otherwise. */
static int pid_identifies_as(int pid, const char *comm, char *comm_out,
                              size_t comm_out_sz)
{
    int exe_match = exe_path_matches(pid, comm);
    char buf[AC_MAX_COMM + 1];

    if (exe_match == 0) {
        /* exe readable but names something else. That's often an
         * interpreter/loader rather than the game itself (issue #107):
         * FEXInterpreter/box64 via binfmt_misc, wine64-preloader under
         * Wine/Proton, bash/python for a #! launcher -- while comm still
         * carries the game's name. comm is only trustworthy when the
         * target is short enough that the kernel can't have truncated
         * it (< TASK_COMM_LEN-1 chars); a 15+ char target could be a
         * truncated prefix of an unrelated name, which is exactly the
         * collision the exe match exists to avoid (issue #69). */
        if (strlen(comm) >= AC_MAX_COMM - 1 ||
            read_comm(pid, buf, sizeof(buf)) < 0 || strcmp(buf, comm) != 0)
            return 0;
    } else if (exe_match < 0) {
        /* exe unusable (gone, permission denied on another user's
         * process, or a deleted/replaced binary) -- fall back to the
         * original comm-string match so this doesn't regress any case
         * the old code used to handle. */
        if (read_comm(pid, buf, sizeof(buf)) < 0 || strcmp(buf, comm) != 0)
            return 0;
    } else {
        /* exe_match == 1: matched via exe basename; still fetch the
         * (possibly truncated) comm string purely for display/registry
         * purposes, same field the kernel has always stored. */
        if (read_comm(pid, buf, sizeof(buf)) < 0)
            buf[0] = '\0';
    }
    if (comm_out)
        snprintf(comm_out, comm_out_sz, "%s", buf);
    return 1;
}

/* Cap on how many pids one `protect --comm` invocation collects before
 * acting on them. The fixed array below is deliberate (no unbounded
 * allocation driven by /proc churn), but hitting the cap used to be
 * silent -- see pid_of_comm()/cmd_protect() (issues #83). */
#define AC_PROTECT_COMM_MAX 256

static int pid_of_comm(const char *comm, int *pids, int max)
{
    DIR *d;
    struct dirent *de;
    int n = 0;

    d = opendir("/proc");
    if (!d)
        die("opendir /proc: %s", strerror(errno));
    while ((de = readdir(d)) != NULL) {
        int pid;

        if (de->d_name[0] < '0' || de->d_name[0] > '9')
            continue;
        pid = atoi(de->d_name);
        if (pid <= 0)
            continue;

        /* Top-level /proc/[N] entries are always keyed by tgid: a
         * non-leader thread only ever shows up under
         * /proc/[tgid]/task/[tid], never as its own top-level /proc
         * entry. So every pid this loop collects is already the
         * thread-group leader -- "tgid-stable" per issue #69 -- with no
         * extra lookup needed. */

        /* Count every match even past `max`: silently capping here is
         * what used to let `protect --comm` partially protect and
         * still report success (issue #83). The caller compares the
         * returned total against `max` and says so out loud. */
        if (pid_identifies_as(pid, comm, NULL, 0)) {
            if (n < max)
                pids[n] = pid;
            n++;
        }
    }
    closedir(d);
    return n;
}

/* Strict positive-pid parse for --pid/--ns-of CLI arguments, same
 * rationale as ac_env_interval() above: atoi() silently truncates
 * trailing garbage ("12foo" -> 12) instead of rejecting it, so an
 * operator typo acts on the wrong pid with no error at all. Unlike
 * ac_env_interval()'s env-var fallback-to-default behavior, a bad CLI
 * argument is fatal -- die() rather than silently substituting a
 * default pid. */
static int ac_parse_pid(const char *s, const char *what)
{
    char *end;
    long v;

    errno = 0;
    v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v <= 0 || v > INT_MAX)
        die("invalid %s '%s': must be a positive integer pid", what, s);
    return (int)v;
}

static int cmd_protect(int argc, char **argv)
{
    struct ac_proc_id id;
    int pid = -1, ref_pid = -1, jit = 0, i, n;
    const char *comm = NULL;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--pid") == 0) {
            if (i + 1 >= argc)
                die("usage: --pid requires a value");
            pid = ac_parse_pid(argv[++i], "--pid");
        } else if (strcmp(argv[i], "--comm") == 0) {
            if (i + 1 >= argc)
                die("usage: --comm requires a value");
            comm = argv[++i];
        } else if (strcmp(argv[i], "--ns-of") == 0) {
            if (i + 1 >= argc)
                die("usage: --ns-of requires a value");
            ref_pid = ac_parse_pid(argv[++i], "--ns-of");
        } else if (strcmp(argv[i], "--jit") == 0)
            jit = 1;
    }
    if (pid < 0 && !comm)
        die("usage: anticheat protect --pid N [--ns-of REFPID] [--jit] | "
            "--comm NAME [--jit]");
    if (ref_pid >= 0 && comm)
        die("usage: --ns-of cannot be combined with --comm");
    if (ref_pid >= 0 && pid < 0)
        die("usage: --ns-of requires --pid");

    /* --pid without --comm carries no name to re-validate, so pin the
     * target by its /proc starttime instead: snapshot it here (before the
     * ac_open() below, the widest part of the parse-to-ioctl window) and
     * re-read immediately before the ADD_PROC ioctl. A mismatch means the
     * pid exited and was reused in between -- refuse rather than protect
     * the wrong process. Best-effort: if the snapshot itself fails the
     * pid is already gone/unreadable and the ioctl below reports that
     * authoritatively, same as before. Skipped with --ns-of, where pid
     * names a process inside another pid namespace and the host's
     * /proc/<pid>/stat would describe a different process (or nothing).
     * Residual window: same-tick pid recycling (starttime granularity is
     * jiffies), negligible against the previously unbounded window. */
    unsigned long long protect_st0 = 0;
    int have_protect_st0 = (!comm && pid >= 0 && ref_pid < 0 &&
                            proc_starttime(pid, &protect_st0) == 0);
    ac_open();
    if (comm) {
        int pids[AC_PROTECT_COMM_MAX];
        int protected_count = 0;

        n = pid_of_comm(comm, pids, AC_PROTECT_COMM_MAX);
        if (n == 0) {
            fprintf(stderr, "no process with comm '%s'\n", comm);
            return 1;
        }
        for (i = 0; i < n && i < AC_PROTECT_COMM_MAX; i++) {
            char cur_comm[AC_MAX_COMM + 1];

            /* Re-check right before the ioctl, not just at scan time:
             * pids[i] may have exited and been reused by an unrelated
             * process in between, and this is our last chance to catch
             * that before silently protecting the wrong process. Uses the
             * same exe-basename-preferred match pid_of_comm() used to find
             * pids[i] in the first place -- re-checking via the plain comm
             * string alone would reject every pid that was only found via
             * its exe basename. */
            if (!pid_identifies_as(pids[i], comm, cur_comm, sizeof(cur_comm))) {
                fprintf(stderr,
                        "skipping pid %d: no longer matches '%s' (exited/reused?)\n",
                        pids[i], comm);
                continue;
            }
            memset(&id, 0, sizeof(id));
            id.pid = pids[i];
            id.jit_allowed = jit;
            snprintf(id.comm, sizeof(id.comm), "%.*s",
                     (int)sizeof(id.comm) - 1, cur_comm);
            if (ioctl_ok(AC_IOCTL_ADD_PROC, &id) == 0) {
                printf("protected pid %d (%s)\n", pids[i], id.comm);
                protected_count++;
            }
        }
        /* pid_of_comm() counts past AC_PROTECT_COMM_MAX instead of
         * silently capping (issue #83), so say so here: a partial
         * protect must not look like a complete one to the operator
         * or to scripts. The first AC_PROTECT_COMM_MAX matches are
         * protected (same as before); the remainder need an explicit
         * follow-up via --pid. Nonzero exit so `set -e`/CI callers
         * notice the coverage hole instead of proceeding as covered. */
        if (n > AC_PROTECT_COMM_MAX) {
            fprintf(stderr,
                    "warning: %d processes match '%s' but only %d were "
                    "protected (limit %d per invocation) -- protect the "
                    "remainder explicitly via --pid\n",
                    n, comm, protected_count, AC_PROTECT_COMM_MAX);
            printf("%d of %d matching process(es) protected\n",
                   protected_count, n);
            return 1;
        }
        printf("%d process(es) protected\n", protected_count);
    } else {
        /* Last-chance reuse check for the snapshot above: the pid → process
         * binding may have turned over anywhere between arg parsing (via
         * ac_open() just now) and this ioctl, and automation racing
         * protect --pid $(pgrep foo) against exit+respawn churn would
         * otherwise silently protect the unrelated new owner. */
        if (have_protect_st0) {
            unsigned long long st1;

            if (proc_starttime(pid, &st1) != 0 || st1 != protect_st0) {
                fprintf(stderr, "protect: pid %d exited or was reused "
                        "-- refusing to protect the wrong process\n", pid);
                return 1;
            }
        }
        memset(&id, 0, sizeof(id));
        id.pid = pid;
        id.ref_pid = ref_pid;
        id.jit_allowed = jit;
        if (ioctl_ok(AC_IOCTL_ADD_PROC, &id) < 0)
            return 1;
        printf("protected pid %d (%s)\n", pid, id.comm);
    }
    ac_close();
    return 0;
}

static int cmd_unprotect(int argc, char **argv)
{
    struct ac_proc_id id;
    int pid = -1, ref_pid = -1, i;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--pid") == 0) {
            if (i + 1 >= argc)
                die("usage: --pid requires a value");
            pid = ac_parse_pid(argv[++i], "--pid");
        } else if (strcmp(argv[i], "--ns-of") == 0) {
            if (i + 1 >= argc)
                die("usage: --ns-of requires a value");
            ref_pid = ac_parse_pid(argv[++i], "--ns-of");
        }
    }
    if (pid < 0)
        die("usage: anticheat unprotect --pid N [--ns-of REFPID]");

    ac_open();
    memset(&id, 0, sizeof(id));
    id.pid = pid;
    id.ref_pid = ref_pid;
    if (ioctl_ok(AC_IOCTL_DEL_PROC, &id) < 0)
        return 1;
    printf("protection removed from pid %d\n", pid);
    ac_close();
    return 0;
}

/* Clamp a module-supplied protected-process count to the pl.items[]
 * array we actually own (issue #166). Same trust-boundary rationale as
 * ac_clamp_event_count(): the in-tree kernel bounds it, but a
 * stale/mismatched module can return count > AC_MAX_PROTS (or near
 * UINT_MAX), which would make the daemon read past the stack object. */
static unsigned int ac_clamp_prot_count(unsigned int count, int *clamped)
{
    if (count > AC_MAX_PROTS) {
        if (clamped)
            *clamped = 1;
        return AC_MAX_PROTS;
    }
    if (clamped)
        *clamped = 0;
    return count;
}

static int cmd_list(void)
{
    struct ac_prot_list pl;
    unsigned int i, n;
    int clamped = 0;

    ac_open();
    memset(&pl, 0, sizeof(pl));
    if (ioctl_ok(AC_IOCTL_LIST_PROTECTED, &pl) < 0)
        return 1;
    n = ac_clamp_prot_count(pl.count, &clamped);
    if (clamped)
        fprintf(stderr,
                "warning: LIST_PROTECTED count %u exceeds max %u; clamping "
                "(module/daemon mismatch?)\n",
                pl.count, AC_MAX_PROTS);
    printf("%u protected process(es):\n", n);
    for (i = 0; i < n; i++)
        printf("  pid %-8d %-16.*s jit=%s\n", pl.items[i].pid,
               AC_MAX_COMM, pl.items[i].comm,
               pl.items[i].jit_allowed ? "yes" : "no");
    ac_close();
    return 0;
}

/* ------------------------------------------------------------------ */
/* command: scan (VMA + optional hash baseline)                        */
/* ------------------------------------------------------------------ */
static char *proc_exe_path(int pid)
{
    static char link[PATH_MAX];
    ssize_t n;
    char p[64];

    snprintf(p, sizeof(p), "/proc/%d/exe", pid);
    n = readlink(p, link, sizeof(link) - 1);
    if (n < 0)
        return NULL;
    /* readlink() never NUL-terminates: n == sizeof(link)-1 means the
     * target didn't fit, and link[] would be a silently truncated path
     * used for identity/baseline decisions downstream. Reject it. */
    if (n == (ssize_t)(sizeof(link) - 1)) {
        errno = ENAMETOOLONG;
        return NULL;
    }
    link[n] = '\0';
    return link;
}

/* hash [start, start+size) as read through `mem_fd`, an already-open
 * /proc/<pid>/mem fd; returns 0 on success. Takes an fd rather than a pid
 * so callers hashing several VMAs of the same process open it once
 * instead of once per VMA. */
static int hash_proc_mem(int mem_fd, uint64_t start, uint64_t size,
                         char out_hex[65])
{
    ac_sha256_ctx ctx;
    uint64_t done = 0;
    uint8_t buf[AC_READ_CHUNK];

    ac_sha256_init(&ctx);
    while (done < size) {
        uint64_t want = size - done;
        ssize_t r;

        if (want > sizeof(buf))
            want = sizeof(buf);
        do {
            r = pread(mem_fd, buf, want, (off_t)(start + done));
        } while (r < 0 && errno == EINTR);
        if (r < 0) {
            /* Part of the range is unreadable (swapped, a hole, or made
             * unreadable on purpose): the digest would silently cover only
             * part of the range, so fail the whole hash instead of
             * reporting a false match/mismatch against the baseline. */
            return -1;
        }
        if (r == 0)
            break;   /* short read: handled below, same as any other gap */
        ac_sha256_update(&ctx, buf, (size_t)r);
        done += (uint64_t)r;
    }
    if (done < size) {
        /* pread() hit EOF before covering the whole requested range --
         * the same silent-partial-coverage case as the r < 0 branch
         * above, just via a short read instead of an error. */
        return -1;
    }
    {
        uint8_t d[32];
        static const char hexd[] = "0123456789abcdef";
        int i;
        ac_sha256_final(&ctx, d);
        for (i = 0; i < 32; i++) {
            out_hex[i * 2] = hexd[d[i] >> 4];
            out_hex[i * 2 + 1] = hexd[d[i] & 0xf];
        }
        out_hex[64] = '\0';
    }
    return 0;
}

static const char *ac_baseline_dir(void)
{
    const char *e = getenv("AC_BASELINE_DIR");

    return (e && *e) ? e : AC_BASELINE_DIR;
}

/* Strict positive-integer parse for interval-override env vars, shared by
 * every ac_*_check_interval() below. atoi() (the previous implementation,
 * used identically six times over) can't tell "unset/garbage" apart from
 * an explicit 0 and has no overflow bound; strtol() lets us reject both a
 * malformed value (trailing garbage, non-numeric, empty) and one that
 * over/underflows int, falling back to the caller's default in either
 * case instead of silently misbehaving on operator typos. */
static int ac_env_interval(const char *envname, int default_secs)
{
    const char *e = getenv(envname);
    char *end;
    long v;

    if (!e || !*e)
        return default_secs;
    errno = 0;
    v = strtol(e, &end, 10);
    if (errno != 0 || *end != '\0' || end == e || v <= 0 || v > INT_MAX)
        return default_secs;
    return (int)v;
}

/* How often the daemon re-hashes protected processes' executables against
 * saved baselines. Overridable via AC_BASELINE_CHECK_INTERVAL (seconds) so
 * test.sh can exercise this on a live kernel without a real 60s wait. */
static int ac_baseline_check_interval(void)
{
    return ac_env_interval("AC_BASELINE_CHECK_INTERVAL", 60);
}

/* How often scan_protected_periodic() re-scans every protected process's
 * VMAs (RWX + anon-exec growth). Overridable via AC_SCAN_CHECK_INTERVAL
 * (seconds), mirroring ac_baseline_check_interval() above, so test.sh can
 * exercise two consecutive anon-exec scan cycles without a real 60s+
 * wait for the default 30s interval. */
static int ac_scan_check_interval(void)
{
    return ac_env_interval("AC_SCAN_CHECK_INTERVAL", 30);
}

static void ac_mkdir_baselines(void)
{
    const char *d = ac_baseline_dir();
    char tmp[PATH_MAX];
    size_t len, i;
    struct stat st;

    /* baseline_path_for() appends "/<64-hex>.txt" (69 chars + NUL = 70);
     * a dir that fits PATH_MAX alone can still truncate the file path
     * via snprintf(), failing or hitting the wrong file. Budget it here. */
    if (strlen(d) + 70 > sizeof(tmp)) {
        fprintf(stderr, "cannot create baseline directory %s: path too long "
                "(no room for /<hash>.txt)\n", d);
        return;
    }
    snprintf(tmp, sizeof(tmp), "%s", d);
    len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/')
        tmp[--len] = '\0';
    /* mkdir -p: create every missing level, ignoring EEXIST. A deeper
     * failure (permissions, ENOTDIR from a file in the way) aborts loudly
     * here instead of surfacing later as a confusing baseline open(). */
    for (i = 1; i <= len; i++) {
        if (tmp[i] != '/' && tmp[i] != '\0')
            continue;
        {
            char saved = tmp[i];
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) < 0 && errno != EEXIST) {
                fprintf(stderr, "cannot create baseline directory %s: %s\n",
                        tmp, strerror(errno));
                tmp[i] = saved;
                return;
            }
            tmp[i] = saved;
        }
    }
    if (stat(d, &st) != 0)
        fprintf(stderr, "cannot create baseline directory %s: %s\n",
                d, strerror(errno));
    else if (!S_ISDIR(st.st_mode))
        fprintf(stderr, "cannot create baseline directory %s: not a directory\n",
                d);
}

static void baseline_path_for(const char *path, char out[PATH_MAX])
{
    char hex[65];
    int n;

    ac_sha256_hex(path, strlen(path), hex);
    n = snprintf(out, PATH_MAX, "%s/%s.txt", ac_baseline_dir(), hex);
    if (n < 0 || n >= PATH_MAX)
        out[0] = '\0';
}

/* One baseline file per path (see baseline_path_for()) can hold multiple
 * records: a shared library with more than one executable PT_LOAD segment
 * maps as several distinct file-backed VMAs of the same path, each at its
 * own file offset. Keying/matching on (inode, offset) rather than path
 * alone -- and appending instead of truncating on --save -- keeps every
 * segment's baseline independent instead of the last --save silently
 * overwriting the others (#51). inode is redundant with the path hash in
 * the filename but is cheap to double check and free from path/rename
 * ambiguity within a single file's records. */
#define AC_BASELINE_MAX_RECORDS 256

struct ac_baseline_rec {
    unsigned long long inode;
    unsigned long long offset;
    unsigned long long size;
    char hex[65];
};

/* out_legacy (may be NULL) is set to 1 if a line failed the current
 * 4-field (inode, offset, size, hex) parse but matches the pre-#51
 * 3-field (start, size, hex) format -- i.e. a baseline saved by a daemon
 * build predating per-segment records. Those lines are otherwise
 * silently unreadable now (they carry no inode/offset to match against),
 * so callers use this to tell "never baselined" apart from "baselined by
 * an old daemon build, needs --save again" instead of reporting both
 * identically. NULL when the caller is about to overwrite the file
 * anyway (baseline_save_record()'s own reload below) since a legacy line
 * there just needs dropping, not reporting. */
/* Parse core shared by the by-name reader below and the descriptor-stable
 * reload inside baseline_save_record() -- parsing never resolves a path,
 * so every caller gets identical record semantics from whatever FILE* it
 * hands in. */
static int baseline_parse_records(FILE *f, struct ac_baseline_rec *out,
                                  int *out_legacy)
{
    char line[512];
    int n = 0;

    if (out_legacy)
        *out_legacy = 0;
    while (n < AC_BASELINE_MAX_RECORDS && fgets(line, sizeof(line), f)) {
        struct ac_baseline_rec *r = &out[n];

        if (sscanf(line, "%llx %llx %llx %64s",
                   &r->inode, &r->offset, &r->size, r->hex) == 4) {
            n++;
            continue;
        }
        if (out_legacy) {
            unsigned long long a, b;
            char hex[65];

            if (sscanf(line, "%llx %llx %64s", &a, &b, hex) == 3)
                *out_legacy = 1;
        }
    }
    return n;
}

static int baseline_load_records(const char *blpath, struct ac_baseline_rec *out,
                                  int *out_legacy)
{
    FILE *f = fopen(blpath, "r");
    int n;

    if (!f) {
        if (out_legacy)
            *out_legacy = 0;
        return 0;
    }
    n = baseline_parse_records(f, out, out_legacy);
    fclose(f);
    return n;
}

/* Reloads the baseline file already held LOCK_EX via lock_fd, reading
 * through the descriptor itself (dup'ed so fclose() closes only the copy
 * and the flock survives until baseline_save_record()'s final unlock).
 * Nothing here re-resolves blpath by name, so a symlink or replacement
 * file swapped in after the caller's open-lock-verify cannot redirect
 * the merge source -- the records read are always the locked inode's
 * own. Returns the record count, or -1 with errno set. */
static int baseline_load_locked(int lock_fd, struct ac_baseline_rec *out)
{
    FILE *rf;
    int rdfd, n;

    rdfd = dup(lock_fd);
    if (rdfd < 0)
        return -1;
    rf = fdopen(rdfd, "r");
    if (!rf) {
        int e = errno;

        close(rdfd);
        errno = e;
        return -1;
    }
    n = baseline_parse_records(rf, out, NULL);
    fclose(rf);
    return n;
}

/* size must be the same capped hash length the caller is about to hash
 * (or already hashed) -- a mapping that keeps the same (inode, offset)
 * but changes size (e.g. a rebuilt library at the same install path,
 * loaded before its updated baseline was saved) would otherwise have its
 * *old* record matched by inode/offset alone and hashed over a different
 * byte range than what was saved, reporting a content-mismatch ALERT for
 * what is really just a stale/incompatible baseline.
 *
 * out_size_mismatch (may be NULL) is set to 1 on a "not found" return if
 * some record at this exact (inode, offset) exists but none of them match
 * `size` -- as opposed to no record at this (inode, offset) at all.
 * Without this, "never baselined" and "baselined, but for a size that no
 * longer matches (rebuilt/remapped since)" would be indistinguishable to
 * the caller, silently dropping integrity coverage after a rebuild
 * without ever telling the operator to re-run --save. */
static int baseline_find_record(const struct ac_baseline_rec *recs, int n,
                                 unsigned long long inode, unsigned long long offset,
                                 unsigned long long size, char hex_out[65],
                                 int *out_size_mismatch)
{
    int i;
    int saw_offset_match = 0;

    if (out_size_mismatch)
        *out_size_mismatch = 0;
    for (i = 0; i < n; i++) {
        if (recs[i].inode != inode || recs[i].offset != offset)
            continue;
        if (recs[i].size != size) {
            saw_offset_match = 1;  /* keep looking -- a same-(inode,offset)
                                     * different-sized segment's record is
                                     * not this segment's, just stale */
            continue;
        }
        snprintf(hex_out, 65, "%s", recs[i].hex);
        return 1;
    }
    if (out_size_mismatch)
        *out_size_mismatch = saw_offset_match;
    return 0;
}

/* baseline_save_record()'s "file already holds AC_BASELINE_MAX_RECORDS
 * *other* segments' records" case -- distinct from a plain I/O failure
 * (errno-bearing, return -1) so cmd_scan can tell the operator what
 * actually happened instead of a generic "cannot write baseline". */
#define AC_BASELINE_SAVE_FULL (-2)

/* Replaces this (inode, offset, size) segment's record in place, leaving
 * every other segment's record already saved for this path untouched --
 * including one at the same (inode, offset) but a different size, since
 * two distinct file-backed VMAs can legitimately share a starting file
 * offset while covering different lengths (e.g. the same region mapped
 * twice at different addresses).
 *
 * The whole read-modify-write is done under an flock() held on blpath
 * itself, and written out via a same-directory temp file + rename()
 * rather than truncating blpath in place: without the lock, two
 * concurrent `scan --hash --save` runs against the same path (e.g. two
 * segments of one library scanned back to back mid-race) could each
 * load the same old contents and have the second's rename silently
 * discard the first's new record; without the temp file, a write error
 * or a process killed mid-fprintf() loop leaves blpath truncated with
 * only some of the previously-valid records rewritten -- exactly the
 * kind of silent baseline-coverage loss this file exists to prevent
 * (#51). Writers serialize on a stable .lock sibling (never renamed, so
 * the flock inode cannot go stale the way a lock on blpath itself can
 * across a peer's rename), and the reload-then-merge reads through the
 * identity-checked data descriptor, so a path swap mid-save cannot
 * smuggle foreign records into the merge. rename()
 * within the same directory is atomic, so a reader
 * (baseline_load_records()) never observes a half-written file. */
static int baseline_save_record(const char *blpath, unsigned long long inode,
                                 unsigned long long offset, unsigned long long size,
                                 const char *hex)
{
    struct ac_baseline_rec recs[AC_BASELINE_MAX_RECORDS];
    char tmp_path[PATH_MAX];
    char lock_path[PATH_MAX];
    int i, kept = 0, n, lock_fd, data_fd, tmp_fd, saved_errno;
    FILE *f;

    /* Stable lock inode (review on #6): flock() guards an inode, not a
     * name, so locking blpath itself races peer renames -- a waiter can
     * lock a stale inode while blpath already names a newer file, and no
     * bounded open-lock-verify retry converges under real contention
     * (proven by a threaded smoke test: 3 of 8 concurrent savers starved
     * on 3 retries). Instead serialize on a lockfile sibling whose inode
     * never changes (only blpath is ever renamed, never the .lock path),
     * then open + identity-check the data file while peer renames are
     * excluded. O_NOFOLLOW on both opens: a symlink at either path fails
     * loud with ELOOP. 0600 (#6): baselines are integrity references, no
     * reason for every local user to read them. The .lock files persist
     * next to their baselines -- unlinking a lockfile would reintroduce
     * the very inode-vs-name race this exists to prevent. */
    if (snprintf(lock_path, sizeof(lock_path), "%s.lock", blpath) >=
        (int)sizeof(lock_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    lock_fd = open(lock_path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if (lock_fd < 0)
        return -1;
    if (flock(lock_fd, LOCK_EX) < 0) {
        saved_errno = errno;
        close(lock_fd);
        errno = saved_errno;
        return -1;
    }

    /* No peer rename can interleave between here and the rename() below,
     * so a single identity check suffices -- a mismatch now means a third
     * party (not a fellow saver) swapped blpath after open, and failing
     * loud beats merging records the lock never covered. */
    data_fd = open(blpath, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if (data_fd < 0) {
        saved_errno = errno;
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        errno = saved_errno;
        return -1;
    }
    {
        struct stat fst, lst;

        if (fstat(data_fd, &fst) < 0 || !S_ISREG(fst.st_mode) ||
            lstat(blpath, &lst) < 0 || !S_ISREG(lst.st_mode) ||
            fst.st_dev != lst.st_dev || fst.st_ino != lst.st_ino) {
            saved_errno = errno;
            close(data_fd);
            flock(lock_fd, LOCK_UN);
            close(lock_fd);
            errno = (saved_errno != 0) ? saved_errno : ELOOP;
            return -1;
        }
    }

    /* Reload through the data descriptor, never by name: nothing between
     * the check above and this read re-resolves blpath (dup shares
     * data_fd's inode), so a swap in between cannot redirect the merge
     * source. data_fd's job is done once the records are in memory. */
    n = baseline_load_locked(data_fd, recs);
    saved_errno = errno;
    close(data_fd);
    if (n < 0) {
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        errno = saved_errno;
        return -1;
    }
    for (i = 0; i < n; i++)
        if (recs[i].inode != inode || recs[i].offset != offset ||
            recs[i].size != size)
            recs[kept++] = recs[i];

    if (kept == AC_BASELINE_MAX_RECORDS) {
        /* Every slot already belongs to some other segment of this same
         * path -- there's no room for this one without dropping one of
         * them. Fail loudly rather than quietly writing back the same
         * `kept` records and claiming success while this segment ends
         * up with no baseline at all. */
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        return AC_BASELINE_SAVE_FULL;
    }

    if (snprintf(tmp_path, sizeof(tmp_path), "%s.tmpXXXXXX", blpath) >=
        (int)sizeof(tmp_path)) {
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        errno = ENAMETOOLONG;
        return -1;
    }
    tmp_fd = mkstemp(tmp_path);
    if (tmp_fd < 0) {
        saved_errno = errno;
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        errno = saved_errno;
        return -1;
    }
    /* mkstemp already creates 0600; keep it that way explicitly (#6) so a
     * future edit can't silently loosen baselines back to world-readable
     * the way the old fchmod(0644) did. */
    fchmod(tmp_fd, 0600);
    f = fdopen(tmp_fd, "w");
    if (!f) {
        saved_errno = errno;
        close(tmp_fd);
        unlink(tmp_path);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        errno = saved_errno;
        return -1;
    }

    for (i = 0; i < kept; i++)
        fprintf(f, "%llx %llx %llx %s\n", recs[i].inode, recs[i].offset,
                recs[i].size, recs[i].hex);
    fprintf(f, "%llx %llx %llx %s\n", inode, offset, size, hex);

    if (fflush(f) != 0 || fsync(tmp_fd) != 0 || fclose(f) != 0) {
        saved_errno = errno;
        unlink(tmp_path);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        errno = saved_errno;
        return -1;
    }
    if (rename(tmp_path, blpath) < 0) {
        saved_errno = errno;
        unlink(tmp_path);
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        errno = saved_errno;
        return -1;
    }

    flock(lock_fd, LOCK_UN);
    close(lock_fd);
    return 0;
}

/* ------------------------------------------------------------------ */
/* render-hook detection (frame-present-call inline-hook check)        */
/*                                                                      */
/* ESP/wallhack/aimbot overlays typically work by hooking the graphics */
/* API's frame-present call. On Linux this check targets three:        */
/* vkQueuePresentKHR in libvulkan.so covers native Vulkan games AND    */
/* Proton D3D9/10/11/12 titles, since DXVK/VKD3D-Proton translate D3D  */
/* down to Vulkan; glXSwapBuffers in libGL.so covers native OpenGL     */
/* games and older Proton titles still on wined3d's GL backend instead */
/* of DXVK; eglSwapBuffers in libEGL.so covers anything using EGL      */
/* instead of GLX to create its GL/GLES context, increasingly common   */
/* under Wayland and for GLES-based engines. A process only using one  */
/* or two of the three cleanly reports the rest as "not loaded", not   */
/* an error -- see check_render_hooks() below.                         */
/*                                                                      */
/* Detection needs no signature database: we read the exact same       */
/* on-disk file the target has mapped, parse out the target symbol's   */
/* file-relative offset and its first bytes there, and compare against */
/* the same bytes read from the target's memory at the equivalent      */
/* runtime address. A classic inline/trampoline hook (redirecting the  */
/* function to a jmp into injected code) changes those leading bytes;  */
/* a clean process matches byte-for-byte. The "known good" copy can't  */
/* go stale across distros or loader versions since it's whatever the  */
/* target itself is using, read fresh at check time.                   */
/*                                                                      */
/* Deliberately never dlopen()s that file: it's opened through the     */
/* target's /proc/<pid>/map_files/ (see load_render_reference() below), */
/* i.e. whatever file the target chose to map, which is not a trusted  */
/* input -- a process can map any file it likes under a library's      */
/* name. dlopen()ing an attacker-chosen file means running its         */
/* constructors (DT_INIT/.init_array) as root. The ELF section headers */
/* and symbol table are parsed directly with plain pread() instead --  */
/* pure data reads, no code from that file is ever executed.           */
/*                                                                      */
/* Known blind spot, documented rather than silently missed: a cheat   */
/* that hooks via LD_PRELOAD interposition or a malicious Vulkan layer */
/* (VK_LAYER_*) rather than patching vkQueuePresentKHR's bytes in      */
/* place is not caught by this check -- see README.                    */
/* ------------------------------------------------------------------ */
/* Fallback comparison length when the ELF symbol table doesn't carry a
 * usable st_size (0, or absurdly large -- that field is read from the
 * same attacker-influenceable file as everything else here, see the
 * block comment above, so it's bounded, never trusted
 * outright). AC_HOOK_CHECK_MIN_BYTES/MAX_BYTES clamp whatever st_size
 * *does* say to a sane range either way. */
#define AC_HOOK_CHECK_DEFAULT_BYTES 32
#define AC_HOOK_CHECK_MIN_BYTES 8
#define AC_HOOK_CHECK_MAX_BYTES 512
#define AC_ELF_MAX_SHNUM    2048           /* generous; real .so files have <100 */
#define AC_ELF_MAX_STRTAB   (4 * 1024 * 1024)
#define AC_ELF_MAX_SYMS     500000
#define AC_ELF_MAX_PHNUM    256            /* generous; real .so files have <15 */
#define AC_ELF_MAX_LOADS    16             /* generous; real .so files have <8 */

/* Where a symbol's bytes live in its library file: file_off is the
 * symbol itself, [seg_off, seg_end) the file-backed extent of the
 * executable PT_LOAD containing it. load[] has every file-backed
 * PT_LOAD, that one included: a load puts each at a fixed distance from
 * the others, so they say where else the same load has the file mapped.
 * `shift` is how much larger the segment's vaddr-minus-file-offset is
 * than the symbol's segment's (modulo 2^64). Unused entries are zero. */
struct ac_elf_load {
    uint64_t off;
    uint64_t end;
    uint64_t shift;
};

struct ac_elf_loc {
    uint64_t file_off;
    uint64_t seg_off;
    uint64_t seg_end;
    uint64_t nloads;
    struct ac_elf_load load[AC_ELF_MAX_LOADS];
};

/* Translates a symbol's st_value (a *virtual address* relative to the
 * library's load base) into the file offset holding its bytes, via the
 * PT_LOAD program header that contains it (#191). st_value only equals
 * the file offset when that segment has p_vaddr == p_offset, which
 * GNU ld's default layout happens to give the text segment but lld
 * (and some gold/mold layouts, e.g. -z separate-code) routinely do not
 * -- comparing against pread(st_value) there reads unrelated bytes and
 * flags a clean library as hooked. Also requires the containing segment
 * to be PF_X: a "present-call" symbol that doesn't live in executable
 * code isn't something this check knows how to compare. Fills *loc.
 * Returns 0 on success, -1 if no executable PT_LOAD contains the
 * address, or there are more than AC_ELF_MAX_LOADS -- inconclusive, never
 * a mismatch. */
static int elf_vaddr_to_file_off(int fd, const Elf64_Ehdr *eh, uint64_t vaddr,
                                  struct ac_elf_loc *loc)
{
    struct ac_elf_loc found;
    Elf64_Phdr *phdrs;
    uint64_t delta = 0;
    size_t sz;
    unsigned int i;
    int ret = -1;

    if (eh->e_phentsize != sizeof(Elf64_Phdr) || eh->e_phnum == 0 ||
        eh->e_phnum > AC_ELF_MAX_PHNUM)
        return -1;
    sz = (size_t)eh->e_phnum * sizeof(Elf64_Phdr);
    phdrs = malloc(sz);
    if (!phdrs)
        return -1;
    if (pread(fd, phdrs, sz, (off_t)eh->e_phoff) != (ssize_t)sz)
        goto out;
    for (i = 0; i < eh->e_phnum; i++) {
        const Elf64_Phdr *ph = &phdrs[i];

        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X))
            continue;
        /* Subtraction form so an attacker-chosen p_vaddr + p_filesz
         * can't wrap around and "contain" any address. */
        if (vaddr < ph->p_vaddr || vaddr - ph->p_vaddr >= ph->p_filesz)
            continue;
        if (ph->p_offset > UINT64_MAX - ph->p_filesz)
            continue;
        memset(&found, 0, sizeof(found));
        found.file_off = ph->p_offset + (vaddr - ph->p_vaddr);
        found.seg_off = ph->p_offset;
        found.seg_end = ph->p_offset + ph->p_filesz;
        delta = ph->p_vaddr - ph->p_offset;
        ret = 0;
        break;
    }
    for (i = 0; ret == 0 && i < eh->e_phnum; i++) {
        const Elf64_Phdr *ph = &phdrs[i];
        struct ac_elf_load *l;

        if (ph->p_type != PT_LOAD || ph->p_filesz == 0 ||
            ph->p_offset > UINT64_MAX - ph->p_filesz)
            continue;
        if (found.nloads == AC_ELF_MAX_LOADS) {
            ret = -1;
            break;
        }
        l = &found.load[found.nloads++];
        l->off = ph->p_offset;
        l->end = ph->p_offset + ph->p_filesz;
        l->shift = ph->p_vaddr - ph->p_offset - delta;
    }
    if (ret == 0)
        *loc = found;
out:
    free(phdrs);
    return ret;
}

/* Parses fd's ELF64 section headers to find `symbol` in .dynsym, using
 * only plain pread() -- never dlopen(), see the block comment above.
 * Returns 0 on success (fills *loc with where the symbol's bytes are in the
 * file, see elf_vaddr_to_file_off(), and *size_out with its declared
 * st_size, 0 if the symbol table doesn't carry one), -1 on any
 * parse/read/bounds failure. Every failure is inconclusive, never a positive
 * detection -- a malformed or unexpected-shape ELF file is a skip, same as
 * an unreadable one.
 * AArch64 Linux is ELFCLASS64 / little-endian, so this parses native
 * libraries unchanged. */
static int elf_find_symbol_offset(int fd, const char *symbol,
                                  struct ac_elf_loc *loc, uint64_t *size_out)
{
    Elf64_Ehdr eh;
    Elf64_Shdr *shdrs = NULL;
    char *shstrtab = NULL;
    Elf64_Sym *syms = NULL;
    char *dynstrtab = NULL;
    Elf64_Shdr *dynsym = NULL, *dynstr = NULL;
    unsigned int i, nsyms;
    int ret = -1;

    if (pread(fd, &eh, sizeof(eh), 0) != (ssize_t)sizeof(eh))
        return -1;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0)
        return -1;
    if (eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_ident[EI_DATA] != ELFDATA2LSB)
        return -1;
    if (eh.e_shentsize != sizeof(Elf64_Shdr) || eh.e_shnum == 0 ||
        eh.e_shnum > AC_ELF_MAX_SHNUM || eh.e_shstrndx >= eh.e_shnum)
        return -1;

    shdrs = malloc((size_t)eh.e_shnum * sizeof(Elf64_Shdr));
    if (!shdrs)
        return -1;
    if (pread(fd, shdrs, (size_t)eh.e_shnum * sizeof(Elf64_Shdr),
              (off_t)eh.e_shoff) != (ssize_t)((size_t)eh.e_shnum * sizeof(Elf64_Shdr)))
        goto out;

    {
        Elf64_Shdr *shstr = &shdrs[eh.e_shstrndx];

        if (shstr->sh_size == 0 || shstr->sh_size > AC_ELF_MAX_STRTAB)
            goto out;
        shstrtab = malloc(shstr->sh_size);
        if (!shstrtab)
            goto out;
        if (pread(fd, shstrtab, shstr->sh_size, (off_t)shstr->sh_offset) !=
            (ssize_t)shstr->sh_size)
            goto out;

        for (i = 0; i < eh.e_shnum; i++) {
            const char *name;
            size_t remaining;

            if (shdrs[i].sh_name >= shstr->sh_size)
                continue;
            /* shstrtab comes from an untrusted ELF: strcmp() below would
             * read past the heap buffer if the name has no NUL within
             * bounds. Skip unterminated entries. */
            remaining = (size_t)(shstr->sh_size - shdrs[i].sh_name);
            if (strnlen(shstrtab + shdrs[i].sh_name, remaining) == remaining)
                continue;
            name = shstrtab + shdrs[i].sh_name;
            if (shdrs[i].sh_type == SHT_DYNSYM && strcmp(name, ".dynsym") == 0)
                dynsym = &shdrs[i];
            else if (shdrs[i].sh_type == SHT_STRTAB && strcmp(name, ".dynstr") == 0)
                dynstr = &shdrs[i];
        }
    }
    if (!dynsym || !dynstr || dynsym->sh_entsize != sizeof(Elf64_Sym) ||
        dynstr->sh_size == 0 || dynstr->sh_size > AC_ELF_MAX_STRTAB)
        goto out;

    /* Before narrowing: the allocation below is for all of sh_size. */
    if (dynsym->sh_size / sizeof(Elf64_Sym) > AC_ELF_MAX_SYMS)
        goto out;
    nsyms = (unsigned int)(dynsym->sh_size / sizeof(Elf64_Sym));
    if (nsyms == 0)
        goto out;

    syms = malloc(dynsym->sh_size);
    dynstrtab = malloc(dynstr->sh_size);
    if (!syms || !dynstrtab)
        goto out;
    if (pread(fd, syms, dynsym->sh_size, (off_t)dynsym->sh_offset) !=
        (ssize_t)dynsym->sh_size)
        goto out;
    if (pread(fd, dynstrtab, dynstr->sh_size, (off_t)dynstr->sh_offset) !=
        (ssize_t)dynstr->sh_size)
        goto out;

    for (i = 0; i < nsyms; i++) {
        size_t remaining;

        if (syms[i].st_name == 0 || syms[i].st_name >= dynstr->sh_size ||
            syms[i].st_value == 0)
            continue;
        /* Same unterminated-string hazard as shstrtab above, against
         * dynstrtab. Skip entries with no NUL in bounds. */
        remaining = (size_t)(dynstr->sh_size - syms[i].st_name);
        if (strnlen(dynstrtab + syms[i].st_name, remaining) == remaining)
            continue;
        if (strcmp(dynstrtab + syms[i].st_name, symbol) == 0) {
            if (elf_vaddr_to_file_off(fd, &eh, syms[i].st_value, loc) == 0) {
                *size_out = syms[i].st_size;
                ret = 0;
            }
            break;
        }
    }

out:
    free(shdrs);
    free(shstrtab);
    free(syms);
    free(dynstrtab);
    return ret;
}

/* elf_find_symbol_offset() in the process AC_PRIVSEP says (#180), with the
 * other restricted parsers below. */
static int ac_elf_find_symbol(int fd, const char *symbol,
                              struct ac_elf_loc *loc, uint64_t *size_out);
static const char *ac_privsep_mode_str(void);

/* One executable, file-backed VMA whose basename names a render library
 * (see find_render_lib_maps() below). Anchoring on VM_EXEC mappings is
 * what closes #191: the old "lowest-addressed VMA whose basename starts
 * with the prefix" base let a cheat hook the real function, then
 * mmap(PROT_READ) a clean copy of the library (or any file named
 * libvulkan.so.<anything>) below it -- the check would parse the decoy,
 * read the decoy's bytes, and compare clean against clean. Only a
 * mapping the CPU can actually execute can be what a present() call
 * runs, so those are what get compared -- all of them, not a chosen
 * one, so an extra executable decoy can't shadow the real mapping
 * either. */
struct ac_render_map {
    unsigned long long start;
    unsigned long long end;
    unsigned long long offset;    /* file offset of `start` */
    char path[AC_VMA_PATH];
};

/* Hard cap on executable mappings tracked per library. A legitimately
 * loaded library has one text VMA (a handful if something mprotect()ed
 * pages inside it and split it); anything past this is treated as
 * inconclusive rather than silently dropping the overflow, so flooding
 * decoy mappings can't push the real one out of view. */
#define AC_RENDER_MAX_MAPS 16

/* Identity of the file one of the target's VMAs actually maps: device
 * *and* inode, the pair that names a file (an inode number alone is only
 * unique within one filesystem). */
struct ac_map_id {
    dev_t dev;
    ino_t ino;
};

/* "/proc", but for a test that may not read map_files. */
static const char *g_map_files_root = "/proc";

static void map_files_path(char *buf, size_t len, int pid,
                           unsigned long long start, unsigned long long end)
{
    snprintf(buf, len, "%s/%d/map_files/%llx-%llx", g_map_files_root, pid,
             start, end);
}

/* stat()s the file mapped at exactly [start, end) in pid through
 * /proc/<pid>/map_files/, which follows the VMA's own struct file rather
 * than re-resolving its d_path() string -- so it's the mapped file even
 * if that path now names something else, is shadowed by a mount, or was
 * unlinked. Needs CAP_SYS_ADMIN, which the daemon already requires for
 * the kernel device. Returns 0 and fills *id, -2 if the mapping is
 * definitely not a regular file (a device node, say), or -1 (no such
 * VMA any more, no access) -- never a guess. */
static int map_file_identity(int pid, unsigned long long start,
                             unsigned long long end, struct ac_map_id *id)
{
    char p[PATH_MAX];
    struct stat st;

    map_files_path(p, sizeof(p), pid, start, end);
    if (stat(p, &st) != 0)
        return -1;
    if (!S_ISREG(st.st_mode))
        return -2;
    id->dev = st.st_dev;
    id->ino = st.st_ino;
    return 0;
}

/* Reads `symbol`'s reference bytes from the file mapped at m, opened
 * through /proc/<pid>/map_files/ (see map_file_identity()), into
 * expected[] (at least AC_HOOK_CHECK_MAX_BYTES). Compares the symbol's
 * *entire* declared length (its ELF st_size, clamped to
 * [AC_HOOK_CHECK_MIN_BYTES, AC_HOOK_CHECK_MAX_BYTES], or
 * AC_HOOK_CHECK_DEFAULT_BYTES if the symbol table has no usable size for
 * it) rather than a fixed guess -- a "detour"-style hook patching
 * further into the function body than a small fixed window would still
 * be inside the function's own real bytes, and would still be caught.
 * Empirically, real present-call functions are tiny (glXSwapBuffers is
 * 17 bytes on a real system, smaller than the old fixed 32-byte window
 * -- meaning that window used to read a few bytes *past* the real
 * function into whatever follows it, which this also fixes). The length
 * is further clamped to what's left of the symbol's file-backed segment.
 * Refuses the file unless it is still the one `id` names (the VMA may
 * have been replaced since it was identified). Fills *loc and
 * *checklen_out. Returns 0 on success, -1 if inconclusive. */
static int load_render_reference(int pid, const struct ac_render_map *m,
                                  const struct ac_map_id *id,
                                  const char *symbol, struct ac_elf_loc *loc,
                                  unsigned char *expected, size_t *checklen_out)
{
    char p[PATH_MAX];
    struct stat st;
    uint64_t size;
    size_t checklen;
    int fd;
    ssize_t r;

    /* Not the d_path() string, even resolved through /proc/<pid>/root/: the
     * target decides what is at that path by now. map_files hands back the
     * mapped file itself, whatever namespace, mount or unlink state its path
     * is in. O_NONBLOCK and the S_ISREG check are belt-and-braces: this must
     * never block on anything it opens. */
    map_files_path(p, sizeof(p), pid, m->start, m->end);
    fd = open(p, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_dev != id->dev || st.st_ino != id->ino) {
        close(fd);
        return -1;
    }
    if (ac_elf_find_symbol(fd, symbol, loc, &size) != 0) {
        close(fd);
        return -1;
    }
    if (size == 0)
        checklen = AC_HOOK_CHECK_DEFAULT_BYTES;
    else if (size < AC_HOOK_CHECK_MIN_BYTES)
        checklen = AC_HOOK_CHECK_MIN_BYTES;
    else if (size > AC_HOOK_CHECK_MAX_BYTES)
        checklen = AC_HOOK_CHECK_MAX_BYTES;
    else
        checklen = (size_t)size;
    if (checklen > loc->seg_end - loc->file_off)
        checklen = (size_t)(loc->seg_end - loc->file_off);

    r = pread(fd, expected, checklen, (off_t)loc->file_off);
    close(fd);
    if (r != (ssize_t)checklen)
        return -1;
    *checklen_out = checklen;
    return 0;
}

/* Whether a mapping of the library's file is where a load of it with the
 * symbol's segment at vaddr-minus-file-offset `delta` puts that part of the
 * file. Another load, or a copy mapped by hand, has it somewhere else. */
static int map_in_load(const struct ac_vma_info *vi, const struct ac_elf_loc *loc,
                       unsigned long long delta)
{
    uint64_t i;

    for (i = 0; i < loc->nloads; i++)
        if (vi->start - vi->offset == delta + loc->load[i].shift &&
            vi->offset < loc->load[i].end &&
            (vi->offset >= loc->load[i].off ||
             vi->end - vi->start > loc->load[i].off - vi->offset))
            return 1;
    return 0;
}

/* Decides whether `addr`, predicted from a mapping of file `id` whose
 * vaddr-minus-file-offset is `delta`, really belongs to that library
 * load -- not to unrelated memory that merely happens to sit where a
 * stray mapping of the file points. A mismatch at an address outside
 * the load is no evidence of a hook: a process that maps one later
 * page of the library's text by itself predicts the symbol below that
 * page, and whatever readable memory is there differs from the
 * reference. Two shapes count as "in the load":
 *
 *   - the VMA holding addr maps this same file with the same delta:
 *     the library's own text (patched in place, or clean);
 *   - the VMA holding addr is something else (an anonymous RWX page
 *     MAP_FIXED over the symbol's page, say), but it sits in a run of
 *     contiguous VMAs bounded on *both* sides by mappings of this same
 *     file, each where this load has that part of it (map_in_load()): a
 *     hole punched inside the library's own mapped span, which is what
 *     a page-replacing hook leaves behind. A mapping of the file
 *     anywhere else -- a clean copy next to the unrelated memory --
 *     bounds nothing.
 *
 * Takes its own VMA snapshot (only reached on a mismatch, so the
 * common clean path never pays for it). A neighbour only counts as
 * "this file" by map_files identity, not by the kernel's inode number
 * alone. Returns 1 if addr is in the load, 0 if it is not, and -1 if
 * the snapshot can't tell (SCAN_BEGIN/GET failure, a file VMA whose
 * identity can't be read where it would decide the answer, or a
 * truncated snapshot that ran out undecided) -- which the caller must
 * treat as inconclusive: never
 * as a hook, but never as "predicts nothing" either, or a failure
 * next to a clean decoy would read as clean. */
static int render_addr_in_load(int pid, const struct ac_map_id *id,
                               const struct ac_elf_loc *loc,
                               unsigned long long delta, unsigned long long addr)
{
    struct ac_scan_begin b;
    unsigned long long prev_end = 0;
    /* left_ok / in_hole's right side: 1 yes, 0 no, -1 can't tell (a
     * file VMA in the run, where this load would have one, whose identity
     * couldn't be read). */
    int left_ok = 0, right_unknown = 0, in_hole = 0, ret = -2;
    int complete;
    unsigned int v;

    memset(&b, 0, sizeof(b));
    b.pid = pid;
    b.emit_events = 0;
    if (ioctl(dev_fd, AC_IOCTL_SCAN_BEGIN, &b) < 0)
        return -1;
    /* Running off the end of the list decides anything only if the list
     * is complete; a truncated tail may hold the answer. */
    complete = !b.truncated && b.n_vmas <= AC_MAX_VMAS;
    if (b.n_vmas > AC_MAX_VMAS)
        b.n_vmas = AC_MAX_VMAS;
    for (v = 0; v < b.n_vmas; v++) {
        struct ac_scan_get g;
        struct ac_vma_info *vi;
        struct ac_map_id vid;
        int same_file = 0;

        memset(&g, 0, sizeof(g));
        g.pid = pid;
        g.index = v;
        if (ioctl(dev_fd, AC_IOCTL_SCAN_GET, &g) < 0) {
            ret = -1;
            break;
        }
        vi = &g.vma;
        /* Identity only via map_files, not the kernel's i_ino: on
         * overlayfs the mapped (real) inode's number isn't what stat()
         * reports. Only reached on a mismatch, so the stat()s are rare.
         * -1 when it can't be read: that VMA might be this file. A
         * non-regular file (a GPU device node) can't be, and one that
         * isn't where this load has the file doesn't matter. */
        if (vi->is_file && map_in_load(vi, loc, delta)) {
            int idr = map_file_identity(pid, vi->start, vi->end, &vid);

            if (idr == 0)
                same_file = vid.dev == id->dev && vid.ino == id->ino;
            else if (idr == -1)
                same_file = -1;
        }

        if (in_hole) {
            /* Walking right from the hole: contiguous VMAs until one of
             * this file closes it; any gap leaves it open. */
            if (vi->start != prev_end) {
                ret = right_unknown ? -1 : 0;
                break;
            }
            if (same_file == 1) {
                ret = 1;
                break;
            }
            if (same_file < 0)
                right_unknown = 1;
            prev_end = vi->end;
            continue;
        }
        if (vi->end <= addr) {
            /* left_ok: the contiguous run ending at this VMA reaches
             * back to a mapping of this file with no gap in between. */
            if (vi->start != prev_end)
                left_ok = 0;
            if (same_file == 1)
                left_ok = 1;
            else if (same_file < 0 && left_ok == 0)
                left_ok = -1;
            prev_end = vi->end;
            continue;
        }
        if (vi->start > addr) {
            ret = 0;              /* addr itself is unmapped */
            break;
        }
        if (same_file && vi->start - vi->offset == delta) {
            /* the library's own text -- or, unidentified, maybe */
            ret = same_file == 1 ? 1 : -1;
            break;
        }
        if (vi->start != prev_end || !left_ok) {
            ret = 0;
            break;
        }
        if (left_ok < 0) {
            ret = -1;
            break;
        }
        in_hole = 1;
        prev_end = vi->end;
    }
    (void)ioctl(dev_fd, AC_IOCTL_SCAN_END, NULL);
    if (ret == -2)                /* ran off the end undecided */
        ret = complete && !right_unknown ? 0 : -1;
    return ret;
}

/* Compares the symbol's live bytes (via the target's /proc/<pid>/mem,
 * memfd) at the address one executable mapping says it's at, against
 * the reference. That address is start + (file_off - offset): every
 * piece of the text segment's mapping shares one vaddr-minus-file-offset
 * delta, so this is exactly where the loader put the symbol, whatever
 * the library's segment layout -- *even when this piece doesn't contain
 * it*. That matters: a cheat can mmap(MAP_FIXED) an anonymous RX page
 * with patched code over just the page holding the function, leaving
 * the file-backed text split around a hole; the neighbouring pieces
 * still point into the hole, so the hook is read and caught instead of
 * the check finding "no mapping contains the symbol". The flip side is
 * that a prediction is only that: a mismatch counts as a hook only once
 * render_addr_in_load() confirms the address (start and end of the
 * compared range) is the library's own text or a hole inside its span.
 * A mapping whose file range doesn't overlap the symbol's segment at
 * all (some other segment of the file), or whose mismatching prediction
 * lands outside the load, predicts nothing and returns -2. Returns 1 if
 * hooked, 0 if clean, -1 if inconclusive (nothing readable there, or
 * the in-load confirmation itself failed).
 * Accepted limit: if a library had a second executable segment sharing a
 * file page with the symbol's but loaded at another delta, its mapping's
 * prediction could be unreadable and make a clean library inconclusive.
 * Linkers emit one executable segment, and "nothing readable" must not
 * be taken for "predicts nothing" when it may be the symbol's own page. */
static int compare_render_map(int pid, int memfd, const struct ac_render_map *m,
                               const struct ac_map_id *id,
                               const struct ac_elf_loc *loc,
                               const unsigned char *expected, size_t checklen)
{
    unsigned char actual[AC_HOOK_CHECK_MAX_BYTES];
    unsigned long long delta, addr;
    ssize_t r;
    int in_load;

    if (m->end <= m->start || m->offset >= loc->seg_end ||
        m->end - m->start > UINT64_MAX - m->offset ||
        m->offset + (m->end - m->start) <= loc->seg_off)
        return -2;
    /* Unsigned wraparound is intended if file_off < offset; a garbage
     * address just fails the pread() below and reads as inconclusive. */
    delta = m->start - m->offset;
    addr = delta + loc->file_off;
    r = pread(memfd, actual, checklen, (off_t)addr);
    if (r != (ssize_t)checklen)
        return -1;
    if (memcmp(expected, actual, checklen) == 0)
        return 0;
    in_load = render_addr_in_load(pid, id, loc, delta, addr);
    if (in_load == 1)
        in_load = render_addr_in_load(pid, id, loc, delta, addr + checklen - 1);
    if (in_load < 0)
        return -1;
    return in_load ? 1 : -2;
}

struct ac_lib_result {
    unsigned int n;               /* executable mappings found */
    int not_exec;                 /* the file is also, or only, mapped
                                   * without execute permission */
    int incomplete;               /* VMA snapshot truncated, or more than
                                   * AC_RENDER_MAX_MAPS candidates -- a
                                   * mapping may be missing from maps[] */
    struct ac_render_map maps[AC_RENDER_MAX_MAPS];
};

/* Checks `symbol` in every executable mapping in res, grouping mappings
 * of the same file (map_files device + inode) so each file's ELF is
 * parsed once. Returns 1 if the symbol's bytes at any mapping's
 * predicted address differ from the reference and that address is
 * confirmed to be in the library load (hooked beats everything: a clean
 * decoy next to a hooked real mapping must not hide it), else -1 if any
 * comparison was inconclusive, the candidate list is incomplete, or no
 * mapping covered the symbol's segment, else 0. Silent by design --
 * callers decide how (or whether) to surface the result, since the
 * CLI's one-shot `scan --check-hooks` and the daemon's
 * silent-unless-hooked periodic check want very different presentation
 * of the same underlying check. libpath_out (AC_VMA_PATH bytes) gets
 * the path of the hooked mapping, or the first mapping's otherwise. */
static int check_render_lib(int pid, const struct ac_lib_result *res,
                             const char *symbol, char *libpath_out)
{
    unsigned char expected[AC_HOOK_CHECK_MAX_BYTES];
    struct ac_map_id ids[AC_RENDER_MAX_MAPS];
    int id_ok[AC_RENDER_MAX_MAPS];
    int hooked = 0, inconclusive = res->incomplete, clean = 0;
    unsigned int i, j;
    char memp[64];
    int memfd;

    snprintf(libpath_out, AC_VMA_PATH, "%s", res->maps[0].path);

    snprintf(memp, sizeof(memp), "/proc/%d/mem", pid);
    memfd = open(memp, O_RDONLY | O_CLOEXEC);
    if (memfd < 0)
        return -1;

    for (i = 0; i < res->n; i++) {
        id_ok[i] = map_file_identity(pid, res->maps[i].start,
                                     res->maps[i].end, &ids[i]) == 0;
        if (!id_ok[i])
            inconclusive = 1;
    }

    for (i = 0; i < res->n; i++) {
        struct ac_elf_loc loc = { 0 };
        size_t checklen = 0;
        int ref_ok;

        if (!id_ok[i])
            continue;
        for (j = 0; j < i; j++)
            if (id_ok[j] && ids[j].dev == ids[i].dev &&
                ids[j].ino == ids[i].ino)
                break;
        if (j < i)
            continue;             /* already checked with its group */

        ref_ok = load_render_reference(pid, &res->maps[i], &ids[i], symbol,
                                       &loc, expected, &checklen) == 0;
        for (j = i; j < res->n; j++) {
            const struct ac_render_map *mj = &res->maps[j];
            int r;

            if (!id_ok[j] || ids[j].dev != ids[i].dev ||
                ids[j].ino != ids[i].ino)
                continue;
            r = ref_ok ? compare_render_map(pid, memfd, mj, &ids[i], &loc,
                                            expected, checklen)
                       : -1;
            if (r == 1 && !hooked) {
                hooked = 1;
                snprintf(libpath_out, AC_VMA_PATH, "%s", mj->path);
            } else if (r == 0) {
                clean = 1;
            } else if (r == -1) {
                inconclusive = 1;
            }
        }
    }
    close(memfd);

    if (hooked)
        return 1;
    if (inconclusive || !clean)
        return -1;
    return 0;
}

/* Every rendering API a Linux game is realistically using -- native
 * Vulkan (and Proton D3D9/10/11/12 via DXVK/VKD3D, which translate down
 * to Vulkan too) via vkQueuePresentKHR; native OpenGL or older Proton
 * titles still on wined3d's GL backend via glXSwapBuffers; and anything
 * using EGL instead of GLX to create its GL/GLES context (increasingly
 * common under Wayland, and for GLES-based engines) via eglSwapBuffers.
 * Single source of truth for both check_render_hooks() and its periodic
 * counterpart below, so the two can't drift on which APIs/symbols they
 * check. */
static const struct {
    const char *soname;
    const char *symbol;
    const char *label;
} AC_RENDER_APIS[] = {
    { "libvulkan.so", "vkQueuePresentKHR", "Vulkan" },
    { "libGL.so",     "glXSwapBuffers",    "GLX/OpenGL" },
    { "libEGL.so",    "eglSwapBuffers",    "EGL" },
};
#define AC_RENDER_APIS_COUNT \
    (sizeof(AC_RENDER_APIS) / sizeof(AC_RENDER_APIS[0]))

/* Exact soname match (#191): `base` must be `soname` itself or `soname`
 * followed by a numeric version (".1", ".1.3.275"), optionally with the
 * " (deleted)" suffix d_path() appends to an unlinked file -- that case
 * stays a candidate rather than reading as "not loaded"; map_files
 * still opens the unlinked file, so it is checked like any other. A plain
 * prefix match let any file named e.g. libvulkan.so.evil stand in for the library.
 * Accepted limit: the name is all there is to go by, and it is the mapped
 * file's own, not that of a symlink it was loaded through. A library whose
 * file has any other name (libEGL.so.1 -> libEGL.so.evil) is not found, and
 * reads as not loaded. */
static int render_lib_name_matches(const char *base, const char *soname,
                                    size_t soname_len)
{
    static const char deleted[] = " (deleted)";
    size_t len = strlen(base), i;

    if (len >= sizeof(deleted) - 1 &&
        strcmp(base + len - (sizeof(deleted) - 1), deleted) == 0)
        len -= sizeof(deleted) - 1;
    if (len < soname_len || strncmp(base, soname, soname_len) != 0)
        return 0;
    if (len == soname_len)
        return 1;
    if (base[soname_len] != '.')
        return 0;
    for (i = soname_len; i < len; i++)          /* a digit after every dot */
        if (!isdigit((unsigned char)base[i]) &&
            (base[i] != '.' || i + 1 == len ||
             !isdigit((unsigned char)base[i + 1])))
            return 0;
    return 1;
}

/* The path of the file mapped at vi. The module cuts it to fit vi->path, which
 * may cut or lose the file's name, so a path that fills it is read again,
 * whole, from map_files. So is one that is missing. Returns NULL if that
 * fails, or else a string in vi or in buf. */
static const char *vma_whole_path(int pid, const struct ac_vma_info *vi,
                                  char *buf, size_t len)
{
    if (!vi->path[0] || strlen(vi->path) >= sizeof(vi->path) - 1) {
        char link[PATH_MAX];
        ssize_t n;

        map_files_path(link, sizeof(link), pid, vi->start, vi->end);
        n = readlink(link, buf, len);
        if (n <= 0 || (size_t)n >= len)
            return NULL;
        buf[n] = '\0';
        return buf;
    }
    return vi->path;
}

/* Single streaming pass over the target's VMAs that collects every
 * executable, file-backed mapping of every AC_RENDER_APIS[] library at
 * once -- one SCAN_BEGIN/SCAN_GET/SCAN_END cycle for all of them,
 * without collecting the (potentially thousands-of-entries) VMA list
 * into memory -- same "don't build a big buffer you don't need"
 * discipline as the rest of this file. results[] must have
 * AC_RENDER_APIS_COUNT entries, index-aligned with AC_RENDER_APIS[].
 * Returns 0 on success, -1 on ioctl failure. */
static int find_render_lib_maps(int pid, struct ac_lib_result *results)
{
    struct ac_scan_begin b;
    size_t soname_lens[AC_RENDER_APIS_COUNT];
    char full[PATH_MAX];
    unsigned int v, k;
    int incomplete;

    for (k = 0; k < AC_RENDER_APIS_COUNT; k++) {
        results[k].n = 0;
        results[k].not_exec = 0;
        results[k].incomplete = 0;
        soname_lens[k] = strlen(AC_RENDER_APIS[k].soname);
    }

    memset(&b, 0, sizeof(b));
    b.pid = pid;
    b.emit_events = 0;
    if (ioctl(dev_fd, AC_IOCTL_SCAN_BEGIN, &b) < 0)
        return -1;
    incomplete = b.truncated || b.n_vmas > AC_MAX_VMAS;
    if (b.n_vmas > AC_MAX_VMAS)
        b.n_vmas = AC_MAX_VMAS;
    for (v = 0; v < b.n_vmas; v++) {
        struct ac_scan_get g;
        struct ac_vma_info *vi;
        const char *path, *base;

        memset(&g, 0, sizeof(g));
        g.pid = pid;
        g.index = v;
        if (ioctl(dev_fd, AC_IOCTL_SCAN_GET, &g) < 0) {
            incomplete = 1;
            break;
        }
        vi = &g.vma;
        if (!vi->is_file)
            continue;
        path = vma_whole_path(pid, vi, full, sizeof(full));
        if (!path) {
            incomplete = 1;     /* it may be any of them */
            continue;
        }
        base = strrchr(path, '/');
        base = base ? base + 1 : path;
        for (k = 0; k < AC_RENDER_APIS_COUNT; k++) {
            struct ac_lib_result *res = &results[k];
            struct ac_render_map *m;
            size_t len;

            if (!render_lib_name_matches(base, AC_RENDER_APIS[k].soname,
                                         soname_lens[k]))
                continue;
            if (!(vi->flags & AC_VM_EXEC)) {
                res->not_exec = 1;
                continue;
            }
            if (res->n >= AC_RENDER_MAX_MAPS) {
                res->incomplete = 1;
                continue;
            }
            m = &res->maps[res->n++];
            m->start = vi->start;
            m->end = vi->end;
            m->offset = vi->offset;
            /* For messages. The end of a long path is what has the name. */
            len = strlen(path);
            if (len < sizeof(m->path))
                snprintf(m->path, sizeof(m->path), "%s", path);
            else
                snprintf(m->path, sizeof(m->path), "...%s",
                         path + len - (sizeof(m->path) - 4));
        }
    }
    (void)ioctl(dev_fd, AC_IOCTL_SCAN_END, NULL); /* END only frees snapshot; failure is non-fatal */
    if (incomplete)
        for (k = 0; k < AC_RENDER_APIS_COUNT; k++)
            results[k].incomplete = 1;
    return 0;
}

/* render_hook_statuses_for(): the single source of truth both the
 * one-shot CLI check and the periodic daemon check build on -- collects
 * every AC_RENDER_APIS[] library's executable mappings in one VMA pass
 * via find_render_lib_maps(), then compares each one that's actually
 * loaded against a freshly-read reference copy. statuses[] must have
 * AC_RENDER_APIS_COUNT entries. Each status is -2 (that library not
 * loaded in this process -- not an error, most processes only use one
 * rendering API), -1 (inconclusive), 0 (clean), or 1 (hooked); libpaths[]
 * (same length, each AC_VMA_PATH bytes) is filled on any non-(-2)
 * status. A library not found in a truncated VMA snapshot is -1, not
 * -2: its mapping may just be past the cut-off. The same goes if the name
 * of some mapped file can't be read. So is one whose file is mapped but
 * nowhere executable: there is no code of it to compare, which is also
 * what replacing all of its text leaves. */
static void render_hook_statuses_for(int pid, int *statuses,
                                      char libpaths[][AC_VMA_PATH])
{
    struct ac_lib_result *results;
    unsigned int k;

    for (k = 0; k < AC_RENDER_APIS_COUNT; k++) {
        libpaths[k][0] = '\0';
        statuses[k] = -1;
    }
    /* ~7 KiB for all three libraries -- heap, not the stack of a
     * function the periodic loop calls per protected process. */
    results = calloc(AC_RENDER_APIS_COUNT, sizeof(*results));
    if (!results)
        return;
    if (find_render_lib_maps(pid, results) == 0) {
        for (k = 0; k < AC_RENDER_APIS_COUNT; k++) {
            if (results[k].n == 0)
                statuses[k] = results[k].incomplete || results[k].not_exec
                              ? -1 : -2;
            else
                statuses[k] = check_render_lib(pid, &results[k],
                                               AC_RENDER_APIS[k].symbol,
                                               libpaths[k]);
        }
    }
    free(results);
}

/* Shared presentation for one (api, symbol) check's result -- used by
 * both check_render_hooks() below (each call prints its own line) so
 * the Vulkan and GLX/OpenGL checks don't duplicate this switch twice.
 * Returns 1 if hooked (so the caller can track "any hook found"), 0
 * otherwise (clean, skipped, or inconclusive -- none of those are a
 * positive detection). */
static int print_render_hook_result(int pid, const char *api_label,
                                     const char *symbol, const char *libpath,
                                     int status)
{
    switch (status) {
    case -2:
        printf("  render-hook check (%s): not loaded in this process, skipping\n",
               api_label);
        return 0;
    case -1:
        printf("  render-hook check (%s): could not verify %s in %s, skipping\n",
               api_label, symbol, libpath[0] ? libpath : "(not located)");
        return 0;
    case 1:
        printf("  [!] render hook (%s): %s in %s (target pid %d) differs\n"
               "      from a freshly-loaded reference copy of the same file --\n"
               "      possible ESP/overlay/render hijack\n",
               api_label, symbol, libpath, pid);
        return 1;
    default:
        printf("  render-hook check (%s): %s clean (%s)\n", api_label, symbol, libpath);
        return 0;
    }
}

/* CLI-facing wrapper for `scan --check-hooks`. A process only using one
 * or two of the APIs above cleanly reports the rest as "not loaded", not
 * an error. */
static int check_render_hooks(int pid)
{
    int statuses[AC_RENDER_APIS_COUNT];
    char libpaths[AC_RENDER_APIS_COUNT][AC_VMA_PATH];
    int hooked = 0;
    unsigned int i;

    printf("  Library symbols parsed in: %s\n", ac_privsep_mode_str());
    render_hook_statuses_for(pid, statuses, libpaths);
    for (i = 0; i < AC_RENDER_APIS_COUNT; i++) {
        if (print_render_hook_result(pid, AC_RENDER_APIS[i].label,
                                      AC_RENDER_APIS[i].symbol,
                                      libpaths[i], statuses[i]))
            hooked = 1;
    }

    return hooked;
}

/* Forward-declared here (defined alongside anon_baseline_check()) so the
 * periodic render-hook check below can use the same generation bracket
 * as the other periodic checks. */
static int proc_same_generation(int pid, unsigned long long st0);

/* Periodic daemon-loop counterpart: silent unless a hook is actually
 * found (matching anon_baseline_check()/check_baselines_periodic()'s
 * style -- a clean or skipped check every cycle for every protected
 * process would be log noise, not signal). A detection here flows
 * through logmsg() at LOG_CRIT, which -- via the ban-pipeline reporting
 * hook in logmsg() -- also reports it if AC_REPORT_URL is configured,
 * with no separate wiring needed.
 *
 * Rising-edge only (issue #73): a persistent hook must not re-report
 * every AC_RENDER_HOOK_CHECK_INTERVAL tick -- that would flood the
 * server's reports table and burn the AC_REPORT_FAIL_THRESHOLD circuit
 * breaker. Slots are keyed by (pid, starttime, api) so a recycled pid
 * never inherits the previous occupant's reported state, and a second
 * API hooking later in the same process still alerts. Same
 * in_use/pid/starttime slot-tracking pattern as g_preload_warned. */
struct ac_renderhook_warned {
    int                pid;
    unsigned long long starttime;       /* always known: callers bracket, see below */
    int                have_starttime;  /* 0 (unknown) always treated as a new generation */
    unsigned int       api;             /* index into AC_RENDER_APIS[] */
    int                in_use;
};
static struct ac_renderhook_warned
    g_renderhook_warned[AC_MAX_PROTS * AC_RENDER_APIS_COUNT];

static void renderhook_warned_forget_stale(const struct ac_prot_list *pl)
{
    unsigned int i, j;

    for (i = 0; i < AC_MAX_PROTS * AC_RENDER_APIS_COUNT; i++) {
        if (!g_renderhook_warned[i].in_use)
            continue;
        for (j = 0; j < pl->count; j++)
            if (pl->items[j].pid == g_renderhook_warned[i].pid)
                break;
        if (j == pl->count)
            g_renderhook_warned[i].in_use = 0;   /* no longer protected */
    }
}

static int renderhook_already_warned(int pid, unsigned long long st0,
                                     unsigned int api)
{
    unsigned int i;

    for (i = 0; i < AC_MAX_PROTS * AC_RENDER_APIS_COUNT; i++) {
        if (!g_renderhook_warned[i].in_use ||
            g_renderhook_warned[i].pid != pid ||
            g_renderhook_warned[i].api != api)
            continue;
        if (!g_renderhook_warned[i].have_starttime ||
            st0 != g_renderhook_warned[i].starttime) {
            /* New generation: the old occupant's warn-once state must not
             * silence the new process's warning. Drop the stale slot; the
             * caller re-checks and re-warns below. */
            g_renderhook_warned[i].in_use = 0;
            return 0;
        }
        return 1;
    }
    return 0;
}

static void renderhook_mark_warned(int pid, unsigned long long st0,
                                   unsigned int api)
{
    unsigned int i, free_slot = AC_MAX_PROTS * AC_RENDER_APIS_COUNT;

    for (i = 0; i < AC_MAX_PROTS * AC_RENDER_APIS_COUNT; i++) {
        if (g_renderhook_warned[i].in_use &&
            g_renderhook_warned[i].pid == pid &&
            g_renderhook_warned[i].api == api)
            return;   /* already_warned() cleared stale generations above;
                       * a match here is this generation, already recorded */
        if (free_slot == AC_MAX_PROTS * AC_RENDER_APIS_COUNT &&
            !g_renderhook_warned[i].in_use)
            free_slot = i;
    }
    if (free_slot != AC_MAX_PROTS * AC_RENDER_APIS_COUNT) {
        g_renderhook_warned[free_slot].pid = pid;
        g_renderhook_warned[free_slot].starttime = st0;
        g_renderhook_warned[free_slot].have_starttime = 1;
        g_renderhook_warned[free_slot].api = api;
        g_renderhook_warned[free_slot].in_use = 1;
    }
}

/* Re-arm on confirmed-clean (status 0 only): a hook that is remediated
 * and later reintroduced in the same (pid, generation) must alert again
 * instead of being suppressed by the earlier rising edge. Only the
 * matching (pid, api) slot is cleared; inconclusive statuses (-1) and
 * not-loaded (-2) leave warn-once state untouched. The caller has
 * already confirmed st0 is still the live generation, so statuses belong
 * to it. */
static void renderhook_clear_warned(int pid, unsigned int api)
{
    unsigned int i;

    for (i = 0; i < AC_MAX_PROTS * AC_RENDER_APIS_COUNT; i++) {
        if (g_renderhook_warned[i].in_use &&
            g_renderhook_warned[i].pid == pid &&
            g_renderhook_warned[i].api == api)
            g_renderhook_warned[i].in_use = 0;
    }
}

static void check_render_hooks_periodic(void)
{
    struct ac_prot_list pl;
    unsigned int i, j, reported;
    int clamped = 0;

    memset(&pl, 0, sizeof(pl));
    if (ioctl(dev_fd, AC_IOCTL_LIST_PROTECTED, &pl) < 0)
        return;
    reported = pl.count;
    pl.count = ac_clamp_prot_count(reported, &clamped);
    if (clamped)
        logmsg(LOG_WARNING,
               "LIST_PROTECTED count %u exceeds max %u in render-hook check; "
               "clamping (module/daemon mismatch?)",
               reported, AC_MAX_PROTS);
    renderhook_warned_forget_stale(&pl);
    for (i = 0; i < pl.count; i++) {
        int statuses[AC_RENDER_APIS_COUNT];
        char libpaths[AC_RENDER_APIS_COUNT][AC_VMA_PATH];
        unsigned long long st0 = 0;

        /* Generation bracket (issue #72): snapshot before the multi-ioctl
         * + /proc/<pid>/mem scan, recheck before reporting, so a pid
         * recycled mid-check can't attribute the previous occupant's
         * bytes to an unrelated new process via the LOG_CRIT ban-pipeline
         * hook. Same pattern as check_ld_preload_periodic(). */
        if (proc_starttime(pl.items[i].pid, &st0) != 0)
            continue;   /* gone before the check; retry next period */
        render_hook_statuses_for(pl.items[i].pid, statuses, libpaths);
        if (!proc_same_generation(pl.items[i].pid, st0))
            continue;   /* exited/reused mid-check: statuses may be another
                         * generation's -- discard, retry next period */
        for (j = 0; j < AC_RENDER_APIS_COUNT; j++) {
            if (statuses[j] == 1) {
                if (renderhook_already_warned(pl.items[i].pid, st0, j))
                    continue;   /* rising edge already reported for this
                                 * (pid, generation, api) */
                logmsg(LOG_CRIT, "pid %d (%.*s): render hook detected in %s "
                           "(%s differs from a freshly-loaded reference copy -- "
                           "possible ESP/overlay/render hijack)",
                           pl.items[i].pid, AC_MAX_COMM, pl.items[i].comm,
                           libpaths[j], AC_RENDER_APIS[j].symbol);
                renderhook_mark_warned(pl.items[i].pid, st0, j);
            } else if (statuses[j] == 0) {
                renderhook_clear_warned(pl.items[i].pid, j);
            }
        }
    }
}

/* Overridable the same way AC_BASELINE_CHECK_INTERVAL is, so test.sh can
 * exercise this on a live kernel without a long real wait. Longer default
 * than the other periodic checks: each protected process with Vulkan
 * and/or GL loaded costs an ELF section-header/symbol-table parse of
 * each library it has, not just a cheap ioctl. */
static int ac_render_hook_check_interval(void)
{
    return ac_env_interval("AC_RENDER_HOOK_CHECK_INTERVAL", 30);
}

/* Full implementations are defined later, alongside the periodic
 * environment-based checks; forward declared here (plus the struct/data
 * the CLI wrappers below need at compile time) so cmd_scan doesn't need
 * that whole section moved above this one. */
/* Large enough for real path lists: XDG_DATA_DIRS on NixOS and some
 * Flatpak/Steam-runtime setups routinely exceeds 512 bytes, and a value
 * that doesn't fit makes the implicit-layer scan inconclusive (#171). */
#define AC_ENVIRON_VAL_LEN 4096

/* Most variables one ac_read_environ_vars() can look up. */
#define AC_ENVIRON_MAX_VARS 8

struct ac_environ_query {
    const char *name;                    /* variable name, no '=' */
    char value[AC_ENVIRON_VAL_LEN];       /* out */
    int found;                            /* out */
    int truncated;                        /* out: value didn't fit in value[] */
    int incomplete;                       /* out: matched entry was cut off by
                                           * environ read truncation, so value
                                           * may be missing trailing bytes */
};

static int ac_read_environ_vars(int pid, struct ac_environ_query *vars,
                                 unsigned int nvars);
/* strerror() for a failed ac_read_environ_vars(). */
static const char *ac_environ_strerror(int err);
static const char *ac_environ_where(void);

/* Why a reported value is only a prefix of the real one. */
enum ac_value_cut {
    AC_CUT_NONE = 0,
    AC_CUT_LENGTH,      /* longer than the value buffer */
    AC_CUT_READ         /* the environ read limit fell inside it */
};

static enum ac_value_cut ac_environ_value_cut(const struct ac_environ_query *q)
{
    if (q->incomplete)
        return AC_CUT_READ;
    return q->truncated ? AC_CUT_LENGTH : AC_CUT_NONE;
}

static int ac_read_ld_preload(int pid, char *out, size_t outsz,
                              enum ac_value_cut *cut);

static const char *const AC_VK_LAYER_ENV_VARS[] = {
    "VK_INSTANCE_LAYERS",
    "VK_LOADER_LAYERS_ENABLE",
    "VK_LAYER_PATH",
    "VK_ADD_LAYER_PATH",
    "VK_IMPLICIT_LAYER_PATH",
    "VK_ADD_IMPLICIT_LAYER_PATH",
    "VK_LOADER_LAYERS_DISABLE",
};
#define AC_VK_LAYER_ENV_VARS_COUNT \
    (sizeof(AC_VK_LAYER_ENV_VARS) / sizeof(AC_VK_LAYER_ENV_VARS[0]))
_Static_assert(AC_VK_LAYER_ENV_VARS_COUNT <= AC_ENVIRON_MAX_VARS,
               "check_vk_layer_env() looks these up in one read");

/* CLI-facing wrapper for `scan --check-preload`. */
static int check_ld_preload(int pid)
{
    char val[AC_ENVIRON_VAL_LEN];
    enum ac_value_cut cut = AC_CUT_NONE;
    int rc = ac_read_ld_preload(pid, val, sizeof(val), &cut);
    int saved_errno = errno;    /* the printf() below may change it */

    printf("  Environment read in: %s\n", ac_environ_where());
    if (rc < 0) {
        printf("  LD_PRELOAD check: could not read /proc/%d/environ (%s)\n",
               pid, ac_environ_strerror(saved_errno));
        return -1;
    }
    if (rc == 0) {
        printf("  LD_PRELOAD check: not set\n");
        return 0;
    }
    printf("  LD_PRELOAD check: %s%s\n"
           "    (informational only -- also used by legitimate overlay/compat\n"
           "     tools like MangoHud, gamemode, gamescope; not a verdict)\n",
           val, cut != AC_CUT_NONE ? " [value cut off]" : "");
    return 1;
}

/* CLI-facing wrapper for `scan --check-vklayers`. Checks every candidate
 * variable in one /proc/<pid>/environ pass (see ac_read_environ_vars()). */
static int check_vk_layer_env(int pid)
{
    struct ac_environ_query vars[AC_VK_LAYER_ENV_VARS_COUNT];
    unsigned int i;
    int rc, saved_errno, found_any = 0;

    for (i = 0; i < AC_VK_LAYER_ENV_VARS_COUNT; i++) {
        memset(&vars[i], 0, sizeof(vars[i]));
        vars[i].name = AC_VK_LAYER_ENV_VARS[i];
    }
    rc = ac_read_environ_vars(pid, vars, AC_VK_LAYER_ENV_VARS_COUNT);
    saved_errno = errno;    /* the printf()s below may change it */
    printf("  Environment read in: %s\n", ac_environ_where());
    for (i = 0; i < AC_VK_LAYER_ENV_VARS_COUNT; i++) {
        if (!vars[i].found)
            continue;
        printf("  Vulkan-layer check: %s=%s%s\n", vars[i].name, vars[i].value,
               ac_environ_value_cut(&vars[i]) != AC_CUT_NONE ?
                   " [value cut off]" : "");
        found_any = 1;
    }
    if (rc < 0) {
        printf("  Vulkan-layer check: could not fully read /proc/%d/environ (%s)%s\n",
               pid, ac_environ_strerror(saved_errno),
               found_any ? " (matches above were still reported)" : "");
        return found_any ? 1 : -1;
    }
    if (!found_any) {
        printf("  Vulkan-layer check: no layer-activation environment variables set\n");
        return 0;
    }
    printf("    (informational only -- also used by legitimate overlay tools\n"
           "     like MangoHud; not a verdict. An implicit layer manifest\n"
           "     dropped into the loader's default search directories needs\n"
           "     no environment variable and is not detected by this check --\n"
           "     see --check-implicit-layers for that)\n");
    return 1;
}

/* Defined later, alongside its own data structures; forward declared so
 * cmd_scan doesn't need that whole section moved above this one. */
static int check_implicit_layers(int pid);

static int cmd_scan(int argc, char **argv)
{
    struct ac_scan_begin b;
    int pid = -1, ref_pid = -1, host_pid, i;
    int do_hash = 0, do_save = 0, do_check = 0, do_hooks = 0, do_preload = 0;
    int do_vklayers = 0, do_implicit = 0;
    char exe[PATH_MAX] = "";
    char *exe_link;
    unsigned int v;
    int mem_fd = -1;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--pid") == 0) {
            if (i + 1 >= argc)
                die("usage: --pid requires a value");
            pid = ac_parse_pid(argv[++i], "--pid");
        } else if (strcmp(argv[i], "--ns-of") == 0) {
            if (i + 1 >= argc)
                die("usage: --ns-of requires a value");
            ref_pid = ac_parse_pid(argv[++i], "--ns-of");
        } else if (strcmp(argv[i], "--hash") == 0)
            do_hash = 1;
        else if (strcmp(argv[i], "--save") == 0)
            do_save = 1;
        else if (strcmp(argv[i], "--check") == 0)
            do_check = 1;
        else if (strcmp(argv[i], "--check-hooks") == 0)
            do_hooks = 1;
        else if (strcmp(argv[i], "--check-preload") == 0)
            do_preload = 1;
        else if (strcmp(argv[i], "--check-vklayers") == 0)
            do_vklayers = 1;
        else if (strcmp(argv[i], "--check-implicit-layers") == 0)
            do_implicit = 1;
    }
    if (do_save && do_check)
        die("--save and --check are mutually exclusive:"
            " --check after --save would only compare a hash against itself");
    if ((do_save || do_check) && !do_hash)
        die("--save/--check require --hash");
    if (pid < 0)
        die("usage: anticheat scan --pid N [--ns-of REFPID] [--hash [--save|--check]] "
            "[--check-hooks] [--check-preload] [--check-vklayers] "
            "[--check-implicit-layers]");

    ac_open();
    memset(&b, 0, sizeof(b));
    b.pid = pid;
    b.ref_pid = ref_pid;
    b.emit_events = 1;
    if (ioctl_ok(AC_IOCTL_SCAN_BEGIN, &b) < 0)
        return 1;

    /* b.resolved_pid, not `pid`, for every /proc/<pid>/... access below:
     * with --ns-of, `pid` is namespace-relative and doesn't name anything
     * in the daemon's (host) /proc at all. Equal to `pid` when --ns-of
     * wasn't given. */
    host_pid = b.resolved_pid;

    printf("scan of pid %d: %u VMA(s), %u executable, %u RWX, %u anon-exec\n",
           pid, b.n_vmas, b.exec_count, b.rwx_count, b.anon_exec_count);
    if (b.anon_exec_count)
        printf("  (anon-exec = executable with no backing file; vdso/vvar are\n"
               "   expected here -- treat a *growing* count across repeated\n"
               "   scans as the signal, not the raw number)\n");
    if (b.truncated)
        printf("  (VMA snapshot truncated at %u entries)\n", AC_MAX_VMAS);

    if (do_hash) {
        char mem_path[64];

        exe_link = proc_exe_path(host_pid);
        if (exe_link)
            snprintf(exe, sizeof(exe), "%s", exe_link);

        /* Opened once here rather than once per VMA inside the loop
         * below: a process can have many executable file-backed VMAs,
         * and they all read through the same /proc/<pid>/mem fd. */
        snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", host_pid);
        mem_fd = open(mem_path, O_RDONLY);
        if (mem_fd < 0)
            fprintf(stderr, "cannot open %s: %s\n", mem_path, strerror(errno));
    }

    /* Single pass over the VMA snapshot: the default print/RWX/anon-exec
     * report and the --hash walk both need "every executable, file-backed
     * VMA", so branch into hash/save/check handling from the same loop
     * instead of re-running AC_IOCTL_SCAN_BEGIN/GET/END a second time to
     * re-walk VMAs already fetched above. */
    for (v = 0; v < b.n_vmas; v++) {
        struct ac_scan_get g;
        struct ac_vma_info *vi;

        memset(&g, 0, sizeof(g));
        g.pid = pid;
        g.index = v;
        if (ioctl(dev_fd, AC_IOCTL_SCAN_GET, &g) < 0)
            break;
        vi = &g.vma;

        if ((vi->flags & AC_VM_EXEC) && (vi->flags & AC_VM_WRITE))
            printf("  [!] RWX [%#llx-%#llx] %s\n",
                   vi->start, vi->end, vi->path[0] ? vi->path : "(anonymous)");
        else if ((vi->flags & AC_VM_EXEC) && !vi->is_file)
            printf("  [?] anon-exec [%#llx-%#llx]\n", vi->start, vi->end);
        else if ((vi->flags & AC_VM_EXEC) && g_verbose)
            printf("  exec [%#llx-%#llx] %s\n",
                   vi->start, vi->end, vi->path[0] ? vi->path : "(anonymous)");

        if (do_hash && (vi->flags & AC_VM_EXEC) && vi->is_file) {
            char hex[65], blpath[PATH_MAX];
            uint64_t size;

            size = vi->end - vi->start;
            if (size > AC_HASH_CAP)
                size = AC_HASH_CAP;
            if (mem_fd < 0 || hash_proc_mem(mem_fd, vi->start, size, hex) < 0) {
                printf("  hash failed for %s\n", vi->path);
                continue;
            }
            baseline_path_for(vi->path, blpath);
            printf("  %s [%#llx..%#llx] (offset %#llx) %s\n",
                   vi->path, vi->start, vi->start + size, vi->offset, hex);

            if (do_save) {
                int rc;

                ac_mkdir_baselines();
                rc = baseline_save_record(blpath, vi->inode, vi->offset,
                                           size, hex);
                if (rc == AC_BASELINE_SAVE_FULL)
                    fprintf(stderr, "cannot save baseline for %s: %s already"
                            " holds the maximum %d segment records\n",
                            vi->path, blpath, AC_BASELINE_MAX_RECORDS);
                else if (rc < 0)
                    fprintf(stderr, "cannot write baseline %s: %s\n",
                            blpath, strerror(errno));
                else
                    printf("    baseline saved: %s\n", blpath);
            }
            if (do_check) {
                struct ac_baseline_rec recs[AC_BASELINE_MAX_RECORDS];
                char bhex[65];
                int legacy = 0, size_mismatch = 0;
                int n = baseline_load_records(blpath, recs, &legacy);

                if (!baseline_find_record(recs, n, vi->inode, vi->offset, size,
                                           bhex, &size_mismatch)) {
                    if (legacy)
                        printf("    legacy-format baseline for %s"
                               " -- re-run --save to regenerate\n", vi->path);
                    else if (size_mismatch)
                        printf("    baseline for %s at offset %#llx was saved"
                               " for a different mapping size (rebuilt or"
                               " remapped?) -- re-run --save\n",
                               vi->path, vi->offset);
                    else
                        printf("    no baseline for %s at offset %#llx"
                               " (run with --save first)\n", vi->path, vi->offset);
                    continue;
                }
                if (strcmp(bhex, hex) != 0)
                    printf("    [ALERT] memory content differs from baseline"
                           " (possible runtime patching)\n");
                else
                    printf("    ok: matches baseline\n");
            }
        }
    }
    ioctl(dev_fd, AC_IOCTL_SCAN_END, NULL);
    if (mem_fd >= 0)
        close(mem_fd);

    if (do_hooks)
        check_render_hooks(host_pid);

    if (do_preload)
        check_ld_preload(host_pid);

    if (do_vklayers)
        check_vk_layer_env(host_pid);

    if (do_implicit)
        check_implicit_layers(host_pid);

    ac_close();
    return 0;
}

/* ------------------------------------------------------------------ */
/* kprobes / ftrace callbacks on syscall entries (#114)                */
/*                                                                      */
/* AC_IOCTL_CHECK_SYSCALLS only reads table slots. A hook that leaves  */
/* the table alone and instead attaches a kprobe or an ftrace callback */
/* to a handler's entry is invisible to it, so list those from the     */
/* kernel's own registries here. Userspace-side and best effort: the   */
/* files need debugfs/tracefs mounted, and a kernel-mode attacker can  */
/* filter them (see THREAT_MODEL.md).                                  */
/* ------------------------------------------------------------------ */
static const char *ac_kprobes_list_path = "/sys/kernel/debug/kprobes/list";
static const char *ac_ftrace_paths[] = {
    "/sys/kernel/tracing/enabled_functions",
    "/sys/kernel/debug/tracing/enabled_functions",
};

/* The syscall wrappers and their inlined-or-not bodies, plus the el0
 * dispatch path every syscall goes through before the table lookup. */
static int is_syscall_entry_sym(const char *sym)
{
    static const char *const prefixes[] = {
        "__arm64_sys_", "__arm64_compat_sys_", "__do_sys_", "__se_sys_",
        "__do_compat_sys_", "__se_compat_sys_",
    };
    static const char *const exact[] = {
        "invoke_syscall", "el0_svc_common", "do_el0_svc", "do_el0_svc_compat",
    };
    size_t i;

    for (i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++)
        if (strncmp(sym, prefixes[i], strlen(prefixes[i])) == 0)
            return 1;
    for (i = 0; i < sizeof(exact) / sizeof(exact[0]); i++)
        if (strcmp(sym, exact[i]) == 0)
            return 1;
    return 0;
}

/* The module's own probes on syscall entries: keep in sync with
 * ac_kprobes[] / ac_kretprobes[] in anticheat_module.c. One probe of the
 * listed type at +0x0 on each of these is ours; anything beyond that is
 * not. The list file names the probed symbol, not the probe's owner, so
 * this is the only way to tell them apart from here. */
static const struct {
    char type;          /* 'k' kprobe, 'r' kretprobe */
    const char *sym;
} ac_own_probes[] = {
    { 'k', "__arm64_sys_ptrace" },
    { 'k', "__arm64_compat_sys_ptrace" },
    { 'k', "__arm64_sys_process_vm_readv" },
    { 'k', "__arm64_compat_sys_process_vm_readv" },
    { 'k', "__arm64_sys_process_vm_writev" },
    { 'k', "__arm64_compat_sys_process_vm_writev" },
    { 'r', "__arm64_sys_execve" },
    { 'r', "__arm64_sys_execveat" },
    { 'r', "__arm64_compat_sys_execve" },
    { 'r', "__arm64_compat_sys_execveat" },
    { 'r', "__arm64_sys_prctl" },
};
#define AC_N_OWN_PROBES (sizeof(ac_own_probes) / sizeof(ac_own_probes[0]))

struct ac_kprobe_scan {
    unsigned int foreign;     /* armed probes on syscall entries, not ours */
    char first[96];           /* "<type> <sym+off>" of the first one */
};

/* Parse /sys/kernel/debug/kprobes/list:
 *   <addr>  <k|r>  <sym>+0x<off>  [<module>] [GONE][DISABLED][OPTIMIZED][FTRACE]
 * Takes a stream so the unit test can feed it canned text. */
static void scan_kprobes_stream(FILE *f, struct ac_kprobe_scan *out)
{
    unsigned char own_seen[AC_N_OWN_PROBES];
    char line[512];

    memset(out, 0, sizeof(*out));
    memset(own_seen, 0, sizeof(own_seen));
    while (fgets(line, sizeof(line), f)) {
        char type[8], symoff[256], *plus;
        int at_entry, mine = 0;
        size_t i;

        if (sscanf(line, "%*s %7s %255s", type, symoff) != 2)
            continue;
        /* Unregistered-in-progress or disarmed: not intercepting anything. */
        if (strstr(line, "[GONE]") || strstr(line, "[DISABLED]"))
            continue;
        plus = strchr(symoff, '+');
        at_entry = !plus || strtoul(plus + 1, NULL, 0) == 0;
        if (plus)
            *plus = '\0';
        if (!is_syscall_entry_sym(symoff))
            continue;
        for (i = 0; at_entry && i < AC_N_OWN_PROBES; i++) {
            if (!own_seen[i] && type[0] == ac_own_probes[i].type &&
                type[1] == '\0' && strcmp(symoff, ac_own_probes[i].sym) == 0) {
                own_seen[i] = 1;
                mine = 1;
                break;
            }
        }
        if (mine)
            continue;
        if (plus)
            *plus = '+';
        if (!out->foreign++)
            snprintf(out->first, sizeof(out->first), "%s %.80s", type, symoff);
    }
}

struct ac_ftrace_scan {
    unsigned int traced;      /* syscall entries with any callback attached */
    unsigned int direct;      /* ...of which a direct-call trampoline (D) */
    unsigned int ipmodify;    /* ...of which may rewrite the return pc (I) */
    char first_ipmodify[96];
};

/* Parse tracefs enabled_functions:
 *   <sym> [[module]] (<count>) R I D O M \ttramp: ...
 * with tab-indented continuation lines. Each flag is a two-character
 * field, a blank then its letter or another blank. A record with no
 * trampoline enabled gets " -><sym>" appended with no tab in between, so
 * the fields are walked one by one and the walk stops at the first thing
 * that is not one: that symbol is arbitrary text, and scanning to the tab
 * would read an I or D out of its name. */
static void scan_ftrace_stream(FILE *f, struct ac_ftrace_scan *out)
{
    char line[1024];

    memset(out, 0, sizeof(*out));
    while (fgets(line, sizeof(line), f)) {
        char sym[256], *p;
        int direct = 0, ipmodify = 0;

        if (line[0] == '\0' || isspace((unsigned char)line[0]))
            continue;
        if (sscanf(line, "%255s", sym) != 1 || !is_syscall_entry_sym(sym))
            continue;
        p = strstr(line, " (");
        if (!p || !(p = strchr(p, ')')))
            continue;
        p++;
        for (; p[0] == ' ' && (p[1] == ' ' ||
                               isupper((unsigned char)p[1])); p += 2) {
            if (p[1] == 'D')
                direct = 1;
            else if (p[1] == 'I')
                ipmodify = 1;
        }
        out->traced++;
        if (direct)
            out->direct++;
        if (ipmodify) {
            if (!out->ipmodify++)
                snprintf(out->first_ipmodify, sizeof(out->first_ipmodify),
                         "%.90s", sym);
        }
    }
}

struct ac_trace_hooks {
    int kprobes_ok;           /* 0: list unreadable, `kp` not meaningful */
    int ftrace_ok;            /* 0: likewise for `ft` */
    struct ac_kprobe_scan kp;
    struct ac_ftrace_scan ft;
};

static void scan_trace_hooks(struct ac_trace_hooks *h)
{
    FILE *f;
    size_t i;

    memset(h, 0, sizeof(*h));
    f = fopen(ac_kprobes_list_path, "r");
    if (f) {
        scan_kprobes_stream(f, &h->kp);
        h->kprobes_ok = !ferror(f);
        fclose(f);
    }
    for (i = 0; i < sizeof(ac_ftrace_paths) / sizeof(ac_ftrace_paths[0]); i++) {
        f = fopen(ac_ftrace_paths[i], "r");
        if (!f)
            continue;
        scan_ftrace_stream(f, &h->ft);
        h->ftrace_ok = !ferror(f);
        fclose(f);
        break;
    }
}

/* ------------------------------------------------------------------ */
/* command: syscalls                                                   */
/* ------------------------------------------------------------------ */
static void print_table_check(unsigned int nr, unsigned int total,
                              unsigned int hooked, int baseline_ready,
                              const char *baseline, const char *current,
                              int mismatch, unsigned int redirected)
{
    printf("  entries examined : %u\n", nr);
    printf("  non-NULL entries : %u\n", total);
    printf("  hooked           : %u\n", hooked);
    if (baseline_ready) {
        printf("  boot baseline    : %s\n", baseline);
        printf("  current checksum : %s%s\n", current,
               mismatch ? " (MISMATCH)" : "");
        printf("  redirected       : %u (in-text handler swap since boot)\n",
               redirected);
    } else {
        printf("  boot baseline    : unavailable (syscall table not located at load)\n");
    }
}

static int cmd_syscalls(void)
{
    struct ac_syscall_check c;
    struct ac_trace_hooks th;
    unsigned int hooked, redirected;
    int mismatch;

    ac_open();
    memset(&c, 0, sizeof(c));
    if (ioctl(dev_fd, AC_IOCTL_CHECK_SYSCALLS, &c) < 0) {
        if (errno == ENODEV)
            fprintf(stderr, "syscall table was not located at module load;"
                    " integrity check unavailable\n");
        else
            fprintf(stderr, "ioctl %#lx failed: %s\n", AC_IOCTL_CHECK_SYSCALLS,
                    strerror(errno));
        return 1;
    }
    printf("syscall table @ %#llx\n", c.table_addr);
    print_table_check(c.nr_syscalls, c.total, c.hooked, c.baseline_ready,
                      c.baseline_sha256, c.current_sha256,
                      c.checksum_mismatch, c.redirected);
    hooked = c.hooked;
    redirected = c.redirected;
    mismatch = c.checksum_mismatch != 0;

    switch (c.compat.state) {
    case AC_COMPAT_TABLE_CHECKED:
        printf("compat (AArch32) syscall table @ %#llx\n", c.compat.table_addr);
        print_table_check(c.compat.nr_syscalls, c.compat.total,
                          c.compat.hooked, 1, c.compat.baseline_sha256,
                          c.compat.current_sha256,
                          c.compat.checksum_mismatch, c.compat.redirected);
        hooked += c.compat.hooked;
        redirected += c.compat.redirected;
        mismatch = mismatch || c.compat.checksum_mismatch;
        break;
    case AC_COMPAT_TABLE_NOT_LOCATED:
        printf("compat (AArch32) syscall table: NOT LOCATED -- 32-bit syscall"
               " hooks are not checked\n");
        break;
    default:
        printf("compat (AArch32) syscall table: none (kernel built without"
               " CONFIG_COMPAT)\n");
        break;
    }

    scan_trace_hooks(&th);
    printf("probes on syscall entries\n");
    if (th.kprobes_ok) {
        printf("  foreign kprobes  : %u", th.kp.foreign);
        if (th.kp.foreign)
            printf(" (first: %s)", th.kp.first);
        printf("\n");
    } else {
        printf("  foreign kprobes  : unavailable (cannot read %s)\n",
               ac_kprobes_list_path);
    }
    if (th.ftrace_ok) {
        printf("  ftrace callbacks : %u (%u direct-call, %u IPMODIFY)\n",
               th.ft.traced, th.ft.direct, th.ft.ipmodify);
    } else {
        printf("  ftrace callbacks : unavailable (cannot read %s)\n",
               ac_ftrace_paths[0]);
    }
    if ((th.kprobes_ok && th.kp.foreign) || (th.ftrace_ok && th.ft.traced))
        printf("  note             : tracing tools (bpftrace, perf, ftrace) attach"
               " these too; only IPMODIFY counts toward the result\n");

    if (!hooked && !redirected && !mismatch &&
        !(th.ftrace_ok && th.ft.ipmodify))
        printf("  result           : OK — no hooks detected\n");
    else {
        if (hooked)
            printf("  result           : COMPROMISED — syscall hooks present!\n");
        if (redirected)
            printf("  result           : COMPROMISED — in-text syscall redirect(s) present!\n");
        if (mismatch && !hooked && !redirected)
            printf("  result           : COMPROMISED — syscall checksum mismatch"
                   " (handler churn not caught by per-slot checks)!\n");
        if (th.ftrace_ok && th.ft.ipmodify)
            printf("  result           : COMPROMISED — IPMODIFY ftrace hook on"
                   " syscall entry %s!\n", th.ft.first_ipmodify);
        return 2;
    }
    ac_close();
    return 0;
}

/* ------------------------------------------------------------------ */
/* command: modules                                                    */
/* ------------------------------------------------------------------ */
/* Shared /proc/modules cross-check for the `modules` command and the
 * periodic monitor.  The name table is static (256 KiB): the daemon is
 * single-threaded, and a stack array that large is fragile under small
 * ulimit -s / LimitSTACK=.  Returns the hidden-module count, or -1 if the
 * check could not be completed (kernel-side walk failure, over-cap
 * MODS_BEGIN count, or the /proc/modules table unreadable/truncated) so
 * "could not complete the check" stays distinguishable from
 * "checked, found nothing". */
#define AC_MAX_PROC_MODS 4096
static char proc_names[AC_MAX_PROC_MODS][AC_MOD_NAME_LEN];

static long collect_proc_modules(unsigned int cap)
{
    FILE *f = fopen("/proc/modules", "r");
    char line[256];
    unsigned int n = 0;

    if (!f)
        return -1;
    /* Check the cap *before* reading: with the read first, the iteration
     * that fills the table would consume (and discard) the first excess
     * line in the loop condition, so the truncation probe below would see
     * EOF and mistake "cap + 1 entries" for exactly cap. */
    while (n < cap && fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%63s", proc_names[n]) == 1)
            n++;
    }
    if (n == cap) {
        /* The loop above stops consuming input once the table is full, so
         * probe for one more line to distinguish "exactly cap entries"
         * from "cap entries and counting". Entries past the cap would
         * otherwise be absent from the name table and miscounted as
         * hidden (false positives). */
        if (fgets(line, sizeof(line), f) != NULL) {
            fclose(f);
            return -1;
        }
    }
    /* A stream error (not EOF) also truncates the table: reporting the
     * partial names as a complete list would miscount the unread modules
     * as hidden, so fail inconclusive. */
    if (ferror(f)) {
        fclose(f);
        return -1;
    }
    fclose(f);
    return (long)n;
}

/* Names from the last kernel-side walk, kept for the /sys/module
 * cross-check below. */
static char kmod_names[AC_MAX_MODS][AC_MOD_NAME_LEN];
static unsigned int kmod_count;

static int kmod_listed(const char *name)
{
    unsigned int i;

    for (i = 0; i < kmod_count; i++)
        if (strcmp(kmod_names[i], name) == 0)
            return 1;
    return 0;
}

/* Re-walk the kernel list into kmod_names[]. 0 on success, -1 if the walk
 * failed or hit the cap (same at-cap reasoning as crosscheck_modules()). */
static int kmod_rewalk(void)
{
    unsigned int count, i;
    int rc = 0;

    kmod_count = 0;
    if (ioctl(dev_fd, AC_IOCTL_MODS_BEGIN, &count) < 0)
        return -1;
    if (count >= AC_MAX_MODS)
        rc = -1;
    for (i = 0; rc == 0 && i < count; i++) {
        struct ac_mod_get g;

        memset(&g, 0, sizeof(g));
        g.index = i;
        if (ioctl(dev_fd, AC_IOCTL_MODS_GET, &g) < 0) {
            rc = -1;
            break;
        }
        snprintf(kmod_names[kmod_count++], AC_MOD_NAME_LEN, "%s", g.mod.name);
    }
    (void)ioctl(dev_fd, AC_IOCTL_MODS_END, NULL);
    return rc;
}

/*
 * The reverse cross-check (#114). The kernel-side walk follows the module
 * list, so a module that list_del()s itself drops out of it and out of
 * /proc/modules at once -- both sides agree and the check above sees
 * nothing. Its kobject is a separate structure though, and the usual
 * list_del-only hide leaves /sys/module/<name> behind.
 *
 * Only a loadable, fully loaded module counts: `initstate` reads "live"
 * (built-in modules with parameters have a directory but no initstate;
 * one mid-load or mid-unload reads "coming"/"going") and it has a .text
 * section. That mirrors what the kernel-side walk reports (LIVE, non-empty
 * text), so a module it skips on purpose is not mistaken for a hidden one.
 * That includes anticheat.ko itself: the walk starts from its own list
 * node, so it reports every module but the one doing the walking.
 */
static const char *ac_sysfs_module_dir = "/sys/module";
#define AC_OWN_MODULE_NAME "anticheat"   /* obj-m in the Makefile */

static int sysfs_module_live(const char *dir, const char *name)
{
    char path[PATH_MAX], state[16];
    FILE *f;
    int live;

    if (snprintf(path, sizeof(path), "%s/%s/initstate", dir, name) >=
        (int)sizeof(path))
        return 0;
    f = fopen(path, "r");
    if (!f)
        return 0;
    live = fgets(state, sizeof(state), f) && strcmp(state, "live\n") == 0;
    fclose(f);
    if (!live)
        return 0;
    if (snprintf(path, sizeof(path), "%s/%s/sections/.text", dir, name) >=
        (int)sizeof(path))
        return 0;
    return access(path, F_OK) == 0;
}

#define AC_MAX_UNLISTED 32

/* Live /sys/module entries the kernel walk in kmod_names[] did not report.
 * Returns how many (names in `out`), or -1 if the directory could not be
 * read or more than `cap` turned up -- that many at once means the two
 * views are out of step, not that many modules are hidden. */
static long collect_unlisted_modules(const char *dir,
                                     char out[][AC_MOD_NAME_LEN],
                                     unsigned int cap)
{
    DIR *d = opendir(dir);
    struct dirent *de;
    unsigned int n = 0;

    if (!d)
        return -1;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.' || strlen(de->d_name) >= AC_MOD_NAME_LEN)
            continue;
        if (strcmp(de->d_name, AC_OWN_MODULE_NAME) == 0)
            continue;
        if (kmod_listed(de->d_name) || !sysfs_module_live(dir, de->d_name))
            continue;
        if (n == cap) {
            closedir(d);
            return -1;
        }
        snprintf(out[n++], AC_MOD_NAME_LEN, "%s", de->d_name);
    }
    closedir(d);
    return (long)n;
}

/* Count of modules live in /sys/module but absent from the kernel module
 * list, or -1 if inconclusive. Expects kmod_names[] from a walk that just
 * completed. A module finishing its load between that walk and the
 * directory read looks exactly like a hidden one, so every candidate is
 * confirmed against a second walk before it counts. */
static long crosscheck_sysfs_modules(int verbose)
{
    static char cand[AC_MAX_UNLISTED][AC_MOD_NAME_LEN];
    long n = collect_unlisted_modules(ac_sysfs_module_dir, cand,
                                      AC_MAX_UNLISTED);
    long i, unlisted = 0;

    if (n < 0) {
        logmsg(LOG_WARNING, "crosscheck_modules: could not cross-check %s "
               "-- result inconclusive", ac_sysfs_module_dir);
        if (verbose)
            printf("could not cross-check %s -- result inconclusive\n",
                   ac_sysfs_module_dir);
        return -1;
    }
    if (n > 0 && kmod_rewalk() < 0) {
        logmsg(LOG_WARNING, "crosscheck_modules: kernel module list re-walk "
               "failed -- %s cross-check inconclusive", ac_sysfs_module_dir);
        if (verbose)
            printf("kernel module list re-walk failed -- %s cross-check "
                   "inconclusive\n", ac_sysfs_module_dir);
        return -1;
    }
    for (i = 0; i < n; i++) {
        if (kmod_listed(cand[i]) ||
            !sysfs_module_live(ac_sysfs_module_dir, cand[i]))
            continue;
        unlisted++;
        if (verbose)
            printf("  %-20s [IN %s BUT MISSING FROM THE KERNEL MODULE LIST!]\n",
                   cand[i], ac_sysfs_module_dir);
    }
    if (verbose)
        printf("unlisted modules: %ld\n", unlisted);
    return unlisted;
}

/* *unlisted gets the reverse (/sys/module) result: a count, or -1 when
 * that half was inconclusive or the forward walk never completed. */
static long crosscheck_modules(int verbose, long *unlisted)
{
    unsigned int count, i, hidden = 0, proc_count;
    long proc_count_r;
    int walk_failed = 0;

    *unlisted = -1;
    kmod_count = 0;
    if (ioctl(dev_fd, AC_IOCTL_MODS_BEGIN, &count) < 0)
        return -1;
    /* Fail inconclusive, not truncated: the walk below can only visit the
     * first AC_MAX_MODS indices, but MODS_BEGIN reports a bare count with
     * no truncation flag (ac_build_mod_snapshot() breaks at n >=
     * AC_MAX_MODS), so count == AC_MAX_MODS is ambiguous -- exactly full
     * or truncated -- and indistinguishable from here. Treat at-cap as
     * inconclusive too: a legitimate exactly-at-cap module list is
     * unrealistic (typical systems load a few hundred modules) and the
     * failure direction is safe (warning, never a clean verdict). */
    if (count >= AC_MAX_MODS) {
        (void)ioctl(dev_fd, AC_IOCTL_MODS_END, NULL);
        logmsg(LOG_WARNING, "crosscheck_modules: kernel reported %u modules "
               "(max %u) -- result inconclusive", count, AC_MAX_MODS);
        return -1;
    }
    proc_count_r = collect_proc_modules(AC_MAX_PROC_MODS);
    if (proc_count_r < 0) {
        /* Can't rule out "hidden" vs "we just couldn't read the visible
         * list": proceeding as if the list were empty would flag every
         * kernel-reported module as hidden, and proceeding as if it were
         * complete would report clean on a truncated table. Inconclusive. */
        (void)ioctl(dev_fd, AC_IOCTL_MODS_END, NULL);
        logmsg(LOG_WARNING, "crosscheck_modules: could not read "
               "/proc/modules -- result inconclusive");
        if (verbose)
            printf("could not read /proc/modules -- result inconclusive\n");
        return -1;
    }
    proc_count = (unsigned int)proc_count_r;
    if (verbose)
        printf("%u modules in kernel list:\n", count);
    for (i = 0; i < count; i++) {
        struct ac_mod_get g;
        unsigned int j;
        int visible = 0;

        memset(&g, 0, sizeof(g));
        g.index = i;
        /* A transient failure mid-walk would otherwise fall through to
         * the success return below, letting modules later in the kernel
         * list go silently unchecked and reporting a truncated walk as a
         * clean verdict. Flag it so the caller reports inconclusive
         * instead of clean (same discipline as find_libs_by_basenames). */
        if (ioctl(dev_fd, AC_IOCTL_MODS_GET, &g) < 0) {
            walk_failed = 1;
            break;
        }
        snprintf(kmod_names[kmod_count++], AC_MOD_NAME_LEN, "%s", g.mod.name);
        for (j = 0; j < proc_count; j++) {
            if (strcmp(proc_names[j], g.mod.name) == 0) {
                visible = 1;
                break;
            }
        }
        if (verbose)
            printf("  %-20s size=%-10llu state=%u %s\n",
                   g.mod.name, g.mod.size, g.mod.state,
                   visible ? "" : "[HIDDEN FROM /proc/modules!]");
        if (!visible)
            hidden++;
    }
    (void)ioctl(dev_fd, AC_IOCTL_MODS_END, NULL);
    if (walk_failed) {
        logmsg(LOG_WARNING, "crosscheck_modules: kernel module walk failed "
               "at index %u/%u -- result inconclusive", i, count);
        return -1;
    }
    if (verbose)
        printf("hidden modules: %u\n", hidden);
    *unlisted = crosscheck_sysfs_modules(verbose);
    return (long)hidden;
}

static int cmd_modules(void)
{
    long hidden, unlisted;

    ac_open();
    hidden = crosscheck_modules(1, &unlisted);
    ac_close();
    if (hidden < 0)
        return 1;
    if (hidden || unlisted > 0)
        return 2;
    return unlisted < 0 ? 1 : 0;
}

/* ------------------------------------------------------------------ */
/* command: vmcheck                                                    */
/* ------------------------------------------------------------------ */
/* A purely-userspace signal that the OS itself (not any specific
 * process) is running inside a virtual machine: the DMI/SMBIOS strings
 * under /sys/class/dmi/id/, which already return the real,
 * authoritative firmware answer to any process on the machine, so
 * routing this through anticheat_module.c would add ioctl surface for
 * no security benefit -- same reasoning as the LD_PRELOAD/Vulkan-layer
 * checks above, which are also pure userspace reads. (AArch64 has no
 * CPUID-style hypervisor signal, so this check is DMI-only.)
 *
 * Heuristic like those checks too: running in a VM is completely normal
 * for plenty of legitimate reasons (cloud gaming, CI, testing,
 * GPU-passthrough streaming rigs), so this is never wired into the ban
 * pipeline -- see cmd_start()'s call site, which logs at
 * LOG_WARNING/LOG_INFO, never LOG_ALERT/LOG_CRIT.
 *
 * Known, unavoidable limitation: a hypervisor can be explicitly
 * configured to override the DMI strings below (QEMU's -smbios flag).
 * That defeats the check -- a property of the technique itself,
 * not a bug to fix (see THREAT_MODEL.md's "Explicitly out of scope").
 */

static int read_dmi_field(const char *name, char *out, size_t outsz)
{
    char path[64];
    FILE *f;
    size_t n;

    out[0] = '\0';
    snprintf(path, sizeof(path), "/sys/class/dmi/id/%s", name);
    f = fopen(path, "r");
    if (!f)
        return -1;
    if (!fgets(out, (int)outsz, f)) {
        fclose(f);
        return -1;
    }
    fclose(f);
    n = strlen(out);
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r'))
        out[--n] = '\0';
    return 0;
}

/* DMI/SMBIOS-string check: sys_vendor/product_name/board_vendor are
 * typically world-readable (unlike product_uuid/serial_number, which
 * are root-only and deliberately not read here -- nothing here needs
 * them); a permission or read failure just leaves that field empty
 * rather than failing the whole check. "Microsoft Corporation" is
 * matched only in combination with product_name containing "Virtual
 * Machine" (Hyper-V's actual value), not on sys_vendor alone -- real
 * Microsoft Surface hardware also reports sys_vendor=Microsoft
 * Corporation and would otherwise be a false positive. Returns 1 (and
 * fills `out` with which vendor/field matched) if any known VM
 * signature is found, 0 otherwise. */
static int detect_hypervisor_dmi(char *out, size_t outsz)
{
    char sys_vendor[128];
    char product_name[128];
    char board_vendor[128];

    read_dmi_field("sys_vendor", sys_vendor, sizeof(sys_vendor));
    read_dmi_field("product_name", product_name, sizeof(product_name));
    read_dmi_field("board_vendor", board_vendor, sizeof(board_vendor));

    if (out && outsz)
        out[0] = '\0';

    if (strstr(sys_vendor, "QEMU") || strstr(product_name, "QEMU")) {
        snprintf(out, outsz, "QEMU (sys_vendor=\"%s\")", sys_vendor);
        return 1;
    }
    if (strstr(sys_vendor, "VMware")) {
        snprintf(out, outsz, "VMware (sys_vendor=\"%s\")", sys_vendor);
        return 1;
    }
    if (strstr(sys_vendor, "innotek GmbH") || strstr(product_name, "VirtualBox")) {
        snprintf(out, outsz, "VirtualBox (sys_vendor=\"%s\")", sys_vendor);
        return 1;
    }
    if (strcmp(sys_vendor, "Microsoft Corporation") == 0 &&
        strstr(product_name, "Virtual Machine")) {
        snprintf(out, outsz, "Hyper-V (product_name=\"%s\")", product_name);
        return 1;
    }
    if (strstr(sys_vendor, "Xen")) {
        snprintf(out, outsz, "Xen (sys_vendor=\"%s\")", sys_vendor);
        return 1;
    }
    if (strstr(sys_vendor, "Parallels")) {
        snprintf(out, outsz, "Parallels (sys_vendor=\"%s\")", sys_vendor);
        return 1;
    }
    if (strstr(sys_vendor, "Google")) {
        snprintf(out, outsz, "Google Compute Engine (sys_vendor=\"%s\")", sys_vendor);
        return 1;
    }
    if (strstr(sys_vendor, "Amazon EC2") || strstr(board_vendor, "Amazon EC2")) {
        snprintf(out, outsz, "Amazon EC2 (sys_vendor=\"%s\")", sys_vendor);
        return 1;
    }
    if (strstr(product_name, "Bochs")) {
        snprintf(out, outsz, "Bochs (product_name=\"%s\")", product_name);
        return 1;
    }
    return 0;
}

static int cmd_vmcheck(void)
{
    char dmi_desc[192];
    int dmi_hit;

    dmi_hit = detect_hypervisor_dmi(dmi_desc, sizeof(dmi_desc));

    printf("VM/hypervisor check:\n");
    if (dmi_hit)
        printf("  DMI/SMBIOS strings   : %s\n", dmi_desc);
    else
        printf("  DMI/SMBIOS strings   : no known VM vendor string found\n");

    if (dmi_hit) {
        printf("  result               : running inside a virtual machine\n"
               "    (informational only -- common for entirely legitimate\n"
               "     reasons: cloud gaming, CI, testing, GPU-passthrough\n"
               "     streaming rigs. Not a verdict -- and not something a\n"
               "     hypervisor configured to hide this signature would\n"
               "     even show here. See THREAT_MODEL.md.)\n");
    } else {
        printf("  result               : no hypervisor detected\n");
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* command: events                                                     */
/* ------------------------------------------------------------------ */

/* Clamp a module-supplied event count to the events[] array we actually
 * own (issue #85). The kernel bounds it today, but the daemon already
 * treats a stale/mismatched module as an expected condition (see the
 * AC_IOCTL_VERSION handshake in cmd_start()), so el.count is a trust
 * boundary, not a plain field -- and the old `(int)el.count` loop bound
 * made it worse: a count past INT_MAX cast negative and silently
 * dropped every event, while 65..INT_MAX read off the end of a stack
 * object. Returns the usable count; sets *clamped when the clamp bit,
 * which callers report -- it means the module is not the one the
 * handshake thinks it is. */
static unsigned int ac_clamp_event_count(unsigned int count, int *clamped)
{
    if (count > AC_MAX_EVENTS) {
        *clamped = 1;
        return AC_MAX_EVENTS;
    }
    *clamped = 0;
    return count;
}

/* Drop-delta gate for the monitor loop's ring-overflow signal (issue
 * #109). el.dropped is the kernel's cumulative count of events lost to
 * ring overflow; the loop must notice when it grows between drains, or
 * a burst of FORK/EXEC/EXIT noise can push the one PTRACE/SYSCALL_HOOK
 * event that matters out of the ring with nobody seeing the daemon go
 * blind. Pure (no ioctl), so it's unit-testable -- see
 * test/daemon_reporting_test.c. Returns the number of newly-dropped
 * events since the last call and updates *last. A counter reset
 * (cur < *last, e.g. module reload) treats the current value itself as
 * the delta rather than wrapping around the unsigned range. */
static unsigned int ring_drop_delta(unsigned int cur, unsigned int *last)
{
    unsigned int delta = (cur >= *last) ? cur - *last : cur;

    *last = cur;
    return delta;
}

/* Issue #115: the module's fork-inheritance, exec-rekey and
 * PR_SET_PTRACER tracking all run from kretprobes, and a hit the
 * kretprobe core has no free instance for is skipped with nothing but a
 * counter to show for it. Warn when those counters (struct ac_status,
 * cumulative since module load) grow between polls -- the first poll
 * reports whatever was already lost before this daemon started.
 * LOG_WARNING, not LOG_CRIT, for the same reason as the ring-overflow
 * warning: it's an operational signal that coverage was lost, not a
 * detection to auto-file into the ban pipeline. */
static void check_kretprobe_missed_periodic(void)
{
    static unsigned int last_fork, last_exec, last_prctl;
    struct ac_status st;
    unsigned int d;

    if (ioctl(dev_fd, AC_IOCTL_STATUS, &st) < 0)
        return;
    d = ring_drop_delta(st.fork_missed, &last_fork);
    if (d)
        logmsg(LOG_WARNING,
               "kernel missed %u fork return probe(s) since last check -- "
               "children of a protected process may not have inherited "
               "protection", d);
    d = ring_drop_delta(st.exec_missed, &last_exec);
    if (d)
        logmsg(LOG_WARNING,
               "kernel missed %u exec return probe(s) since last check -- "
               "a protected process may have lost protection across "
               "execve()", d);
    d = ring_drop_delta(st.prctl_missed, &last_prctl);
    if (d)
        logmsg(LOG_WARNING,
               "kernel missed %u prctl return probe(s) since last check -- "
               "a PR_SET_PTRACER nomination may not have been recorded", d);
}

static int cmd_events(int argc, char **argv)
{
    int watch = 0, i;

    for (i = 0; i < argc; i++)
        if (strcmp(argv[i], "--watch") == 0)
            watch = 1;

    ac_open();
    for (;;) {
        struct ac_event_list el;
        unsigned int nev, k;
        int clamped = 0;

        memset(&el, 0, sizeof(el));
        if (ioctl_ok(AC_IOCTL_GET_EVENTS, &el) < 0)
            return 1;
        nev = ac_clamp_event_count(el.count, &clamped);
        if (clamped)
            fprintf(stderr,
                    "warning: GET_EVENTS count %u exceeds max %u; clamping "
                    "(module/daemon mismatch?)\n",
                    el.count, AC_MAX_EVENTS);
        for (k = 0; k < nev; k++)
            print_event(&el.events[k]);
        if (el.dropped)
            printf("(ring dropped %u events)\n", el.dropped);
        if (!watch)
            break;
        usleep(200000);
    }
    ac_close();
    return 0;
}

/* ------------------------------------------------------------------ */
/* command: lock / unlock                                              */
/* ------------------------------------------------------------------ */
static int cmd_lock(int lock)
{
    ac_open();
    if (ioctl_ok(lock ? AC_IOCTL_LOCK : AC_IOCTL_UNLOCK, NULL) < 0)
        return 1;
    printf("module %s (rmmod will %s while pinned)\n",
           lock ? "pinned" : "unpinned",
           lock ? "fail" : "succeed");
    ac_close();
    return 0;
}

/* ------------------------------------------------------------------ */
/* command: start (monitoring daemon)                                  */
/* ------------------------------------------------------------------ */
static void sig_handler(int sig)
{
    (void)sig;
    g_stop = 1;
}

static int check_syscalls_periodic(void)
{
    /* Rising-edge state for a checksum-only compromise -- see below. */
    static int checksum_only_reported, compat_checksum_only_reported;
    static int compat_unlocated_reported;
    struct ac_syscall_check c;

    memset(&c, 0, sizeof(c));
    if (ioctl(dev_fd, AC_IOCTL_CHECK_SYSCALLS, &c) < 0)
        return -1;
    /* Don't log hooked/redirected here: the kernel only emits
     * AC_EV_SYSCALL_HOOK / AC_EV_SYSCALL_REDIRECT into the event ring on
     * a rising edge (a new hook or in-text handler swap, not one already
     * reported), and the main loop's ring drain already logs both at
     * LOG_CRIT. Logging them here too would re-report the same
     * persistent hook/redirect at CRIT on every poll (see #52).
     *
     * checksum_mismatch has no matching kernel event, though: it exists
     * specifically to catch handler churn the per-slot walk (and so
     * those two events) didn't individually flag -- see anticheat.h's
     * comment on the field. Without a report here, that case is
     * detected by the kernel every 5s but never logged or acted on by
     * the daemon at all. Track our own rising edge so it's reported
     * once per transition, same rationale as #52.
     */
    if (c.checksum_mismatch && !c.hooked && !c.redirected) {
        if (!checksum_only_reported)
            logmsg(LOG_CRIT, "syscall table checksum mismatch: boot=%s "
                   "current=%s (handler churn not individually flagged)",
                   c.baseline_sha256, c.current_sha256);
        checksum_only_reported = 1;
    } else {
        checksum_only_reported = 0;
    }
    /* Same for the AArch32 table (#114); its per-slot events arrive
     * through the ring as "compat_syscall[n] ...". */
    if (c.compat.state == AC_COMPAT_TABLE_CHECKED &&
        c.compat.checksum_mismatch && !c.compat.hooked &&
        !c.compat.redirected) {
        if (!compat_checksum_only_reported)
            logmsg(LOG_CRIT, "compat syscall table checksum mismatch: boot=%s "
                   "current=%s (handler churn not individually flagged)",
                   c.compat.baseline_sha256, c.compat.current_sha256);
        compat_checksum_only_reported = 1;
    } else {
        compat_checksum_only_reported = 0;
    }
    if (c.compat.state == AC_COMPAT_TABLE_NOT_LOCATED &&
        !compat_unlocated_reported) {
        logmsg(LOG_WARNING, "compat syscall table was not located at module "
               "load: AArch32 syscall hooks are not checked");
        compat_unlocated_reported = 1;
    }
    return (int)(c.hooked + c.compat.hooked);
}

/* Rising-edge gate for the periodic hidden-module check (issue #108).
 * check_modules_periodic() runs every 10s, and without dedup one
 * persistent hidden module re-reports at LOG_CRIT on every tick -- 6
 * reports/min against one client_id, filling --max-reports-per-client
 * and eating the server's rate-limit budget (see also #110). Same
 * discipline as the baseline/render-hook dedup (#73): report the
 * transition, not the state.
 *
 * Pure (no ioctl), so it's unit-testable -- see
 * test/daemon_reporting_test.c. Returns 1 when the caller should
 * log+report this walk. *last_reported tracks the last reported hidden
 * count, 0 meaning nothing outstanding (re-armed). An inconclusive walk
 * (hidden < 0, see #76) reports nothing and leaves *last_reported
 * untouched, the same as the render-hook re-arm logic. Only growth
 * re-reports: a shrinking-but-nonzero count lowers the watermark
 * silently, so a later regrowth alerts again. (Set-level "changed but
 * same size" detection would need crosscheck_modules() to return the
 * hidden names, not just a count -- a swap that keeps the count flat
 * stays silent; the count is the actionable signal available here.) */
static int hidden_modules_rising_edge(long hidden, long *last_reported)
{
    if (hidden < 0)
        return 0;
    if (hidden == 0) {
        *last_reported = 0;   /* confirmed clean: re-arm */
        return 0;
    }
    if (hidden > *last_reported) {
        *last_reported = hidden;
        return 1;
    }
    *last_reported = hidden;
    return 0;
}

static int check_modules_periodic(void)
{
    /* Rising-edge state for the hidden-module verdict -- same discipline
     * as the baseline/render-hook dedup (#73) and the checksum-only edge
     * above. Without it, one persistent hidden module re-reports at
     * LOG_CRIT on every 10s tick (6 reports/min against one client_id,
     * filling --max-reports-per-client and eating the server's
     * rate-limit budget -- see #110). */
    static long last_reported_hidden, last_reported_unlisted;
    long unlisted;
    long hidden = crosscheck_modules(0, &unlisted);

    if (hidden < 0)
        return -1;   /* inconclusive (#76): leave the edge untouched */
    if (hidden_modules_rising_edge(hidden, &last_reported_hidden))
        logmsg(LOG_CRIT, "%ld module(s) hidden from /proc/modules", hidden);
    /* The reverse direction (#114); -1 leaves its edge untouched too. */
    if (hidden_modules_rising_edge(unlisted, &last_reported_unlisted))
        logmsg(LOG_CRIT, "%ld module(s) present in /sys/module but missing "
               "from the kernel module list", unlisted);
    return (int)hidden;
}

/* Periodic kprobe/ftrace scan of the syscall entries (#114). Severity
 * follows what the attachment can do and how often it is innocent:
 * IPMODIFY exists to divert the traced function (livepatch, and the usual
 * ftrace-hook rootkit recipe) and nothing routine sets it on a syscall
 * entry, so that is a detection. A kprobe or a plain/direct-call ftrace
 * callback is what bpftrace, perf and BPF fentry programs attach all day,
 * so those are warnings for an operator, not reports. Rising edge on each
 * count, same as the module check above. */
static void check_trace_hooks_periodic(void)
{
    static long last_kprobes, last_traced, last_ipmodify;
    static int unavailable_reported;
    struct ac_trace_hooks th;

    scan_trace_hooks(&th);
    if ((!th.kprobes_ok || !th.ftrace_ok) && !unavailable_reported) {
        logmsg(LOG_WARNING, "syscall-entry probe scan incomplete: kprobes "
               "list %s, ftrace enabled_functions %s (debugfs/tracefs not "
               "mounted or locked down?)",
               th.kprobes_ok ? "ok" : "unreadable",
               th.ftrace_ok ? "ok" : "unreadable");
        unavailable_reported = 1;
    }
    if (th.kprobes_ok &&
        hidden_modules_rising_edge(th.kp.foreign, &last_kprobes))
        logmsg(LOG_WARNING, "%u foreign kprobe(s) on syscall entries "
               "(first: %s)", th.kp.foreign, th.kp.first);
    if (th.ftrace_ok) {
        if (hidden_modules_rising_edge(th.ft.traced, &last_traced))
            logmsg(LOG_WARNING, "%u syscall entr%s with ftrace callbacks "
                   "attached (%u direct-call)", th.ft.traced,
                   th.ft.traced == 1 ? "y" : "ies", th.ft.direct);
        if (hidden_modules_rising_edge(th.ft.ipmodify, &last_ipmodify))
            logmsg(LOG_CRIT, "%u IPMODIFY ftrace hook(s) on syscall entries "
                   "(first: %s)", th.ft.ipmodify, th.ft.first_ipmodify);
    }
}

/* Per-pid baseline for AC_EV_ANON_EXEC-style detection: vdso/vvar are
 * anonymous+executable from process start and never change, so recording
 * whatever count we see on a pid's *first* scan as its baseline and only
 * alerting when the count later grows cleanly separates "always there"
 * kernel mappings from code that gets mapped in after we started watching
 * -- without needing to identify vdso/vvar by name in the kernel (which
 * would need arch-specific, harder-to-verify code; see the discussion in
 * anticheat.h). Slots are keyed by (pid, starttime) -- the /proc starttime
 * (stat field 22, via proc_starttime()) identifies the process generation,
 * so a recycled pid number never inherits the previous occupant's
 * baseline: the new process's own baseline is (re-)established on its
 * first scan, same as any newly-protected pid (issue #10).
 *
 * Binding scan data to a slot needs the generation to hold across the
 * scan itself: every periodic check below reads the starttime before
 * scanning and confirms it with proc_same_generation() right after. If
 * either read fails or the generation changed mid-scan the result is
 * discarded and retried next period, so one generation's scan data is
 * never stored under another's identity. Residual: same-tick pid
 * recycling (starttime granularity is jiffies), negligible -- same
 * accepted residual as the protect --pid pinning. A slot with unknown
 * generation (have_starttime == 0, only possible if a future path
 * inserts without one) is always treated as a new generation: the safe
 * direction is re-baseline/re-warn, never compare. */
/* Confirm pid still has starttime st0 (reread after a scan): 0 means it
 * exited, was reused, or went unreadable mid-scan. */
static int proc_same_generation(int pid, unsigned long long st0)
{
    unsigned long long st1;

    return proc_starttime(pid, &st1) == 0 && st1 == st0;
}
struct ac_anon_baseline {
    int                pid;
    unsigned long long starttime;       /* /proc stat field 22, always known (see above) */
    int                have_starttime;  /* 0 (unknown) always treated as a new generation */
    unsigned int       count;
    int                in_use;
};
static struct ac_anon_baseline g_anon_baseline[AC_MAX_PROTS];

static void anon_baseline_forget_stale(const struct ac_prot_list *pl)
{
    unsigned int i, j;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (!g_anon_baseline[i].in_use)
            continue;
        for (j = 0; j < pl->count; j++)
            if (pl->items[j].pid == g_anon_baseline[i].pid)
                break;
        if (j == pl->count)
            g_anon_baseline[i].in_use = 0;   /* no longer protected */
    }
}

static void anon_baseline_check(int pid, const char *comm, unsigned int count,
                                int jit_allowed, unsigned long long st0)
{
    unsigned int i, free_slot = AC_MAX_PROTS;

    /* st0 was read before the kernel scan and confirmed with
     * proc_same_generation() right after by the caller -- count is this
     * generation's data, so it binds directly. */
    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (g_anon_baseline[i].in_use && g_anon_baseline[i].pid == pid) {
            if (!g_anon_baseline[i].have_starttime ||
                st0 != g_anon_baseline[i].starttime) {
                /* New occupant (recycled pid): its own baseline starts
                 * here, silently -- no delta alert against the dead
                 * process's history. */
                g_anon_baseline[i].starttime = st0;
                g_anon_baseline[i].have_starttime = 1;
                g_anon_baseline[i].count = count;
                return;
            }
            if (count > g_anon_baseline[i].count) {
                if (jit_allowed)
                    logmsg(LOG_WARNING, "pid %d (%s): %u new anonymous "
                           "executable mapping(s) since first observed "
                           "(was %u, now %u) -- expected for a JIT-marked "
                           "process, not auto-reported",
                           pid, comm, count - g_anon_baseline[i].count,
                           g_anon_baseline[i].count, count);
                else
                    logmsg(LOG_CRIT, "pid %d (%s): %u new anonymous executable "
                           "mapping(s) since first observed (was %u, now %u) -- "
                           "possible code injection after process start",
                           pid, comm, count - g_anon_baseline[i].count,
                           g_anon_baseline[i].count, count);
            }
            g_anon_baseline[i].count = count;
            return;
        }
        if (free_slot == AC_MAX_PROTS && !g_anon_baseline[i].in_use)
            free_slot = i;
    }
    if (free_slot != AC_MAX_PROTS) {
        g_anon_baseline[free_slot].pid = pid;
        g_anon_baseline[free_slot].starttime = st0;
        g_anon_baseline[free_slot].have_starttime = 1;
        g_anon_baseline[free_slot].count = count;
        g_anon_baseline[free_slot].in_use = 1;
    }
}

/* ------------------------------------------------------------------ */
/* environment-based hook-evasion detection (LD_PRELOAD, Vulkan layers)*/
/*                                                                      */
/* Both checks below share one primitive: catching hooking that never   */
/* touches vkQueuePresentKHR's actual bytes, so the render-hook check   */
/* above can't see it. Both are deliberately heuristics, not verdicts   */
/* -- MangoHud, gamemode, gamescope, and other legitimate tools         */
/* routinely use both LD_PRELOAD and Vulkan layers, this is literally   */
/* how MangoHud's overlay works. Both ship at LOG_WARNING, not          */
/* LOG_ALERT/LOG_CRIT, so neither flows through the ban-pipeline        */
/* auto-report hook in logmsg() (scoped to pri <= LOG_CRIT) -- an       */
/* operator sees them in the log, but they don't accumulate as a        */
/* report against a client_id on their own.                             */
/* ------------------------------------------------------------------ */
#define AC_ENVIRON_BUF (256 * 1024)
/* struct ac_environ_query, AC_ENVIRON_VAL_LEN, and the VK layer env var
 * list are declared earlier (forward declarations before check_ld_preload)
 * since the CLI wrappers there need them at compile time too. */

/* /proc/<pid>/environ is a *live read* of the target's own memory between
 * mm->env_start and mm->env_end: the initial environment block the kernel
 * placed on the stack at exec(). Later setenv() calls don't touch that
 * region (they build new strings elsewhere), so this normally shows what
 * the process launched with -- but it is NOT a kernel-held copy and the
 * process can overwrite the block directly. A preloaded library's
 * constructor can memset() its own LD_PRELOAD= entry before the first
 * periodic check runs, after which this finds no entry for the rest of
 * the process's life: `scan --check-preload` then prints "not set" and the
 * periodic check stays silent (#111). Treat a hit as a signal, never a
 * not-found result as proof of absence. NUL-separated KEY=VALUE entries.
 *
 * Reads environ exactly once and checks every entry against all of
 * `vars` in the same pass (rather than making callers re-open/re-read
 * the file once per variable name), filling vars[i].found/value for
 * whichever are present. Returns 0 on success (some or none may be
 * found; check vars[i].found individually), -1 if environ couldn't be
 * read at all or was too large to read in full before hitting
 * AC_ENVIRON_BUF -- in the latter case vars[i].found is only reliable
 * for names that were actually matched (a variable that would have
 * appeared past the truncation point is indistinguishable from one
 * that was never set, so treat -1 as inconclusive, never a confident
 * "not set"). errno is set on failure, to AC_ENVIRON_EWORKER if the
 * restricted process failed (#180). */
#define AC_ENVIRON_EWORKER EPROTO
static int ac_environ_read_routed(int fd, struct ac_environ_query *vars,
                                  unsigned int nvars);

static int ac_read_environ_vars(int pid, struct ac_environ_query *vars,
                                 unsigned int nvars)
{
    char path[64];
    unsigned int i;
    int fd, rc, saved_errno;

    for (i = 0; i < nvars; i++)
        vars[i].found = vars[i].truncated = vars[i].incomplete = 0;
    snprintf(path, sizeof(path), "/proc/%d/environ", pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    rc = ac_environ_read_routed(fd, vars, nvars);
    saved_errno = errno;
    close(fd);
    errno = saved_errno;
    return rc;
}

/* The reading and parsing, of an open environ file, which stays open. */
static int ac_read_environ_fd(int fd, struct ac_environ_query *vars,
                              unsigned int nvars)
{
    char *buf;
    size_t total = 0;
    ssize_t n;
    size_t pos;
    unsigned int i;
    int truncated;
    int cut_entry = 0;      /* the read limit fell inside an entry */

    for (i = 0; i < nvars; i++) {
        vars[i].found = 0;
        vars[i].truncated = 0;
        vars[i].incomplete = 0;
    }

    buf = malloc(AC_ENVIRON_BUF);
    if (!buf)
        return -1;

    /* Loop to true EOF rather than trusting a single read() to capture
     * the whole file -- a real Steam/Proton/Flatpak launch environment
     * can comfortably exceed one read's worth. */
    while (total < AC_ENVIRON_BUF - 1) {
        do {
            n = pread(fd, buf + total, AC_ENVIRON_BUF - 1 - total,
                      (off_t)total);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            free(buf);
            return -1;
        }
        if (n == 0)
            break;
        total += (size_t)n;
    }
    /* If the buffer is exactly full, try to read one more byte to
     * distinguish "environ exactly fits" from "environ was truncated". If
     * that byte is a NUL, it ends the last entry, which is then complete. */
    if (total == AC_ENVIRON_BUF - 1) {
        char dummy;
        do {
            n = pread(fd, &dummy, 1, (off_t)total);
        } while (n < 0 && errno == EINTR);
        if (n > 0) {
            truncated = 1;
            cut_entry = dummy != '\0';
        } else if (n < 0) {
            free(buf);
            return -1;
        } else {
            truncated = 0;  /* n == 0: EOF, the environment exactly fits */
        }
    } else {
        truncated = 0;  /* We exited due to EOF before filling the buffer */
    }
    if (total == 0) {
        free(buf);
        return 0;
    }
    buf[total] = '\0';

    for (pos = 0; pos < total; ) {
        const char *entry = buf + pos;
        size_t entry_len = strlen(entry);

        if (entry_len == 0) {
            /* Unexpected NUL (e.g. a leading empty entry) should not hide
             * every variable after it: skip it and keep scanning so a single
             * NUL byte can't trivially suppress LD_PRELOAD/VK-layer checks. */
            pos++;
            continue;
        }
        for (i = 0; i < nvars; i++) {
            size_t nlen = strlen(vars[i].name);

            if (!vars[i].found && entry_len > nlen &&
                strncmp(entry, vars[i].name, nlen) == 0 && entry[nlen] == '=') {
                snprintf(vars[i].value, sizeof(vars[i].value), "%s", entry + nlen + 1);
                vars[i].truncated = (entry_len - nlen - 1) >= sizeof(vars[i].value);
                /* If the read limit cut an entry, the last one in the buffer
                 * ends at the synthetic NUL we added, not a real terminator
                 * from /proc/<pid>/environ -- so its value is missing
                 * trailing bytes. Earlier entries (their NUL was inside the
                 * bytes we read) are complete. */
                vars[i].incomplete = cut_entry && (pos + entry_len == total);
                vars[i].found = 1;
            }
        }
        pos += entry_len + 1;
    }
    free(buf);
    if (truncated) {
        errno = EMSGSIZE;
        return -1;
    }
    return 0;
}

/* *cut (if non-NULL) says whether, and why, a returned value is only a
 * prefix of the real one. */
static int ac_read_ld_preload(int pid, char *out, size_t outsz,
                              enum ac_value_cut *cut)
{
    struct ac_environ_query q;
    int rc;

    if (cut)
        *cut = AC_CUT_NONE;
    memset(&q, 0, sizeof(q));
    q.name = "LD_PRELOAD";
    rc = ac_read_environ_vars(pid, &q, 1);
    if (q.found) {
        /* A hit is reliable even when the environ read was truncated
         * (ac_read_environ_vars() only sets found on a matched entry).
         * Report it rather than discarding it as "inconclusive", but
         * preserve whether the value itself was cut off mid-entry. */
        snprintf(out, outsz, "%s", q.value);
        if (cut) {
            *cut = ac_environ_value_cut(&q);
            if (*cut == AC_CUT_NONE && strlen(q.value) >= outsz)
                *cut = AC_CUT_LENGTH;
        }
        return 1;
    }
    if (rc < 0)
        return -1;
    return 0;
}

/* Vulkan-layer injection: the render-hook check above only catches
 * in-place byte patching of vkQueuePresentKHR; a cheat can instead
 * inject its hook via a Vulkan layer, which never touches those bytes
 * at all. This covers only the environment-variable activation path:
 * VK_INSTANCE_LAYERS (older loaders) / VK_LOADER_LAYERS_ENABLE (current
 * loaders) force-enable a layer by name; VK_LAYER_PATH / VK_ADD_LAYER_PATH
 * point the loader at additional manifest directories, which is how an
 * attacker's own layer becomes discoverable at all.
 *
 * Known, honest gap: an *implicit* layer manifest dropped directly into
 * one of the Vulkan loader's default search directories (e.g.
 * ~/.local/share/vulkan/implicit_layer.d/) is auto-enabled by the
 * loader with no environment variable involved at all, and is not
 * caught by this check -- see README. Detecting that would mean parsing
 * and cross-referencing layer manifest files against some notion of
 * "expected", a meaningfully bigger feature than an environ heuristic.
 * (AC_VK_LAYER_ENV_VARS itself is declared earlier, alongside
 * struct ac_environ_query, for the same forward-declaration reason.) */

/* Warn at most once per pid -- the initial environment block normally
 * doesn't change over the process's lifetime, so re-checking every cycle
 * would almost always re-find nothing or the same value; neither is worth
 * repeating in the log every cycle forever. (Normally, not always: the
 * process can rewrite the block itself, see ac_read_environ_vars() and
 * #111 -- and no re-read can recover a value overwritten before the
 * first one, so re-checking wouldn't help.) Same in_use/pid
 * slot-tracking pattern as g_anon_baseline above. */
struct ac_preload_warned {
    int                pid;
    unsigned long long starttime;       /* always known: callers bracket, see above */
    int                have_starttime;  /* 0 (unknown) always treated as a new generation */
    int                in_use;
    unsigned int       warned_mask;     /* AC_ENVIRON_TRUNC_* bits: per-check flags
                                         * for g_environ_trunc_warned, unused elsewhere */
};
static struct ac_preload_warned g_preload_warned[AC_MAX_PROTS];

static void preload_warned_forget_stale(const struct ac_prot_list *pl)
{
    unsigned int i, j;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (!g_preload_warned[i].in_use)
            continue;
        for (j = 0; j < pl->count; j++)
            if (pl->items[j].pid == g_preload_warned[i].pid)
                break;
        if (j == pl->count)
            g_preload_warned[i].in_use = 0;
    }
}

static int preload_already_warned(int pid, unsigned long long st0)
{
    unsigned int i;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (!g_preload_warned[i].in_use || g_preload_warned[i].pid != pid)
            continue;
        if (!g_preload_warned[i].have_starttime ||
            st0 != g_preload_warned[i].starttime) {
            /* New generation: the old occupant's warn-once state must not
             * silence the new process's warning. Drop the stale slot; the
             * caller re-checks and re-warns below. */
            g_preload_warned[i].in_use = 0;
            return 0;
        }
        return 1;
    }
    return 0;
}

static void preload_mark_warned(int pid, unsigned long long st0)
{
    unsigned int i, free_slot = AC_MAX_PROTS;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (g_preload_warned[i].in_use && g_preload_warned[i].pid == pid)
            return;   /* already_warned() cleared stale generations above;
                       * a match here is this generation, already recorded */
        if (free_slot == AC_MAX_PROTS && !g_preload_warned[i].in_use)
            free_slot = i;
    }
    if (free_slot != AC_MAX_PROTS) {
        g_preload_warned[free_slot].pid = pid;
        g_preload_warned[free_slot].starttime = st0;
        g_preload_warned[free_slot].have_starttime = 1;
        g_preload_warned[free_slot].in_use = 1;
    }
}

/* /proc/<pid>/environ larger than AC_ENVIRON_BUF is read as -1/EMSGSIZE.
 * The checks that depend on it can't prove a variable is absent, so the
 * result is inconclusive. Warn once per pid generation instead of silently
 * skipping every cycle (#111). The implicit-layer scan shares this table
 * for its own "inconclusive" warning (#171), which is mostly
 * environ-driven too. */
static struct ac_preload_warned g_environ_trunc_warned[AC_MAX_PROTS];

/* Oversized /proc/<pid>/environ affects the LD_PRELOAD, Vulkan and
 * implicit-layer checks, and each must warn once per pid generation
 * independently: a single shared "warned" bit would let whichever check
 * runs first suppress the others. */
#define AC_ENVIRON_TRUNC_LD_PRELOAD     0x1u
#define AC_ENVIRON_TRUNC_VK_LAYER       0x2u
#define AC_ENVIRON_TRUNC_IMPLICIT_LAYER 0x4u

static void environ_trunc_warned_forget_stale(const struct ac_prot_list *pl)
{
    unsigned int i, j;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (!g_environ_trunc_warned[i].in_use)
            continue;
        for (j = 0; j < pl->count; j++)
            if (pl->items[j].pid == g_environ_trunc_warned[i].pid)
                break;
        if (j == pl->count)
            g_environ_trunc_warned[i].in_use = 0;
    }
}

static int environ_trunc_already_warned(int pid, unsigned long long st0,
                                        unsigned int check_bit)
{
    unsigned int i;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (!g_environ_trunc_warned[i].in_use ||
            g_environ_trunc_warned[i].pid != pid)
            continue;
        if (!g_environ_trunc_warned[i].have_starttime ||
            st0 != g_environ_trunc_warned[i].starttime) {
            g_environ_trunc_warned[i].in_use = 0;
            return 0;
        }
        return (g_environ_trunc_warned[i].warned_mask & check_bit) != 0;
    }
    return 0;
}

static void environ_trunc_mark_warned(int pid, unsigned long long st0,
                                      unsigned int check_bit)
{
    unsigned int i, free_slot = AC_MAX_PROTS;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (g_environ_trunc_warned[i].in_use &&
            g_environ_trunc_warned[i].pid == pid) {
            g_environ_trunc_warned[i].warned_mask |= check_bit;
            return;
        }
        if (free_slot == AC_MAX_PROTS && !g_environ_trunc_warned[i].in_use)
            free_slot = i;
    }
    if (free_slot != AC_MAX_PROTS) {
        g_environ_trunc_warned[free_slot].pid = pid;
        g_environ_trunc_warned[free_slot].starttime = st0;
        g_environ_trunc_warned[free_slot].have_starttime = 1;
        g_environ_trunc_warned[free_slot].warned_mask = check_bit;
        g_environ_trunc_warned[free_slot].in_use = 1;
    }
}

/* Warn that `name` is set in a protected process's environment. `cut` says
 * the value is only a prefix of the real one. The marker goes before the
 * value, because logmsg() cuts the end of a long message and would drop a
 * marker placed after it; a value that logmsg() itself would cut is marked
 * too. */
static void log_environ_observed(const struct ac_prot_item *item,
                                 const char *name, const char *value, int cut,
                                 const char *note)
{
    char head[128];

    snprintf(head, sizeof(head), "pid %d (%.*s): %s", item->pid, AC_MAX_COMM,
             item->comm, name);
    if (strlen(head) + 1 + strlen(value) > AC_LOGMSG_BUF - 1)
        cut = 1;
    logmsg(LOG_WARNING, "%s%s=%s observed in environment -- %s", head,
           cut ? " [value cut off]" : "", value, note);
}

static void check_ld_preload_periodic(void)
{
    struct ac_prot_list pl;
    unsigned int i, reported;
    int clamped = 0;

    memset(&pl, 0, sizeof(pl));
    if (ioctl(dev_fd, AC_IOCTL_LIST_PROTECTED, &pl) < 0)
        return;
    reported = pl.count;
    pl.count = ac_clamp_prot_count(reported, &clamped);
    if (clamped)
        logmsg(LOG_WARNING,
               "LIST_PROTECTED count %u exceeds max %u in LD_PRELOAD check; "
               "clamping (module/daemon mismatch?)",
               reported, AC_MAX_PROTS);
    preload_warned_forget_stale(&pl);
    environ_trunc_warned_forget_stale(&pl);
    for (i = 0; i < pl.count; i++) {
        char val[AC_ENVIRON_VAL_LEN];
        unsigned long long st0 = 0;

        if (proc_starttime(pl.items[i].pid, &st0) != 0)
            continue;   /* gone before the check; retry next period */
        if (preload_already_warned(pl.items[i].pid, st0))
            continue;
        enum ac_value_cut cut = AC_CUT_NONE;
        {
            int lrc = ac_read_ld_preload(pl.items[i].pid, val, sizeof(val),
                                         &cut);

            if (lrc < 0) {
                if (!environ_trunc_already_warned(pl.items[i].pid, st0,
                                                  AC_ENVIRON_TRUNC_LD_PRELOAD) &&
                    proc_same_generation(pl.items[i].pid, st0)) {
                    logmsg(LOG_WARNING,
                           "pid %d (%.*s): environ too large / unreadable, "
                           "LD_PRELOAD check inconclusive",
                           pl.items[i].pid, AC_MAX_COMM, pl.items[i].comm);
                    environ_trunc_mark_warned(pl.items[i].pid, st0,
                                             AC_ENVIRON_TRUNC_LD_PRELOAD);
                }
                continue;
            }
            if (lrc != 1)
                continue;
        }
        if (!proc_same_generation(pl.items[i].pid, st0))
            continue;   /* exited/reused mid-check: val may be another
                         * generation's -- discard, retry next period */
        log_environ_observed(&pl.items[i], "LD_PRELOAD", val,
               cut != AC_CUT_NONE,
               "common for legitimate overlay/compat tools (MangoHud, "
               "gamemode, gamescope) as well as library-injection hooking; "
               "informational only, not a verdict on its own");
        if (cut == AC_CUT_READ &&
            !environ_trunc_already_warned(pl.items[i].pid, st0,
                                          AC_ENVIRON_TRUNC_LD_PRELOAD) &&
            proc_same_generation(pl.items[i].pid, st0)) {
            logmsg(LOG_WARNING,
                   "pid %d (%.*s): environ too large / unreadable, "
                   "LD_PRELOAD value above was cut off at the read limit",
                   pl.items[i].pid, AC_MAX_COMM, pl.items[i].comm);
            environ_trunc_mark_warned(pl.items[i].pid, st0,
                                     AC_ENVIRON_TRUNC_LD_PRELOAD);
        }
        preload_mark_warned(pl.items[i].pid, st0);
    }
}

static int ac_ld_preload_check_interval(void)
{
    return ac_env_interval("AC_LD_PRELOAD_CHECK_INTERVAL", 10);
}

/* Same warn-at-most-once-per-pid reasoning and slot-tracking pattern as
 * g_preload_warned above, kept as a separate array since a pid warned
 * for one doesn't imply anything about the other. */
struct ac_vklayer_warned {
    int                pid;
    unsigned long long starttime;       /* always known: callers bracket, see above */
    int                have_starttime;  /* 0 (unknown) always treated as a new generation */
    int                in_use;
};
static struct ac_vklayer_warned g_vklayer_warned[AC_MAX_PROTS];

static void vklayer_warned_forget_stale(const struct ac_prot_list *pl)
{
    unsigned int i, j;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (!g_vklayer_warned[i].in_use)
            continue;
        for (j = 0; j < pl->count; j++)
            if (pl->items[j].pid == g_vklayer_warned[i].pid)
                break;
        if (j == pl->count)
            g_vklayer_warned[i].in_use = 0;
    }
}

static int vklayer_already_warned(int pid, unsigned long long st0)
{
    unsigned int i;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (!g_vklayer_warned[i].in_use || g_vklayer_warned[i].pid != pid)
            continue;
        if (!g_vklayer_warned[i].have_starttime ||
            st0 != g_vklayer_warned[i].starttime) {
            /* New generation -- same re-warn reasoning as
             * preload_already_warned() above. */
            g_vklayer_warned[i].in_use = 0;
            return 0;
        }
        return 1;
    }
    return 0;
}

static void vklayer_mark_warned(int pid, unsigned long long st0)
{
    unsigned int i, free_slot = AC_MAX_PROTS;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (g_vklayer_warned[i].in_use && g_vklayer_warned[i].pid == pid)
            return;   /* same stale-generation reasoning as
                       * preload_mark_warned() above */
        if (free_slot == AC_MAX_PROTS && !g_vklayer_warned[i].in_use)
            free_slot = i;
    }
    if (free_slot != AC_MAX_PROTS) {
        g_vklayer_warned[free_slot].pid = pid;
        g_vklayer_warned[free_slot].starttime = st0;
        g_vklayer_warned[free_slot].have_starttime = 1;
        g_vklayer_warned[free_slot].in_use = 1;
    }
}

static void check_vk_layers_periodic(void)
{
    struct ac_prot_list pl;
    unsigned int i, j, reported;
    int clamped = 0;

    memset(&pl, 0, sizeof(pl));
    if (ioctl(dev_fd, AC_IOCTL_LIST_PROTECTED, &pl) < 0)
        return;
    reported = pl.count;
    pl.count = ac_clamp_prot_count(reported, &clamped);
    if (clamped)
        logmsg(LOG_WARNING,
               "LIST_PROTECTED count %u exceeds max %u in Vulkan-layer check; "
               "clamping (module/daemon mismatch?)",
               reported, AC_MAX_PROTS);
    vklayer_warned_forget_stale(&pl);
    environ_trunc_warned_forget_stale(&pl);
    for (i = 0; i < pl.count; i++) {
        struct ac_environ_query vars[AC_VK_LAYER_ENV_VARS_COUNT];
        unsigned long long st0 = 0;

        if (proc_starttime(pl.items[i].pid, &st0) != 0)
            continue;   /* gone before the check; retry next period */
        if (vklayer_already_warned(pl.items[i].pid, st0))
            continue;
        for (j = 0; j < AC_VK_LAYER_ENV_VARS_COUNT; j++) {
            memset(&vars[j], 0, sizeof(vars[j]));
            vars[j].name = AC_VK_LAYER_ENV_VARS[j];
        }
        {
            int erc = ac_read_environ_vars(pl.items[i].pid, vars,
                                            AC_VK_LAYER_ENV_VARS_COUNT);
            int found_any = 0;

            for (j = 0; j < AC_VK_LAYER_ENV_VARS_COUNT; j++) {
                if (vars[j].found) {
                    found_any = 1;
                    break;
                }
            }

            if (erc < 0 && !found_any) {
                if (!environ_trunc_already_warned(pl.items[i].pid, st0,
                                                  AC_ENVIRON_TRUNC_VK_LAYER) &&
                    proc_same_generation(pl.items[i].pid, st0)) {
                    logmsg(LOG_WARNING,
                           "pid %d (%.*s): environ too large / unreadable, "
                           "Vulkan-layer check inconclusive",
                           pl.items[i].pid, AC_MAX_COMM, pl.items[i].comm);
                    environ_trunc_mark_warned(pl.items[i].pid, st0,
                                             AC_ENVIRON_TRUNC_VK_LAYER);
                }
                continue;
            }
            if (!proc_same_generation(pl.items[i].pid, st0))
                continue;   /* exited/reused mid-check: vars may be another
                             * generation's -- discard, retry next period */
            for (j = 0; j < AC_VK_LAYER_ENV_VARS_COUNT; j++) {
                if (!vars[j].found)
                    continue;
                log_environ_observed(&pl.items[i], vars[j].name, vars[j].value,
                       ac_environ_value_cut(&vars[j]) != AC_CUT_NONE,
                       "common for legitimate overlay tools (MangoHud) as well "
                       "as Vulkan-layer-based hooking; informational only, not "
                       "a verdict on its own");
            }
            if (erc < 0 && found_any &&
                !environ_trunc_already_warned(pl.items[i].pid, st0,
                                              AC_ENVIRON_TRUNC_VK_LAYER) &&
                proc_same_generation(pl.items[i].pid, st0)) {
                /* Some names were matched before truncation, but others may
                 * sit past the cut point -- report the hits above and also
                 * note the scan was incomplete. */
                logmsg(LOG_WARNING,
                       "pid %d (%.*s): environ too large / unreadable, "
                       "Vulkan-layer check incomplete (reported matches above; "
                       "any value marked cut off is incomplete)",
                       pl.items[i].pid, AC_MAX_COMM, pl.items[i].comm);
                environ_trunc_mark_warned(pl.items[i].pid, st0,
                                         AC_ENVIRON_TRUNC_VK_LAYER);
            }
        }
        vklayer_mark_warned(pl.items[i].pid, st0);
    }
}

static int ac_vk_layer_check_interval(void)
{
    return ac_env_interval("AC_VK_LAYER_CHECK_INTERVAL", 10);
}

/* ------------------------------------------------------------------ */
/* implicit Vulkan-layer manifest detection                            */
/*                                                                      */
/* --check-vklayers only sees layers activated via environment          */
/* variables. An *implicit* layer manifest dropped into one of the      */
/* Vulkan loader's default search directories is auto-enabled by the    */
/* loader for every Vulkan process -- unless the manifest itself        */
/* defines a "disable_environment" variable and the target has it set   */
/* -- with no environment variable involved at all: exactly the gap     */
/* documented when --check-vklayers shipped. This closes it by directly */
/* replicating what the loader itself does: enumerate the same          */
/* directories it searches (both the target user's own per-user paths,  */
/* the more realistic vector since writing there needs no elevated      */
/* privilege at all, and the system-wide ones), parse each manifest's    */
/* "library_path"/"disable_environment", and cross-reference against    */
/* the target's own environ (reusing ac_read_environ_vars()) to         */
/* determine whether each discovered layer is actually active for that  */
/* specific process right now.                                          */
/*                                                                      */
/* Deliberately never trusts the manifest content beyond parsing it as  */
/* data -- these files can be attacker-controlled (that's the whole     */
/* point of this check), so parsing is bounded and defensive throughout, */
/* same posture as elf_find_symbol_offset() above; nothing from a       */
/* layer's library_path is ever opened or loaded, only reported.        */
/*                                                                      */
/* A small, explicitly non-exhaustive allowlist of common legitimate    */
/* overlay layer names keeps the periodic check from warning on every   */
/* machine that happens to have MangoHud installed (extremely common).  */
/* This is a name-based heuristic, not a security boundary: a cheat     */
/* could name its own layer "VK_LAYER_MANGOHUD_overlay" to blend in --  */
/* the one-shot CLI check reports every active layer regardless of the  */
/* allowlist, precisely so a human reviewing it isn't relying on the    */
/* name check alone.                                                    */
/* ------------------------------------------------------------------ */
#define AC_MANIFEST_MAX_BYTES (64 * 1024)
#define AC_MANIFEST_STR_LEN 256
#define AC_MAX_IMPLICIT_LAYERS 64
#define AC_MANIFEST_MAX_LAYERS 8        /* in one file; real ones have a few */
/* Work limits for one process's scan, over all its directories. The target
 * can write to some of them, so without a limit it could fill one with
 * files that never reach the layer table and hold up the daemon's loop.
 * Reaching a limit makes the scan inconclusive. */
#define AC_IMPLICIT_SCAN_MAX_ENTRIES   16384
#define AC_IMPLICIT_SCAN_MAX_MANIFESTS 1024
/* The loader's buffer for a manifest's path, including the NUL
 * (add_data_files(), the same from v1.2.131 to v1.4.326). */
#define AC_LOADER_PATH_BUF 2048

struct ac_implicit_layer {
    char name[AC_MANIFEST_STR_LEN];
    char library_path[AC_MANIFEST_STR_LEN];
    char disable_env[AC_MANIFEST_STR_LEN];   /* empty if the manifest has none
                                              * we can rely on */
};

/* What one manifest describes. */
struct ac_manifest_layers {
    uint32_t count;
    uint32_t unread;            /* 1: the loader may see layers that are not
                                 * in layer[], or other names for them */
    struct ac_implicit_layer layer[AC_MANIFEST_MAX_LAYERS]; /* unused: zero */
};

/* Known-legitimate implicit overlay/compat/vendor layer name prefixes.
 * Not exhaustive, not a security boundary -- see block comment above. */
static const char *const AC_KNOWN_LAYER_PREFIXES[] = {
    "VK_LAYER_MANGOHUD",
    "VK_LAYER_OBS_HOOK",
    "VK_LAYER_OBS_hotkeys",
    "VK_LAYER_VKBASALT",
    "VK_LAYER_RENDERDOC",
    "VK_LAYER_LATENCYFLEX",
    "VK_LAYER_VALVE_steam_overlay",
    "VK_LAYER_VALVE_steam_fossilize",
    "VK_LAYER_GOOGLE_",
    "VK_LAYER_KHRONOS_",
    "VK_LAYER_MESA_",
    "VK_LAYER_INTEL_",
    "VK_LAYER_NV_",
    "VK_LAYER_AMD_",
};
#define AC_KNOWN_LAYER_PREFIXES_COUNT \
    (sizeof(AC_KNOWN_LAYER_PREFIXES) / sizeof(AC_KNOWN_LAYER_PREFIXES[0]))

static int ac_layer_name_known(const char *name)
{
    unsigned int i;

    for (i = 0; i < AC_KNOWN_LAYER_PREFIXES_COUNT; i++)
        if (strncmp(name, AC_KNOWN_LAYER_PREFIXES[i],
                    strlen(AC_KNOWN_LAYER_PREFIXES[i])) == 0)
            return 1;
    return 0;
}

/* The loader's JSON parser skips every byte up to 0x20, not just those
 * isspace() accepts. */
static size_t json_skip_ws(const char *json, size_t len, size_t i)
{
    while (i < len && (unsigned char)json[i] <= ' ')
        i++;
    return i;
}

/* A JSON string's bytes, without the quotes and as written in the file. */
struct json_span {
    const char *p;
    size_t len;
    int escaped;                /* has escapes, which nothing here decodes */
};

/* Reads the string whose opening quote is at json[*i], and moves *i past the
 * closing one. Returns 0 if it has none. */
static int json_read_span(const char *json, size_t len, size_t *i,
                          struct json_span *s)
{
    size_t at = *i + 1;

    s->p = json + at;
    s->escaped = 0;
    for (; at < len && json[at] != '"'; at++) {
        if (json[at] == '\\') {
            s->escaped = 1;
            at++;
        }
    }
    if (at >= len)
        return 0;
    s->len = (size_t)(json + at - s->p);
    *i = at + 1;
    return 1;
}

/* Which of names[0..n) is the member `s`, as an index? -1 for none. Ignores
 * case, as the loader does. Sets *odd if the spelling differs or the member is
 * already in *seen. */
static int json_member_index(const struct json_span *s,
                             const char *const *names, int n,
                             unsigned int *seen, int *odd)
{
    int i;

    for (i = 0; i < n; i++) {
        if (s->len != strlen(names[i]) ||
            strncasecmp(s->p, names[i], s->len) != 0)
            continue;
        if (memcmp(s->p, names[i], s->len) != 0 || (*seen & (1U << i)))
            *odd = 1;
        *seen |= 1U << i;
        return i;
    }
    return -1;
}

/* Copies what fits of `s`, and a character after a backslash as it is. Returns
 * 1 if that is exactly the string the loader sees. */
static int json_span_copy(const struct json_span *s, char *out, size_t outsz)
{
    size_t i, n = 0;

    for (i = 0; i < s->len && n + 1 < outsz; i++) {
        if (s->p[i] == '\\' && i + 1 < s->len)
            i++;
        out[n++] = s->p[i];
    }
    out[n] = '\0';
    return !s->escaped && s->len < outsz;
}

/* The members of a layer that we use. */
enum { AC_LAYER_NAME, AC_LAYER_LIBRARY, AC_LAYER_DISABLE, AC_LAYER_COMPONENTS,
       AC_LAYER_NVALUES };

/* Adds a layer to *out if it has a name and either a library_path or
 * component_layers (a meta-layer names the layers it loads, with no library of
 * its own; the loader accepts it the same way, v1.4.326). One missing both is
 * skipped, not guessed at. `seen` is the members it has, as bits. */
static void ac_manifest_add_layer(struct ac_manifest_layers *out,
                                  const struct json_span *value,
                                  unsigned int seen)
{
    struct ac_implicit_layer *l;
    int exact;
    int has_lib = value[AC_LAYER_LIBRARY].p != NULL;
    int has_components = (seen & (1U << AC_LAYER_COMPONENTS)) != 0;

    if (!value[AC_LAYER_NAME].p || (!has_lib && !has_components))
        return;
    if (out->count >= AC_MANIFEST_MAX_LAYERS) {
        out->unread = 1;
        return;
    }
    l = &out->layer[out->count++];
    exact = json_span_copy(&value[AC_LAYER_NAME], l->name, sizeof(l->name));
    if (has_lib)
        exact &= json_span_copy(&value[AC_LAYER_LIBRARY], l->library_path,
                                sizeof(l->library_path));
    else
        l->library_path[0] = '\0';
    if (value[AC_LAYER_DISABLE].p)
        exact &= json_span_copy(&value[AC_LAYER_DISABLE], l->disable_env,
                                sizeof(l->disable_env));
    if (!exact)
        memset(l->disable_env, 0, sizeof(l->disable_env));
}

/* Parses one manifest of `len` bytes into *out. This is the only code that
 * interprets manifest content, whichever process it runs in.
 *
 * It finds the layers that the loader (checked in v1.4.326) would: the objects
 * in "layers", or else "layer" and, in a file of version 1.0.0, the members
 * after it. Which of these applies isn't worked out: an object in any of those
 * places is reported. Member names are matched without regard to case, and the
 * first match counts. Names with escapes aren't decoded, so one where it
 * matters sets `unread`, as does having more layers than fit.
 *
 * A disable variable hides a layer from the report, so it only counts if the
 * loader is certain to see the same one, on the same layer. The target may
 * have written the manifest to make us find another. So when anything about
 * the file is odd (a member repeated or spelled in another case, an object
 * beside the layers, and so on), none of its layers gets one; nor does a layer
 * with a value that has escapes or doesn't fit.
 *
 * This doesn't check that the rest is valid JSON: the loader ignores the
 * file if it isn't. */
static void ac_parse_layer_manifest(const char *json, size_t len,
                                    struct ac_manifest_layers *out)
{
    static const char *const root_names[] = { "layer", "layers" };
    static const char *const layer_names[AC_LAYER_NVALUES] = {
        "name", "library_path", "disable_environment", "component_layers",
    };
    enum { LAYER, LAYERS };
    struct json_span value[AC_LAYER_NVALUES], s;
    unsigned int root_seen = 0, layer_seen = 0;
    int depth = 0, layer_depth = 0, in_disable = 0, in_layers = 0, odd = 0;
    int member = -1;            /* what the next value is, an index above */
    size_t i, end = strnlen(json, len);

    memset(out, 0, sizeof(*out));
    memset(value, 0, sizeof(value));
    if (end < len) {
        len = end;              /* where the loader stops reading */
        odd = 1;
    }
    i = len >= 3 && memcmp(json, "\xEF\xBB\xBF", 3) == 0 ? 3 : 0;   /* a BOM */
    for (i = json_skip_ws(json, len, i); i < len;
         i = json_skip_ws(json, len, i)) {
        switch (json[i]) {
        case '"':
            if (!json_read_span(json, len, &i, &s)) {
                i = len;        /* cut short */
                continue;
            }
            i = json_skip_ws(json, len, i);
            if (i < len && json[i] == ':') {
                i++;
                member = -1;
                if (depth == 1 || (layer_depth && depth == layer_depth)) {
                    if (s.escaped)
                        odd = out->unread = 1;
                    else if (depth == 1)
                        member = json_member_index(&s, root_names, 2,
                                                   &root_seen, &odd);
                    else
                        member = json_member_index(&s, layer_names,
                                                   AC_LAYER_NVALUES,
                                                   &layer_seen, &odd);
                    /* component_layers is an array; we only need to know it's
                     * there (a meta-layer needs no library_path). */
                    if (layer_depth && depth == layer_depth &&
                        member == AC_LAYER_COMPONENTS &&
                        !value[AC_LAYER_COMPONENTS].p) {
                        value[AC_LAYER_COMPONENTS].p = s.p;
                        value[AC_LAYER_COMPONENTS].len = 0;
                    }
                } else if (in_disable && depth == layer_depth + 1 &&
                           !value[AC_LAYER_DISABLE].p) {
                    value[AC_LAYER_DISABLE] = s; /* the loader uses the first */
                }
            } else {
                if (layer_depth && depth == layer_depth &&
                    (member == AC_LAYER_NAME || member == AC_LAYER_LIBRARY) &&
                    !value[member].p)
                    value[member] = s;
                member = -1;
            }
            continue;
        case '{':
            depth++;
            if (depth == 2 && member == LAYERS) {
                in_layers = 1;  /* the loader takes its members for layers */
                odd = 1;
            } else if (depth == 2 || (depth == 3 && in_layers)) {
                if (depth == 2 && member != LAYER)
                    odd = 1;
                layer_depth = depth;
                layer_seen = 0;
                memset(value, 0, sizeof(value));
            } else if (layer_depth && depth == layer_depth + 1) {
                in_disable = member == AC_LAYER_DISABLE;
            }
            member = -1;
            break;
        case '[':
            depth++;
            if (depth == 2)
                in_layers = member == LAYERS;
            member = -1;
            break;
        case '}':
        case ']':
            depth--;
            if (depth <= layer_depth)
                in_disable = 0;
            if (depth < layer_depth) {
                ac_manifest_add_layer(out, value, layer_seen);
                layer_depth = 0;
            }
            if (depth < 2)
                in_layers = 0;
            break;
        case ',':
            member = -1;
            break;
        default:                /* a number, true, false, null */
            break;
        }
        i++;
        if (depth <= 0)
            break;              /* the loader ignores what follows */
    }
    if (layer_depth)            /* cut short: report what there is */
        ac_manifest_add_layer(out, value, layer_seen);
    /* Both "layer" and "layers": which one counts is up to the loader. */
    if (odd || depth != 0 || root_seen == 3U)
        for (i = 0; i < out->count; i++)
            memset(out->layer[i].disable_env, 0,
                   sizeof(out->layer[i].disable_env));
}

/* ------------------------------------------------------------------ */
/* Manifest parser process (#180)                                      */
/*                                                                      */
/* The target chooses what is in a manifest, so ac_parse_layer_manifest()*/
/* runs in a short-lived process that has given up everything the daemon */
/* holds (see ac_worker.h), and only fixed-size strings come back. The  */
/* daemon still finds and reads the files itself.                       */
/*                                                                      */
/* One worker handles one batch: the daemon sends a manifest, waits for */
/* its reply, sends the next, and closes the socket after the last.     */
/* ------------------------------------------------------------------ */
#define AC_VKLAYER_WORKER_CMD "__ac_vklayer_worker"
#define AC_VKLAYER_WIRE_MAGIC 0x41435631U       /* "ACV1" */
#define AC_VKLAYER_BATCH_MAX 64
/* For a whole batch, below the worker's own AC_WORKER_TIMEOUT_SEC limit. The
 * monitor loop waits this long at most, as a failure ends the scan. */
#define AC_VKLAYER_DEADLINE_MS 900

struct ac_vklayer_request {
    uint32_t magic;
    uint32_t index;                     /* place in the batch */
    uint32_t len;                       /* bytes of json[] sent */
    char json[AC_MANIFEST_MAX_BYTES];
};
#define AC_VKLAYER_REQUEST_HDR offsetof(struct ac_vklayer_request, json)

struct ac_vklayer_reply {
    uint32_t magic;
    uint32_t index;
    struct ac_manifest_layers found;
};

/* A manifest read, not yet parsed. */
struct ac_manifest_buf {
    char *json;
    size_t len;
};

/* Everything the worker needs once it has its input. Nothing in it
 * allocates memory. */
static const int ac_vklayer_worker_syscalls[] = {
    SYS_recvfrom, SYS_write, SYS_exit_group,
};

static int ac_vklayer_seccomp_install(void)
{
    return ac_worker_seccomp_install(ac_vklayer_worker_syscalls,
                                     sizeof(ac_vklayer_worker_syscalls) /
                                     sizeof(ac_vklayer_worker_syscalls[0]));
}

/* The hidden subcommand: "anticheat __ac_vklayer_worker 3". */
static _Noreturn void ac_vklayer_worker_main(const char *fd_arg)
{
    static struct ac_vklayer_request req;
    static struct ac_vklayer_reply rep;
    uint32_t index;

    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 ||
        strcmp(fd_arg, "3") != 0 || !ac_worker_fd_valid(3) ||
        ac_vklayer_seccomp_install() != 0)
        _exit(126);
    for (index = 0; ; index++) {
        ssize_t n = recv(3, &req, sizeof(req), 0);

        if (n == 0)
            _exit(0);       /* the daemon has no more */
        if (n < (ssize_t)AC_VKLAYER_REQUEST_HDR ||
            req.magic != AC_VKLAYER_WIRE_MAGIC || req.index != index ||
            req.len != (size_t)n - AC_VKLAYER_REQUEST_HDR)
            _exit(125);
        memset(&rep, 0, sizeof(rep));
        rep.magic = AC_VKLAYER_WIRE_MAGIC;
        rep.index = index;
        ac_parse_layer_manifest(req.json, req.len, &rep.found);
        if (write(3, &rep, sizeof(rep)) != (ssize_t)sizeof(rep))
            _exit(125);
    }
}

/* `s` ends inside its buffer, and nothing follows its end. */
static int ac_wire_str_valid(const char *s, size_t size)
{
    size_t i = strnlen(s, size);

    if (i == size)
        return 0;
    for (; i < size; i++)
        if (s[i] != '\0')
            return 0;
    return 1;
}

/* The worker may have been taken over by the manifest it parsed, so its
 * reply is checked like any other input. What the strings say can't be: a
 * manifest could name any layer anyway. */
static int ac_vklayer_reply_valid(const struct ac_vklayer_reply *rep,
                                  uint32_t index)
{
    const struct ac_implicit_layer *l;
    unsigned int i;

    if (rep->magic != AC_VKLAYER_WIRE_MAGIC || rep->index != index ||
        rep->found.count > AC_MANIFEST_MAX_LAYERS || rep->found.unread > 1)
        return 0;
    for (i = 0; i < AC_MANIFEST_MAX_LAYERS; i++) {
        l = &rep->found.layer[i];
        if (!ac_wire_str_valid(l->name, sizeof(l->name)) ||
            !ac_wire_str_valid(l->library_path, sizeof(l->library_path)) ||
            !ac_wire_str_valid(l->disable_env, sizeof(l->disable_env)))
            return 0;
        if (i >= rep->found.count &&
            (l->name[0] || l->library_path[0] || l->disable_env[0]))
            return 0;
    }
    return 1;
}

/* Has the worker at the other end of `sock` parse m[0..n), filling out[i]
 * for each. Returns how many got a valid reply, always the first ones. */
static unsigned int ac_vklayer_exchange(int sock,
                                        const struct ac_manifest_buf *m,
                                        unsigned int n,
                                        struct ac_manifest_layers *out)
{
    static struct ac_vklayer_request req;
    struct ac_vklayer_reply rep;
    struct timespec start;
    unsigned int i;

    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
        return 0;
    for (i = 0; i < n; i++) {
        if (m[i].len > sizeof(req.json))
            break;
        req.magic = AC_VKLAYER_WIRE_MAGIC;
        req.index = i;
        req.len = (uint32_t)m[i].len;
        memcpy(req.json, m[i].json, m[i].len);
        if (ac_worker_send(sock, &req, AC_VKLAYER_REQUEST_HDR + m[i].len,
                           &start, AC_VKLAYER_DEADLINE_MS) != 0 ||
            ac_worker_recv(sock, &rep, sizeof(rep), &start,
                           AC_VKLAYER_DEADLINE_MS) != 0 ||
            !ac_vklayer_reply_valid(&rep, i))
            break;
        out[i] = rep.found;
    }
    return i;
}

/* The same, with a new worker. */
static unsigned int ac_vklayer_worker_parse(const struct ac_manifest_buf *m,
                                            unsigned int n,
                                            struct ac_manifest_layers *out)
{
    unsigned int done;
    int sock;
    pid_t pid;

    if (ac_worker_spawn(AC_VKLAYER_WORKER_CMD, &sock, &pid) != 0)
        return 0;
    done = ac_vklayer_exchange(sock, m, n, out);
    close(sock);
    ac_worker_reap(pid);
    return done;
}

/* ------------------------------------------------------------------ */
/* ELF symbol parser process (#180)                                    */
/*                                                                      */
/* The target chooses which library it maps, so elf_find_symbol_offset() */
/* gets a process like the manifest parser's. The daemon opens the file */
/* and passes the descriptor, and one worker looks up one symbol. The   */
/* daemon itself still reads the bytes to compare.                      */
/*                                                                      */
/* A worker taken over by a crafted library can name a wrong offset, and */
/* so hide a hook or fake one. That library could do either without it: */
/* its symbol table can say anything.                                   */
/* ------------------------------------------------------------------ */
#define AC_ELF_WORKER_CMD "__ac_elf_worker"
#define AC_ELF_WIRE_MAGIC 0x41434532U           /* "ACE2" */
#define AC_ELF_SYMBOL_LEN 64
/* As for manifests, but for one symbol in one library. */
#define AC_ELF_DEADLINE_MS 900
/* The parser's own limits allow about 20 MiB of tables. */
#define AC_FILE_WORKER_AS_LIMIT (256UL * 1024UL * 1024UL)

struct ac_elf_request {
    uint32_t magic;
    char symbol[AC_ELF_SYMBOL_LEN];
};

struct ac_elf_reply {
    uint32_t magic;
    uint32_t status;                    /* 1: found */
    struct ac_elf_loc loc;
    uint64_t size;
};

/* For this worker and the environment reader below. Reading the file,
 * answering, and malloc() and free(). malloc() has done its one-time setup by
 * the time this applies, in ac_worker_fd_valid()'s opendir(). */
static const int ac_file_worker_syscalls[] = {
    SYS_pread64, SYS_write, SYS_exit_group,
    SYS_brk, SYS_mmap, SYS_munmap, SYS_madvise,
};

static int ac_file_worker_seccomp_install(void)
{
    return ac_worker_seccomp_install(ac_file_worker_syscalls,
                                     sizeof(ac_file_worker_syscalls) /
                                     sizeof(ac_file_worker_syscalls[0]));
}

/* Never raises a limit that is already lower. */
static int ac_file_worker_limit_memory(void)
{
    struct rlimit as;

    if (getrlimit(RLIMIT_AS, &as) != 0)
        return -1;
    if (as.rlim_max > AC_FILE_WORKER_AS_LIMIT)
        as.rlim_max = AC_FILE_WORKER_AS_LIMIT;
    if (as.rlim_cur > as.rlim_max)
        as.rlim_cur = as.rlim_max;
    return setrlimit(RLIMIT_AS, &as);
}

/* The hidden subcommand: "anticheat __ac_elf_worker 3". The request and the
 * descriptor come from the daemon; nothing is read from the library before
 * the filter is installed. */
static _Noreturn void ac_elf_worker_main(const char *fd_arg)
{
    struct ac_elf_request req;
    struct ac_elf_reply rep;
    struct stat st;
    int fd = -1;

    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 ||
        strcmp(fd_arg, "3") != 0 || !ac_worker_fd_valid(3))
        _exit(126);
    if (ac_worker_recv_fd(3, &req, sizeof(req), &fd) != (ssize_t)sizeof(req) ||
        req.magic != AC_ELF_WIRE_MAGIC ||
        strnlen(req.symbol, sizeof(req.symbol)) == sizeof(req.symbol) ||
        fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
        _exit(125);
    if (ac_file_worker_limit_memory() != 0 || ac_file_worker_seccomp_install() != 0)
        _exit(126);
    memset(&rep, 0, sizeof(rep));
    rep.magic = AC_ELF_WIRE_MAGIC;
    if (elf_find_symbol_offset(fd, req.symbol, &rep.loc, &rep.size) == 0)
        rep.status = 1;
    _exit(write(3, &rep, sizeof(rep)) == (ssize_t)sizeof(rep) ? 0 : 125);
}

/* As far as it can be checked. An offset outside the file makes the daemon's
 * own read fail. */
static int ac_elf_reply_valid(const struct ac_elf_reply *rep)
{
    static const struct ac_elf_loc none;
    const struct ac_elf_loc *loc = &rep->loc;
    int own = 0;
    uint64_t i;

    if (rep->magic != AC_ELF_WIRE_MAGIC || rep->status > 1)
        return 0;
    if (rep->status == 0)
        return memcmp(loc, &none, sizeof(none)) == 0 && rep->size == 0;
    if (loc->seg_off > loc->file_off || loc->file_off >= loc->seg_end ||
        loc->nloads > AC_ELF_MAX_LOADS)
        return 0;
    for (i = 0; i < loc->nloads; i++) {
        const struct ac_elf_load *l = &loc->load[i];

        if (l->off >= l->end)
            return 0;
        own |= l->off == loc->seg_off && l->end == loc->seg_end &&
               l->shift == 0;
    }
    return own;
}

/* Asks the worker at the other end of `sock`. Returns 0 (found), -1 (not
 * found, or not a usable library) or -2 (no valid reply). */
static int ac_elf_exchange(int sock, int fd, const char *symbol,
                           struct ac_elf_loc *loc, uint64_t *size_out)
{
    struct ac_elf_request req;
    struct ac_elf_reply rep;
    struct timespec start;

    memset(&req, 0, sizeof(req));
    req.magic = AC_ELF_WIRE_MAGIC;
    if (strlen(symbol) >= sizeof(req.symbol) ||
        clock_gettime(CLOCK_MONOTONIC, &start) != 0)
        return -2;
    strcpy(req.symbol, symbol);
    if (ac_worker_send_fd(sock, &req, sizeof(req), fd, &start,
                          AC_ELF_DEADLINE_MS) != 0 ||
        ac_worker_recv(sock, &rep, sizeof(rep), &start,
                       AC_ELF_DEADLINE_MS) != 0 ||
        !ac_elf_reply_valid(&rep))
        return -2;
    if (rep.status != 1)
        return -1;
    *loc = rep.loc;
    *size_out = rep.size;
    return 0;
}

/* The same, with a new worker. */
static int ac_elf_worker_find(int fd, const char *symbol,
                              struct ac_elf_loc *loc, uint64_t *size_out)
{
    int sock, rc;
    pid_t pid;

    if (ac_worker_spawn(AC_ELF_WORKER_CMD, &sock, &pid) != 0)
        return -2;
    rc = ac_elf_exchange(sock, fd, symbol, loc, size_out);
    close(sock);
    ac_worker_reap(pid);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Environment reader process (#180)                                   */
/*                                                                      */
/* The same again for /proc/<pid>/environ: the daemon opens the file,   */
/* and a worker reads it and looks up the variables. Unlike a manifest  */
/* or a library, an environment can hold secrets, so there is one more  */
/* condition: see ac_environ_worker_private().                          */
/* ------------------------------------------------------------------ */
#define AC_ENVIRON_WORKER_CMD "__ac_environ_worker"
#define AC_ENVIRON_WIRE_MAGIC 0x41435631U       /* "ACV1" */
#define AC_ENVIRON_DEADLINE_MS 900
#define AC_ENVIRON_NAME_LEN AC_MANIFEST_STR_LEN /* may be a disable_env */

struct ac_environ_request {
    uint32_t magic;
    uint32_t count;
    char name[AC_ENVIRON_MAX_VARS][AC_ENVIRON_NAME_LEN];
};

struct ac_environ_wire_var {
    uint32_t found;
    uint32_t truncated;
    uint32_t incomplete;
    char value[AC_ENVIRON_VAL_LEN];     /* zeros after the string */
};

struct ac_environ_reply {
    uint32_t magic;
    uint32_t err;                       /* 0, or the reader's errno */
    struct ac_environ_wire_var var[AC_ENVIRON_MAX_VARS];
};

static int ac_environ_request_valid(const struct ac_environ_request *req)
{
    unsigned int i;

    if (req->magic != AC_ENVIRON_WIRE_MAGIC || req->count == 0 ||
        req->count > AC_ENVIRON_MAX_VARS)
        return 0;
    for (i = 0; i < req->count; i++)
        if (!req->name[i][0] ||
            strnlen(req->name[i], AC_ENVIRON_NAME_LEN) == AC_ENVIRON_NAME_LEN)
            return 0;
    return 1;
}

/* The hidden subcommand: "anticheat __ac_environ_worker 3". */
static _Noreturn void ac_environ_worker_main(const char *fd_arg)
{
    struct ac_environ_query vars[AC_ENVIRON_MAX_VARS];
    struct ac_environ_request req;
    struct ac_environ_reply rep;
    unsigned int i;
    int fd = -1;

    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 ||
        strcmp(fd_arg, "3") != 0 || !ac_worker_fd_valid(3))
        _exit(126);
    if (ac_worker_recv_fd(3, &req, sizeof(req), &fd) != (ssize_t)sizeof(req) ||
        !ac_environ_request_valid(&req))
        _exit(125);
    if (ac_file_worker_limit_memory() != 0 ||
        ac_file_worker_seccomp_install() != 0)
        _exit(126);
    memset(vars, 0, sizeof(vars));
    for (i = 0; i < req.count; i++)
        vars[i].name = req.name[i];
    memset(&rep, 0, sizeof(rep));
    rep.magic = AC_ENVIRON_WIRE_MAGIC;
    if (ac_read_environ_fd(fd, vars, req.count) != 0)
        rep.err = errno ? (uint32_t)errno : EIO;
    for (i = 0; i < req.count; i++) {
        if (!vars[i].found)
            continue;
        rep.var[i].found = 1;
        rep.var[i].truncated = vars[i].truncated != 0;
        rep.var[i].incomplete = vars[i].incomplete != 0;
        memcpy(rep.var[i].value, vars[i].value, strlen(vars[i].value));
    }
    _exit(write(3, &rep, sizeof(rep)) == (ssize_t)sizeof(rep) ? 0 : 125);
}

/* As strict as the worker allows: only a read that hit the limit may come
 * with both an error and values, and every unused byte is zero. */
static int ac_environ_reply_valid(const struct ac_environ_reply *rep,
                                  unsigned int count)
{
    static const struct ac_environ_wire_var zero;
    unsigned int i;

    if (rep->magic != AC_ENVIRON_WIRE_MAGIC || rep->err > 4095)
        return 0;
    for (i = 0; i < AC_ENVIRON_MAX_VARS; i++) {
        const struct ac_environ_wire_var *v = &rep->var[i];
        size_t len = strnlen(v->value, sizeof(v->value));

        if (!v->found) {
            if (memcmp(v, &zero, sizeof(zero)) != 0)
                return 0;
            continue;
        }
        if (i >= count || (rep->err && rep->err != EMSGSIZE) ||
            v->found != 1 || v->truncated > 1 || v->incomplete > 1 ||
            (v->incomplete && rep->err != EMSGSIZE) ||
            len == sizeof(v->value) ||
            (v->truncated && len != sizeof(v->value) - 1) ||
            memcmp(v->value + len, zero.value, sizeof(v->value) - len) != 0)
            return 0;
    }
    return 1;
}

/* Asks the worker at the other end of `sock`. Returns what
 * ac_read_environ_fd() does there, or -1 with errno AC_ENVIRON_EWORKER if
 * there is no valid reply. */
static int ac_environ_exchange(int sock, int fd, struct ac_environ_query *vars,
                               unsigned int nvars)
{
    struct ac_environ_request req;
    struct ac_environ_reply rep;
    struct timespec start;
    unsigned int i;

    memset(&req, 0, sizeof(req));
    req.magic = AC_ENVIRON_WIRE_MAGIC;
    req.count = nvars;
    if (nvars > AC_ENVIRON_MAX_VARS)
        goto fail;
    for (i = 0; i < nvars; i++) {
        if (strlen(vars[i].name) >= AC_ENVIRON_NAME_LEN)
            goto fail;
        strcpy(req.name[i], vars[i].name);
    }
    if (clock_gettime(CLOCK_MONOTONIC, &start) != 0 ||
        ac_worker_send_fd(sock, &req, sizeof(req), fd, &start,
                          AC_ENVIRON_DEADLINE_MS) != 0 ||
        ac_worker_recv(sock, &rep, sizeof(rep), &start,
                       AC_ENVIRON_DEADLINE_MS) != 0 ||
        !ac_environ_reply_valid(&rep, nvars))
        goto fail;
    for (i = 0; i < nvars; i++) {
        vars[i].found = (int)rep.var[i].found;
        vars[i].truncated = (int)rep.var[i].truncated;
        vars[i].incomplete = (int)rep.var[i].incomplete;
        if (vars[i].found)
            memcpy(vars[i].value, rep.var[i].value, sizeof(vars[i].value));
    }
    errno = (int)rep.err;
    return rep.err ? -1 : 0;

fail:
    errno = AC_ENVIRON_EWORKER;
    return -1;
}

/* The same, with a new worker. */
static int ac_environ_worker_read(int fd, struct ac_environ_query *vars,
                                  unsigned int nvars)
{
    int sock, rc, saved_errno;
    pid_t pid;

    if (ac_worker_spawn(AC_ENVIRON_WORKER_CMD, &sock, &pid) != 0) {
        errno = AC_ENVIRON_EWORKER;
        return -1;
    }
    rc = ac_environ_exchange(sock, fd, vars, nvars);
    saved_errno = errno;
    close(sock);
    ac_worker_reap(pid);
    errno = saved_errno;
    return rc;
}

/* A small non-negative integer from a sysctl file, or -1. */
static int ac_read_sysctl_int(const char *path)
{
    FILE *f = fopen(path, "re");
    int v = -1;

    if (!f)
        return -1;
    if (fscanf(f, "%d", &v) != 1 || v < 0)
        v = -1;
    fclose(f);
    return v;
}

/* 1 if the worker's uid can't read a file with this owner and mode. An
 * access ACL isn't evaluated, and counts as readable. */
static int ac_exe_unreadable(const struct stat *st, int has_acl)
{
    return !has_acl && st->st_uid != AC_WORKER_UID &&
           !(st->st_mode & S_IROTH) &&
           !(st->st_gid == AC_WORKER_GID && (st->st_mode & S_IRGRP));
}

/* The sysctls are -1 if they can't be read. */
static int ac_environ_private(int ptrace_scope, int suid_dumpable,
                              int exe_unreadable)
{
    return ptrace_scope >= 1 ||
           (exe_unreadable && (suid_dumpable == 0 || suid_dumpable == 2));
}

/* 1 if no other process that runs as uid 65534 can attach to a worker in the
 * moment between its exec and its own PR_SET_DUMPABLE, and so see the
 * environment it is given. Either Yama forbids that, or the worker's uid
 * can't read this program's file: then the exec sets the flag to
 * fs.suid_dumpable, which mustn't be 1. Checked each time, as sysctls can
 * change. */
static int ac_environ_worker_private(void)
{
    struct stat st;
    int unreadable = 0;

    if (stat("/proc/self/exe", &st) == 0) {
        ssize_t acl = getxattr("/proc/self/exe", "system.posix_acl_access",
                               NULL, 0);

        unreadable = ac_exe_unreadable(
            &st, !(acl < 0 && (errno == ENODATA || errno == ENOTSUP)));
    }
    return ac_environ_private(
        ac_read_sysctl_int("/proc/sys/kernel/yama/ptrace_scope"),
        ac_read_sysctl_int("/proc/sys/fs/suid_dumpable"), unreadable);
}
/* Replaced by test/privsep_test.c. */
static int (*g_environ_private_fn)(void) = ac_environ_worker_private;

/* Where manifests, ELF symbols and environments are parsed, from
 * AC_PRIVSEP. */
enum ac_privsep_mode {
    AC_PRIVSEP_UNSET = 0,
    AC_PRIVSEP_WORKER,          /* auto, and the first workers worked */
    AC_PRIVSEP_REQUIRED,        /* "required": in a worker or not at all */
    AC_PRIVSEP_FALLBACK,        /* auto, but workers can't run here */
    AC_PRIVSEP_OFF,             /* "off" */
};
static enum ac_privsep_mode g_privsep_mode;

/* Does a worker really start and answer here? A few attempts, as the answer
 * holds for as long as this process runs. */
static int ac_vklayer_worker_probe(void)
{
    static char json[] = "{\"layer\":{\"name\":\"probe\","
                         "\"library_path\":\"/probe\"}}";
    const struct ac_manifest_buf m = { json, sizeof(json) - 1 };
    struct ac_manifest_layers found;
    int tries;

    for (tries = 0; tries < 3; tries++)
        if (ac_vklayer_worker_parse(&m, 1, &found) == 1)
            return found.count == 1 &&
                   strcmp(found.layer[0].name, "probe") == 0 &&
                   strcmp(found.layer[0].library_path, "/probe") == 0;
    return 0;
}

/* The same for the ELF parser. This program's own file is the library, so it
 * doesn't matter whether the symbol is found, only that there is an answer. */
static int ac_elf_worker_probe(void)
{
    struct ac_elf_loc loc;
    uint64_t size;
    int fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    int tries, rc = -2;

    if (fd < 0)
        return 0;
    for (tries = 0; tries < 3 && rc == -2; tries++)
        rc = ac_elf_worker_find(fd, "probe", &loc, &size);
    close(fd);
    return rc != -2;
}

/* And for the environment reader, with this process's own environment. */
static int ac_environ_worker_probe(void)
{
    struct ac_environ_query q;
    int fd = open("/proc/self/environ", O_RDONLY | O_CLOEXEC);
    int tries, ok = 0;

    if (fd < 0)
        return 0;
    for (tries = 0; tries < 3 && !ok; tries++) {
        memset(&q, 0, sizeof(q));
        q.name = "AC_PRIVSEP";
        ok = ac_environ_worker_read(fd, &q, 1) == 0 || errno == EMSGSIZE;
    }
    close(fd);
    return ok;
}

/* The environment reader isn't started where it wouldn't be private. */
static int ac_privsep_probe(void)
{
    return ac_vklayer_worker_probe() && ac_elf_worker_probe() &&
           (!g_environ_private_fn() || ac_environ_worker_probe());
}

/* The mode, decided on first use. It never changes after that: if a worker
 * that fails later made the daemon parse in its own process, a file that
 * crashes the parser would get itself parsed as root. */
static enum ac_privsep_mode ac_privsep_mode(void)
{
    const char *e = getenv("AC_PRIVSEP");

    if (g_privsep_mode != AC_PRIVSEP_UNSET)
        return g_privsep_mode;
    if (e && strcmp(e, "off") == 0) {
        g_privsep_mode = AC_PRIVSEP_OFF;
        return g_privsep_mode;
    }
    if (e && strcmp(e, "required") == 0) {
        g_privsep_mode = AC_PRIVSEP_REQUIRED;
        if (!ac_privsep_probe())
            logmsg(LOG_WARNING,
                   "restricted parser processes do not work here, and "
                   "AC_PRIVSEP=required forbids parsing without them: "
                   "implicit Vulkan-layer, render-hook and environment "
                   "checks will be inconclusive");
        return g_privsep_mode;
    }
    if (e && *e && strcmp(e, "auto") != 0)
        logmsg(LOG_WARNING, "AC_PRIVSEP is not auto, required or off; "
                            "using auto");
    if (ac_privsep_probe()) {
        g_privsep_mode = AC_PRIVSEP_WORKER;
    } else {
        g_privsep_mode = AC_PRIVSEP_FALLBACK;
        logmsg(LOG_WARNING,
               "restricted parser processes do not work here: Vulkan layer "
               "manifests, library symbols and environments will be parsed "
               "with this process's own privileges (AC_PRIVSEP=required "
               "forbids that)");
    }
    return g_privsep_mode;
}

static const char *ac_privsep_mode_str(void)
{
    switch (ac_privsep_mode()) {
    case AC_PRIVSEP_WORKER:   return "restricted process";
    case AC_PRIVSEP_REQUIRED: return "restricted process, required";
    case AC_PRIVSEP_FALLBACK: return "this process, as a restricted one "
                                     "does not work here";
    default:                  return "this process, AC_PRIVSEP=off";
    }
}

/* ac_privsep_mode_str() for environments, with their extra condition. */
static const char *ac_environ_where(void)
{
    enum ac_privsep_mode mode = ac_privsep_mode();

    if ((mode == AC_PRIVSEP_WORKER || mode == AC_PRIVSEP_REQUIRED) &&
        !g_environ_private_fn())
        return mode == AC_PRIVSEP_WORKER ?
                   "this process, as other processes could look into a "
                   "restricted one" :
                   "no process, as others could look into a restricted one "
                   "(AC_PRIVSEP=required)";
    return ac_privsep_mode_str();
}

static const char *ac_environ_strerror(int err)
{
    return err == AC_ENVIRON_EWORKER ?
               "the restricted process for it failed or can't be used" :
               strerror(err);
}

/* ac_read_environ_fd() in the process AC_PRIVSEP says. A failed worker never
 * causes a read in this process. The callers report it. */
static int ac_environ_read_routed(int fd, struct ac_environ_query *vars,
                                  unsigned int nvars)
{
    static int warned;
    enum ac_privsep_mode mode = ac_privsep_mode();

    if (mode != AC_PRIVSEP_WORKER && mode != AC_PRIVSEP_REQUIRED)
        return ac_read_environ_fd(fd, vars, nvars);
    if (g_environ_private_fn())
        return ac_environ_worker_read(fd, vars, nvars);
    if (!warned)
        logmsg(LOG_WARNING,
               "other processes of uid %d could look into a restricted "
               "process that reads an environment, so environments are %s. "
               "To fix this, install the daemon with mode 0711 and keep "
               "fs.suid_dumpable at 0 or 2, or set kernel.yama.ptrace_scope "
               "to 1", AC_WORKER_UID,
               mode == AC_PRIVSEP_WORKER ?
                   "read with this process's own privileges" :
                   "not read (AC_PRIVSEP=required)");
    warned = 1;
    if (mode == AC_PRIVSEP_WORKER)
        return ac_read_environ_fd(fd, vars, nvars);
    errno = AC_ENVIRON_EWORKER;
    return -1;
}

/* Returns 0, or -1 when the symbol wasn't found or the worker failed. Either
 * makes the check inconclusive. A failed worker costs the check of this one
 * library, so a library that breaks the parser can't stop the others from
 * being checked. */
static int ac_elf_find_symbol(int fd, const char *symbol,
                              struct ac_elf_loc *loc, uint64_t *size_out)
{
    enum ac_privsep_mode mode = ac_privsep_mode();
    int rc;

    if (mode != AC_PRIVSEP_WORKER && mode != AC_PRIVSEP_REQUIRED)
        return elf_find_symbol_offset(fd, symbol, loc, size_out);
    rc = ac_elf_worker_find(fd, symbol, loc, size_out);
    if (rc == -2)
        logmsg(LOG_WARNING, "the symbol parser process failed on the library "
                            "with %s: its render-hook check is inconclusive",
               symbol);
    return rc == 0 ? 0 : -1;
}

/* Resolves the target process's real uid (from /proc/<pid>/status,
 * "Uid:" line, first field) and that user's home directory, so the
 * per-user implicit-layer manifest paths can be checked correctly --
 * the daemon runs as root, so its own $HOME is irrelevant to what a
 * game running as a different, unprivileged user would actually have
 * loaded. Returns 0 on success (fills home), -1 if the pid is gone or
 * the uid can't be resolved to a passwd entry (not fatal to the overall
 * check -- the system-wide directories are still checked either way). */
static int ac_resolve_pid_home(int pid, char *home, size_t homesz)
{
    char path[64];
    FILE *f;
    char line[256];
    uid_t uid = (uid_t)-1;
    struct passwd pwbuf, *pw = NULL;
    char pwdata[4096];

    snprintf(path, sizeof(path), "/proc/%d/status", pid);
    f = fopen(path, "r");
    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f)) {
        unsigned long v;

        if (sscanf(line, "Uid: %lu", &v) == 1) {
            uid = (uid_t)v;
            break;
        }
    }
    fclose(f);
    if (uid == (uid_t)-1)
        return -1;

    if (getpwuid_r(uid, &pwbuf, pwdata, sizeof(pwdata), &pw) != 0 ||
        !pw || !pw->pw_dir)
        return -1;
    snprintf(home, homesz, "%s", pw->pw_dir);
    return 0;
}

/* Why the last ac_scan_active_implicit_layers() call returned -1, for the
 * CLI and the periodic warning (#171). The daemon is single-threaded. */
static const char *g_implicit_scan_why = "";
/* How many active layers that call still put in out[] when it returned -1:
 * each one was really seen, there may just be more. */
static unsigned int g_implicit_scan_partial;

static int ac_implicit_scan_fail(const char *why)
{
    g_implicit_scan_why = why;
    return -1;
}

/* One process's scan in progress. */
struct ac_implicit_scan {
    struct ac_implicit_layer *layers;   /* AC_MAX_IMPLICIT_LAYERS entries */
    unsigned int count;
    unsigned int entries;               /* directory entries looked at */
    unsigned int manifests;             /* manifest files opened */
    int incomplete;                     /* something could not be checked */
    int stop;                           /* a limit was reached */
    struct ac_manifest_buf pending[AC_VKLAYER_BATCH_MAX];
    unsigned int npending;              /* read, but not parsed yet */
};

/* Record that part of the scan could not be done. The first reason is the
 * one reported. The scan carries on, so that what can be checked still is. */
static void ac_implicit_scan_incomplete(struct ac_implicit_scan *s,
                                        const char *why)
{
    if (!s->incomplete)
        g_implicit_scan_why = why;
    s->incomplete = 1;
}

/* The same, for a limit: the rest of the scan is given up. */
static void ac_implicit_scan_stop(struct ac_implicit_scan *s, const char *why)
{
    ac_implicit_scan_incomplete(s, why);
    s->stop = 1;
}

/* A full layer table: see ac_scan_implicit_layer_file(). */
static void ac_implicit_scan_stop_full(struct ac_implicit_scan *s)
{
    ac_implicit_scan_stop(s, "more implicit layers than the scan "
                             "can hold");
}

/* Parses the manifests queued so far and appends the layers they describe,
 * in the order they were read. Every scan ends with this. */
static void ac_implicit_scan_flush(struct ac_implicit_scan *s)
{
    static struct ac_manifest_layers parsed[AC_VKLAYER_BATCH_MAX];
    enum ac_privsep_mode mode;
    unsigned int i, j, done;

    if (s->npending == 0)
        return;
    mode = ac_privsep_mode();
    if (mode == AC_PRIVSEP_WORKER || mode == AC_PRIVSEP_REQUIRED) {
        done = ac_vklayer_worker_parse(s->pending, s->npending, parsed);
    } else {
        for (done = 0; done < s->npending; done++)
            ac_parse_layer_manifest(s->pending[done].json,
                                    s->pending[done].len, &parsed[done]);
    }
    for (i = 0; i < s->npending; i++)
        free(s->pending[i].json);
    for (i = 0; i < done; i++) {
        for (j = 0; j < parsed[i].count && s->count < AC_MAX_IMPLICIT_LAYERS;
             j++)
            s->layers[s->count++] = parsed[i].layer[j];
        if (j < parsed[i].count) {
            ac_implicit_scan_stop_full(s);
            break;
        }
        if (parsed[i].unread)
            ac_implicit_scan_incomplete(s, "a manifest has escaped member "
                                           "names or too many layers");
    }
    /* Giving up here keeps a target whose manifests make every worker hang
     * from holding up the daemon once per batch. */
    if (done < s->npending)
        ac_implicit_scan_stop(s, "the manifest parser process failed");
    s->npending = 0;
}

/* The target's filesystem view: its root and working directory. */
struct ac_target_fs {
    int pid;
    int rootfd;
    int cwdfd;      /* opened when a relative search path needs it, or -1 */
    unsigned int steps;     /* path components walked by ac_target_walk() */
};

/* Path components and symlinks ac_target_walk() follows in one scan. Each
 * costs a few syscalls, and the target chooses the paths. */
#define AC_TARGET_WALK_MAX_STEPS 65536U
#define AC_TARGET_WALK_MAX_LINKS 40     /* the kernel's own limit */

/* openat2() with `resolve`. EAGAIN means a rename or mount elsewhere raced
 * with a ".." in the path; try a few times. */
static int ac_openat2(int dirfd, const char *path, int flags, uint64_t resolve)
{
    struct open_how how;
    int fd, tries;

    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)(unsigned int)(flags | O_CLOEXEC);
    how.resolve = resolve;
    for (tries = 0; tries < 8; tries++) {
        fd = (int)syscall(SYS_openat2, dirfd, path, &how, sizeof(how));
        if (fd >= 0 || (errno != EAGAIN && errno != EINTR))
            break;
    }
    return fd;
}

/* 1 if both descriptors are the same directory on the same mount, 0 if not,
 * -1 on error. */
static int ac_same_dir(int a, int b)
{
    struct statx sa, sb;

    if (statx(a, "", AT_EMPTY_PATH, STATX_INO | STATX_MNT_ID, &sa) != 0 ||
        statx(b, "", AT_EMPTY_PATH, STATX_INO | STATX_MNT_ID, &sb) != 0)
        return -1;
    return sa.stx_dev_major == sb.stx_dev_major &&
           sa.stx_dev_minor == sb.stx_dev_minor && sa.stx_ino == sb.stx_ino &&
           (!(sa.stx_mask & sb.stx_mask & STATX_MNT_ID) ||
            sa.stx_mnt_id == sb.stx_mnt_id);
}

/* Opens `name`, one component, in `dir` without following a symlink. If it
 * is one, returns -2 with its target in link[PATH_MAX]. */
static int ac_open_component(int dir, const char *name, int flags, char *link)
{
    struct stat st;
    int tries, fd, err;
    ssize_t n;

    for (tries = 0; tries < 8; tries++) {
        n = readlinkat(dir, name, link, PATH_MAX);
        if (n >= PATH_MAX) {
            errno = ENAMETOOLONG;
            return -1;
        }
        if (n >= 0) {
            link[n] = '\0';
            return -2;
        }
        if (errno != EINVAL)
            return -1;
        fd = openat(dir, name, flags | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            err = errno;
            /* Unless it has just become a symlink, that is the answer. */
            if (err != ELOOP && err != ENOTDIR && err != EINTR)
                return -1;
            if (err == ENOTDIR && readlinkat(dir, name, link, PATH_MAX) < 0) {
                if (errno == EINVAL)
                    errno = ENOTDIR;
                return -1;
            }
            continue;
        }
        if (!(flags & O_PATH) || (fstat(fd, &st) == 0 && !S_ISLNK(st.st_mode)))
            return fd;
        close(fd);
    }
    errno = EAGAIN;     /* it keeps changing: not the loader's answer */
    return -1;
}

/* Opens `path` inside the target's root, one component at a time, from the
 * directory `start` (the root itself for an absolute path). openat2() can't
 * do this: it follows a symlink in /proc as the daemon, and it takes one
 * descriptor, as both the starting point and the root. Starting from
 * the open directory rather than its name keeps a rename from leading the
 * scan elsewhere, and a deep directory from making the path too long.
 *
 * Fails with EXDEV at a symlink in /proc: it may be a magic link, or name
 * whoever reads it ("self"), so its text is not what the target follows. */
static int ac_target_walk(struct ac_target_fs *t, int start, const char *path,
                          int flags)
{
    char *rest = strdup(path), *p = rest, link[PATH_MAX];
    int dir = fcntl(start, F_DUPFD_CLOEXEC, 0);
    int links = 0, fd = -1, err = 0;

    if (!rest || dir < 0) {
        err = errno;
        goto out;
    }
    if (!*p) {
        err = ENOENT;
        goto out;
    }
    for (;;) {
        char name[NAME_MAX + 1];
        size_t len;
        int last, next;

        p += strspn(p, "/");
        len = strcspn(p, "/");
        if (len == 0 || (len == 1 && p[0] == '.' && !p[1])) {
            /* The path ends at a directory we already have. */
            fd = openat(dir, ".", flags | O_CLOEXEC);
            err = errno;
            break;
        }
        if (len > NAME_MAX) {
            err = ENAMETOOLONG;
            break;
        }
        if (++t->steps > AC_TARGET_WALK_MAX_STEPS) {
            err = E2BIG;
            break;
        }
        memcpy(name, p, len);
        name[len] = '\0';
        p += len;
        last = !*p;
        if (strcmp(name, ".") == 0)
            continue;
        if (strcmp(name, "..") == 0) {
            int at_root = ac_same_dir(dir, t->rootfd);

            if (at_root > 0)
                continue;
            next = at_root < 0 ? -1 : openat(dir, "..", O_PATH | O_DIRECTORY |
                                                        O_CLOEXEC);
        } else {
            next = ac_open_component(dir, name,
                                     last ? flags : O_PATH | O_DIRECTORY, link);
        }
        if (next == -1) {
            err = errno;
            break;
        }
        if (next == -2) {
            struct statfs sfs;
            char *joined;
            size_t llen = strlen(link), rlen = strlen(p);

            if (++links > AC_TARGET_WALK_MAX_LINKS) {
                err = ELOOP;
                break;
            }
            if (fstatfs(dir, &sfs) != 0) {
                err = errno;
                break;
            }
            if (sfs.f_type == PROC_SUPER_MAGIC) {
                err = EXDEV;
                break;
            }
            joined = malloc(llen + rlen + 1);
            if (!joined) {
                err = ENOMEM;
                break;
            }
            memcpy(joined, link, llen);
            memcpy(joined + llen, p, rlen + 1);     /* "" or "/..." */
            free(rest);
            rest = p = joined;
            if (*p != '/')
                continue;
            next = fcntl(t->rootfd, F_DUPFD_CLOEXEC, 0);
            if (next < 0) {
                err = errno;
                break;
            }
        } else if (last && strcmp(name, "..") != 0) {
            fd = next;
            break;
        }
        close(dir);
        dir = next;
    }
out:
    if (dir >= 0)
        close(dir);
    free(rest);
    if (fd < 0)
        errno = err;
    return fd;
}

/* Opens `path`, relative to the open directory `dir`, the way the target
 * itself would. A plain openat() follows an absolute symlink from the
 * *daemon's* root, so a link in a container could lead to a different file,
 * or to a missing one or a loop that the target doesn't have (#171).
 *
 * EXDEV means the path could not be followed from here, which says nothing
 * about the target: a /proc magic link. E2BIG means that the scan has used
 * up AC_TARGET_WALK_MAX_STEPS. */
static int ac_target_openat(struct ac_target_fs *t, int dir, const char *path,
                            int flags)
{
    int fd;

    /* A path that stays below `dir` needs no root. One that leaves it by
     * ".." (EXDEV) does. A symlink (ELOOP) is left to the walk: the kernel
     * would follow one in /proc as the daemon, and a path missing for the
     * daemon may exist for the target. */
    fd = ac_openat2(dir, path, flags, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS);
    if (fd >= 0 || (errno != EXDEV && errno != ELOOP))
        return fd;
    return ac_target_walk(t, dir, path, flags);
}

/* The same for a search path entry: absolute, or relative to the target's
 * working directory. */
static int ac_target_open(struct ac_target_fs *t, const char *path, int flags)
{
    int fd;

    if (path[0] != '/')
        return ac_target_openat(t, t->cwdfd, path, flags);
    fd = ac_openat2(t->rootfd, path, flags,
                    RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS);
    if (fd >= 0 || errno != ELOOP)
        return fd;
    return ac_target_walk(t, t->rootfd, path, flags);
}

/* 1 if a failed ac_target_open() means the loader can't open the path
 * either: it is missing, or its own shape is the problem (a symlink loop,
 * too long, a socket or a device with no driver). Treating those as a scan
 * failure would let a process make every scan inconclusive with one bad
 * entry while the loader still loads its real layer (#171). Any other
 * error (EACCES, EMFILE, ENOMEM, EXDEV, EAGAIN from a file lease, ...)
 * means *we* couldn't look, not that there is nothing there. */
static int ac_open_error_is_targets(int err)
{
    return err == ENOENT || err == ENOTDIR || err == ELOOP ||
           err == ENAMETOOLONG || err == ENXIO || err == ENODEV;
}

/* Records what a failed ac_target_open() means for the scan. */
static void ac_implicit_scan_open_failed(struct ac_implicit_scan *s, int err,
                                         const char *why)
{
    if (err == E2BIG)
        ac_implicit_scan_stop(s, "too many path components to follow");
    else if (!ac_open_error_is_targets(err))
        ac_implicit_scan_incomplete(s, why);
}

/* Reads one implicit-layer manifest and queues it to be parsed: its layer is
 * in the scan after the next ac_implicit_scan_flush(). The file is the entry
 * `path` of the open directory `dirfd`, or, when that is -1, one named
 * directly in a search path. */
static void ac_scan_implicit_layer_file(struct ac_target_fs *t,
                                        int dirfd, const char *path,
                                        struct ac_implicit_scan *s)
{
    int pathfd, fd;
    char self[64];
    struct stat st;
    struct statfs sfs;
    char *buf, *fit;
    size_t n = 0;
    ssize_t r;

    if (s->manifests >= AC_IMPLICIT_SCAN_MAX_MANIFESTS) {
        ac_implicit_scan_stop(s, "too many manifest files to check");
        return;
    }
    s->manifests++;
    /* The target chooses this path, and opening a device can be enough to
     * act on it: /dev/watchdog starts a countdown to a reset. O_PATH only
     * locates the file, so its type is known before it is really opened. */
    pathfd = dirfd >= 0 ? ac_target_openat(t, dirfd, path, O_PATH)
                        : ac_target_open(t, path, O_PATH);
    if (pathfd < 0) {
        ac_implicit_scan_open_failed(s, errno, "a manifest could not be opened");
        return;
    }
    if (fstat(pathfd, &st) != 0 || fstatfs(pathfd, &sfs) != 0) {
        close(pathfd);
        ac_implicit_scan_incomplete(s, "a manifest could not be inspected");
        return;
    }
    if (!S_ISREG(st.st_mode)) {
        close(pathfd);
        return;
    }
    /* Stopping silently at the cap would let a process bury its layer
     * behind AC_MAX_IMPLICIT_LAYERS decoy manifests in a directory scanned
     * earlier (its own ~/.config comes first), so a full table makes the
     * scan inconclusive instead (#171). Checked before the file is really
     * opened, as its filesystem can make that slow. */
    if (s->count >= AC_MAX_IMPLICIT_LAYERS) {
        close(pathfd);
        ac_implicit_scan_stop_full(s);
        return;
    }
    /* These count as regular files, but reading one can block for good and
     * take data from its real reader (/proc/kmsg, trace_pipe). The loader
     * may still read a manifest here, such as a process's cmdline. */
    if (sfs.f_type == PROC_SUPER_MAGIC || sfs.f_type == TRACEFS_MAGIC) {
        close(pathfd);
        ac_implicit_scan_incomplete(s, "a manifest is in /proc or tracefs");
        return;
    }
    /* Reopens that same file, whatever the path leads to by now. Failing
     * here is never the target's answer: the file does exist. */
    snprintf(self, sizeof(self), "/proc/self/fd/%d", pathfd);
    fd = open(self, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    close(pathfd);
    if (fd < 0) {
        ac_implicit_scan_incomplete(s, "a manifest could not be opened");
        return;
    }
    {
        int fl = fcntl(fd, F_GETFL);
        if (fl >= 0)
            (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    }
    buf = malloc(AC_MANIFEST_MAX_BYTES);
    if (!buf) {
        close(fd);
        ac_implicit_scan_incomplete(s, "out of memory");
        return;
    }
    /* Fill the buffer: a read that uses its last byte, which no
     * accepted manifest does, shows that the file is too large. */
    do {
        r = read(fd, buf + n, AC_MANIFEST_MAX_BYTES - n);
        if (r > 0)
            n += (size_t)r;
    } while (n < AC_MANIFEST_MAX_BYTES && (r > 0 || (r < 0 && errno == EINTR)));
    close(fd);
    if (r < 0)
        ac_implicit_scan_incomplete(s, "a manifest could not be read");
    if (n == AC_MANIFEST_MAX_BYTES) {
        /* The loader reads all of it, so the layer it describes may differ
         * from what the part we hold says. Still report that part. */
        ac_implicit_scan_incomplete(s, "a manifest is too large to read "
                                       "in full");
        n--;
    }
    if (n == 0) {
        free(buf);
        return;
    }
    fit = realloc(buf, n);      /* most are far smaller than the limit */
    s->pending[s->npending].json = fit ? fit : buf;
    s->pending[s->npending].len = n;
    if (++s->npending == AC_VKLAYER_BATCH_MAX)
        ac_implicit_scan_flush(s);
}

/* Scans one search-path entry of the target for *.json manifests. An entry
 * that is absent, as most are on most machines, is skipped; one that exists
 * but can't be read makes the scan incomplete. */
static void ac_scan_implicit_layer_dir(struct ac_target_fs *t,
                                       const char *dir,
                                       struct ac_implicit_scan *s)
{
    DIR *d;
    struct dirent *de;
    size_t dirlen = strlen(dir);
    int fd;

    /* An entry that ends in .json is one manifest to the loader, never a
     * directory to list. Any other is only ever a directory. */
    if (dirlen >= 5 && strcmp(dir + dirlen - 5, ".json") == 0) {
        if (dirlen >= AC_LOADER_PATH_BUF)
            return;             /* the loader skips it */
        /* For a bare "x.json" it tries x.json/x.json first. Only one of the
         * two can be a file. */
        if (!strchr(dir, '/')) {
            char twice[2 * AC_LOADER_PATH_BUF];

            snprintf(twice, sizeof(twice), "%s/%s", dir, dir);
            ac_scan_implicit_layer_file(t, -1, twice, s);
        }
        if (!s->stop)
            ac_scan_implicit_layer_file(t, -1, dir, s);
        return;
    }

    fd = ac_target_open(t, dir, O_RDONLY | O_DIRECTORY);
    if (fd < 0) {
        /* Optional directories are allowed to be missing. */
        ac_implicit_scan_open_failed(s, errno,
                                     "a layer directory could not be read");
        return;
    }
    d = fdopendir(fd);
    if (!d) {
        close(fd);
        ac_implicit_scan_incomplete(s, "a layer directory could not be read");
        return;
    }
    while (!s->stop && (errno = 0, de = readdir(d)) != NULL) {
        size_t namelen = strlen(de->d_name);

        if (++s->entries > AC_IMPLICIT_SCAN_MAX_ENTRIES) {
            ac_implicit_scan_stop(s, "too many layer directory entries to check");
            break;
        }
        if (namelen < 5 || strcmp(de->d_name + namelen - 5, ".json") != 0)
            continue;
        /* The loader cuts this path short, or uses the bare name, and may
         * so load some other file. */
        if (dirlen + 1 + namelen >= AC_LOADER_PATH_BUF) {
            ac_implicit_scan_incomplete(s, "a manifest path is too long for "
                                           "the loader");
            continue;
        }
        /* Fix #97: two of the scanned directories live under the target
         * process's own home directory (attacker-writable). A `.json`-named
         * FIFO with no writer would hang a plain O_RDONLY open() forever,
         * stalling the periodic scan -- so open O_NONBLOCK (open returns
         * immediately on FIFOs) then fstat()/S_ISREG() to reject anything
         * that isn't a regular file (FIFO, socket, device) before reading.
         * Deliberately no O_NOFOLLOW: the Vulkan loader itself follows
         * symlinks, so skipping symlinked manifests would make a
         * `evil.json -> payload.json` symlink invisible to this scan while
         * still loaded by the real loader -- a scan-evasion blind spot
         * worse than the low-severity symlink-read it would prevent
         * (a symlinked root-readable non-JSON file fails closed in the
         * json_extract below with no read-back channel to the attacker).
         * Following symlinks keeps detection parity with the loader; the
         * FIFO/special-file risk holds through a symlink too and is still
         * closed by the S_ISREG gate below. */
        ac_scan_implicit_layer_file(t, fd, de->d_name, s);
    }
    if (!s->stop && errno != 0)
        ac_implicit_scan_incomplete(s, "a layer directory could not be read");
    closedir(d);
}

/* True if `name` is an exact entry of a VK_INSTANCE_LAYERS-style list
 * (colon-delimited on Linux). The loader adds layers named there by exact
 * name, with no check of the layer's own disable_environment variable. */
static int ac_layer_in_name_list(const char *name, const char *list)
{
    size_t nlen = strlen(name);
    const char *p = list;

    if (!nlen)
        return 0;
    while (*p) {
        size_t len = strcspn(p, ":");

        if (len == nlen && strncmp(p, name, nlen) == 0)
            return 1;
        p += len;
        if (*p)
            p++;
    }
    return 0;
}

/* True if the layer's shared library is currently mapped into `pid`.
 * The environment alone can't show every way a layer ends up loaded: the
 * application may request it by name (ppEnabledLayerNames) or an override
 * layer may re-enable it, and neither leaves a trace in environ. A mapped
 * library is direct evidence the layer is live, so it outranks a set
 * disable variable. Matches the library's file name against each mapped
 * file's file name (manifest paths are often bare names resolved by
 * dlopen). Absence proves nothing -- the layer may simply not be loaded
 * yet -- so this can only ever add a layer to the report. */
static int ac_layer_library_mapped(int pid, const char *library_path)
{
    const char *base = strrchr(library_path, '/');
    char path[64], line[PATH_MAX + 128], resolved[PATH_MAX];
    const char *want_full = NULL;   /* set when the manifest gives an absolute path */
    size_t blen;
    FILE *f;
    int hit = 0;

    base = base ? base + 1 : library_path;
    blen = strlen(base);
    if (!blen)
        return 0;
    /* An absolute manifest path that resolves names one specific file, so
     * match that file (symlinks resolved -- /proc/<pid>/maps shows resolved
     * paths) rather than any same-named library elsewhere. A bare name, or a
     * relative path we have no manifest directory for, is resolved by
     * dlopen's search path, and an absolute path that no longer resolves
     * (e.g. a symlink removed after the layer loaded, leaving only the
     * backing file mapped) can't be told apart from a different library: for
     * those only the file name can be compared, which errs toward reporting
     * the layer. */
    if (library_path[0] == '/' && realpath(library_path, resolved))
        want_full = resolved;
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    f = fopen(path, "r");
    if (!f)
        return 0;
    while (!hit && fgets(line, sizeof(line), f)) {
        char *file = strchr(line, '/');
        char *nl, *slash;
        size_t flen;

        if (!file)
            continue;
        if ((nl = strchr(file, '\n')))
            *nl = '\0';
        flen = strlen(file);
        if (flen > 10 && strcmp(file + flen - 10, " (deleted)") == 0)
            file[flen - 10] = '\0';
        if (want_full) {
            hit = strcmp(file, want_full) == 0;
            continue;
        }
        slash = strrchr(file, '/');
        file = slash ? slash + 1 : file;
        hit = strcmp(file, base) == 0;
    }
    fclose(f);
    return hit;
}

/* Enumerates every standard implicit_layer.d directory and returns the
 * layers that are actually active for this specific target: present,
 * and not disabled via its own "disable_environment" variable (if the
 * manifest defines one) in the target's own environ. Returns the count
 * found (0 is normal and common). */
/* Adds `dir` to the scan list if it isn't already present (XDG and the
 * legacy hardcoded paths overlap, e.g. /usr/share appears both as a
 * literal and via XDG_DATA_DIRS' default; scanning it twice would
 * duplicate every system layer in the result). */
/* Returns -1 when the directory list is full: silently dropping a path
 * would make the resulting "conclusive" scan incomplete. */
static int ac_add_implicit_scan_dir(char dirs[][PATH_MAX],
                                    unsigned int *ndirs,
                                    const char *dir)
{
    unsigned int i;

    /* Too long to open, for the loader too. Cut short, it would name some
     * other directory. */
    if (!dir || !dir[0] || strlen(dir) >= PATH_MAX)
        return 0;
    for (i = 0; i < *ndirs; i++)
        if (strcmp(dirs[i], dir) == 0)
            return 0;
    if (*ndirs >= 256)
        return ac_implicit_scan_fail("too many layer search directories");
    snprintf(dirs[*ndirs], PATH_MAX, "%s", dir);
    (*ndirs)++;
    return 0;
}

/* Splits a colon-separated path list (XDG_CONFIG_DIRS, XDG_DATA_DIRS, ...)
 * into individual entries, appending the supplied suffix
 * (e.g. "/vulkan/implicit_layer.d") to each, except one that names a .json
 * file: the loader takes that as a manifest in any of its search paths. An
 * empty list yields nothing (caller applies its own default). */
static int ac_split_path_list(const char *list, const char *suffix,
                              char dirs[][PATH_MAX], unsigned int *ndirs)
{
    const char *p = list;

    if (!list)
        return 0;
    while (*p) {
        size_t len = strcspn(p, ":");
        const char *add = suffix;
        char full[PATH_MAX];

        if (len >= 5 && strncmp(p + len - 5, ".json", 5) == 0)
            add = "";
        /* Joined with one slash and otherwise unchanged, as the loader does
         * it: "x.json/" is a directory, and "x.json" is not. */
        if (len > 0 && *add && p[len - 1] == '/')
            add++;
        if (len > 0 && len + strlen(add) < PATH_MAX) {
            snprintf(full, sizeof(full), "%.*s%s", (int)len, p, add);
            if (ac_add_implicit_scan_dir(dirs, ndirs, full) < 0)
                return -1;
        }
        p += len;
        if (*p == ':')
            p++;
    }
    return 0;
}

/* Opens /proc/<pid>/root or /proc/<pid>/cwd for struct ac_target_fs. */
static int ac_open_target_dir(int pid, const char *which)
{
    char path[64];

    snprintf(path, sizeof(path), "/proc/%d/%s", pid, which);
    return open(path, O_PATH | O_DIRECTORY | O_CLOEXEC);
}

/* Sets disabled[i] for each of the `count` layers that `pid`'s environment
 * turns off.
 *
 * Mirrors the loader (loader_implicit_layer_is_enabled): the disable variable
 * counts whenever it is SET, even to an empty string, and takes priority over
 * VK_LOADER_LAYERS_ENABLE. The one thing that still loads such a layer is
 * naming it exactly in VK_INSTANCE_LAYERS, which the loader adds with no
 * disable check. If that list was truncated to fit our buffer we can't rule
 * the name out, so keep the layer. After a read error the remaining layers are
 * all kept and reported (fail toward visibility): another read would likely
 * fail too, and a target that makes each one slow must not hold up the daemon
 * once per layer.
 *
 * The loader has two further ways to load a layer despite its disable variable
 * -- the application requesting it by name, and an override layer listing it --
 * and neither is visible in environ. So a layer whose library is already mapped
 * is kept too (see ac_layer_library_mapped()). We don't parse override
 * manifests: one that hasn't loaded its components yet is a known gap of this
 * heuristic. */
static void ac_find_disabled_layers(int pid,
                                    const struct ac_implicit_layer *layers,
                                    unsigned int count, unsigned char *disabled)
{
    /* [0] VK_INSTANCE_LAYERS, then the variables of layers[idx[...]] */
    struct ac_environ_query q[AC_ENVIRON_MAX_VARS];
    unsigned int idx[AC_ENVIRON_MAX_VARS];
    unsigned int i = 0, k, n;

    memset(disabled, 0, count);
    while (i < count) {
        memset(q, 0, sizeof(q));
        q[0].name = "VK_INSTANCE_LAYERS";
        for (n = 1; i < count && n < AC_ENVIRON_MAX_VARS; i++) {
            if (!layers[i].disable_env[0])
                continue;
            q[n].name = layers[i].disable_env;
            idx[n++] = i;
        }
        if (n == 1 || ac_read_environ_vars(pid, q, n) != 0)
            return;
        for (k = 1; k < n; k++) {
            const struct ac_implicit_layer *l = &layers[idx[k]];

            disabled[idx[k]] =
                q[k].found &&
                !(q[0].found &&
                  (q[0].truncated ||
                   ac_layer_in_name_list(l->name, q[0].value))) &&
                !ac_layer_library_mapped(pid, l->library_path);
        }
    }
}

/* Fills out[] with the implicit layers active for `pid`. Returns how many,
 * or -1 when the scan is inconclusive: g_implicit_scan_why says why, and
 * out[0..g_implicit_scan_partial) holds the layers that were found. */
static int ac_scan_active_implicit_layers(int pid,
                                           struct ac_implicit_layer *out,
                                           unsigned int outcap)
{
    struct ac_implicit_layer found[AC_MAX_IMPLICIT_LAYERS];
    struct ac_implicit_scan scan = { .layers = found };
    struct ac_target_fs t = { .pid = pid, .rootfd = -1, .cwdfd = -1 };
    unsigned char disabled[AC_MAX_IMPLICIT_LAYERS];
    unsigned int nactive = 0, i;
    char home[PATH_MAX] = "";
    char dirs[256][PATH_MAX];
    unsigned int ndirs = 0;
    struct ac_environ_query q[7];
    char xdg_config_home[AC_ENVIRON_VAL_LEN];
    char xdg_data_home[AC_ENVIRON_VAL_LEN];
    char xdg_config_dirs[AC_ENVIRON_VAL_LEN];
    char xdg_data_dirs[AC_ENVIRON_VAL_LEN];
    char vk_implicit_path[AC_ENVIRON_VAL_LEN];
    int have_xch = 0, have_xdh = 0, have_xcd = 0, have_xdd = 0, have_vip = 0;
    unsigned int j;

    memset(xdg_config_home, 0, sizeof(xdg_config_home));
    memset(xdg_data_home, 0, sizeof(xdg_data_home));
    memset(xdg_config_dirs, 0, sizeof(xdg_config_dirs));
    memset(xdg_data_dirs, 0, sizeof(xdg_data_dirs));
    memset(vk_implicit_path, 0, sizeof(vk_implicit_path));

    memset(q, 0, sizeof(q));
    q[0].name = "XDG_CONFIG_HOME";
    q[1].name = "XDG_DATA_HOME";
    q[2].name = "XDG_CONFIG_DIRS";
    q[3].name = "XDG_DATA_DIRS";
    q[4].name = "VK_IMPLICIT_LAYER_PATH";
    q[5].name = "HOME";
    q[6].name = "VK_ADD_IMPLICIT_LAYER_PATH";

    /* Read the target's own environ for XDG + VK_IMPLICIT_LAYER_PATH.
     * An incomplete read (failure or a value that didn't fit our buffer)
     * makes the whole scan inconclusive rather than silently treating
     * unknown settings as absent: the periodic caller then keeps its
     * previous baseline instead of replacing it with a partial result. */
    g_implicit_scan_why = "";
    g_implicit_scan_partial = 0;
    if (ac_read_environ_vars(pid, q, 7) != 0)
        return ac_implicit_scan_fail(errno == EMSGSIZE ?
                                     "environment too large to read in full" :
                                     errno == AC_ENVIRON_EWORKER ?
                                     "the restricted process that reads the "
                                     "environment failed or can't be used" :
                                     "environment could not be read");
    for (j = 0; j < 6; j++) {
        if (q[j].found && q[j].truncated)
            return ac_implicit_scan_fail("a layer search-path variable is "
                                         "too long to read in full");
    }
    if (q[0].found) { have_xch = 1; snprintf(xdg_config_home, sizeof(xdg_config_home), "%s", q[0].value); }
    if (q[1].found) { have_xdh = 1; snprintf(xdg_data_home, sizeof(xdg_data_home), "%s", q[1].value); }
    if (q[2].found) { have_xcd = 1; snprintf(xdg_config_dirs, sizeof(xdg_config_dirs), "%s", q[2].value); }
    if (q[3].found) { have_xdd = 1; snprintf(xdg_data_dirs, sizeof(xdg_data_dirs), "%s", q[3].value); }
    if (q[4].found) { have_vip = 1; snprintf(vk_implicit_path, sizeof(vk_implicit_path), "%s", q[4].value); }

    if (have_vip) {
        /* VK_IMPLICIT_LAYER_PATH replaces the implicit search path when the
         * variable is present, even if it is empty (an empty replacement list
         * disables implicit layers). Like VK_LAYER_PATH, each entry names a
         * manifest directory directly: the loader does not append the
         * implicit_layer.d suffix to these entries. */
        if (ac_split_path_list(vk_implicit_path, "", dirs, &ndirs) < 0)
            return -1;
    } else {
        char cfg[PATH_MAX + 64];
        /* A configured XDG home is usable without a passwd entry: the
         * Vulkan loader honours it directly. Only look up the passwd home
         * for a setting that is missing, and treat each setting
         * independently. */
        int have_home = (ac_resolve_pid_home(pid, home, sizeof(home)) == 0);

        /* The loader uses the target's HOME for a missing XDG home, not the
         * passwd entry: a sandbox can override HOME independently. */
        if (q[5].found && q[5].value[0])
            snprintf(home, sizeof(home), "%s", q[5].value);
        else if (!have_home)
            home[0] = '\0';

        /* The loader splits the two homes at ":" as well. */
        if ((have_xch && xdg_config_home[0]) || home[0]) {
            if (have_xch && xdg_config_home[0])
                snprintf(cfg, sizeof(cfg), "%s", xdg_config_home);
            else
                snprintf(cfg, sizeof(cfg), "%s/.config", home);
            if (ac_split_path_list(cfg, "/vulkan/implicit_layer.d",
                                   dirs, &ndirs) < 0)
                return -1;
        }

        if ((have_xdh && xdg_data_home[0]) || home[0]) {
            if (have_xdh && xdg_data_home[0])
                snprintf(cfg, sizeof(cfg), "%s", xdg_data_home);
            else
                snprintf(cfg, sizeof(cfg), "%s/.local/share", home);
            if (ac_split_path_list(cfg, "/vulkan/implicit_layer.d",
                                   dirs, &ndirs) < 0)
                return -1;
        }

        if (have_xcd && xdg_config_dirs[0]) {
            if (ac_split_path_list(xdg_config_dirs, "/vulkan/implicit_layer.d",
                                   dirs, &ndirs) < 0)
                return -1;
        } else {
            if (ac_add_implicit_scan_dir(dirs, &ndirs,
                                         "/etc/xdg/vulkan/implicit_layer.d") < 0)
                return -1;
        }

        if (have_xdd && xdg_data_dirs[0]) {
            if (ac_split_path_list(xdg_data_dirs, "/vulkan/implicit_layer.d",
                                   dirs, &ndirs) < 0)
                return -1;
        } else {
            if (ac_split_path_list("/usr/local/share:/usr/share",
                                   "/vulkan/implicit_layer.d", dirs, &ndirs) < 0)
                return -1;
        }

        /* Legacy paths kept for compatibility with older loaders/setups. */
        if (ac_add_implicit_scan_dir(dirs, &ndirs, "/etc/vulkan/implicit_layer.d") < 0)
            return -1;
        if (ac_add_implicit_scan_dir(dirs, &ndirs, "/usr/local/etc/vulkan/implicit_layer.d") < 0)
            return -1;
        if (ac_add_implicit_scan_dir(dirs, &ndirs, "/usr/share/vulkan/implicit_layer.d") < 0)
            return -1;
        if (ac_add_implicit_scan_dir(dirs, &ndirs, "/usr/local/share/vulkan/implicit_layer.d") < 0)
            return -1;
    }

    /* Additive implicit layer path (mirrors VK_ADD_LAYER_PATH). Only
     * consulted when VK_IMPLICIT_LAYER_PATH is not set: the loader gives
     * the replacement variable precedence and ignores the additive one
     * in that case, so adding its directories would surface manifests
     * that the loader never actually loads. */
    if (!have_vip) {
        if (q[6].found && q[6].truncated)
            return ac_implicit_scan_fail("a layer search-path variable is "
                                         "too long to read in full");
        if (q[6].found && q[6].value[0]) {
            /* Same as VK_IMPLICIT_LAYER_PATH: entries are manifest
             * directories used as-is (no implicit_layer.d suffix). */
            if (ac_split_path_list(q[6].value, "", dirs, &ndirs) < 0)
                return -1;
        }
    }

    /* Flatpak export directories are part of the loader's default implicit
     * search path (issue #112). They must be scanned regardless of
     * XDG_DATA_DIRS, but a VK_IMPLICIT_LAYER_PATH replacement excludes all
     * default locations - don't add them when that variable is set. */
    if (!have_vip) {
        char fp[PATH_MAX + 64];

        if (have_xdh && xdg_data_home[0])
            snprintf(fp, sizeof(fp), "%s", xdg_data_home);
        else if (home[0])
            snprintf(fp, sizeof(fp), "%s/.local/share", home);
        else
            fp[0] = '\0';
        if (fp[0]) {
            size_t fl = strlen(fp);
            if (fl + strlen("/flatpak/exports/share/vulkan/implicit_layer.d") < sizeof(fp))
                snprintf(fp + fl, sizeof(fp) - fl,
                         "/flatpak/exports/share/vulkan/implicit_layer.d");
            if (ac_add_implicit_scan_dir(dirs, &ndirs, fp) < 0)
                return -1;
        }
        if (ac_add_implicit_scan_dir(dirs, &ndirs,
              "/var/lib/flatpak/exports/share/vulkan/implicit_layer.d") < 0)
            return -1;
    }

    /* Resolve the directories through the target process's own filesystem
     * view so sandboxed/contained targets are inspected as they see
     * themselves rather than as the daemon's host namespace sees them.
     * /proc/<pid>/root is "/" when both share a view, so this is a no-op
     * there. Relative entries (e.g. from VK_IMPLICIT_LAYER_PATH) are
     * resolved against the target's working directory. */
    t.rootfd = ac_open_target_dir(pid, "root");
    for (j = 0; j < ndirs && !scan.stop; j++) {
        int relative = dirs[j][0] != '/';

        if (relative && t.cwdfd < 0)
            t.cwdfd = ac_open_target_dir(pid, "cwd");
        if (t.rootfd < 0 || (relative && t.cwdfd < 0)) {
            ac_implicit_scan_incomplete(&scan, "the process's root or working "
                                               "directory could not be opened");
            continue;
        }
        ac_scan_implicit_layer_dir(&t, dirs[j], &scan);
    }
    ac_implicit_scan_flush(&scan);
    if (t.rootfd >= 0)
        close(t.rootfd);
    if (t.cwdfd >= 0)
        close(t.cwdfd);

    ac_find_disabled_layers(pid, found, scan.count, disabled);
    for (i = 0; i < scan.count && nactive < outcap; i++) {
        if (!disabled[i])
            out[nactive++] = found[i];
    }
    if (scan.incomplete) {
        g_implicit_scan_partial = nactive;
        return -1;
    }
    return (int)nactive;
}

/* CLI-facing wrapper for `scan --check-implicit-layers`. Reports every
 * active layer regardless of the allowlist -- unlike the periodic check
 * below, a human explicitly asked to see this. */
static int check_implicit_layers(int pid)
{
    struct ac_implicit_layer layers[AC_MAX_IMPLICIT_LAYERS];
    int n = ac_scan_active_implicit_layers(pid, layers, AC_MAX_IMPLICIT_LAYERS);
    int i, unknown = 0, inconclusive = n < 0;

    printf("  Implicit Vulkan-layer manifests parsed in: %s\n",
           ac_privsep_mode_str());
    if (inconclusive) {
        printf("  Implicit Vulkan-layer check: could not determine %sactive layers "
               "(inconclusive: %s)\n", g_implicit_scan_partial ? "all " : "",
               g_implicit_scan_why);
        if (g_implicit_scan_partial == 0)
            return -1;
        n = (int)g_implicit_scan_partial;   /* still show what was found */
    }
    if (n == 0) {
        printf("  Implicit Vulkan-layer check: none active for this process\n");
        return 0;
    }
    for (i = 0; i < n; i++) {
        int known = ac_layer_name_known(layers[i].name);

        printf("  Implicit Vulkan-layer: %s -> %s%s\n",
               layers[i].name[0] ? layers[i].name : "(unnamed)",
               layers[i].library_path[0] ? layers[i].library_path : "(no library_path)",
               known ? "" : "  [not in the known-overlay allowlist]");
        if (!known)
            unknown++;
    }
    printf("    (informational only -- also used by legitimate overlay tools\n"
           "     like MangoHud; not a verdict. Name-based allowlist matching\n"
           "     can be spoofed by a layer that names itself similarly)\n");
    if (inconclusive)
        return -1;
    return unknown > 0 ? 1 : 0;
}

/* Periodic counterpart. Unlike the environ-based checks (LD_PRELOAD,
 * VK layer env vars), which read the initial environment block (normally
 * unchanged after exec(), though the process can rewrite it, #111),
 * manifest files live on disk and can change while a session is
 * running -- so this re-scans every cycle rather than checking once per
 * pid, but only ever warns when an unrecognized (name, library_path) pair appears
 * for a given pid, the same baseline-delta design as
 * anon_baseline_check(): a pid's already-active layers at first
 * observation are its baseline, not something to alert on, and only a
 * later increase (a new unrecognized layer appearing mid-session) is
 * the signal. */
/* An unrecognized layer is identified by its name AND its library_path
 * (issue #112): a layer that keeps its name but is repointed at a
 * different library is a different layer, and keying on the name alone
 * would let that swap through silently. */
struct ac_implicit_layer_id {
    char name[AC_MANIFEST_STR_LEN];
    char lib[AC_MANIFEST_STR_LEN];
};

struct ac_implicit_layer_baseline {
    int                pid;
    unsigned long long starttime;       /* always known: callers bracket, see above */
    int                have_starttime;  /* 0 (unknown) always treated as a new generation */
    unsigned int       count;
    unsigned int       nunknown;        /* number of unrecognized layer ids below */
    struct ac_implicit_layer_id ids[AC_MAX_IMPLICIT_LAYERS];
    /* Layers partial scans reported while ids[] was full, so that they are
     * not reported again every cycle. */
    unsigned int       nextra;
    struct ac_implicit_layer_id extra[AC_MAX_IMPLICIT_LAYERS];
    int                partial_only;    /* no complete scan yet: only what
                                         * partial scans reported */
    int                in_use;
};
static struct ac_implicit_layer_baseline g_implicit_layer_baseline[AC_MAX_PROTS];

/* 1 if any id in cur[0..cur_n) is absent from base[0..base_n): a new
 * layer, or a known name now backed by a different library. An id that
 * is unchanged, or that merely disappeared, is not a change. */
static int ac_implicit_ids_have_new(const struct ac_implicit_layer_id *cur,
                                    unsigned int cur_n,
                                    const struct ac_implicit_layer_id *base,
                                    unsigned int base_n)
{
    unsigned int ci, bi;

    for (ci = 0; ci < cur_n; ci++) {
        int found = 0;

        for (bi = 0; bi < base_n; bi++) {
            if (strcmp(cur[ci].name, base[bi].name) == 0 &&
                strcmp(cur[ci].lib, base[bi].lib) == 0) {
                found = 1;
                break;
            }
        }
        if (!found)
            return 1;
    }
    return 0;
}

/* 1 if any id in cur[0..n) is in neither ids[] nor extra[]: a layer not
 * seen or reported yet. Each id is checked against both, since either array
 * alone can lack one that the other has. */
static int ac_implicit_baseline_lacks(const struct ac_implicit_layer_baseline *b,
                                      const struct ac_implicit_layer_id *cur,
                                      unsigned int n)
{
    unsigned int i;

    for (i = 0; i < n; i++)
        if (ac_implicit_ids_have_new(&cur[i], 1, b->ids, b->nunknown) &&
            ac_implicit_ids_have_new(&cur[i], 1, b->extra, b->nextra))
            return 1;
    return 0;
}

/* Store cur[0..n) as the baseline's ids, clearing the unused tail. */
static void ac_implicit_baseline_store(struct ac_implicit_layer_baseline *b,
                                       const struct ac_implicit_layer_id *cur,
                                       unsigned int n)
{
    unsigned int k;

    if (n > AC_MAX_IMPLICIT_LAYERS)
        n = AC_MAX_IMPLICIT_LAYERS;
    for (k = 0; k < n; k++)
        b->ids[k] = cur[k];
    for (k = n; k < AC_MAX_IMPLICIT_LAYERS; k++)
        memset(&b->ids[k], 0, sizeof(b->ids[k]));
    b->nunknown = n;
    b->nextra = 0;
    b->partial_only = 0;
}

/* Remember cur[0..n), at most AC_MAX_IMPLICIT_LAYERS layers of which some
 * are new, after a partial scan. Nothing leaves ids[]; what doesn't fit
 * there goes to extra[]. If that is full as well it starts over with this
 * scan's layers, which always fit, so an unchanged scan stays quiet. A layer
 * dropped that way is reported again if it comes back: the memory is bounded,
 * and a repeated warning is better than a missing one. */
static void ac_implicit_baseline_add(struct ac_implicit_layer_baseline *b,
                                     const struct ac_implicit_layer_id *cur,
                                     unsigned int n)
{
    unsigned int i, pass;

    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < n; i++) {
            if (!ac_implicit_baseline_lacks(b, &cur[i], 1))
                continue;
            if (b->nunknown < AC_MAX_IMPLICIT_LAYERS)
                b->ids[b->nunknown++] = cur[i];
            else if (b->nextra < AC_MAX_IMPLICIT_LAYERS)
                b->extra[b->nextra++] = cur[i];
            else
                break;
        }
        if (i == n)
            return;
        b->nextra = 0;
    }
}

static void implicit_layer_baseline_forget_stale(const struct ac_prot_list *pl)
{
    unsigned int i, j;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (!g_implicit_layer_baseline[i].in_use)
            continue;
        for (j = 0; j < pl->count; j++)
            if (pl->items[j].pid == g_implicit_layer_baseline[i].pid)
                break;
        if (j == pl->count)
            g_implicit_layer_baseline[i].in_use = 0;
    }
}

/* Log ids[0..n), without those that `b` (if not NULL) already has. Takes as
 * many messages as needed, so that no layer is remembered as reported when
 * its name was in the part of a message that got cut off. */
static void log_implicit_layers(const struct ac_prot_item *item,
                                const struct ac_implicit_layer_baseline *b,
                                const struct ac_implicit_layer_id *ids,
                                unsigned int n, const char *how)
{
    char head[256], line[AC_LOGMSG_BUF + 2 * AC_MANIFEST_STR_LEN + 32];
    size_t room, used = 0;
    unsigned int i;

    snprintf(head, sizeof(head), "pid %d (%.*s): unrecognized implicit Vulkan "
             "layer(s) active%s, not in the known-overlay allowlist "
             "(informational only, not a verdict on its own): ",
             item->pid, AC_MAX_COMM, item->comm, how);
    room = AC_LOGMSG_BUF - 1 - strlen(head);
    for (i = 0; i < n; i++) {
        char one[2 * AC_MANIFEST_STR_LEN + 32];
        const char *lib = ids[i].lib[0] ? ids[i].lib : "(no library_path)";
        size_t len;

        if (b && !ac_implicit_baseline_lacks(b, &ids[i], 1))
            continue;
        len = (size_t)snprintf(one, sizeof(one), "%s [%s]", ids[i].name,
                               lib);
        if (len > room)     /* on its own line; only the library is cut */
            snprintf(one, sizeof(one), "(cut off) %s [%s]", ids[i].name,
                     lib);
        if (used && used + 2 + len > room) {
            logmsg(LOG_WARNING, "%s%s", head, line);
            used = 0;
        }
        if (used) {
            memcpy(line + used, ", ", 2);
            used += 2;
        }
        len = strlen(one);
        memcpy(line + used, one, len + 1);
        used += len;
    }
    if (used)
        logmsg(LOG_WARNING, "%s%s", head, line);
}

/* An inconclusive scan of a protected process: ids[0..n) are the
 * unrecognized layers it did find.
 *
 * Never skip silently (#171): several causes are under the target's own
 * control (its environment, its home directory), so a quiet `continue`
 * would let it switch this check off for its whole lifetime. Warn once per
 * pid generation, same as the environ-based checks, naming what was found.
 * After that, a layer not reported before is still reported. Without a
 * baseline, what was reported is kept in a partial_only entry, which the
 * first complete scan turns into the baseline. A partial scan never removes
 * anything from a baseline: the layers it missed would look new on the next
 * complete scan. */
static void check_implicit_layers_partial(const struct ac_prot_item *item,
                                          unsigned long long st0,
                                          const struct ac_implicit_layer_id *ids,
                                          unsigned int n)
{
    struct ac_implicit_layer_baseline *b = NULL;
    unsigned int i;

    for (i = 0; i < AC_MAX_PROTS; i++) {
        if (g_implicit_layer_baseline[i].in_use &&
            g_implicit_layer_baseline[i].pid == item->pid) {
            b = &g_implicit_layer_baseline[i];
            break;
        }
        if (!b && !g_implicit_layer_baseline[i].in_use)
            b = &g_implicit_layer_baseline[i];
    }
    if (b && (!b->in_use || !b->have_starttime || b->starttime != st0)) {
        /* Free, or left by an earlier process with this pid. */
        memset(b, 0, sizeof(*b));
        b->pid = item->pid;
        b->starttime = st0;
        b->have_starttime = 1;
        b->partial_only = 1;
        b->in_use = 1;
    }
    if (!environ_trunc_already_warned(item->pid, st0,
                                      AC_ENVIRON_TRUNC_IMPLICIT_LAYER)) {
        logmsg(LOG_WARNING,
               "pid %d (%.*s): implicit Vulkan-layer check inconclusive "
               "(%s) -- unrecognized layers cannot be ruled out",
               item->pid, AC_MAX_COMM, item->comm, g_implicit_scan_why);
        environ_trunc_mark_warned(item->pid, st0,
                                  AC_ENVIRON_TRUNC_IMPLICIT_LAYER);
        log_implicit_layers(item, NULL, ids, n, " (scan incomplete)");
    } else if (b) {
        log_implicit_layers(item, b, ids, n, " (new, scan incomplete)");
    }
    if (b) {
        ac_implicit_baseline_add(b, ids, n);
        b->count = b->nunknown;
    }
}

static void check_implicit_layers_periodic(void)
{
    struct ac_prot_list pl;
    unsigned int i, reported;
    int clamped = 0;

    memset(&pl, 0, sizeof(pl));
    if (ioctl(dev_fd, AC_IOCTL_LIST_PROTECTED, &pl) < 0)
        return;
    reported = pl.count;
    pl.count = ac_clamp_prot_count(reported, &clamped);
    if (clamped)
        logmsg(LOG_WARNING,
               "LIST_PROTECTED count %u exceeds max %u in implicit-layer check; "
               "clamping (module/daemon mismatch?)",
               reported, AC_MAX_PROTS);
    implicit_layer_baseline_forget_stale(&pl);
    environ_trunc_warned_forget_stale(&pl);
    for (i = 0; i < pl.count; i++) {
        struct ac_implicit_layer layers[AC_MAX_IMPLICIT_LAYERS];
        unsigned long long st0 = 0;
        int n, partial;
        unsigned int unknown = 0, j, slot = AC_MAX_PROTS, free_slot = AC_MAX_PROTS;
        struct ac_implicit_layer_id cur_ids[AC_MAX_IMPLICIT_LAYERS];
        unsigned int cur_n = 0;

        if (proc_starttime(pl.items[i].pid, &st0) != 0)
            continue;   /* gone before the scan; retry next period */
        n = ac_scan_active_implicit_layers(pl.items[i].pid, layers,
                                           AC_MAX_IMPLICIT_LAYERS);
        partial = n < 0;
        if (partial)
            n = (int)g_implicit_scan_partial;
        if (!proc_same_generation(pl.items[i].pid, st0))
            continue;   /* exited/reused mid-scan: discard, retry next period */
        for (j = 0; j < (unsigned int)n; j++) {
            const char *nm;

            if (ac_layer_name_known(layers[j].name))
                continue;
            nm = layers[j].name[0] ? layers[j].name : "(unnamed)";
            if (cur_n < AC_MAX_IMPLICIT_LAYERS) {
                snprintf(cur_ids[cur_n].name, AC_MANIFEST_STR_LEN, "%.255s", nm);
                snprintf(cur_ids[cur_n].lib, AC_MANIFEST_STR_LEN, "%.255s",
                         layers[j].library_path);
                cur_n++;
            }
            unknown++;
        }

        if (partial) {
            check_implicit_layers_partial(&pl.items[i], st0, cur_ids, cur_n);
            continue;
        }

        unsigned long long cur_st = st0;
        for (j = 0; j < AC_MAX_PROTS; j++) {
            if (g_implicit_layer_baseline[j].in_use &&
                g_implicit_layer_baseline[j].pid == pl.items[i].pid) {
                if (!g_implicit_layer_baseline[j].have_starttime ||
                    cur_st != g_implicit_layer_baseline[j].starttime) {
                    /* New process generation for this pid number (recycled
                     * pid, or a slot that never recorded one): re-baseline
                     * the new occupant silently instead of diffing against
                     * a dead process's count. Count is set to the current
                     * value up front so the growth check below cannot fire
                     * on another process's history. */
                    g_implicit_layer_baseline[j].starttime = cur_st;
                    g_implicit_layer_baseline[j].have_starttime = 1;
                    g_implicit_layer_baseline[j].count = unknown;
                    ac_implicit_baseline_store(&g_implicit_layer_baseline[j],
                                               cur_ids, cur_n);
                }
                slot = j;
                break;
            }
            if (free_slot == AC_MAX_PROTS && !g_implicit_layer_baseline[j].in_use)
                free_slot = j;
        }
        if (slot == AC_MAX_PROTS) {
            if (free_slot != AC_MAX_PROTS) {
                g_implicit_layer_baseline[free_slot].pid = pl.items[i].pid;
                g_implicit_layer_baseline[free_slot].starttime = st0;
                g_implicit_layer_baseline[free_slot].have_starttime = 1;
                g_implicit_layer_baseline[free_slot].count = unknown;
                ac_implicit_baseline_store(&g_implicit_layer_baseline[free_slot],
                                           cur_ids, cur_n);
                g_implicit_layer_baseline[free_slot].in_use = 1;
            }
            continue;
        }
        {
            /* A count-only baseline misses one unrecognized layer being
             * swapped for another mid-session (same count, different set),
             * and a name-only one misses a layer repointed at a different
             * library under the same name. Compare (name, library_path)
             * pairs: any pair in the current set that wasn't in the
             * baseline, nor already reported by a partial scan, is a
             * change. On the first complete scan after partial ones there
             * is no baseline yet, but those scans may have missed layers:
             * name these too instead of accepting them silently. */
            log_implicit_layers(&pl.items[i], &g_implicit_layer_baseline[slot],
                                cur_ids, cur_n,
                                g_implicit_layer_baseline[slot].partial_only ?
                                " (not found by earlier incomplete scans)" :
                                " (new)");
        }
        g_implicit_layer_baseline[slot].count = unknown;
        ac_implicit_baseline_store(&g_implicit_layer_baseline[slot], cur_ids, cur_n);
    }
}

static int ac_implicit_layer_check_interval(void)
{
    return ac_env_interval("AC_IMPLICIT_LAYER_CHECK_INTERVAL", 30);
}

static int scan_protected_periodic(void)
{
    struct ac_prot_list pl;
    unsigned int i, reported;
    int clamped = 0;

    memset(&pl, 0, sizeof(pl));
    if (ioctl(dev_fd, AC_IOCTL_LIST_PROTECTED, &pl) < 0)
        return -1;
    reported = pl.count;
    pl.count = ac_clamp_prot_count(reported, &clamped);
    if (clamped)
        logmsg(LOG_WARNING,
               "LIST_PROTECTED count %u exceeds max %u in protected scan; "
               "clamping (module/daemon mismatch?)",
               reported, AC_MAX_PROTS);
    anon_baseline_forget_stale(&pl);
    for (i = 0; i < pl.count; i++) {
        struct ac_scan_begin b;
        unsigned long long st0 = 0;

        memset(&b, 0, sizeof(b));
        b.pid = pl.items[i].pid;
        if (proc_starttime(pl.items[i].pid, &st0) != 0)
            continue;   /* gone before the scan; retry next period */
        if (ioctl(dev_fd, AC_IOCTL_SCAN_BEGIN, &b) == 0) {
            if (!proc_same_generation(pl.items[i].pid, st0)) {
                /* Exited/reused mid-scan: b describes another generation.
                 * End the kernel scan session, discard, retry next period. */
                ioctl(dev_fd, AC_IOCTL_SCAN_END, NULL);
                continue;
            }
            if (b.rwx_count > 0)
                logmsg(LOG_WARNING, "pid %d (%.*s): %u RWX mapping(s) present",
                       pl.items[i].pid, AC_MAX_COMM, pl.items[i].comm,
                       b.rwx_count);
            anon_baseline_check(pl.items[i].pid, pl.items[i].comm,
                                 b.anon_exec_count,
                                 pl.items[i].jit_allowed != 0, st0);
            ioctl(dev_fd, AC_IOCTL_SCAN_END, NULL);
        }
    }
    return 0;
}

/* Re-verify every protected process's executable, file-backed mappings
 * against whatever baseline was saved for them via `scan --hash --save`.
 * Deliberately does NOT create a baseline here if one doesn't exist yet --
 * silently adopting whatever's currently loaded as "known good" the first
 * time the daemon happens to see a process would permanently hide a
 * compromise that predates monitoring starting. Baselines only ever come
 * from an explicit, operator-run `--save` on a binary already verified
 * clean -- this only re-checks what someone already vouched for.
 *
 * Rising-edge only (issue #73): a genuine mismatch must not re-emit
 * LOG_CRIT -- and therefore a fresh ban-pipeline HTTP report -- on every
 * AC_BASELINE_CHECK_INTERVAL tick for as long as the process lives. Slots
 * are keyed by (pid, starttime, path, inode, offset) so a *different*
 * mapping starting to mismatch still alerts, while the same segment does
 * not; a recycled pid never inherits the previous occupant's reported
 * state. Same in_use/pid/starttime slot-tracking pattern as
 * g_preload_warned. */
#define AC_BASELINE_MISMATCH_WARNED_MAX (AC_MAX_PROTS * 4)
struct ac_baseline_mismatch_warned {
    int                pid;
    unsigned long long starttime;       /* always known: callers bracket, see below */
    int                have_starttime;  /* 0 (unknown) always treated as a new generation */
    unsigned long long inode;
    unsigned long long offset;
    char               path[AC_VMA_PATH];
    int                in_use;
};
static struct ac_baseline_mismatch_warned
    g_baseline_mismatch_warned[AC_BASELINE_MISMATCH_WARNED_MAX];

static void baseline_mismatch_forget_stale(const struct ac_prot_list *pl)
{
    unsigned int i, j;

    for (i = 0; i < AC_BASELINE_MISMATCH_WARNED_MAX; i++) {
        if (!g_baseline_mismatch_warned[i].in_use)
            continue;
        for (j = 0; j < pl->count; j++)
            if (pl->items[j].pid == g_baseline_mismatch_warned[i].pid)
                break;
        if (j == pl->count)
            g_baseline_mismatch_warned[i].in_use = 0;   /* no longer protected */
    }
}

static int baseline_mismatch_already_warned(int pid, unsigned long long st0,
                                            const char *path,
                                            unsigned long long inode,
                                            unsigned long long offset)
{
    unsigned int i;

    for (i = 0; i < AC_BASELINE_MISMATCH_WARNED_MAX; i++) {
        if (!g_baseline_mismatch_warned[i].in_use ||
            g_baseline_mismatch_warned[i].pid != pid)
            continue;
        if (!g_baseline_mismatch_warned[i].have_starttime ||
            st0 != g_baseline_mismatch_warned[i].starttime) {
            /* New generation: the old occupant's warn-once state must not
             * silence the new process's warning. Drop the stale slot and
             * keep looking -- the caller re-checks and re-warns below. */
            g_baseline_mismatch_warned[i].in_use = 0;
            continue;
        }
        if (g_baseline_mismatch_warned[i].inode == inode &&
            g_baseline_mismatch_warned[i].offset == offset &&
            strcmp(g_baseline_mismatch_warned[i].path, path) == 0)
            return 1;
    }
    return 0;
}

static void baseline_mismatch_mark_warned(int pid, unsigned long long st0,
                                          const char *path,
                                          unsigned long long inode,
                                          unsigned long long offset)
{
    unsigned int i, free_slot = AC_BASELINE_MISMATCH_WARNED_MAX;

    for (i = 0; i < AC_BASELINE_MISMATCH_WARNED_MAX; i++) {
        if (g_baseline_mismatch_warned[i].in_use &&
            g_baseline_mismatch_warned[i].pid == pid &&
            g_baseline_mismatch_warned[i].have_starttime &&
            g_baseline_mismatch_warned[i].starttime == st0 &&
            g_baseline_mismatch_warned[i].inode == inode &&
            g_baseline_mismatch_warned[i].offset == offset &&
            strcmp(g_baseline_mismatch_warned[i].path, path) == 0)
            return;   /* already recorded for this generation + segment */
        if (free_slot == AC_BASELINE_MISMATCH_WARNED_MAX &&
            !g_baseline_mismatch_warned[i].in_use)
            free_slot = i;
    }
    if (free_slot != AC_BASELINE_MISMATCH_WARNED_MAX) {
        g_baseline_mismatch_warned[free_slot].pid = pid;
        g_baseline_mismatch_warned[free_slot].starttime = st0;
        g_baseline_mismatch_warned[free_slot].have_starttime = 1;
        g_baseline_mismatch_warned[free_slot].inode = inode;
        g_baseline_mismatch_warned[free_slot].offset = offset;
        snprintf(g_baseline_mismatch_warned[free_slot].path,
                 sizeof(g_baseline_mismatch_warned[free_slot].path),
                 "%s", path);
        g_baseline_mismatch_warned[free_slot].in_use = 1;
    }
}

/* Re-arm on a confirmed matching hash: a segment that mismatched, was
 * restored to its baselined content, and later mismatches again must
 * alert again instead of being suppressed by the first rising edge. Only
 * the matching (pid, path, inode, offset) slot is cleared; segments with
 * no compatible baseline, hash failures, or unreadable mem leave
 * warn-once state untouched. */
static void baseline_mismatch_clear_warned(int pid, const char *path,
                                           unsigned long long inode,
                                           unsigned long long offset)
{
    unsigned int i;

    for (i = 0; i < AC_BASELINE_MISMATCH_WARNED_MAX; i++) {
        if (g_baseline_mismatch_warned[i].in_use &&
            g_baseline_mismatch_warned[i].pid == pid &&
            g_baseline_mismatch_warned[i].inode == inode &&
            g_baseline_mismatch_warned[i].offset == offset &&
            strcmp(g_baseline_mismatch_warned[i].path, path) == 0)
            g_baseline_mismatch_warned[i].in_use = 0;
    }
}

static int check_baselines_periodic(void)
{
    struct ac_prot_list pl;
    unsigned int i, reported;
    int clamped = 0;

    memset(&pl, 0, sizeof(pl));
    if (ioctl(dev_fd, AC_IOCTL_LIST_PROTECTED, &pl) < 0)
        return -1;
    reported = pl.count;
    pl.count = ac_clamp_prot_count(reported, &clamped);
    if (clamped)
        logmsg(LOG_WARNING,
               "LIST_PROTECTED count %u exceeds max %u in baseline check; "
               "clamping (module/daemon mismatch?)",
               reported, AC_MAX_PROTS);
    baseline_mismatch_forget_stale(&pl);
    for (i = 0; i < pl.count; i++) {
        struct ac_scan_begin b;
        unsigned int v;
        int mem_fd = -1;
        int mem_open_failed = 0;
        unsigned long long st0 = 0;

        /* Generation bracket (issue #72): snapshot before the scan so the
         * hashes and the LOG_CRIT below can be attributed to this
         * generation only. Same pattern as scan_protected_periodic(). */
        if (proc_starttime(pl.items[i].pid, &st0) != 0)
            continue;   /* gone before the scan; retry next period */
        memset(&b, 0, sizeof(b));
        b.pid = pl.items[i].pid;
        if (ioctl(dev_fd, AC_IOCTL_SCAN_BEGIN, &b) != 0)
            continue;
        if (!proc_same_generation(pl.items[i].pid, st0)) {
            /* Exited/reused between the snapshot and the scan: b describes
             * another generation. End the kernel scan session, discard,
             * retry next period. */
            ioctl(dev_fd, AC_IOCTL_SCAN_END, NULL);
            continue;
        }
        for (v = 0; v < b.n_vmas; v++) {
            struct ac_scan_get g;
            struct ac_vma_info *vi;
            char blpath[PATH_MAX], hex[65], bhex[65];
            struct ac_baseline_rec recs[AC_BASELINE_MAX_RECORDS];
            uint64_t size;
            int n, legacy = 0, size_mismatch = 0;

            memset(&g, 0, sizeof(g));
            g.pid = pl.items[i].pid;
            g.index = v;
            if (ioctl(dev_fd, AC_IOCTL_SCAN_GET, &g) < 0)
                break;
            vi = &g.vma;
            if (!(vi->flags & AC_VM_EXEC) || !vi->is_file)
                continue;

            size = vi->end - vi->start;
            if (size > AC_HASH_CAP)
                size = AC_HASH_CAP;

            baseline_path_for(vi->path, blpath);
            n = baseline_load_records(blpath, recs, &legacy);
            if (!baseline_find_record(recs, n, vi->inode, vi->offset, size,
                                       bhex, &size_mismatch)) {
                if (legacy)
                    logmsg(LOG_WARNING, "pid %d (%.*s): legacy-format baseline"
                           " for %s -- run `scan --hash --save` to regenerate",
                           pl.items[i].pid, AC_MAX_COMM, pl.items[i].comm,
                           vi->path);
                else if (size_mismatch)
                    logmsg(LOG_WARNING, "pid %d (%.*s): baseline for %s was"
                           " saved for a different mapping size (rebuilt or"
                           " remapped?) -- run `scan --hash --save` to regenerate",
                           pl.items[i].pid, AC_MAX_COMM, pl.items[i].comm,
                           vi->path);
                continue; /* nothing (compatible) saved for this segment */
            }

            /* Opened lazily on the first VMA that actually has a saved
             * baseline, and reused for the rest of this pid's VMAs --
             * most protected processes have at most a handful of
             * baselined mappings out of possibly many VMAs, so this
             * avoids an open() for every single one. mem_open_failed
             * distinguishes "not tried yet" from "tried and failed" so a
             * permission/ENOENT failure (the pid is gone, or raced past
             * yama ptrace_scope) isn't retried on every remaining VMA of
             * this same pid. */
            if (mem_fd < 0) {
                char mem_path[64];

                if (mem_open_failed)
                    continue;
                snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem",
                         pl.items[i].pid);
                mem_fd = open(mem_path, O_RDONLY);
                if (mem_fd < 0) {
                    mem_open_failed = 1;
                    continue;
                }
            }

            if (hash_proc_mem(mem_fd, vi->start, size, hex) < 0)
                continue;
            if (strcmp(bhex, hex) != 0) {
                /* Reconfirm the generation immediately before acting on
                 * the hash (issue #72): the window above spans an ioctl
                 * per VMA plus mem reads, during which the pid may have
                 * been recycled. A mismatch against another generation's
                 * memory must never reach the LOG_CRIT ban-pipeline
                 * hook. */
                if (!proc_same_generation(pl.items[i].pid, st0)) {
                    break;
                }
                if (baseline_mismatch_already_warned(pl.items[i].pid, st0,
                                                     vi->path, vi->inode,
                                                     vi->offset))
                    continue;   /* rising edge already reported for this
                                 * (pid, generation, segment) */
                logmsg(LOG_CRIT, "pid %d (%.*s): memory content of %s differs "
                       "from saved baseline (possible runtime patching)",
                       pl.items[i].pid, AC_MAX_COMM, pl.items[i].comm,
                       vi->path);
                baseline_mismatch_mark_warned(pl.items[i].pid, st0,
                                              vi->path, vi->inode,
                                              vi->offset);
            } else {
                /* Confirmed-clean for this segment: re-arm so a future
                 * mismatch alerts again. Guarded by the same generation
                 * recheck -- the hash above may belong to another
                 * generation if the pid was recycled mid-scan. */
                if (!proc_same_generation(pl.items[i].pid, st0)) {
                    break;
                }
                baseline_mismatch_clear_warned(pl.items[i].pid, vi->path,
                                               vi->inode, vi->offset);
            }
        }
        if (mem_fd >= 0)
            close(mem_fd);
        ioctl(dev_fd, AC_IOCTL_SCAN_END, NULL);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* server-side reporting (ban pipeline)                                */
/*                                                                      */
/* Opt-in only (AC_REPORT_URL + AC_REPORT_KEY unset by default -- no    */
/* network activity unless explicitly configured, same pattern as       */
/* AC_BASELINE_DIR). Every LOG_ALERT/LOG_CRIT logmsg() call -- i.e.     */
/* every genuine detection this daemon already makes, see logmsg()      */
/* above -- gets POSTed to a minimal report-ingestion server (see       */
/* server/ac_server.py) as {client_id, event_type, detail, ts}. A human */
/* reviews accumulated reports and decides whether to ban a client_id;  */
/* this deliberately does not auto-ban on an unverified client-side     */
/* report, since a false positive here bans a real player, and nothing  */
/* client-side can attest it wasn't tampered with by the very attacker  */
/* it's trying to catch. Enforcement (a game server checking            */
/* GET /banned/<id> before allowing a connection) is out of scope --    */
/* this project has no game server to integrate with, only the API a    */
/* real one would call.                                                 */
/*                                                                      */
/* No TLS: this is plain HTTP, meant for a local/LAN deployment behind  */
/* a reverse proxy that terminates TLS for anything reachable over an   */
/* untrusted network. AC_REPORT_URL is either "host:port" (plain TCP,   */
/* ... The daemon refuses to send AC_REPORT_KEY over plain HTTP to a    */
/* non-loopback host unless AC_REPORT_ALLOW_PLAINTEXT=1 is set (see the */
/* guard in ac_report()). Unix sockets and loopback destinations are    */
/* always allowed.                                                      */
/* no scheme) or "unix:///path/to/socket" (AF_UNIX SOCK_STREAM instead  */
/* of a network socket -- the same HTTP/1.1 request framing goes out    */
/* either way, ac_server.py just needs to be listening on that path via */
/* its own --unix-socket, see server/ac_server.py). The Unix-socket     */
/* option trades the plaintext-network-credential exposure noted above  */
/* for filesystem permissions on the socket as the trust boundary --    */
/* the natural fit when the daemon and server are co-located, which is  */
/* the deployment this project actually expects (see THREAT_MODEL.md).  */
/* ------------------------------------------------------------------ */
#define AC_REPORT_TIMEOUT_SEC 3
/* Total budget shared by every connect() attempt of one report (issue #9):
 * passed as the per-attempt ceiling on the first address and whatever is
 * left of it on later ones, so a many-address response can't multiply the
 * stall. ac_connect_timeout() takes it in milliseconds. */
#define AC_REPORT_CONNECT_BUDGET_MS (AC_REPORT_TIMEOUT_SEC * 1000)

/* connect() with an actual bound on how long it can block. On Linux,
 * SO_SNDTIMEO/SO_RCVTIMEO -- despite being set on this socket -- do NOT
 * apply to connect() itself, only to subsequent send/recv-family calls;
 * against a host that blackholes SYN packets rather than actively
 * refusing, a plain blocking connect() can hang for the kernel's TCP
 * SYN-retry timeout (~127s), not the few seconds this is supposed to be
 * bounded by. Doing the connect non-blocking and waiting on poll()
 * enforces the real bound. Returns 0 on success (fd left in its
 * original blocking mode), -1 on failure/timeout (errno set). */
static int ac_connect_timeout(int fd, const struct sockaddr *addr,
                               socklen_t addrlen, int timeout_ms)
{
    int flags, err;
    socklen_t errlen = sizeof(err);
    struct pollfd pfd;
    int rc;

    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
        return -1;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        return -1;

    rc = connect(fd, addr, addrlen);
    if (rc == 0) {
        fcntl(fd, F_SETFL, flags);   /* restore blocking mode for send/recv */
        return 0;
    }
    if (errno != EINPROGRESS) {
        fcntl(fd, F_SETFL, flags);
        return -1;
    }

    pfd.fd = fd;
    pfd.events = POLLOUT;
    rc = poll(&pfd, 1, timeout_ms);
    if (rc <= 0) {
        fcntl(fd, F_SETFL, flags);
        errno = (rc == 0) ? ETIMEDOUT : errno;
        return -1;
    }
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) < 0 || err != 0) {
        fcntl(fd, F_SETFL, flags);
        errno = (err != 0) ? err : errno;
        return -1;
    }

    fcntl(fd, F_SETFL, flags);
    return 0;
}

#define AC_RESOLVE_MAX 8

struct ac_resolved_addr {
    int family;
    int socktype;
    int protocol;
    socklen_t addrlen;
    struct sockaddr_storage addr;
};

/* Fix #98: the forked DNS-resolve child below never exec()s, so every fd
 * the daemon holds at fork time (log file, /dev/anticheat handle,
 * ac_server sockets, ...) would otherwise be inherited into a process
 * that only needs its result pipe -- where glibc's NSS plugin chain
 * inside getaddrinfo() could reach them. Close everything above stdio
 * except keep_fd before resolving: close_range() first (kernel-side,
 * no ceiling, O(n) in the kernel), then /proc/self/fd enumeration
 * (complete regardless of fd numbers), then an uncapped
 * sysconf(_SC_OPEN_MAX) sweep as a last resort for no-/proc + pre-5.9
 * kernels. No artificial cap: a capped sweep could leave a high-numbered
 * inherited fd (e.g. 9000) open and reachable by NSS code. */
static void ac_close_extra_fds(int keep_fd)
{
#ifdef __linux__
    /* close_range(2): close [first, last] in one syscall. Split around
     * keep_fd so the result pipe survives. On success both halves are
     * done -- return without touching /proc at all. On ENOSYS (pre-5.9
     * kernel) or any other error, fall through to the portable paths. */
    if (keep_fd <= 2) {
        if (close_range(3, ~0U, 0) == 0)
            return;
    } else {
        int r1 = 0, r2 = 0;

        if (keep_fd > 3)
            r1 = close_range(3, (unsigned int)keep_fd - 1, 0);
        r2 = close_range((unsigned int)keep_fd + 1, ~0U, 0);
        if (r1 == 0 && r2 == 0)
            return;
    }
#endif
    {
        DIR *d = opendir("/proc/self/fd");

        if (d) {
            int dir_fd = dirfd(d);
            struct dirent *de;

            while ((de = readdir(d)) != NULL) {
                char *end;
                long fd;

                if (de->d_name[0] == '.')
                    continue;
                fd = strtol(de->d_name, &end, 10);
                if (*end != '\0')
                    continue;
                if (fd <= 2 || fd == keep_fd || fd == dir_fd)
                    continue;
                close((int)fd);
            }
            closedir(d);
            return;
        }
    }
    {
        /* Last resort: /proc unavailable and close_range missing/failed.
         * Sweep the real descriptor table size -- no cap, so a high fd
         * can't survive. Slow for huge RLIMIT_NOFILE, but this path only
         * runs on pre-5.9 kernels without /proc mounted. */
        long maxfd = sysconf(_SC_OPEN_MAX);
        long fd;

        if (maxfd < 0)
            maxfd = 1024;
        for (fd = 3; fd < maxfd; fd++) {
            if (fd == keep_fd)
                continue;
            close((int)fd);
        }
    }
}

/* getaddrinfo() has no built-in timeout: against a slow or blackholed DNS
 * path it can block for the resolver's own timeout, which runs well past
 * AC_REPORT_TIMEOUT_SEC. ac_report() runs synchronously in the daemon's
 * only thread, so an unbounded resolve here would stall AC_IOCTL_GET_EVENTS
 * polling and let the kernel-side event ring fill and start dropping real
 * detections. Resolve in a short-lived child and bound how long we wait
 * for it with poll(), the same technique ac_connect_timeout() above uses
 * to bound connect(). `deadline` is the caller's absolute (monotonic)
 * resolve+connect deadline -- shared, not restarted here, so the resolver
 * only ever spends what's left of the report's budget (issue #9). Returns
 * the number of addresses resolved (>=0), or -1 on failure/timeout; the
 * child is always reaped before returning. */
static int ac_resolve_timeout(const char *host, const char *port,
                               struct ac_resolved_addr *out, int max,
                               const struct timespec *deadline)
{
    int pfd[2];
    pid_t pid;
    int n = 0;

    if (pipe(pfd) < 0)
        return -1;

    pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        struct addrinfo hints, *res, *rp;

        close(pfd[0]);
        /* fork() without exec() carries every inherited fd into the
         * child, O_CLOEXEC or not -- including dev_fd, the daemon's
         * held-open /dev/anticheat handle (see ac_open()'s comment on
         * what keeping it open does: pins the module for as long as an
         * fd is held). This child only needs the write end of its own
         * pipe; drop the rest before doing anything else so a resolve
         * triggered mid-scan doesn't leave a second, redundant reference
         * to the device alive in a second process -- and so NSS plugins
         * loaded by getaddrinfo() below can't reach the log fd, report
         * sockets, or any other daemon fd (fix #98). */
        ac_close_extra_fds(pfd[1]);
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host, port, &hints, &res) == 0) {
            for (rp = res; rp; rp = rp->ai_next) {
                struct ac_resolved_addr a;

                if (rp->ai_addrlen > sizeof(a.addr))
                    continue;
                memset(&a, 0, sizeof(a));
                a.family = rp->ai_family;
                a.socktype = rp->ai_socktype;
                a.protocol = rp->ai_protocol;
                a.addrlen = rp->ai_addrlen;
                memcpy(&a.addr, rp->ai_addr, rp->ai_addrlen);
                if (write(pfd[1], &a, sizeof(a)) != (ssize_t)sizeof(a))
                    break;
            }
            freeaddrinfo(res);
        }
        close(pfd[1]);
        _exit(0);
    }

    close(pfd[1]);
    /* An absolute deadline supplied by the caller, not a per-call timeout
     * restarted here: restarting the full timeout on each iteration -- or
     * restarting it after pipe()/fork() setup -- would let a slow resolver
     * (or a slow child) keep the parent here past the report's budget. */
    /* read()/poll() on this fd can return early on a signal, and a pipe
     * gives no guarantee that a writer's single write() shows up as a
     * single reader-side read() -- so accumulate into a byte buffer
     * until a full record is available instead of assuming one read()
     * call yields one struct. The loop also stops as soon as `max`
     * addresses are collected rather than draining every record the
     * child sends, so a host with more than `max` records doesn't cost
     * extra poll()/read() round trips just to discard the rest. */
    unsigned char buf[sizeof(struct ac_resolved_addr)];
    size_t have = 0;
    while (n < max) {
        struct pollfd p = { .fd = pfd[0], .events = POLLIN };
        struct timespec now;
        long remaining_ms;
        ssize_t r;

        clock_gettime(CLOCK_MONOTONIC, &now);
        remaining_ms = (deadline->tv_sec - now.tv_sec) * 1000L +
                       (deadline->tv_nsec - now.tv_nsec) / 1000000L;
        if (remaining_ms <= 0)
            break;   /* overall resolve deadline exceeded */
        if (poll(&p, 1, (int)remaining_ms) <= 0)
            break;   /* timed out waiting on the resolver, or poll error */
        r = read(pfd[0], buf + have, sizeof(buf) - have);
        if (r <= 0)
            break;   /* child is done (successfully or not) */
        have += (size_t)r;
        if (have == sizeof(buf)) {
            memcpy(&out[n++], buf, sizeof(buf));
            have = 0;
        }
    }
    close(pfd[0]);
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return n;
}

/* Escapes a string for embedding in a JSON string literal. event_type and
 * detail both ultimately derive from formatted log messages that can
 * contain attacker-influenced bytes (a process's comm name, a file path
 * from /proc), so this has to be correct, not just "usually fine" --
 * unescaped control characters or quotes here would let a crafted comm
 * name break the JSON body's structure. */
static void ac_json_escape(const char *in, char *out, size_t outsz)
{
    size_t o = 0;

    if (outsz == 0)
        return;
    for (; *in && o + 7 < outsz; in++) {
        unsigned char c = (unsigned char)*in;

        switch (c) {
        case '"':  out[o++] = '\\'; out[o++] = '"';  break;
        case '\\': out[o++] = '\\'; out[o++] = '\\'; break;
        case '\n': out[o++] = '\\'; out[o++] = 'n';  break;
        case '\r': out[o++] = '\\'; out[o++] = 'r';  break;
        case '\t': out[o++] = '\\'; out[o++] = 't';  break;
        default:
            if (c < 0x20)
                o += (size_t)snprintf(out + o, outsz - o, "\\u%04x", c);
            else
                out[o++] = (char)c;
        }
    }
    out[o] = '\0';
}

/* /etc/machine-id is the standard systemd-provided stable-per-install
 * identifier; falling back to the hostname keeps reporting useful (if
 * less precise) on a system where it's absent rather than disabling
 * reporting outright. The hostname fallback is sanitized to the server's
 * CLIENT_ID_RE ([A-Za-z0-9._-]{1,128}) so an unusual hostname (spaces,
 * non-ASCII, quotes) can't get the report rejected with a 400 or corrupt
 * the JSON body -- fix #96. */
static void ac_report_client_id(char *out, size_t outsz)
{
    FILE *f = fopen("/etc/machine-id", "r");

    if (f) {
        if (fgets(out, (int)outsz, f)) {
            size_t n = strlen(out);

            while (n && (out[n - 1] == '\n' || out[n - 1] == '\r'))
                out[--n] = '\0';
            if (out[0]) {
                fclose(f);
                return;
            }
        }
        fclose(f);
    }
    if (outsz == 0)
        return;
    if (gethostname(out, outsz) == 0) {
        char *p;

        out[outsz - 1] = '\0';
        for (p = out; *p; p++) {
            unsigned char c = (unsigned char)*p;

            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' ||
                  c == '-'))
                *p = '_';
        }
        if (out[0])
            return;
    }
    snprintf(out, outsz, "unknown");
}

/* Strict HTTP status-line parser: "HTTP/1.<minor> <code> <reason>", where
 * <minor> and <code> must each be exactly the digit count RFC 7230's
 * HTTP-version/status-code grammar specifies (one, three) -- not "one or
 * more" the way a naive digit-scanning loop would accept. sscanf()'s
 * "%d" would also accept a leading sign or extra digits -- e.g. a
 * malformed "HTTP/1.1 +200 OK" is not a valid status line, but "%d"
 * happily parses it as a real 200 and reports success anyway. The major
 * version is required to be exactly "1": ac_report() always speaks
 * plain HTTP/1.x over a raw socket (see the no-TLS note above), so
 * anything else -- "HTTP/2.0 200 OK" included -- cannot be a genuine
 * response from the configured report server and must fail closed
 * rather than being parsed as a 2xx. Returns the parsed code, or -1 if
 * resp isn't a well-formed status line (fails closed: -1 is never
 * inside the accepted 2xx range). */
static int ac_http_status_code(const char *resp)
{
    const char *p = resp;

    if (strncmp(p, "HTTP/1.", 7) != 0)
        return -1;
    p += 7;
    if (!isdigit((unsigned char)*p))
        return -1;
    p++;
    if (*p != ' ')
        return -1;
    p++;
    if (!isdigit((unsigned char)p[0]) || !isdigit((unsigned char)p[1]) ||
        !isdigit((unsigned char)p[2]))
        return -1;
    /* The three digits must end at a proper status-line delimiter: a
     * space before the reason-phrase, a line ending if the reason
     * phrase is empty, or end-of-buffer if the response was cut off
     * exactly there. Anything else -- a fourth digit, or a stray
     * non-space byte glued onto the code like "200X" -- means these
     * three digits aren't actually the whole status code. */
    if (p[3] != ' ' && p[3] != '\r' && p[3] != '\n' && p[3] != '\0')
        return -1;
    return (p[0] - '0') * 100 + (p[1] - '0') * 10 + (p[2] - '0');
}

#define AC_REPORT_UNIX_PREFIX "unix://"

/* A parsed AC_REPORT_URL: either a TCP host:port, or an AF_UNIX socket
 * path. `host` is the bare hostname passed to ac_resolve_timeout() -- for
 * bracketed IPv6 input ([::1]:8787) this is the interior without brackets
 * (::1), since getaddrinfo() wants the bare literal. The HTTP Host:
 * header is derived from it at request-format time via
 * ac_report_host_header(), which re-adds brackets around colon-containing
 * hosts; for a unix:// destination there's no real hostname, so it's
 * filled with a fixed "localhost" placeholder for the Host: header only
 * (the same convention curl's --unix-socket uses), and sock_path carries
 * the actual filesystem path instead. */
struct ac_report_dest {
    int is_unix;
    char host[256];
    char port[32];
    char sock_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
};

/* Parses AC_REPORT_URL into *out. Returns 0 on success; returns -1 on a
 * malformed URL, having already logged what's wrong to stderr. Kept
 * separate from ac_report() itself so the parsing logic is unit-testable
 * without needing a real socket -- see test/ac_report_url_test.c. */
static int ac_report_parse_url(const char *url, struct ac_report_dest *out)
{
    memset(out, 0, sizeof(*out));

    if (strncmp(url, AC_REPORT_UNIX_PREFIX,
                strlen(AC_REPORT_UNIX_PREFIX)) == 0) {
        const char *path = url + strlen(AC_REPORT_UNIX_PREFIX);

        if (!*path) {
            fprintf(stderr,
                    "ac_report: unix:// AC_REPORT_URL missing a socket "
                    "path\n");
            return -1;
        }
        /* sun_path has no room for a trailing NUL past this length --
         * reject up front instead of silently truncating the path and
         * connecting to the wrong (or a nonexistent) socket. */
        if (strlen(path) >= sizeof(out->sock_path)) {
            fprintf(stderr, "ac_report: unix socket path too long: %s\n",
                    path);
            return -1;
        }
        out->is_unix = 1;
        snprintf(out->sock_path, sizeof(out->sock_path), "%s", path);
        snprintf(out->host, sizeof(out->host), "localhost");
        return 0;
    }

    {
        /* Issue #81: bound-check before copying, mirroring the unix://
         * branch above -- snprintf() would otherwise truncate a >255-byte
         * URL before the split, producing a misleading "must be
         * host:port" error or a bogus host/port handed to getaddrinfo(). */
        if (strlen(url) >= sizeof(out->host)) {
            fprintf(stderr, "ac_report: AC_REPORT_URL too long: %s\n", url);
            return -1;
        }
        /* Bracketed IPv6 literals ([::1]:8787). A bare IPv6 address
         * without brackets is ambiguous with the host:port split
         * (strrchr picks the last colon, so bare "::1" becomes host ":"
         * port "1"), so require brackets and reject a colon-containing
         * host that didn't use them. */
        if (url[0] == '[') {
            const char *close = strchr(url, ']');
            const char *portpart;
            size_t hostlen;

            if (!close) {
                fprintf(stderr,
                        "ac_report: AC_REPORT_URL missing closing ']' in "
                        "IPv6 literal\n");
                return -1;
            }
            hostlen = (size_t)(close - url - 1);
            if (hostlen == 0) {
                fprintf(stderr,
                        "ac_report: AC_REPORT_URL empty IPv6 host\n");
                return -1;
            }
            if (hostlen >= sizeof(out->host)) {
                fprintf(stderr, "ac_report: AC_REPORT_URL IPv6 host too "
                        "long\n");
                return -1;
            }
            if (close[1] != ':' || !close[2]) {
                fprintf(stderr,
                        "ac_report: AC_REPORT_URL must be [ipv6]:port, "
                        "host:port or unix:///path/to/socket\n");
                return -1;
            }
            portpart = close + 2;
            if (strlen(portpart) >= sizeof(out->port)) {
                fprintf(stderr,
                        "ac_report: AC_REPORT_URL port too long\n");
                return -1;
            }
            /* A second authority delimiter means a malformed URL, not a
             * port: "[::1]:9000:extra" would otherwise store
             * "9000:extra" as the port and emit an invalid authority
             * value from ac_report_host_header(). */
            if (strpbrk(portpart, ":[]")) {
                fprintf(stderr,
                        "ac_report: AC_REPORT_URL port must not contain "
                        "':', '[' or ']'\n");
                return -1;
            }
            /* Brackets are reserved for IPv6 literals -- anything else
             * enclosed ([example.com], [127.0.0.1]) is malformed and
             * must not fall through to getaddrinfo() as a DNS name or
             * IPv4 address. Validate with inet_pton() before copying. */
            {
                char ipbuf[sizeof(out->host)];
                struct in6_addr addr6;

                memcpy(ipbuf, url + 1, hostlen);
                ipbuf[hostlen] = '\0';
                if (inet_pton(AF_INET6, ipbuf, &addr6) != 1) {
                    fprintf(stderr,
                            "ac_report: AC_REPORT_URL bracketed host is "
                            "not a valid IPv6 literal\n");
                    return -1;
                }
            }
            memcpy(out->host, url + 1, hostlen);
            out->host[hostlen] = '\0';
            snprintf(out->port, sizeof(out->port), "%s", portpart);
            if (!out->port[0]) {
                fprintf(stderr,
                        "ac_report: AC_REPORT_URL must be host:port or "
                        "unix:///path/to/socket\n");
                return -1;
            }
            return 0;
        }
        if (strchr(url, '[') || strchr(url, ']')) {
            fprintf(stderr,
                    "ac_report: AC_REPORT_URL misplaced bracket -- IPv6 "
                    "literals must use [ipv6]:port\n");
            return -1;
        }
        {
            char *colon;

            snprintf(out->host, sizeof(out->host), "%s", url);
            colon = strrchr(out->host, ':');
            if (!colon) {
                fprintf(stderr,
                        "ac_report: AC_REPORT_URL must be host:port or "
                        "unix:///path/to/socket\n");
                return -1;
            }
            *colon = '\0';
            if (!out->host[0] || !colon[1]) {
                fprintf(stderr,
                        "ac_report: AC_REPORT_URL must be host:port or "
                        "unix:///path/to/socket\n");
                return -1;
            }
            if (strchr(out->host, ':')) {
                fprintf(stderr,
                        "ac_report: AC_REPORT_URL IPv6 literals must use "
                        "[ipv6]:port\n");
                return -1;
            }
            if (strlen(colon + 1) >= sizeof(out->port)) {
                fprintf(stderr,
                        "ac_report: AC_REPORT_URL port too long\n");
                return -1;
            }
            /* Same authority-delimiter guard as the bracketed branch
             * above: brackets never belong in a host:port port. (A ':'
             * cannot occur here by construction -- colon is the last
             * one in the URL -- but checking all three keeps the two
             * branches uniform.) */
            if (strpbrk(colon + 1, ":[]")) {
                fprintf(stderr,
                        "ac_report: AC_REPORT_URL port must not contain "
                        "':', '[' or ']'\n");
                return -1;
            }
            snprintf(out->port, sizeof(out->port), "%s", colon + 1);
            return 0;
        }
    }
}

/* Issue #9: ac_report() runs synchronously in the monitor loop, so an
 * unreachable report endpoint stalls event polling for the whole
 * resolve+connect+send window on EVERY event for the duration of the
 * outage. Two bounds keep one outage from wedging the loop:
 *  1. resolve+connect share a single absolute deadline started before
 *     resolution (AC_REPORT_TIMEOUT_SEC) instead of a fresh timeout per
 *     phase and address, and
 *  2. this circuit breaker: after AC_REPORT_FAIL_THRESHOLD consecutive
 *     delivery failures the endpoint is treated as down and reports are
 *     skipped -- without touching the network at all -- until
 *     AC_REPORT_COOLDOWN_SEC passes. Local detection logging (syslog /
 *     stderr via logmsg()) is unaffected; only the HTTP delivery is
 *     suppressed, with one arming message per cooldown window rather than
 *     one per skipped event so the logs don't pile up either.
 * Wall-clock time is deliberately not used here: an NTP step or manual
 * clock change must neither suppress reporting nor fire a burst of it. */
#define AC_REPORT_FAIL_THRESHOLD 3
#define AC_REPORT_COOLDOWN_SEC 60
static unsigned ac_report_consec_fail = 0;
static struct timespec ac_report_cooldown_until = { 0, 0 };

/* Issue #82: the request-too-large condition below is deterministic and
 * permanent (driven by AC_REPORT_KEY/AC_REPORT_URL lengths, not by the
 * endpoint being down), so a 60s cooldown that re-arms forever is the
 * wrong tool -- and logging once per event floods the log. Latch after
 * the first message and suppress this path entirely from then on. */
static int ac_report_req_too_large_warned = 0;

/* Latch for the plaintext-key-over-HTTP guard: a non-loopback plain-TCP
 * AC_REPORT_URL with AC_REPORT_KEY set is refused (delivery skipped) by
 * default, since the bearer token would travel in cleartext. The operator
 * must set AC_REPORT_ALLOW_PLAINTEXT=1 to opt in. Latched so the warning
 * fires once instead of once per event. */
static int ac_report_plaintext_warned = 0;

/* Remaining milliseconds from now until deadline; <= 0 means expired.
 * Kept separate (instead of inline arithmetic at each call site) so the
 * clamping is unit-testable -- see test/ac_report_cooldown_test.c. */
static long ac_report_remaining_ms(const struct timespec *deadline,
                                   const struct timespec *now)
{
    return (deadline->tv_sec - now->tv_sec) * 1000L +
           (deadline->tv_nsec - now->tv_nsec) / 1000000L;
}

/* Pure predicate behind the skip check in ac_report(): trip after
 * AC_REPORT_FAIL_THRESHOLD consecutive failures, stay tripped until the
 * monotonic cooldown elapses. Takes both clocks as arguments (instead of
 * reading them) so the boundary behavior is unit-testable without
 * sleeping through a real cooldown. */
static int ac_report_backoff_active(unsigned consec_fail,
                                    const struct timespec *now,
                                    const struct timespec *until)
{
    if (consec_fail < AC_REPORT_FAIL_THRESHOLD)
        return 0;
    return ac_report_remaining_ms(until, now) > 0;
}

/* Record a failed delivery without any server backoff hint; see
 * ac_report_note_failure_with_retry_after() below. */
static void ac_report_note_failure(void);

/* Record a delivery the server actually accepted: HTTP 2xx. Anything
 * else -- 429/503 backpressure, 4xx client errors, 5xx failures, or no
 * parseable status at all -- counts as a failure (issue #110). The old
 * code treated any response bytes as success, so a rate-limited (429)
 * or overloaded (503) report reset the circuit breaker and was dropped
 * permanently with only a stderr line. */
static void ac_report_note_success(void)
{
    ac_report_consec_fail = 0;
    ac_report_cooldown_until.tv_sec = 0;
    ac_report_cooldown_until.tv_nsec = 0;
}

/* Upper bound for a server-supplied Retry-After backoff (issue #110):
 * a rogue or compromised endpoint must not be able to suppress
 * reporting indefinitely with a huge value. */
#define AC_REPORT_RETRY_AFTER_MAX_SEC 3600

/* Record a failed delivery, optionally honoring the server's
 * Retry-After hint (delta-seconds form, -1 when absent -- see
 * ac_parse_retry_after()). A present hint arms the cooldown even
 * below the consecutive-failure threshold: the server explicitly
 * asked for backoff, so one more immediate attempt would just be
 * another 429/503. The armed duration is the longer of the default
 * cooldown and the hint -- waiting out at least what was asked for,
 * never less. */
static void ac_report_note_failure_with_retry_after(long retry_after_sec)
{
    struct timespec now;
    long cooldown_sec = AC_REPORT_COOLDOWN_SEC;

    if (ac_report_consec_fail < UINT_MAX)
        ac_report_consec_fail++;
    if (retry_after_sec > 0) {
        long hint = retry_after_sec;

        if (hint > AC_REPORT_RETRY_AFTER_MAX_SEC)
            hint = AC_REPORT_RETRY_AFTER_MAX_SEC;
        if (hint > cooldown_sec)
            cooldown_sec = hint;
        /* The hint arms the cooldown below the failure threshold, but
         * ac_report_backoff_active() trips on the count -- raise it to
         * the threshold so the armed cooldown actually suppresses.
         * (The count still resets on the next 2xx via
         * ac_report_note_success().) */
        if (ac_report_consec_fail < AC_REPORT_FAIL_THRESHOLD)
            ac_report_consec_fail = AC_REPORT_FAIL_THRESHOLD;
    } else if (ac_report_consec_fail < AC_REPORT_FAIL_THRESHOLD) {
        return;
    }
    clock_gettime(CLOCK_MONOTONIC, &now);
    ac_report_cooldown_until.tv_sec = now.tv_sec + cooldown_sec;
    ac_report_cooldown_until.tv_nsec = now.tv_nsec;
    if (retry_after_sec > 0)
        fprintf(stderr,
                "ac_report: server asked to back off (Retry-After %ld), "
                "suppressing reports for %ld seconds\n",
                retry_after_sec, cooldown_sec);
    else
        fprintf(stderr,
                "ac_report: %u consecutive failures, suppressing reports for "
                "%ld seconds\n",
                ac_report_consec_fail, cooldown_sec);
}

/* Arming (and re-arming) the cooldown is logged in
 * ac_report_note_failure_with_retry_after() -- once per arming, not
 * once per skipped event, so the logs don't pile up either. A failure
 * after an expired cooldown re-arms a fresh one instead of leaving
 * every later report to attempt a doomed synchronous delivery. */
static void ac_report_note_failure(void)
{
    ac_report_note_failure_with_retry_after(-1);
}

/* Parses the Retry-After response header (delta-seconds form) out of a
 * raw HTTP response -- issue #110's backoff hint. Header names are
 * case-insensitive (RFC 9110 section 5.1); only the numeric form is
 * understood, an HTTP-date falls back to -1 (absent) and the default
 * cooldown, which is the safe direction. Returns the seconds value
 * clamped to 1..AC_REPORT_RETRY_AFTER_MAX_SEC, or -1 when the header
 * is absent or unparseable. Pure, so it's unit-testable -- see
 * test/daemon_reporting_test.c. */
static long ac_parse_retry_after(const char *resp)
{
    static const char name[] = "retry-after:";
    const char *p;
    long val = 0;
    int digits = 0;

    if (!resp)
        return -1;
    /* Case-insensitive header-name scan: the response is small (one
     * bounded read, see ac_report()), so a portable manual match
     * avoids pulling in strings.h for a single strncasecmp. Only a
     * line-start match counts -- otherwise "X-Retry-After: 5" (or any
     * other suffixed name) would be misread as the real header. */
    for (p = resp; *p; p++) {
        size_t k;

        if (p != resp && *(p - 1) != '\n')
            continue;
        for (k = 0; k < sizeof(name) - 1; k++) {
            char c = p[k];

            if (c >= 'A' && c <= 'Z')
                c += (char)('a' - 'A');
            if (c != name[k])
                break;
        }
        if (k == sizeof(name) - 1)
            break;
    }
    if (!*p)
        return -1;
    p += sizeof(name) - 1;
    while (*p == ' ' || *p == '\t')
        p++;
    while (*p >= '0' && *p <= '9') {
        /* Accumulate saturating: a 20-digit value must clamp, not
         * wrap into something small or negative. */
        if (val < LONG_MAX / 10)
            val = val * 10 + (*p - '0');
        digits++;
        p++;
    }
    if (!digits)
        return -1;
    if (val < 1)
        return -1;
    if (val > AC_REPORT_RETRY_AFTER_MAX_SEC)
        return AC_REPORT_RETRY_AFTER_MAX_SEC;
    return val;
}

/* Delivery verdict for an HTTP response (issue #110): only a completed
 * read (n > 0) with complete headers and a 2xx status counts as
 * delivered. The status line alone is not enough: a peer that sends a
 * 2xx line and then closes or stalls before the header terminator may
 * never have produced a real verdict at all, and recording success
 * would drop the report without retry. Kept separate so the boundary
 * is unit-testable -- see test/daemon_reporting_test.c. */
static int ac_report_delivered(ssize_t n, int code, int have_headers)
{
    return have_headers && n > 0 && code >= 200 && code < 300;
}

/* Formats the HTTP Host: header value for a parsed destination. Bare
 * hostnames and IPv4 literals pass through unchanged; IPv6 literals
 * (which ac_report_parse_url() stores bare, without brackets, for
 * getaddrinfo()) get their brackets back, since HTTP authority syntax
 * (RFC 9110 section 7.2) requires them. The port is appended as
 * ":port" unless it is the HTTP default (80) or empty (unix://
 * destinations carry no port) -- RFC 7230 section 5.4 / RFC 9110
 * section 7.2 require the port when it differs from the default, so
 * that multi-vhost servers routing by authority see "[::1]:9000"
 * rather than a bare "[::1]". */
/* Returns 1 when `host` names a loopback address -- the only TCP
 * destination over which sending AC_REPORT_KEY in plaintext is
 * acceptable without an explicit opt-in. Recognizes the "localhost"
 * name, IPv4 127.0.0.0/8 and IPv6 ::1. Kept separate so the guard
 * below (and its unit test) can exercise it without a socket. */
static int ac_report_host_is_loopback(const char *host)
{
    struct in_addr v4;
    struct in6_addr v6;
    static const unsigned char loopback6[16] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
    };

    if (!host || !*host)
        return 0;
    if (strcasecmp(host, "localhost") == 0)
        return 1;
    if (inet_pton(AF_INET, host, &v4) == 1) {
        if ((ntohl(v4.s_addr) & 0xFF000000U) == 0x7F000000U)
            return 1;
    }
    if (inet_pton(AF_INET6, host, &v6) == 1) {
        if (memcmp(v6.s6_addr, loopback6, sizeof(loopback6)) == 0)
            return 1;
    }
    return 0;
}

static void ac_report_host_header(const struct ac_report_dest *dest,
                                  char *out, size_t outsz)
{
    char base[sizeof(dest->host) + 2];

    if (strchr(dest->host, ':'))
        snprintf(base, sizeof(base), "[%s]", dest->host);
    else
        snprintf(base, sizeof(base), "%s", dest->host);
    if (dest->port[0] && strcmp(dest->port, "80") != 0)
        snprintf(out, outsz, "%s:%s", base, dest->port);
    else
        snprintf(out, outsz, "%s", base);
}

static void ac_report(const char *event_type, const char *detail)
{
    const char *url = getenv("AC_REPORT_URL");
    const char *key = getenv("AC_REPORT_KEY");
    char client_id[128], client_id_esc[256], et_esc[64], detail_esc[600];
    char body[1024], req[2048], resp[1024];
    struct ac_report_dest dest;
    struct ac_resolved_addr addrs[AC_RESOLVE_MAX];
    int fd = -1, naddrs, ai;
    struct timeval tv;
    struct timespec now;
    ssize_t n;
    int have_headers = 0;

    if (!url || !*url || !key || !*key)
        return;   /* not configured -- silently a no-op, by design */

    if (ac_report_parse_url(url, &dest) != 0)
        return;   /* ac_report_parse_url() already logged what's wrong */

    /* Plaintext-key guard: AC_REPORT_KEY is a bearer token. Sending it
     * over plain HTTP to a non-loopback host exposes it on the network.
     * Unix sockets (filesystem trust boundary) and loopback destinations
     * are allowed; anything else requires an explicit opt-in via
     * AC_REPORT_ALLOW_PLAINTEXT=1. Refuse delivery (skip) by default. */
    if (!dest.is_unix && !ac_report_host_is_loopback(dest.host)) {
        const char *override = getenv("AC_REPORT_ALLOW_PLAINTEXT");

        if (!override || strcmp(override, "1") != 0) {
            if (!ac_report_plaintext_warned) {
                ac_report_plaintext_warned = 1;
                fprintf(stderr,
                        "ac_report: refusing to send AC_REPORT_KEY over "
                        "plain HTTP to non-loopback host '%s' "
                        "(set AC_REPORT_ALLOW_PLAINTEXT=1 to override)\n",
                        dest.host);
            }
            return;
        }
    }

    /* Issue #9: endpoint is in a known-down cooldown -- skip the network
     * entirely instead of stalling the monitor loop on another doomed
     * resolve+connect cycle. Detection logging already happened in
     * logmsg(); only the HTTP delivery is suppressed. */
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (ac_report_backoff_active(ac_report_consec_fail, &now,
                                 &ac_report_cooldown_until))
        return;

    ac_report_client_id(client_id, sizeof(client_id));
    /* Defense in depth for #96: even though ac_report_client_id()
     * sanitizes the hostname fallback to CLIENT_ID_RE, escape client_id
     * like the other two fields so no future caller can reintroduce a
     * JSON-injection path. 256 holds the 127-char max at 2x expansion
     * (quote/backslash doubling); a control-char-heavy /etc/machine-id
     * would truncate here, safely, the same way detail already can. */
    ac_json_escape(client_id, client_id_esc, sizeof(client_id_esc));
    ac_json_escape(event_type, et_esc, sizeof(et_esc));
    ac_json_escape(detail, detail_esc, sizeof(detail_esc));
    snprintf(body, sizeof(body),
             "{\"client_id\":\"%s\",\"event_type\":\"%s\",\"detail\":\"%s\","
             "\"ts\":%lld}",
             client_id_esc, et_esc, detail_esc, (long long)time(NULL));

    /* Issue #82: the request size is fully determined here (host/key/
     * body are all known), so validate before touching the network.
     * Formatting after connect wastes a resolve plus a deadline-bounded
     * connect on a request that can never be sent, stalling the monitor
     * loop once per event without ever arming the #9 circuit breaker.
     * snprintf() returns the length the request would have needed even
     * when it truncated req[] -- a long AC_REPORT_KEY could otherwise
     * silently truncate while Content-Length still names the full body. */
    {
        char host_header[sizeof(dest.host) + sizeof(dest.port) + 4];

        ac_report_host_header(&dest, host_header, sizeof(host_header));
        {
            int reqn = snprintf(req, sizeof(req),
                     "POST /report HTTP/1.1\r\n"
                     "Host: %s\r\n"
                     "Authorization: Bearer %s\r\n"
                     "Content-Type: application/json\r\n"
                     "Content-Length: %zu\r\n"
                     "Connection: close\r\n"
                     "\r\n"
                     "%s",
                     host_header, key, strlen(body), body);

            if (reqn < 0 || (size_t)reqn >= sizeof(req)) {
                if (!ac_report_req_too_large_warned) {
                    ac_report_req_too_large_warned = 1;
                    fprintf(stderr, "ac_report: request too large to send "
                            "(AC_REPORT_KEY/AC_REPORT_URL too long?)\n");
                }
                return;
            }
        }
    }

    if (dest.is_unix) {
        struct sockaddr_un sun;

        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        /* dest.sock_path is already bounded to sizeof(sun.sun_path) by
         * ac_report_parse_url(), so this can't overflow. */
        memcpy(sun.sun_path, dest.sock_path, sizeof(sun.sun_path));

        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            fprintf(stderr, "ac_report: socket() failed: %s\n",
                    strerror(errno));
            ac_report_note_failure();
            return;
        }
        tv.tv_sec = AC_REPORT_TIMEOUT_SEC;
        tv.tv_usec = 0;
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        if (ac_connect_timeout(fd, (struct sockaddr *)&sun, sizeof(sun),
                                AC_REPORT_CONNECT_BUDGET_MS) != 0) {
            fprintf(stderr,
                    "ac_report: could not connect to unix socket %s: %s\n",
                    dest.sock_path, strerror(errno));
            close(fd);
            ac_report_note_failure();
            return;
        }
    } else {
        /* Issue #9: one absolute deadline for resolve+connect together,
         * started before resolution and handed to both -- not a fresh
         * budget per phase or address. The resolver derives each of its
         * poll() waits from the same deadline, and the connect loop gets
         * whatever is left of it, so a slow-DNS-plus-many-addresses
         * endpoint still can't stall past one timeout's worth of
         * resolve+connect. SO_SNDTIMEO/SO_RCVTIMEO separately bound the
         * later send/recv. */
        struct timespec deadline;

        clock_gettime(CLOCK_MONOTONIC, &deadline);
        deadline.tv_sec += AC_REPORT_TIMEOUT_SEC;
        naddrs = ac_resolve_timeout(dest.host, dest.port, addrs,
                                     AC_RESOLVE_MAX, &deadline);
        if (naddrs <= 0) {
            fprintf(stderr, "ac_report: could not resolve %s:%s\n",
                    dest.host, dest.port);
            ac_report_note_failure();
            return;
        }
        /* A hung/unreachable report server must never stall the security
         * monitoring loop -- ac_connect_timeout() bounds connect() itself
         * (which SO_SNDTIMEO/SO_RCVTIMEO do not, on Linux), and those two
         * still bound the subsequent send/recv on whichever address works.
         * Each attempt gets whatever is left of the shared deadline above,
         * so a many-address DNS response can't multiply the stall. */
        {
            for (ai = 0; ai < naddrs; ai++) {
                struct timespec cnow;
                long remain_ms;

                clock_gettime(CLOCK_MONOTONIC, &cnow);
                remain_ms = ac_report_remaining_ms(&deadline, &cnow);
                if (remain_ms <= 0)
                    break;   /* connect budget exhausted */
                fd = socket(addrs[ai].family, addrs[ai].socktype,
                            addrs[ai].protocol);
                if (fd < 0)
                    continue;
                tv.tv_sec = AC_REPORT_TIMEOUT_SEC;
                tv.tv_usec = 0;
                setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                if (ac_connect_timeout(fd,
                                        (struct sockaddr *)&addrs[ai].addr,
                                        addrs[ai].addrlen,
                                        remain_ms < AC_REPORT_CONNECT_BUDGET_MS ?
                                            (int)remain_ms :
                                            AC_REPORT_CONNECT_BUDGET_MS) == 0)
                    break;
                close(fd);
                fd = -1;
            }
        }
        if (fd < 0) {
            fprintf(stderr, "ac_report: could not connect to %s:%s\n",
                    dest.host, dest.port);
            ac_report_note_failure();
            return;
        }
    }

    /* req[] was already formatted and size-checked before connect (see
     * above), so it is ready to send here with no further validation. */

    {
        size_t reqlen = strlen(req);
        size_t sent = 0;

        /* A short write is normal TCP socket behavior (send-buffer
         * pressure, or interrupted by the SO_SNDTIMEO deadline this
         * socket has set) -- checking only for a negative return and
         * assuming anything else means the whole request went out would
         * let a partial, malformed HTTP request reach the server
         * silently. MSG_NOSIGNAL keeps a peer/server-side reset between
         * connect() and here from raising SIGPIPE (default: kill the
         * whole daemon, see below) -- the write then fails with EPIPE
         * instead, which the w < 0 branch already treats as a normal
         * reconnect-triggering error. */
        while (sent < reqlen) {
            ssize_t w = send(fd, req + sent, reqlen - sent, MSG_NOSIGNAL);

            if (w < 0) {
                fprintf(stderr, "ac_report: send failed: %s\n", strerror(errno));
                close(fd);
                ac_report_note_failure();
                return;
            }
            if (w == 0)
                break;
            sent += (size_t)w;
        }
        if (sent != reqlen) {
            fprintf(stderr, "ac_report: short write (%zu of %zu bytes)\n",
                    sent, reqlen);
            close(fd);
            ac_report_note_failure();
            return;
        }
    }
    n = 0;
    {
        /* Read far enough to cover the status line plus the response
         * headers: the status code decides delivered vs. failed (#57),
         * and Retry-After decides how long a 429/503 backs off (#110).
         * One read() usually returns the whole small response, but TCP
         * gives no such guarantee -- loop until the header terminator,
         * the buffer fills, EOF, or an error. Bounded by one absolute
         * deadline shared across iterations (same technique as
         * ac_resolve_timeout()), so a trickling peer can't stall the
         * monitor loop one SO_RCVTIMEO per byte. */
        struct timespec deadline, cnow;
        size_t have = 0;

        have_headers = 0;
        clock_gettime(CLOCK_MONOTONIC, &deadline);
        deadline.tv_sec += AC_REPORT_TIMEOUT_SEC;
        for (;;) {
            struct pollfd p = { .fd = fd, .events = POLLIN };
            long remain_ms;
            ssize_t r;

            clock_gettime(CLOCK_MONOTONIC, &cnow);
            remain_ms = ac_report_remaining_ms(&deadline, &cnow);
            if (remain_ms <= 0)
                break;   /* response budget exhausted */
            if (poll(&p, 1, (int)remain_ms) <= 0)
                break;   /* timed out waiting, or poll error */
            r = read(fd, resp + have, sizeof(resp) - 1 - have);
            if (r <= 0)
                break;   /* EOF (server closed) or read error */
            have += (size_t)r;
            resp[have] = '\0';
            if (strstr(resp, "\r\n\r\n")) {
                have_headers = 1;
                break;   /* full headers, body not needed */
            }
            if (have >= sizeof(resp) - 1) {
                /* Buffer full: the status line and ~1KB of headers
                 * arrived, which is all the verdict and Retry-After
                 * need -- treat as complete rather than failing a
                 * legitimate (if header-heavy, e.g. proxied) response.
                 * A close/stall before this point leaves
                 * have_headers at 0 and the delivery below fails. */
                have_headers = 1;
                break;
            }
        }
        n = (ssize_t)have;
    }
    {
        int code = -1;
        char body[64];

        /* n <= 0 (connection closed before any bytes arrived, or the
         * read itself failed/timed out) is exactly as much a failed
         * delivery as a non-2xx status -- resp is uninitialized in that
         * case, so log a fixed placeholder instead of reading it, but
         * still fail closed (code stays -1) and still log, instead of
         * silently falling through with no operator-visible indication
         * that the report never landed. */
        if (n > 0) {
            /* Parse the numeric status code from the status line only
             * -- scanning the whole raw response for " 200"/" 201" as
             * substrings would also match those digits inside a header
             * value (e.g. "Content-Length: 200") on an actual error
             * response and misreport a failed delivery as successful. */
            code = ac_http_status_code(resp);
            snprintf(body, sizeof(body), "%.60s", resp);
        } else if (n == 0) {
            snprintf(body, sizeof(body), "(connection closed, no response)");
        } else {
            snprintf(body, sizeof(body), "(read failed: %s)",
                     strerror(errno));
        }
        /* Issue #110: only a complete 2xx response counts as delivered.
         * A 429/503 (or any other non-2xx -- or a 2xx whose headers
         * never fully arrived, e.g. the peer closed or stalled after
         * the status line) is a failed delivery: it arms the backoff
         * via ac_report_note_failure(), honoring Retry-After when the
         * server sent one, instead of resetting the breaker and
         * dropping the report as the old any-bytes-means-success
         * logic did. The parsed status is still logged best-effort
         * below even when the headers are incomplete. */
        if (ac_report_delivered(n, code, have_headers)) {
            ac_report_note_success();
        } else {
            ac_report_note_failure_with_retry_after(
                n > 0 ? ac_parse_retry_after(resp) : -1);
            fprintf(stderr, "ac_report: server response status %d: %s\n",
                    code, body);
        }
    }
    close(fd);
}

/* How long the monitor loop below asks AC_IOCTL_GET_EVENTS to block for
 * (via struct ac_event_list's block_ms field, see #61) when the ring is
 * empty -- matches the fixed 1s cadence the loop used to get for free
 * from sleep(1), so the periodic checks that share this loop iteration
 * (check_syscalls_periodic() and friends, each independently gated by
 * its own next_* deadline) keep running at the same granularity as
 * before. Real detections no longer wait out this window: the kernel
 * wakes a blocked GET_EVENTS the moment an event is pushed, regardless
 * of how much of block_ms is left. */
#define AC_MONITOR_BLOCK_MS 1000

#define AC_DEFAULT_LOG_FILE "/var/log/anticheat.log"
#define AC_DEFAULT_PID_FILE "/run/anticheat.pid"

/* Opens and flock()s the daemon's pid file (#79), dying if another
 * daemon already holds it. The lock, not the file's existence, is what
 * marks a live daemon: a pid file left behind by a crash or SIGKILL is
 * unlocked and simply reused, so there's no stale-pid guessing. flock()
 * locks belong to the open file description, so the fd returned here
 * keeps the lock held across both daemonizing fork()s for as long as the
 * final daemon process lives -- and drops it the instant that process
 * dies, however it dies. The pid itself is written later by
 * pidfile_write(), once the final daemon pid is known. */
/* O_NOFOLLOW on both the pid file and the log file: --pid-file /
 * --log-file / AC_LOG_FILE can point anywhere, and in a directory
 * someone else can write to, following a planted symlink would have
 * this root process truncate (pid file) or append to (log) whatever
 * file it points at. This only checks the last path component, but
 * that's the part a user who can write to the directory controls. */
static void die_open(const char *what, const char *path)
{
    if (errno == ELOOP)
        die("refusing to open %s %s: it is a symlink -- pass the real "
            "path instead", what, path);
    die("cannot open %s %s: %s", what, path, strerror(errno));
}

static int pidfile_lock(const char *path)
{
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0644);

    if (fd < 0)
        die_open("pid file", path);
    if (flock(fd, LOCK_EX | LOCK_NB) < 0) {
        char buf[32] = "";
        ssize_t r;

        if (errno != EWOULDBLOCK)
            die("cannot lock pid file %s: %s", path, strerror(errno));
        r = pread(fd, buf, sizeof(buf) - 1, 0);
        buf[r > 0 ? r : 0] = '\0';
        buf[strcspn(buf, "\n")] = '\0';
        die("another anticheat daemon is already running (pid file %s is "
            "locked%s%s) -- refusing to start a second one",
            path, buf[0] ? " by pid " : "", buf);
    }
    return fd;
}

/* Returns 0, or -1 after printing why. The caller fails `start` on -1:
 * a start that reports success while the pid file it was asked for is
 * empty or stale would leave a script reading the wrong pid. */
static int pidfile_write(int fd, const char *path, pid_t pid)
{
    if (ftruncate(fd, 0) < 0 || dprintf(fd, "%d\n", (int)pid) < 0) {
        fprintf(stderr, "anticheat: cannot write pid file %s: %s\n",
                path, strerror(errno));
        return -1;
    }
    return 0;
}

static int cmd_start(int argc, char **argv)
{
    int foreground = 0, i, log_fd = -1, pid_fd = -1;
    const char *log_file = NULL, *pid_file = NULL;
    pid_t pid;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--foreground") == 0)
            foreground = 1;
        else if (strcmp(argv[i], "--log-file") == 0 && i + 1 < argc)
            log_file = argv[++i];
        else if (strcmp(argv[i], "--pid-file") == 0 && i + 1 < argc)
            pid_file = argv[++i];
        else
            die("start: unknown or incomplete option '%s' (usage: start "
                "[--foreground] [--log-file PATH] [--pid-file PATH])",
                argv[i]);
    }
    if (!log_file) {
        const char *e = getenv("AC_LOG_FILE");

        log_file = (e && *e) ? e : AC_DEFAULT_LOG_FILE;
    }
    /* Under --foreground (e.g. the systemd unit) the supervisor already
     * tracks the pid, so only write one when explicitly asked to. */
    if (!pid_file && !foreground)
        pid_file = AC_DEFAULT_PID_FILE;
    /* The daemon chdir("/")s before using log_file, and a relative
     * pid-file path in a script is almost always a mistake -- reject
     * both up front instead of writing somewhere surprising. */
    if (log_file[0] != '/')
        die("log file '%s' must be an absolute path", log_file);
    if (pid_file && pid_file[0] != '/')
        die("pid file '%s' must be an absolute path", pid_file);

    if (geteuid() != 0)
        die("anticheat start must run as root");

    ac_open();   /* holds /dev/anticheat open -> module pinned while we live */

    /* ABI version handshake: fail fast, before forking into the
     * background, rather than let a stale module/daemon pairing surface
     * later as confusing runtime behavior (struct layout mismatches,
     * garbage fields, ...). See issue #64. */
    {
        struct ac_status st;

        if (ioctl_ok(AC_IOCTL_STATUS, &st) < 0)
            die("cannot query module status via %s -- refusing to start",
                AC_DEV_PATH);
        if (st.version != AC_IOCTL_VERSION)
            die("ioctl ABI version mismatch: daemon built for "
                "AC_IOCTL_VERSION=%d, but the loaded kernel module reports "
                "version=%llu -- refusing to start. Rebuild/reload a "
                "matching daemon and module pair.",
                AC_IOCTL_VERSION, st.version);
    }

    /* Both of these are opened here, still attached to the terminal, so
     * an unwritable log path or an already-running daemon fails the
     * `start` command itself with a visible error -- rather than, as
     * before #79, a grandchild whose failed freopen() message went to a
     * stderr nobody could see any more. */
    if (pid_file)
        pid_fd = pidfile_lock(pid_file);
    if (!foreground) {
        /* open()'s mode is masked by the caller's umask, so a start from
         * a shell with umask 077 would create the log 0600 even though
         * README documents 0640. Clear the umask for just this open (we
         * are single-threaded here, before any fork) so a newly created
         * log always gets the documented mode; an existing file keeps
         * whatever mode it already has. */
        mode_t saved_umask = umask(0);

        log_fd = open(log_file,
                      O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW,
                      0640);
        umask(saved_umask);
        if (log_fd < 0)
            die_open("log file", log_file);
    }

    if (!foreground) {
        /* Classic double-fork daemonization: the first child exits right
         * after the second fork, so its pid is already dead by the time
         * anything could report it. Only the surviving grandchild's pid
         * is the one an operator can actually kill/track -- pass it back
         * to the original, terminal-attached parent over a pipe before
         * the intermediate first child exits, instead of printing the
         * first child's own (about-to-die) pid. Printing from the
         * grandchild itself isn't an option: by the time it exists,
         * stdout has already been freopen()'d to the log file below. */
        int pfd[2];

        if (pipe(pfd) < 0)
            die("pipe: %s", strerror(errno));

        pid = fork();
        if (pid < 0)
            die("fork: %s", strerror(errno));
        if (pid > 0) {
            pid_t final_pid = -1;
            ssize_t r;

            close(pfd[1]);
            r = read(pfd[0], &final_pid, sizeof(final_pid));
            close(pfd[0]);
            if (r == (ssize_t)sizeof(final_pid) && final_pid > 0) {
                printf("anticheat daemon started (pid %d)\n", final_pid);
                /* _exit() skips stdio flushing (unlike exit()) -- when
                 * stdout isn't a tty (e.g. redirected to a file/pipe by
                 * the caller) it's fully buffered rather than
                 * line-buffered, so without this the message above can
                 * be silently lost. */
                fflush(stdout);
                _exit(0);
            }
            fprintf(stderr, "anticheat: daemon failed to start\n");
            _exit(1);
        }
        close(pfd[0]);
        setsid();
        pid = fork();
        if (pid < 0)
            die("fork: %s", strerror(errno));
        if (pid > 0) {
            pid_t final_pid = pid;

            /* Written here, before the pid goes back up the pipe, so the
             * pid file already exists by the time `start` returns to its
             * caller -- a script can read it straight away. If it can't
             * be written, kill the new daemon and send -1 up the pipe
             * instead, so `start` fails rather than leaving a daemon
             * running that the pid file doesn't point to. */
            if (pidfile_write(pid_fd, pid_file, final_pid) < 0) {
                kill(final_pid, SIGKILL);
                final_pid = -1;
            }

            /* A single write() of a pid_t-sized buffer is well under
             * PIPE_BUF, so it's atomic -- the parent's read() above gets
             * it whole in one call. Best-effort: if this write somehow
             * fails, the parent's short/absent read falls back to the
             * failure message above. */
            ssize_t w = write(pfd[1], &final_pid, sizeof(final_pid));

            (void)w;
            close(pfd[1]);
            _exit(0);
        }
        close(pfd[1]);
        /* best-effort daemonization; failures are not fatal */
        if (chdir("/") < 0)
            fprintf(stderr, "daemon: chdir failed: %s\n", strerror(errno));
        if (!freopen("/dev/null", "r", stdin))
            fprintf(stderr, "daemon: stdin redirect failed\n");
        /* O_APPEND (set on log_fd above) matters beyond ordering: it's
         * what lets logrotate's copytruncate work, since every write
         * lands at the file's current end rather than at a stale offset
         * past the truncation point. */
        if (dup2(log_fd, STDOUT_FILENO) < 0 || dup2(log_fd, STDERR_FILENO) < 0)
            fprintf(stderr, "daemon: log redirect failed: %s\n",
                    strerror(errno));
        close(log_fd);
    } else if (pid_fd >= 0) {
        if (pidfile_write(pid_fd, pid_file, getpid()) < 0)
            exit(1);
    }

    openlog("anticheat", LOG_PID | LOG_NDELAY, LOG_AUTH);
    {
        /* sigaction(), not signal(): glibc's signal() installs handlers
         * with SA_RESTART, which would make the kernel silently restart
         * a blocked AC_IOCTL_GET_EVENTS (see #61) after this handler
         * returns instead of letting the -EINTR/-ERESTARTSYS the module
         * returns actually surface -- the monitor loop below would then
         * not notice g_stop until the next full block_ms wait finishes
         * (still bounded, but no longer near-instant the way sleep(1)'s
         * interrupt-on-signal behavior used to be). Explicitly leaving
         * SA_RESTART unset keeps shutdown latency on SIGTERM/SIGINT the
         * same as before this change. */
        struct sigaction sa;

        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = sig_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;   /* no SA_RESTART */
        sigaction(SIGTERM, &sa, NULL);
        sigaction(SIGINT, &sa, NULL);
    }
    signal(SIGHUP, SIG_IGN);

    logmsg(LOG_INFO, "anticheat daemon started (foreground=%d)", foreground);
    logmsg(LOG_INFO, "Vulkan layer manifests and library symbols are parsed "
                     "in: %s",
           ac_privsep_mode_str());
    logmsg(LOG_INFO, "environments are read in: %s", ac_environ_where());
    {
        struct ac_proc_id self;

        /* Protect our own pid: a cheat that can ptrace-attach or debug the
         * daemon away is a cheat that can bypass everything else here too.
         * This only stops ptrace-based attacks (see the kernel module's
         * ptrace-deny hook) -- it does not stop SIGKILL from a
         * root-privileged attacker, which is outside what this module can
         * defend against by design (see README's threat-model notes). */
        memset(&self, 0, sizeof(self));
        self.pid = getpid();
        if (ioctl(dev_fd, AC_IOCTL_ADD_PROC, &self) < 0)
            logmsg(LOG_WARNING, "failed to self-protect (pid %d): %s",
                   self.pid, strerror(errno));
        else
            logmsg(LOG_INFO, "self-protected (pid %d)", self.pid);
    }
    {
        /* Checked once here, not polled: whether the OS itself is
         * virtualized can't change mid-boot the way RWX growth or
         * hidden modules can. LOG_WARNING/LOG_INFO only, deliberately
         * never LOG_ALERT/LOG_CRIT -- see cmd_vmcheck()'s own comment
         * block for why this must never auto-feed the ban pipeline. */
        char dmi_desc[192];
        int dmi_hit = detect_hypervisor_dmi(dmi_desc, sizeof(dmi_desc));

        if (dmi_hit)
            logmsg(LOG_WARNING, "running inside a virtual machine "
                   "(%s) -- informational, not a verdict", dmi_desc);
        else
            logmsg(LOG_INFO, "no hypervisor detected (DMI check)");
    }
    {
        time_t next_sys = 0, next_mod = 0, next_scan = 0, next_baseline = 0;
        time_t next_render = 0, next_preload = 0, next_vklayer = 0;
        time_t next_implicit = 0, next_missed = 0;
        unsigned int last_dropped = 0;

        while (!g_stop) {
            struct ac_event_list el;
            struct timespec t0, t1;
            long waited_ms;
            time_t now;
            int got;

            memset(&el, 0, sizeof(el));
            el.block_ms = AC_MONITOR_BLOCK_MS;
            clock_gettime(CLOCK_MONOTONIC, &t0);
            got = ioctl(dev_fd, AC_IOCTL_GET_EVENTS, &el);
            clock_gettime(CLOCK_MONOTONIC, &t1);
            waited_ms = (t1.tv_sec - t0.tv_sec) * 1000L +
                        (t1.tv_nsec - t0.tv_nsec) / 1000000L;
            /* got < 0 here from a SIGTERM/SIGINT during the blocking
             * ioctl (-EINTR/-ERESTARTSYS, see the sigaction comment
             * above) must skip straight to the while(!g_stop) check --
             * otherwise the periodic checks and the fallback sleep
             * below would still run first, burning most of block_ms
             * and defeating the whole point of leaving SA_RESTART
             * unset. Any other ioctl failure (e.g. ENOTTY from a
             * legacy module) falls through to the fallback sleep as
             * before. */
            if (got < 0 && g_stop)
                break;
            if (got == 0) {
                unsigned int nev, k;
                int clamped = 0;
                unsigned int dropped_delta;

                /* Issue #109: el.dropped is the only signal that the
                 * event ring overflowed between drains, silently
                 * losing PTRACE/SYSCALL_HOOK events. LOG_WARNING, not
                 * LOG_CRIT: the loss itself is an operational signal,
                 * and LOG_CRIT would auto-file it into the ban
                 * pipeline as a detection via logmsg()'s report
                 * hook. */
                dropped_delta = ring_drop_delta(el.dropped, &last_dropped);
                if (dropped_delta)
                    logmsg(LOG_WARNING,
                           "event ring dropped %u event(s) since last drain "
                           "-- PTRACE/SYSCALL_HOOK detections may have been "
                           "lost",
                           dropped_delta);

                /* Module-supplied count: clamp to the array we own
                 * before indexing (issue #85 -- see
                 * ac_clamp_event_count()). LOG_WARNING, not LOG_CRIT:
                 * this is an operational mismatch signal, and LOG_CRIT
                 * would auto-file it into the ban pipeline as a
                 * detection via logmsg()'s report hook. */
                nev = ac_clamp_event_count(el.count, &clamped);
                if (clamped)
                    logmsg(LOG_WARNING,
                           "GET_EVENTS count %u exceeds max %u; clamping "
                           "(module/daemon mismatch?)",
                           el.count, AC_MAX_EVENTS);
                for (k = 0; k < nev; k++) {
                    struct ac_event *e = &el.events[k];

                    if (e->type == AC_EV_PTRACE || e->type == AC_EV_PROCESS_VM)
                        logmsg(LOG_ALERT, "%s pid=%d comm=%s %s",
                               ev_type_str(e->type), e->pid, e->comm, e->data);
                    else if (e->type == AC_EV_SYSCALL_HOOK ||
                             e->type == AC_EV_SYSCALL_REDIRECT)
                        logmsg(LOG_CRIT, "%s %s", ev_type_str(e->type), e->data);
                    else
                        logmsg(LOG_INFO, "%s pid=%d comm=%s %s",
                               ev_type_str(e->type), e->pid, e->comm, e->data);
                }
            }
            /* Monotonic scheduling: wall-clock jumps (NTP step, manual
             * settimeofday) must not suppress checks or fire a burst.
             * time(NULL) stays only where wall time is needed (report
             * payloads in ac_report()). */
            {
                struct timespec ts;
                clock_gettime(CLOCK_MONOTONIC, &ts);
                now = ts.tv_sec;
            }
            if (now >= next_sys) {
                check_syscalls_periodic();
                next_sys = now + 5;
            }
            if (now >= next_mod) {
                check_modules_periodic();
                check_trace_hooks_periodic();
                next_mod = now + 10;
            }
            if (now >= next_scan) {
                scan_protected_periodic();
                next_scan = now + ac_scan_check_interval();
            }
            if (now >= next_baseline) {
                check_baselines_periodic();
                next_baseline = now + ac_baseline_check_interval();
            }
            if (now >= next_render) {
                check_render_hooks_periodic();
                next_render = now + ac_render_hook_check_interval();
            }
            if (now >= next_preload) {
                check_ld_preload_periodic();
                next_preload = now + ac_ld_preload_check_interval();
            }
            if (now >= next_vklayer) {
                check_vk_layers_periodic();
                next_vklayer = now + ac_vk_layer_check_interval();
            }
            if (now >= next_implicit) {
                check_implicit_layers_periodic();
                next_implicit = now + ac_implicit_layer_check_interval();
            }
            if (now >= next_missed) {
                check_kretprobe_missed_periodic();
                next_missed = now + 5;
            }
            /* Fallback for anything that doesn't actually honor block_ms
             * -- a module built before this field existed (ioctl number
             * mismatch -> ENOTTY), or the userspace mock, which answers
             * GET_EVENTS immediately regardless of block_ms (see
             * test/mock_anticheat.c). In either case the ioctl call
             * above returned almost instantly with no events, and
             * without this the loop would busy-spin at 100% CPU instead
             * of blocking. When the kernel *did* block for us (real
             * events made it return early, or it genuinely waited out
             * block_ms with nothing arriving) this is a no-op -- the
             * loop's cadence is unchanged from the old fixed sleep(1). */
            if ((got != 0 || el.count == 0) && waited_ms < AC_MONITOR_BLOCK_MS)
                usleep((useconds_t)(AC_MONITOR_BLOCK_MS - waited_ms) * 1000);
        }
    }
    logmsg(LOG_INFO, "anticheat daemon stopped");
    ac_close();
    /* Clean shutdown only -- after a crash the file stays behind, but
     * unlocked, which pidfile_lock() already treats as "not running". */
    if (pid_fd >= 0) {
        unlink(pid_file);
        close(pid_fd);
    }
    closelog();
    return 0;
}

/* ------------------------------------------------------------------ */
static void usage(const char *prog)
{
    printf("usage: %s <command> [options]\n"
           "\n"
           "  status                     kernel module status\n"
           "  protect --pid N [--ns-of REFPID] [--jit] | --comm NAME [--jit]\n"
           "  unprotect --pid N [--ns-of REFPID]\n"
           "  list                       list protected processes\n"
           "  scan --pid N [--ns-of REFPID] [--hash [--save|--check]] [--check-hooks] "
           "[--check-preload]\n"
           "           [--check-vklayers] [--check-implicit-layers]\n"
           "  syscalls                   verify syscall table integrity\n"
           "  modules                    kernel module list + hidden module check\n"
           "  vmcheck                    VM/hypervisor detection (heuristic)\n"
           "  events [--watch]           dump security events\n"
           "  lock | unlock              pin / unpin the kernel module\n"
           "  start [--foreground] [--log-file PATH] [--pid-file PATH]\n"
           "                             run the monitoring daemon\n"
           "\n"
           "All commands except 'start' may also require root.\n",
           prog);
}

int main(int argc, char **argv)
{
    /* Before anything else: this is one of the restricted parsers, already
     * without privileges, and nothing below is meant for it. */
    if (argc == 3 && strcmp(argv[1], AC_VKLAYER_WORKER_CMD) == 0)
        ac_vklayer_worker_main(argv[2]);
    if (argc == 3 && strcmp(argv[1], AC_ELF_WORKER_CMD) == 0)
        ac_elf_worker_main(argv[2]);
    if (argc == 3 && strcmp(argv[1], AC_ENVIRON_WORKER_CMD) == 0)
        ac_environ_worker_main(argv[2]);

    /* ac_report() writes to TCP/unix report sockets from the monitor loop
     * and, via logmsg() at LOG_CRIT, from any other command path. If the
     * server/proxy resets the connection between connect() and send(),
     * the default SIGPIPE disposition would kill the whole daemon silently,
     * mid-detection. Ignore it process-wide so the send fails with EPIPE
     * instead, which ac_report() already handles as a normal delivery
     * failure. The send() there also passes MSG_NOSIGNAL as a second,
     * per-call layer for the same reason. */
    signal(SIGPIPE, SIG_IGN);

    const char *cmd = argc > 1 ? argv[1] : "help";

    if (geteuid() != 0 && strcmp(cmd, "help") != 0) {
        /* the kernel device enforces CAP_SYS_ADMIN anyway; pre-check helps */
        fprintf(stderr, "warning: this tool is designed to run as root\n");
    }

    if (strcmp(cmd, "status") == 0)
        return cmd_status();
    if (strcmp(cmd, "protect") == 0)
        return cmd_protect(argc - 2, argv + 2);
    if (strcmp(cmd, "unprotect") == 0)
        return cmd_unprotect(argc - 2, argv + 2);
    if (strcmp(cmd, "list") == 0)
        return cmd_list();
    if (strcmp(cmd, "scan") == 0)
        return cmd_scan(argc - 2, argv + 2);
    if (strcmp(cmd, "syscalls") == 0)
        return cmd_syscalls();
    if (strcmp(cmd, "modules") == 0)
        return cmd_modules();
    if (strcmp(cmd, "vmcheck") == 0)
        return cmd_vmcheck();
    if (strcmp(cmd, "events") == 0)
        return cmd_events(argc - 2, argv + 2);
    if (strcmp(cmd, "lock") == 0)
        return cmd_lock(1);
    if (strcmp(cmd, "unlock") == 0)
        return cmd_lock(0);
    if (strcmp(cmd, "start") == 0)
        return cmd_start(argc - 2, argv + 2);
    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "--help") == 0 ||
        strcmp(cmd, "-h") == 0) {
        usage(argv[0]);
        return 0;
    }
    fprintf(stderr, "unknown command '%s'\n\n", cmd);
    usage(argv[0]);
    return 1;
}
