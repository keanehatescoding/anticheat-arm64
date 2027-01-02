/*
 * SPDX-License-Identifier: MIT OR GPL-2.0-only
 *
 * privsep_test.c -- the restricted parser processes (#180), tested
 * for real. Giving up privileges needs them, so this runs as root (in
 * CI, the `privsep` job) and is not part of `make ci`.
 *
 * The worker is a re-exec of /proc/self/exe, so here it is this binary:
 * main() passes the hidden subcommand on just as the daemon's does.
 *
 *   - a worker waiting for input has no uid, gid, capability or file
 *     descriptor of the daemon's, and its own seccomp filter;
 *   - another process of the same uid can't look into it;
 *   - a syscall outside its filter kills it;
 *   - it refuses to run with anything but its socket open;
 *   - one that gets no input ends itself, and is reaped;
 *   - what it returns equals what parsing in-process returns;
 *   - a peer that misbehaves in any way is caught;
 *   - whole scans go through it, and never fall back to in-process parsing
 *     once it has worked.
 *
 * The manifest parser is checked for all of these. The ELF symbol parser and
 * the environment reader have the same start-up code, and are checked for what
 * is their own.
 *
 * Run: make privsep-test && sudo ./test/privsep_test
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <sys/ioctl.h>

/* No module here: the render-hook tests answer its VMA scans. */
static int test_ioctl(int fd, unsigned long req, void *arg);
#define ioctl(fd, req, arg) test_ioctl(fd, req, arg)
#define main ac_daemon_unused_main
#include "../src/anticheat_daemon.c"
#undef main
#undef ioctl

#include <dlfcn.h>
#include <ftw.h>
#include <grp.h>
#include <link.h>
#include <sys/mman.h>
#include <sys/resource.h>

static int failures;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s\n", msg); \
        failures++; \
    } else { \
        fprintf(stderr, "PASS: %s\n", msg); \
    } \
} while (0)

/* Read all of /proc/<pid>/status into buf.  0 ok, -1 on error. */
static int read_proc_status(pid_t pid, char *buf, size_t bufsz)
{
    char path[64];
    int fd;
    size_t total = 0;

    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    while (total < bufsz - 1) {
        ssize_t n = read(fd, buf + total, bufsz - 1 - total);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    return total > 0 ? 0 : -1;
}

/* Value after "<field>:" in status text, as an unsigned integer in
 * `base`.  For Uid/Gid this is the first (real) id. */
static int status_value(const char *status, const char *field,
                        unsigned base, unsigned long long *out)
{
    char needle[48];
    const char *p;
    char *end = NULL;

    snprintf(needle, sizeof(needle), "\n%s:", field);
    p = strstr(status, needle);
    if (p)
        p += strlen(needle);
    else if (strncmp(status, field, strlen(field)) == 0 &&
             status[strlen(field)] == ':')
        p = status + strlen(field) + 1;
    else
        return -1;
    while (*p == ' ' || *p == '\t')
        p++;
    *out = strtoull(p, &end, base);
    return end != p ? 0 : -1;
}

/* All four Uid (or Gid) fields in /proc/<pid>/status equal `want`. */
static int status_all_ids(const char *status, const char *field,
                          unsigned long want)
{
    char needle[48];
    const char *p;
    int i;

    snprintf(needle, sizeof(needle), "\n%s:", field);
    p = strstr(status, needle);
    if (!p)
        return 0;
    p += strlen(needle);
    for (i = 0; i < 4; i++) {
        char *end = NULL;
        unsigned long v;

        while (*p == ' ' || *p == '\t')
            p++;
        v = strtoul(p, &end, 10);
        if (end == p || v != want)
            return 0;
        p = end;
    }
    return 1;
}

/* True iff /proc/<pid>/fd lists exactly one fd: `only`. */
static int proc_fd_only(pid_t pid, int only)
{
    char path[64];
    DIR *d;
    struct dirent *de;
    int seen = 0, ok = 1;

    snprintf(path, sizeof(path), "/proc/%d/fd", (int)pid);
    d = opendir(path);
    if (!d)
        return 0;
    while ((de = readdir(d)) != NULL) {
        char *end = NULL;
        long fd;

        if (de->d_name[0] < '0' || de->d_name[0] > '9')
            continue;
        fd = strtol(de->d_name, &end, 10);
        if (!end || *end != '\0' || fd != only)
            ok = 0;
        else
            seen = 1;
    }
    closedir(d);
    return ok && seen;
}

static long elapsed_ms(const struct timespec *a, const struct timespec *b)
{
    return (b->tv_sec - a->tv_sec) * 1000L +
           (b->tv_nsec - a->tv_nsec) / 1000000L;
}

/* Bounded reap: 0 = reaped (*status_out set), -1 = timeout. */
static int reap_bounded(pid_t pid, int timeout_ms, int *status_out,
                        long *elapsed_out)
{
    struct timespec t0, now;

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        pid_t r = waitpid(pid, status_out, WNOHANG);

        if (r == pid) {
            struct timespec t1;

            clock_gettime(CLOCK_MONOTONIC, &t1);
            if (elapsed_out)
                *elapsed_out = elapsed_ms(&t0, &t1);
            return 0;
        }
        if (r < 0 && errno != EINTR)
            return -1;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (elapsed_ms(&t0, &now) >= timeout_ms)
            return -1;
        {
            struct timespec req = { 0, 5000000L };

            nanosleep(&req, NULL);
        }
    }
}

/* A real worker that has been sent nothing, so it waits in recv(). */
static pid_t spawn_blocked_worker(int *parent_sock)
{
    pid_t pid;

    return ac_worker_spawn(AC_VKLAYER_WORKER_CMD, parent_sock, &pid) == 0 ?
           pid : -1;
}

/* One manifest over an existing socket, and its first layer. Returns how many
 * it has, or -1 for no valid reply. */
static int exchange_one(int sock, const char *json,
                        struct ac_implicit_layer *layer)
{
    const struct ac_manifest_buf m = { (char *)json, strlen(json) };
    struct ac_manifest_layers found;

    if (ac_vklayer_exchange(sock, &m, 1, &found) != 1)
        return -1;
    *layer = found.layer[0];
    return (int)found.count;
}

/* The blocked worker must show the full sandbox posture in
 * /proc/<pid>/status, readable by this (root) parent, then complete
 * one real round trip on the same socket. */
static void test_blocked_worker_status(void)
{
    static const char valid_json[] =
        "{\"layer\":{\"name\":\"VK_LAYER_mock\",\"library_path\":\"/tmp/fake.so\","
        "\"disable_environment\":{\"DISABLE_MOCK\":\"1\"}}}";
    char status[8192];
    char self_status[8192];
    unsigned long long v = 1, baseline_filters = 0;
    int have_baseline = 0;
    int sock = -1, seccomp_on = 0, tries, status_rc = 0;
    pid_t pid;
    struct ac_implicit_layer layer;
    int wstatus = 0;

    /* Parent baseline for Seccomp_filters: under an inherited filter
     * (CI containers) the worker reports Seccomp: 2 before it ever
     * installs its own, so "own filter installed" means strictly more
     * filters than the parent started with.  Falls back to Seccomp: 2
     * when the field is absent on either side. */
    if (read_proc_status(getpid(), self_status, sizeof(self_status)) == 0 &&
        status_value(self_status, "Seccomp_filters", 10,
                     &baseline_filters) == 0)
        have_baseline = 1;

    pid = spawn_blocked_worker(&sock);
    CHECK(pid > 0, "spawn blocked worker (fork + sandbox + fexecve)");
    if (pid <= 0)
        return;
    /* Poll until the worker has installed its own filter and is
     * blocked in recv(); it stays there until we send. */
    for (tries = 0; tries < 1000 && !seccomp_on; tries++) {
        struct timespec req = { 0, 5000000L };

        if (read_proc_status(pid, status, sizeof(status)) == 0) {
            unsigned long long filters = 0;

            if (have_baseline &&
                status_value(status, "Seccomp_filters", 10, &filters) == 0) {
                if (filters > baseline_filters)
                    seccomp_on = 1;
            } else if (status_value(status, "Seccomp", 10, &v) == 0 && v == 2) {
                seccomp_on = 1;
            }
        }
        if (!seccomp_on)
            nanosleep(&req, NULL);
    }
    CHECK(seccomp_on, "blocked worker installs seccomp filter (Seccomp: 2)");
    if (!seccomp_on) {
        close(sock);
        reap_bounded(pid, 3000, &wstatus, NULL);
        return;
    }
    CHECK(status_all_ids(status, "Uid", AC_WORKER_UID),
          "blocked worker Uid: all fields are the unprivileged worker uid");
    CHECK(status_all_ids(status, "Gid", AC_WORKER_GID),
          "blocked worker Gid: all fields are the unprivileged worker gid");
    status_rc |= status_value(status, "CapEff", 16, &v);
    CHECK(status_rc == 0 && v == 0, "blocked worker CapEff: 0");
    status_rc |= status_value(status, "CapPrm", 16, &v);
    CHECK(status_rc == 0 && v == 0, "blocked worker CapPrm: 0");
    status_rc |= status_value(status, "CapInh", 16, &v);
    CHECK(status_rc == 0 && v == 0, "blocked worker CapInh: 0");
    status_rc |= status_value(status, "CapBnd", 16, &v);
    CHECK(status_rc == 0 && v == 0, "blocked worker CapBnd: 0");
    status_rc |= status_value(status, "NoNewPrivs", 10, &v);
    CHECK(status_rc == 0 && v == 1, "blocked worker NoNewPrivs: 1");
    /* Non-dumpable-after-exec is proven separately in
     * test_non_dumpable_ancestor(): a sibling tracer proves nothing
     * under Yama ptrace_scope=1 (it cannot attach to a dumpable
     * sibling either), so that test uses a same-uid ANCESTOR probe
     * with a dumpable control. */
    CHECK(proc_fd_only(pid, 3),
          "blocked worker has exactly one open fd: 3 (the SEQPACKET socket)");

    /* Same socket, one real round trip. */
    CHECK(exchange_one(sock, valid_json, &layer) == 1 &&
          strcmp(layer.name, "VK_LAYER_mock") == 0 &&
          strcmp(layer.disable_env, "DISABLE_MOCK") == 0,
          "blocked worker completes a valid round trip");
    close(sock);
    CHECK(reap_bounded(pid, 3000, &wstatus, NULL) == 0 &&
          WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0,
          "blocked worker exits 0 and is reaped by the parent");
}

/* --- non-dumpable proof that Yama cannot satisfy vacuously ---
 *
 * A same-uid SIBLING cannot open /proc/<pid>/environ (or ptrace) under
 * ptrace_scope=1 whether the target is dumpable or not, and a root
 * tracer bypasses dumpability entirely.  So the prober here is an
 * ANCESTOR of the worker: an intermediary forks the real blocked
 * worker, drops to uid/gid 65534 with no effective capabilities, and
 * then opens /proc/<worker>/environ.  Ancestry satisfies Yama, the
 * dropped uid removes any capability bypass, and only the worker's
 * post-exec PR_SET_DUMPABLE=0 can deny the open.  Two controls forked
 * by the same dropped ancestor pin the semantics: a dumpable 65534
 * sleeper MUST open (else the probe itself is broken and the test
 * fails), and a known non-dumpable 65534 sleeper MUST deny.  /proc
 * directory ownership is kernel-version dependent (root for
 * non-dumpable on older kernels, the cred uid on newer ones --
 * verified 65534 for both controls on a 7.x kernel), so the worker's
 * owner is asserted against the known non-dumpable sample's owner,
 * and must be 0 exactly where dumpable and non-dumpable owners
 * differ; the environ denial is the discriminating proof. */

struct dumpable_probe_result {
    int seccomp_on;
    int drop_ok;
    int cleanup_ok;
    int controls_ready;
    int worker_alive;
    int ctrl_env_ok;
    int worker_env_eacces;
    int sample_env_eacces;
    unsigned int ctrl_owner;
    unsigned int sample_owner;
    unsigned int worker_owner;
};

static int probe_drop_worker_uid(void)
{
    if (setgroups(0, NULL) < 0 ||
        setresgid(AC_WORKER_GID, AC_WORKER_GID,
                  AC_WORKER_GID) < 0 ||
        setresuid(AC_WORKER_UID, AC_WORKER_UID,
                  AC_WORKER_UID) < 0)
        return -1;
    return 0;
}

/* Fork a 65534 sleeveper that drops uid itself, sets its dumpability,
 * and only THEN signals readiness on *ready_fd.  The parent waits on
 * that signal (bounded) before probing, so a uid check alone can
 * never race ahead of PR_SET_DUMPABLE. */
static pid_t spawn_dumpable_sleeper(int nondumpable, int *ready_fd)
{
    int p[2];
    pid_t pid;

    *ready_fd = -1;
    if (pipe2(p, O_CLOEXEC) < 0)
        return -1;
    pid = fork();
    if (pid == 0) {
        char byte = 'R';

        close(p[0]);
        if (probe_drop_worker_uid() < 0)
            _exit(19);
        if (prctl(PR_SET_DUMPABLE, nondumpable ? 0 : 1, 0, 0, 0) < 0)
            _exit(20);
        if (write(p[1], &byte, 1) != 1)
            _exit(21);
        close(p[1]);
        for (;;)
            pause();
    }
    close(p[1]);
    *ready_fd = p[0];
    return pid;
}

/* Bounded wait (2 s) for a control child's readiness byte. */
static int probe_wait_ready(int fd)
{
    struct pollfd pfd;
    int tries;

    if (fd < 0)
        return 0;
    pfd.fd = fd;
    pfd.events = POLLIN;
    for (tries = 0; tries < 20; tries++) {
        int rc;

        pfd.revents = 0;
        rc = poll(&pfd, 1, 100);
        if (rc < 0 && errno == EINTR)
            continue;
        if (rc <= 0)
            continue;
        if (pfd.revents & POLLIN) {
            char byte = 0;
            ssize_t n = read(fd, &byte, 1);

            return n == 1 && byte == 'R';
        }
        if (pfd.revents & (POLLHUP | POLLERR))
            return 0;
    }
    return 0;
}

static int probe_environ(pid_t pid, int *err_out)
{
    char path[64];
    int fd;

    snprintf(path, sizeof(path), "/proc/%d/environ", (int)pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        close(fd);
        *err_out = 0;
        return 1;
    }
    *err_out = errno;
    return 0;
}

static unsigned int probe_proc_owner(pid_t pid)
{
    char path[64];
    struct stat st;

    snprintf(path, sizeof(path), "/proc/%d", (int)pid);
    if (stat(path, &st) < 0)
        return (unsigned int)-1;
    return (unsigned int)st.st_uid;
}

static int probe_wait_uid(pid_t pid)
{
    char status[8192];
    int tries;

    for (tries = 0; tries < 200; tries++) {
        struct timespec req = { 0, 5000000L };

        if (read_proc_status(pid, status, sizeof(status)) == 0 &&
            status_all_ids(status, "Uid", AC_WORKER_UID))
            return 1;
        nanosleep(&req, NULL);
    }
    return 0;
}

static int probe_worker_seccomp(pid_t pid)
{
    char status[8192];
    char self_status[8192];
    unsigned long long v = 0, baseline_filters = 0;
    int have_baseline = 0, tries;

    if (read_proc_status(getpid(), self_status, sizeof(self_status)) == 0 &&
        status_value(self_status, "Seccomp_filters", 10,
                     &baseline_filters) == 0)
        have_baseline = 1;
    for (tries = 0; tries < 400; tries++) {
        struct timespec req = { 0, 5000000L };

        if (read_proc_status(pid, status, sizeof(status)) == 0) {
            unsigned long long filters = 0;

            if (have_baseline &&
                status_value(status, "Seccomp_filters", 10, &filters) == 0) {
                if (filters > baseline_filters)
                    return 1;
            } else if (status_value(status, "Seccomp", 10, &v) == 0 && v == 2)
                return 1;
        }
        nanosleep(&req, NULL);
    }
    return 0;
}

/* 1 iff /proc/<pid>/stat exists and its state field (after the last
 * ')') is not Z.  A zombie worker would report the same owner and
 * EACCES environ as a live non-dumpable one, so liveness must be
 * rechecked AFTER the probe reads, not only before them. */
static int probe_worker_not_zombie(pid_t pid)
{
    char path[64];
    char buf[1024];
    char *rp;
    int fd;
    size_t total = 0;

    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    while (total < sizeof(buf) - 1) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - 1 - total);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    rp = strrchr(buf, ')');
    return rp != NULL && rp[1] == ' ' && rp[2] != '\0' && rp[2] != 'Z';
}

static void test_non_dumpable_ancestor(void)
{
    int pipefd[2] = { -1, -1 };
    int sv[2] = { -1, -1 };
    int exe_fd = -1;
    struct dumpable_probe_result result;
    pid_t mid, reaped_mid = -1;
    int wstatus = 0;

    memset(&result, 0, sizeof(result));
    result.ctrl_owner = result.sample_owner = result.worker_owner =
        (unsigned int)-1;
    if (pipe(pipefd) < 0 || socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC,
                                       0, sv) < 0 ||
        (exe_fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC)) < 0) {
        CHECK(0, "ancestor-probe setup (pipe/socketpair/exe fd)");
        if (pipefd[0] >= 0)
            close(pipefd[0]);
        if (pipefd[1] >= 0)
            close(pipefd[1]);
        if (sv[0] >= 0)
            close(sv[0]);
        if (sv[1] >= 0)
            close(sv[1]);
        if (exe_fd >= 0)
            close(exe_fd);
        return;
    }
    mid = fork();
    if (mid == 0) {
        struct dumpable_probe_result r;
        pid_t wpid, ctrl = -1, sample = -1;
        const char *p;
        size_t left;

        memset(&r, 0, sizeof(r));
        r.ctrl_owner = r.sample_owner = r.worker_owner = (unsigned int)-1;
        r.cleanup_ok = 1;
        close(pipefd[0]);
        close(sv[0]);
        /* Controls BEFORE the worker: they drop uid themselves and
         * signal after PR_SET_DUMPABLE, and that setup (bounded 2 s
         * readiness waits) must never eat into the worker's 1 s
         * self-kill alarm window.  Controls stay alive through the
         * probe below; the worker timeout is production behaviour
         * and is not touched. */
        {
            int ctrl_ready = -1, sample_ready = -1;
            int ctrl_signalled, sample_signalled;

            ctrl = spawn_dumpable_sleeper(0, &ctrl_ready);
            sample = spawn_dumpable_sleeper(1, &sample_ready);
            ctrl_signalled = probe_wait_ready(ctrl_ready);
            sample_signalled = probe_wait_ready(sample_ready);
            if (ctrl_ready >= 0)
                close(ctrl_ready);
            if (sample_ready >= 0)
                close(sample_ready);
            r.controls_ready = ctrl_signalled && sample_signalled &&
                               (ctrl <= 0 || probe_wait_uid(ctrl)) &&
                               (sample <= 0 || probe_wait_uid(sample));
        }
        wpid = fork();
        if (wpid == 0) {
            close(pipefd[1]);
            ac_worker_exec(exe_fd, sv[1], AC_VKLAYER_WORKER_CMD);  /* noreturn */
            _exit(126);
        }
        close(sv[1]);
        close(exe_fd);
        if (wpid > 0)
            r.seccomp_on = probe_worker_seccomp(wpid);
        r.drop_ok = probe_drop_worker_uid() == 0;
        if (r.drop_ok) {
            int err = 0;

            if (wpid > 0) {
                int st = 0;
                pid_t wr = waitpid(wpid, &st, WNOHANG);

                r.worker_alive = (wr == 0 && kill(wpid, 0) == 0);
                if (r.worker_alive) {
                    int st2 = 0;

                    r.worker_owner = probe_proc_owner(wpid);
                    r.worker_env_eacces =
                        !probe_environ(wpid, &err) && err == EACCES;
                    /* Recheck AFTER the reads: if the alarm fired in
                     * between, the worker is a zombie that mimics the
                     * live non-dumpable results above.  Still WNOHANG-
                     * unreaped and not state Z proves it was alive
                     * through the probe window (it is reaped only in
                     * cleanup below). */
                    r.worker_alive =
                        waitpid(wpid, &st2, WNOHANG) == 0 &&
                        probe_worker_not_zombie(wpid);
                }
            }
            if (ctrl > 0) {
                r.ctrl_owner = probe_proc_owner(ctrl);
                r.ctrl_env_ok = probe_environ(ctrl, &err);
            }
            if (sample > 0) {
                r.sample_owner = probe_proc_owner(sample);
                r.sample_env_eacces =
                    !probe_environ(sample, &err) && err == EACCES;
            }
        }
        if (ctrl > 0) {
            kill(ctrl, SIGKILL);
            if (waitpid(ctrl, NULL, 0) != ctrl)
                r.cleanup_ok = 0;
        }
        if (sample > 0) {
            kill(sample, SIGKILL);
            if (waitpid(sample, NULL, 0) != sample)
                r.cleanup_ok = 0;
        }
        if (wpid > 0) {
            int st = 0;

            kill(wpid, SIGKILL);
            if (waitpid(wpid, &st, 0) != wpid)
                r.cleanup_ok = 0;
        }
        p = (const char *)&r;
        left = sizeof(r);
        while (left > 0) {
            ssize_t n = write(pipefd[1], p, left);

            if (n <= 0)
                break;
            p += (size_t)n;
            left -= (size_t)n;
        }
        _exit(0);
    }
    close(pipefd[1]);
    /* Keep sv[0] (the worker's peer) OPEN in this outer parent until
     * the helper has finished probing and been reaped: closing the
     * last copy makes the worker see EOF and exit, and the probe
     * would then inspect a dead process (a vacuous pass).  Closed
     * below on every path out of this function. */
    close(sv[1]);
    close(exe_fd);
    CHECK(mid > 0, "fork same-uid ancestor probe helper");
    if (mid <= 0) {
        close(pipefd[0]);
        close(sv[0]);
        return;
    }
    {
        char *p = (char *)&result;
        size_t left = sizeof(result);

        while (left > 0) {
            ssize_t n = read(pipefd[0], p, left);

            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                break;
            p += (size_t)n;
            left -= (size_t)n;
        }
        close(pipefd[0]);
    }
    while ((reaped_mid = waitpid(mid, &wstatus, 0)) < 0 && errno == EINTR)
        ;
    CHECK(reaped_mid == mid && WIFEXITED(wstatus) &&
          WEXITSTATUS(wstatus) == 0,
          "ancestor probe helper reaped");
    close(sv[0]);   /* peer held open through the probe; now released */
    if (reaped_mid != mid)
        return;
    CHECK(result.seccomp_on,
          "ancestor-spawned worker installed its seccomp filter");
    CHECK(result.drop_ok,
          "ancestor helper dropped to the unprivileged worker uid");
    CHECK(result.controls_ready,
          "both controls signalled readiness after PR_SET_DUMPABLE");
    CHECK(result.worker_alive,
          "worker still alive (peer socket held open) when probed");
    CHECK(result.ctrl_env_ok,
          "control: same-uid ancestor opens dumpable 65534 control "
          "environ (probe can succeed, denial below is not vacuous)");
    CHECK(result.sample_env_eacces,
          "control: known non-dumpable 65534 sample environ denied");
    CHECK(result.worker_env_eacces,
          "blocked worker environ EACCES to same-uid ancestor "
          "(non-dumpable after exec)");
    CHECK(result.worker_owner == result.sample_owner,
          "worker /proc owner matches known non-dumpable sample owner");
    if (result.sample_owner != result.ctrl_owner)
        CHECK(result.sample_owner == 0 && result.worker_owner == 0,
              "non-dumpable /proc owner is root where the kernel "
              "exposes that distinction");
    else
        CHECK(result.worker_owner == AC_WORKER_UID,
              "worker /proc owner is cred uid (this kernel reports "
              "cred owner regardless of dumpable; environ check "
              "above discriminates)");
    CHECK(result.cleanup_ok,
          "ancestor helper killed and reaped worker and controls");
}

/* Forbidden-syscall canary in a freshly exec'd copy of this binary:
 * hidden "__ac_test_forbidden" mode installs the worker's
 * filter, then issues the syscall.  Death must be SIGSYS. */
static void test_forbidden_exec(const char *worker, long syscall_nr,
                                const char *what)
{
    char nr_arg[32];
    char *const argv_copy[] = {
        (char *)"privsep_test", (char *)"__ac_test_forbidden",
        (char *)worker, nr_arg, NULL
    };
    char *const envp_copy[] = { NULL };
    pid_t pid;
    int wstatus = 0;

    snprintf(nr_arg, sizeof(nr_arg), "%ld", syscall_nr);
    pid = fork();
    if (pid == 0) {
        execve("/proc/self/exe", argv_copy, envp_copy);
        _exit(127);
    }
    CHECK(pid > 0, "fork forbidden-syscall canary");
    if (pid <= 0)
        return;
    {
        pid_t reaped;

        while ((reaped = waitpid(pid, &wstatus, 0)) < 0 && errno == EINTR)
            ;
        CHECK(reaped == pid, "forbidden-syscall child actually reaped");
        if (reaped != pid)
            return;
    }
    CHECK(WIFSIGNALED(wstatus) && WTERMSIG(wstatus) == SIGSYS, what);
}

static void test_forbidden(const char *worker)
{
    fprintf(stderr, "%s:\n", worker);
    test_forbidden_exec(worker, SYS_openat, "openat kills it with SIGSYS");
    test_forbidden_exec(worker, SYS_socket, "socket kills it with SIGSYS");
    test_forbidden_exec(worker, SYS_execve, "execve kills it with SIGSYS");
    test_forbidden_exec(worker, SYS_kill, "kill kills it with SIGSYS");
#ifdef __x86_64__
    test_forbidden_exec(worker, (long)SYS_write | __X32_SYSCALL_BIT,
                        "an x32 call kills it with SIGSYS");
#endif
}

/* The hidden worker subcommand must refuse to run (exit 126) unless
 * fd 3 is a SOCK_SEQPACKET socket and nothing else is open.  The
 * extra-fd case is ISOLATED: stdio and every unrelated fd are closed,
 * exactly one extra non-CLOEXEC fd above 3 remains, so a gate that
 * rejected open stdio but ignored fds above 3 would still be caught.
 * The control case closes that fd and must complete a round trip. */
static void test_worker_entry_refusal(void)
{
    static const char valid_json[] =
        "{\"layer\":{\"name\":\"VK_LAYER_mock\","
        "\"library_path\":\"/tmp/fake.so\"}}";
    char *const argv_copy[] = {
        (char *)"privsep_test", (char *)AC_VKLAYER_WORKER_CMD,
        (char *)"3", NULL
    };
    char *const envp_copy[] = { NULL };
    pid_t pid;
    int wstatus = 0;

    /* fd 3 is a regular file, not a socket. */
    pid = fork();
    if (pid == 0) {
        int fd = open("/dev/null", O_RDONLY);

        if (fd < 0 || dup2(fd, 3) < 0)
            _exit(127);
        execve("/proc/self/exe", argv_copy, envp_copy);
        _exit(127);
    }
    CHECK(pid > 0, "fork worker-entry refusal (regular file) test");
    if (pid > 0) {
        pid_t reaped;

        while ((reaped = waitpid(pid, &wstatus, 0)) < 0 && errno == EINTR)
            ;
        CHECK(reaped == pid && WIFEXITED(wstatus) &&
              WEXITSTATUS(wstatus) == 126,
              "worker refuses fd 3 that is not a SEQPACKET socket");
    }

    /* Isolated: fd 3 is the valid socket, stdio closed, exactly one
     * extra non-CLOEXEC fd above 3 open. */
    pid = fork();
    if (pid == 0) {
        int sv[2];
        int extra, fd;

        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0)
            _exit(127);
        extra = open("/dev/null", O_RDONLY);  /* deliberately no CLOEXEC */
        if (extra < 0 || dup2(sv[1], 3) < 0)
            _exit(127);
        for (fd = 0; fd < 4096; fd++)
            if (fd != 3 && fd != extra)
                close(fd);
        execve("/proc/self/exe", argv_copy, envp_copy);
        _exit(127);
    }
    CHECK(pid > 0, "fork worker-entry refusal (isolated extra fd) test");
    if (pid > 0) {
        pid_t reaped;

        while ((reaped = waitpid(pid, &wstatus, 0)) < 0 && errno == EINTR)
            ;
        CHECK(reaped == pid && WIFEXITED(wstatus) &&
              WEXITSTATUS(wstatus) == 126,
              "worker refuses one extra fd above 3 (stdio closed)");
    }

    /* Control: same isolation but the extra fd is closed, so fd 3 is
     * the only open fd -- the worker must run and answer. */
    {
        int sv[2];
        struct ac_implicit_layer layer;
        int rc;

        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0) {
            CHECK(0, "control socketpair");
            return;
        }
        pid = fork();
        if (pid == 0) {
            int fd;

            if (dup2(sv[1], 3) < 0)
                _exit(127);
            for (fd = 0; fd < 4096; fd++)
                if (fd != 3)
                    close(fd);
            execve("/proc/self/exe", argv_copy, envp_copy);
            _exit(127);
        }
        close(sv[1]);
        CHECK(pid > 0, "fork worker-entry control (only fd 3 open) test");
        if (pid <= 0) {
            close(sv[0]);
            return;
        }
        rc = exchange_one(sv[0], valid_json, &layer);
        if (rc < 0)
            kill(pid, SIGKILL);     /* no launcher alarm to end it */
        CHECK(rc == 1 && strcmp(layer.name, "VK_LAYER_mock") == 0,
              "control worker (only fd 3) completes a valid round trip");
        close(sv[0]);
        CHECK(reap_bounded(pid, 3000, &wstatus, NULL) == 0 &&
              WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0,
              "control worker exits 0 and is reaped");
    }
}

/* A worker that is never sent input must kill itself (alarm) inside
 * its bound, and the parent must reap it. */
static void test_hung_worker(void)
{
    int sock = -1, wstatus = 0;
    long elapsed = 0;
    pid_t pid = spawn_blocked_worker(&sock);

    CHECK(pid > 0, "spawn hung worker");
    if (pid <= 0)
        return;
    CHECK(reap_bounded(pid, 6000, &wstatus, &elapsed) == 0,
          "hung worker is reaped by the parent within 6s");
    CHECK(WIFSIGNALED(wstatus) && WTERMSIG(wstatus) == SIGALRM,
          "hung worker killed by its own alarm (SIGALRM)");
    CHECK(elapsed >= 500 && elapsed < 6000,
          "hung worker death time is the armed ~1s bound, not parent kill");
    close(sock);
}

/* Any other process of the worker's uid can stop it, and then its alarm
 * can't end it. */
static void test_stopped_worker(void)
{
    int i, sock = -1, tracked = 0;
    pid_t pid = spawn_blocked_worker(&sock);
    struct timespec t0, t1;
    siginfo_t info;

    CHECK(pid > 0, "spawn a worker to stop");
    if (pid <= 0)
        return;
    CHECK(kill(pid, SIGSTOP) == 0 &&
          waitid(P_PID, (id_t)pid, &info, WSTOPPED | WNOWAIT) == 0 &&
          info.si_code == CLD_STOPPED, "the worker is stopped");
    close(sock);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    ac_worker_reap(pid);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    for (i = 0; i < AC_WORKER_MAX_STALE; i++)
        tracked |= g_ac_worker_stale_pids[i] == pid;
    CHECK(!tracked, "a stopped worker doesn't take a slot in the stale table");
    CHECK(waitpid(pid, NULL, WNOHANG) == -1 && errno == ECHILD,
          "a stopped worker is killed and reaped");
    CHECK(elapsed_ms(&t0, &t1) < 1000, "within the bounded wait");
    if (tracked) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        ac_worker_reap_stale();
    }
}

/* What parsing in this process says about one manifest. */
static int same_as_in_process(const char *json, size_t len)
{
    const struct ac_manifest_buf m = { (char *)json, len };
    struct ac_manifest_layers here, there;

    ac_parse_layer_manifest(json, len, &here);
    memset(&there, 0xff, sizeof(there));
    return ac_vklayer_worker_parse(&m, 1, &there) == 1 &&
           memcmp(&here, &there, sizeof(here)) == 0;
}

static void test_round_trips(void)
{
    static const char *const manifests[] = {
        "{\"layer\":{\"name\":\"VK_LAYER_a\",\"library_path\":\"/a.so\","
        "\"disable_environment\":{\"NO_A\":\"1\"}}}",
        "{\"layers\":[{\"name\":\"VK_LAYER_b\",\"library_path\":\"/b.so\"},"
        "{\"name\":\"VK_LAYER_c\",\"library_path\":\"/c.so\","
        "\"disable_environment\":{\"NO_C\":\"1\"}}]}",
        "{\"layer\":{\"n\\u0061me\":\"VK_LAYER_d\"}}",
        "{\"layer\":{\"name\":\"VK_LAYER_no_library\"}}",
        "{\"layer\":{\"library_path\":\"/no_name.so\"}}",
        "not json at all",
        "{\"layer\":{\"name\":\"unterminated",
        "{\"layer\":{\"name\":\"trailing backslash\\",
        "{\"layer\":{\"name\":\"esc\\\"aped\",\"library_path\":\"C:\\\\x\"}}",
        "{\"layer\":{\"name\":\"\",\"library_path\":\"\"}}",
        "{\"layer\":{\"name\" : \"n\" , \"library_path\"\n:\t\"l\"",
    };
    static char big[AC_MANIFEST_MAX_BYTES];
    size_t i, off;
    int same = 1;

    for (i = 0; i < sizeof(manifests) / sizeof(manifests[0]); i++)
        same &= same_as_in_process(manifests[i], strlen(manifests[i]));
    CHECK(same, "worker and in-process parsing agree on small manifests");

    memset(big, ' ', sizeof(big));
    off = (size_t)snprintf(big, sizeof(big), "{\"layer\":{\"name\":\"");
    memset(big + off, 'N', 1000);       /* cut to fit the reply */
    off += 1000;
    memcpy(big + off, "\",\"library_path\":\"/x\"}}", 23);
    CHECK(same_as_in_process(big, sizeof(big) - 1),
          "and on the largest one, with an overlong name");
    memset(big, 0, sizeof(big));
    CHECK(same_as_in_process(big, sizeof(big) - 1), "and on zero bytes");
    memset(big, 0xff, sizeof(big));
    CHECK(same_as_in_process(big, sizeof(big) - 1), "and on 0xff bytes");
}

static void test_batch(void)
{
    static char text[AC_VKLAYER_BATCH_MAX][96];
    struct ac_manifest_buf m[AC_VKLAYER_BATCH_MAX];
    static struct ac_manifest_layers out[AC_VKLAYER_BATCH_MAX];
    struct timespec t0, t1;
    char want[32];
    unsigned int i, ok = 0;

    for (i = 0; i < AC_VKLAYER_BATCH_MAX; i++) {
        /* Every third one is no layer. */
        snprintf(text[i], sizeof(text[i]), "{\"layer\":{\"name\":\"L%u\"%s}}", i,
                 i % 3 ? ",\"library_path\":\"/l.so\"" : "");
        m[i].json = text[i];
        m[i].len = strlen(text[i]);
    }
    clock_gettime(CLOCK_MONOTONIC, &t0);
    CHECK(ac_vklayer_worker_parse(m, AC_VKLAYER_BATCH_MAX, out) ==
          AC_VKLAYER_BATCH_MAX, "one worker answers a full batch");
    clock_gettime(CLOCK_MONOTONIC, &t1);
    fprintf(stderr, "privsep: a batch of %d took %ld ms\n",
            AC_VKLAYER_BATCH_MAX, elapsed_ms(&t0, &t1));
    for (i = 0; i < AC_VKLAYER_BATCH_MAX; i++) {
        snprintf(want, sizeof(want), "L%u", i);
        ok += i % 3 ? out[i].count == 1 &&
                      strcmp(out[i].layer[0].name, want) == 0
                    : out[i].count == 0;
    }
    CHECK(ok == AC_VKLAYER_BATCH_MAX, "each reply belongs to its manifest");
}

static int probe_ok(void)
{
    return ac_vklayer_worker_probe();
}

/* A descriptor above the worker's, without close-on-exec, must not reach
 * it: the worker would refuse to run. */
static void test_leaked_fd(void)
{
    int tmp = open("/dev/null", O_RDONLY);
    int leaked = tmp >= 0 ? fcntl(tmp, F_DUPFD, 200) : -1;

    if (tmp >= 0)
        close(tmp);
    CHECK(leaked >= 200 && probe_ok(),
          "a worker starts despite an inheritable descriptor");
    if (leaked >= 0)
        close(leaked);
}

/* Runs fn() in a child; 1 when it returned nonzero there. */
static int in_child(int (*fn)(void))
{
    int wstatus = 0;
    pid_t pid = fork();

    if (pid == 0)
        _exit(fn() ? 0 : 1);
    return pid > 0 && waitpid(pid, &wstatus, 0) == pid &&
           WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0;
}

static int closed_stdio(void)
{
    close(0);
    close(1);
    close(2);
    return probe_ok();
}

/* The daemon's signal state must not reach the worker: a blocked or ignored
 * SIGALRM would disable its own time limit. */
static int blocked_signals(void)
{
    sigset_t all;
    int sock, wstatus = 0;
    pid_t pid;

    sigfillset(&all);
    if (sigprocmask(SIG_SETMASK, &all, NULL) != 0 ||
        signal(SIGALRM, SIG_IGN) == SIG_ERR)
        return 0;
    pid = spawn_blocked_worker(&sock);
    return pid > 0 && reap_bounded(pid, 6000, &wstatus, NULL) == 0 &&
           WIFSIGNALED(wstatus) && WTERMSIG(wstatus) == SIGALRM;
}

/* The close_range() replacement for kernels before 5.9, with descriptors
 * above a lowered limit. */
static int close_range_fallback(void)
{
    struct rlimit rl;
    int fd = open("/dev/null", O_RDONLY), i;

    for (i = 100; i < 700; i++)
        if (dup2(fd, i) < 0)
            return 0;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0)
        return 0;
    rl.rlim_cur = 50;
    if (setrlimit(RLIMIT_NOFILE, &rl) != 0)
        return 0;
    ac_worker_close_range_enosys(101, ~0U);
    for (i = 101; i < 700; i++)
        if (fcntl(i, F_GETFD) != -1)
            return 0;
    return fcntl(100, F_GETFD) != -1 && fcntl(fd, F_GETFD) != -1;
}

/* No free slot to track another worker that won't die. */
static void test_stale_table(void)
{
    int i, sock;
    pid_t pid, held = fork();

    if (held == 0)
        for (;;)
            pause();
    for (i = 0; i < AC_WORKER_MAX_STALE; i++)
        g_ac_worker_stale_pids[i] = held;
    CHECK(held > 0 && ac_worker_spawn(AC_VKLAYER_WORKER_CMD, &sock, &pid) == -1 &&
          errno == EAGAIN, "no worker is started that couldn't be tracked");
    if (held > 0) {
        kill(held, SIGKILL);
        waitpid(held, NULL, 0);
    }
    CHECK(probe_ok(), "and they start again once the old ones are gone");
}

/* --- Peers that break the protocol. ----------------------------------- */

enum fake {
    FAKE_GOOD, FAKE_SILENT, FAKE_EXIT, FAKE_SHORT, FAKE_LONG, FAKE_MAGIC,
    FAKE_INDEX, FAKE_MANY, FAKE_UNREAD, FAKE_NO_NUL, FAKE_AFTER_NUL,
    FAKE_HIDDEN_LAYER, FAKE_COUNT
};

static const char *const fake_what[FAKE_COUNT] = {
    [FAKE_GOOD] = "control: a peer that follows the protocol is believed",
    [FAKE_SILENT] = "one that never answers times out",
    [FAKE_EXIT] = "one that exits is a failure",
    [FAKE_SHORT] = "a short reply is refused",
    [FAKE_LONG] = "an oversized reply is refused",
    [FAKE_MAGIC] = "a reply with another magic is refused",
    [FAKE_INDEX] = "a reply for another manifest is refused",
    [FAKE_MANY] = "more layers than fit are refused",
    [FAKE_UNREAD] = "an unknown \"unread\" is refused",
    [FAKE_NO_NUL] = "an unterminated string is refused",
    [FAKE_AFTER_NUL] = "bytes after a string's end are refused",
    [FAKE_HIDDEN_LAYER] = "a layer past the count is refused",
};

static _Noreturn void fake_peer(int sock, enum fake mode)
{
    static struct ac_vklayer_request req;
    static struct {
        struct ac_vklayer_reply rep;
        char extra;
    } out;
    size_t len = sizeof(out.rep);
    uint32_t i;

    for (i = 0; recv(sock, &req, sizeof(req), 0) > 0; i++) {
        memset(&out, 0, sizeof(out));
        out.rep.magic = AC_VKLAYER_WIRE_MAGIC;
        out.rep.index = i;
        out.rep.found.count = 1;
        strcpy(out.rep.found.layer[0].name, "fake");
        if (i == 1) {           /* the first reply is always good */
            switch (mode) {
            case FAKE_SILENT:  pause(); break;
            case FAKE_EXIT:    _exit(0);
            case FAKE_SHORT:   len--; break;
            case FAKE_LONG:    len = sizeof(out); break;
            case FAKE_MAGIC:   out.rep.magic++; break;
            case FAKE_INDEX:   out.rep.index = 0; break;
            case FAKE_MANY:
                out.rep.found.count = AC_MANIFEST_MAX_LAYERS + 1;
                break;
            case FAKE_UNREAD:  out.rep.found.unread = 2; break;
            case FAKE_NO_NUL:
                memset(out.rep.found.layer[0].library_path, 'x',
                       sizeof(out.rep.found.layer[0].library_path));
                break;
            case FAKE_AFTER_NUL:
                out.rep.found.layer[0].disable_env[9] = 'x';
                break;
            case FAKE_HIDDEN_LAYER:
                strcpy(out.rep.found.layer[AC_MANIFEST_MAX_LAYERS - 1].name,
                       "hidden");
                break;
            default:           break;
            }
        }
        if (write(sock, &out, len) < 0)
            _exit(1);
    }
    _exit(0);
}

static void test_fake_peers(void)
{
    static char json[] = "{}";
    const struct ac_manifest_buf m[3] = {
        { json, 2 }, { json, 2 }, { json, 2 }
    };
    int mode;

    for (mode = 0; mode < FAKE_COUNT; mode++) {
        static struct ac_manifest_layers out[3];
        struct timespec t0, t1;
        unsigned int done = 99;
        int sv[2];
        pid_t pid;

        memset(out, 0, sizeof(out));
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) {
            CHECK(0, "socketpair for a fake peer");
            return;
        }
        pid = fork();
        if (pid == 0) {
            close(sv[0]);
            fake_peer(sv[1], (enum fake)mode);
        }
        close(sv[1]);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        if (pid > 0)
            done = ac_vklayer_exchange(sv[0], m, 3, out);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        close(sv[0]);
        if (pid > 0) {
            kill(pid, SIGKILL);
            waitpid(pid, NULL, 0);
        }
        CHECK(done == (mode == FAKE_GOOD ? 3U : 1U) && out[0].count == 1 &&
              strcmp(out[0].layer[0].name, "fake") == 0 &&
              elapsed_ms(&t0, &t1) < AC_VKLAYER_DEADLINE_MS + 500,
              fake_what[mode]);
    }
}

/* --- Whole scans. ------------------------------------------------------ */

static char tmpdir[] = "/tmp/ac_privsep_XXXXXX";

static int remove_entry(const char *path, const struct stat *st, int type,
                        struct FTW *ftw)
{
    (void)st;
    (void)type;
    (void)ftw;
    return remove(path);
}

/* Files `from`..`to`-1, each a layer named VK_LAYER_T<number>. */
static int make_layers(int from, int to)
{
    char path[PATH_MAX];
    FILE *f;
    int i;

    for (i = from; i < to; i++) {
        snprintf(path, sizeof(path), "%s/l%03d.json", tmpdir, i);
        f = fopen(path, "w");
        if (!f)
            return -1;
        fprintf(f, "{\"layer\":{\"name\":\"VK_LAYER_T%d\","
                   "\"library_path\":\"/t.so\"%s}}",
                i, i == 0 ? ",\"disable_environment\":{\"AC_T_OFF\":\"1\"}"
                          : "");
        if (fclose(f) != 0)
            return -1;
    }
    return 0;
}

/* The real scan of a process that looks for layers in tmpdir only. */
static int scan_target(int disabled, struct ac_implicit_layer *out)
{
    char env_path[PATH_MAX];
    char *argv[] = { (char *)"sleep", (char *)"30", NULL };
    char *envp[] = { env_path, disabled ? (char *)"AC_T_OFF=1" : NULL, NULL };
    char exe[64], target[PATH_MAX];
    pid_t pid;
    int i, n = -100;

    snprintf(env_path, sizeof(env_path), "VK_IMPLICIT_LAYER_PATH=%s", tmpdir);
    pid = fork();
    if (pid == 0) {
        execve("/bin/sleep", argv, envp);
        _exit(127);
    }
    if (pid < 0)
        return -100;
    snprintf(exe, sizeof(exe), "/proc/%d/exe", (int)pid);
    for (i = 0; i < 400; i++) {         /* until it has run execve() */
        struct timespec req = { 0, 5000000L };
        ssize_t len = readlink(exe, target, sizeof(target) - 1);

        if (len > 0) {
            target[len] = '\0';
            if (!strstr(target, "privsep_test"))
                break;
        }
        nanosleep(&req, NULL);
    }
    if (i < 400)
        n = ac_scan_active_implicit_layers(pid, out, AC_MAX_IMPLICIT_LAYERS);
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return n;
}

/* The scan with every slot for tracking workers taken, so that none can be
 * started. */
static int scan_without_workers(struct ac_implicit_layer *out)
{
    pid_t held = fork();
    int i, n;

    if (held == 0)
        for (;;)
            pause();
    if (held < 0)
        return -100;
    for (i = 0; i < AC_WORKER_MAX_STALE; i++)
        g_ac_worker_stale_pids[i] = held;
    n = scan_target(0, out);
    kill(held, SIGKILL);
    waitpid(held, NULL, 0);
    for (i = 0; i < AC_WORKER_MAX_STALE; i++)
        g_ac_worker_stale_pids[i] = 0;
    return n;
}

static int private_calls;

static int env_private(void)
{
    private_calls++;
    return 1;
}

static int env_not_private(void)
{
    private_calls++;
    return 0;
}

static void test_scans(void)
{
    static struct ac_implicit_layer layers[AC_MAX_IMPLICIT_LAYERS];
    int n;

    CHECK(mkdtemp(tmpdir) != NULL && make_layers(0, 3) == 0, "scan fixture");

    unsetenv("AC_PRIVSEP");
    g_privsep_mode = AC_PRIVSEP_UNSET;
    CHECK(ac_privsep_mode() == AC_PRIVSEP_WORKER,
          "a worker is used by default");
    n = scan_target(0, layers);
    CHECK(n == 3, "a scan through the worker finds every layer");
    n = scan_target(1, layers);
    CHECK(n == 2, "and still honours a layer's disable variable");
    n = scan_without_workers(layers);
    CHECK(n == -1 && g_implicit_scan_partial == 0 &&
          strstr(g_implicit_scan_why, "reads the environment") != NULL &&
          ac_privsep_mode() == AC_PRIVSEP_WORKER,
          "a worker that fails later makes the scan inconclusive when it "
          "was to read the environment");
    g_environ_private_fn = env_not_private;     /* read in this process */
    n = scan_without_workers(layers);
    g_environ_private_fn = env_private;
    CHECK(n == -1 && g_implicit_scan_partial == 0 &&
          strstr(g_implicit_scan_why, "parser process") != NULL &&
          ac_privsep_mode() == AC_PRIVSEP_WORKER,
          "a worker that fails later makes the scan inconclusive, not "
          "parsed in-process");

    CHECK(make_layers(3, AC_MAX_IMPLICIT_LAYERS) == 0 &&
          scan_target(0, layers) == AC_MAX_IMPLICIT_LAYERS,
          "as many layers as the scan can hold are found");
    CHECK(make_layers(AC_MAX_IMPLICIT_LAYERS, AC_MAX_IMPLICIT_LAYERS + 1) == 0 &&
          scan_target(0, layers) == -1 &&
          g_implicit_scan_partial == AC_MAX_IMPLICIT_LAYERS &&
          strstr(g_implicit_scan_why, "can hold") != NULL,
          "one more is inconclusive, and the others are still reported");

    setenv("AC_PRIVSEP", "required", 1);
    g_privsep_mode = AC_PRIVSEP_UNSET;
    n = scan_without_workers(layers);
    CHECK(n == -1 && ac_privsep_mode() == AC_PRIVSEP_REQUIRED,
          "\"required\" never parses in-process");
    setenv("AC_PRIVSEP", "off", 1);
    g_privsep_mode = AC_PRIVSEP_UNSET;
    n = scan_without_workers(layers);
    CHECK(n == -1 && g_implicit_scan_partial == AC_MAX_IMPLICIT_LAYERS,
          "\"off\" needs no worker");
    unsetenv("AC_PRIVSEP");
    g_privsep_mode = AC_PRIVSEP_UNSET;
    n = scan_without_workers(layers);
    CHECK(g_implicit_scan_partial == AC_MAX_IMPLICIT_LAYERS &&
          ac_privsep_mode() == AC_PRIVSEP_FALLBACK,
          "without either, no working worker at first use means in-process");
    nftw(tmpdir, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
}

/* --- The ELF symbol parser. ------------------------------------------- */

#define ELF_SYMBOL "eglSwapBuffers"

/* The code is at one place in the file and at another in memory, as lld and
 * mold lay libraries out. Multiples of every AArch64 page size. */
#define ELF_TEXT_OFF  0x10000
#define ELF_TEXT_ADDR 0x30000
#define ELF_TEXT_LEN  0x30000
#define ELF_SYM_TEXT  0x10234           /* in the middle page(s) of the text */
#define ELF_SYM_OFF   (ELF_TEXT_OFF + ELF_SYM_TEXT)
#define ELF_SYM_ADDR  (ELF_TEXT_ADDR + ELF_SYM_TEXT)

/* A file with just enough in it for elf_find_symbol_offset(). */
struct tiny_elf {
    Elf64_Ehdr eh;
    Elf64_Shdr sh[4];           /* null, .dynsym, .dynstr, .shstrtab */
    Elf64_Phdr ph[2];
    Elf64_Sym sym[2];
    char dynstr[32];
    char shstrtab[32];
};

static void tiny_elf_init(struct tiny_elf *e)
{
    memset(e, 0, sizeof(*e));
    memcpy(e->eh.e_ident, ELFMAG, SELFMAG);
    e->eh.e_ident[EI_CLASS] = ELFCLASS64;
    e->eh.e_ident[EI_DATA] = ELFDATA2LSB;
    e->eh.e_shentsize = sizeof(Elf64_Shdr);
    e->eh.e_shnum = 4;
    e->eh.e_shstrndx = 3;
    e->eh.e_shoff = offsetof(struct tiny_elf, sh);
    e->eh.e_phentsize = sizeof(Elf64_Phdr);
    e->eh.e_phnum = 2;
    e->eh.e_phoff = offsetof(struct tiny_elf, ph);
    e->ph[0].p_type = PT_LOAD;
    e->ph[0].p_flags = PF_R;
    e->ph[0].p_filesz = ELF_TEXT_OFF;
    e->ph[1].p_type = PT_LOAD;
    e->ph[1].p_flags = PF_R | PF_X;
    e->ph[1].p_offset = ELF_TEXT_OFF;
    e->ph[1].p_vaddr = ELF_TEXT_ADDR;
    e->ph[1].p_filesz = ELF_TEXT_LEN;
    memcpy(e->shstrtab, "\0.dynsym\0.dynstr", 17);
    strcpy(e->dynstr + 1, ELF_SYMBOL);
    e->sh[1].sh_name = 1;
    e->sh[1].sh_type = SHT_DYNSYM;
    e->sh[1].sh_offset = offsetof(struct tiny_elf, sym);
    e->sh[1].sh_size = sizeof(e->sym);
    e->sh[1].sh_entsize = sizeof(Elf64_Sym);
    e->sh[2].sh_name = 9;
    e->sh[2].sh_type = SHT_STRTAB;
    e->sh[2].sh_offset = offsetof(struct tiny_elf, dynstr);
    e->sh[2].sh_size = sizeof(e->dynstr);
    e->sh[3].sh_type = SHT_STRTAB;
    e->sh[3].sh_offset = offsetof(struct tiny_elf, shstrtab);
    e->sh[3].sh_size = sizeof(e->shstrtab);
    e->sym[1].st_name = 1;
    e->sym[1].st_value = ELF_SYM_ADDR;
    e->sym[1].st_size = 17;
}

/* An open memory file holding buf[0..len), extended with zeros to `size`. */
static int elf_file(const void *buf, size_t len, off_t size)
{
    int fd = memfd_create("ac_elf", MFD_CLOEXEC);

    if (fd >= 0 && (write(fd, buf, len) != (ssize_t)len ||
                    (size > (off_t)len && ftruncate(fd, size) != 0))) {
        close(fd);
        return -1;
    }
    return fd;
}

/* The worker and this process say `want` about `symbol` in fd, which this
 * closes. */
static int elf_agree(int fd, const char *symbol, int want)
{
    struct ac_elf_loc loc1 = { 0 }, loc2 = { 0 };
    uint64_t size1 = 0, size2 = 0;
    int here, there;

    if (fd < 0)
        return 0;
    here = elf_find_symbol_offset(fd, symbol, &loc1, &size1);
    there = ac_elf_worker_find(fd, symbol, &loc2, &size2);
    close(fd);
    if (here != want || there != want || size1 != size2 ||
        memcmp(&loc1, &loc2, sizeof(loc1)) != 0) {
        fprintf(stderr, "  wanted %d: here %d (%#llx, %llu), worker %d "
                "(%#llx, %llu)\n", want,
                here, (unsigned long long)loc1.file_off,
                (unsigned long long)size1,
                there, (unsigned long long)loc2.file_off,
                (unsigned long long)size2);
        return 0;
    }
    return 1;
}

/* Where a symbol's code is in the file, by the program headers. */
static void test_elf_translation(void)
{
    struct ac_elf_loc loc = { 0 };
    struct tiny_elf e;
    uint64_t size = 0;
    int fd;

    tiny_elf_init(&e);
    fd = elf_file(&e, sizeof(e), 0);
    CHECK(fd >= 0 && elf_find_symbol_offset(fd, ELF_SYMBOL, &loc, &size) == 0 &&
          loc.file_off == ELF_SYM_OFF && loc.seg_off == ELF_TEXT_OFF &&
          loc.seg_end == ELF_TEXT_OFF + ELF_TEXT_LEN && size == 17,
          "a symbol's address is translated to its place in the file");
    CHECK(loc.nloads == 2 && loc.load[0].off == 0 &&
          loc.load[0].end == ELF_TEXT_OFF &&
          loc.load[0].shift == (uint64_t)ELF_TEXT_OFF - ELF_TEXT_ADDR &&
          loc.load[1].off == ELF_TEXT_OFF && loc.load[1].shift == 0 &&
          loc.load[1].end == ELF_TEXT_OFF + ELF_TEXT_LEN,
          "and its segments are listed, with their distance from its own");
    close(fd);

    e.ph[1].p_flags = PF_R;
    CHECK(elf_agree(elf_file(&e, sizeof(e), 0), ELF_SYMBOL, -1),
          "one outside executable segments is not found");
    tiny_elf_init(&e);
    e.sym[1].st_value = ELF_TEXT_ADDR + ELF_TEXT_LEN;
    CHECK(elf_agree(elf_file(&e, sizeof(e), 0), ELF_SYMBOL, -1),
          "nor one just past the segment");
    e.sym[1].st_value = ELF_TEXT_ADDR - 1;
    CHECK(elf_agree(elf_file(&e, sizeof(e), 0), ELF_SYMBOL, -1),
          "nor one just before it");
    tiny_elf_init(&e);
    e.ph[1].p_offset = UINT64_MAX - 16;
    CHECK(elf_agree(elf_file(&e, sizeof(e), 0), ELF_SYMBOL, -1),
          "nor one in a segment that wraps around");
    tiny_elf_init(&e);
    e.eh.e_phnum = 0;
    CHECK(elf_agree(elf_file(&e, sizeof(e), 0), ELF_SYMBOL, -1),
          "nor one in a file without segments");
    tiny_elf_init(&e);
    e.eh.e_phnum = AC_ELF_MAX_PHNUM + 1;
    CHECK(elf_agree(elf_file(&e, sizeof(e), 1 << 20), ELF_SYMBOL, -1),
          "nor one in a file with too many");

    /* One segment for the code and the rest for data. */
    {
        struct {
            struct tiny_elf e;
            Elf64_Phdr ph[AC_ELF_MAX_LOADS + 1];
        } many;
        int i;

        tiny_elf_init(&many.e);
        many.e.eh.e_phoff = sizeof(many.e);
        for (i = 0; i <= AC_ELF_MAX_LOADS; i++)
            many.ph[i] = many.e.ph[i == 0];
        many.e.eh.e_phnum = AC_ELF_MAX_LOADS;
        CHECK(elf_agree(elf_file(&many, sizeof(many), 0), ELF_SYMBOL, 0),
              "one in a file with as many loaded segments as fit is found");
        many.e.eh.e_phnum++;
        CHECK(elf_agree(elf_file(&many, sizeof(many), 0), ELF_SYMBOL, -1),
              "but not with one more");
    }
}

static void test_elf_lookups(void)
{
    /* As many symbols and as long a string table as the parser accepts. */
    const size_t big_syms = (size_t)AC_ELF_MAX_SYMS * sizeof(Elf64_Sym);
    const size_t big_str = AC_ELF_MAX_STRTAB;
    struct tiny_elf e;
    Elf64_Sym last;
    Dl_info libc;
    int fd;

    CHECK(dladdr((void *)(uintptr_t)getppid, &libc) != 0, "find libc");
    CHECK(elf_agree(open(libc.dli_fname, O_RDONLY | O_CLOEXEC), "getppid", 0),
          "a worker finds a symbol in the real libc");
    CHECK(elf_agree(open(libc.dli_fname, O_RDONLY | O_CLOEXEC),
                    "no_such_symbol", -1), "and says when there is none");

    tiny_elf_init(&e);
    CHECK(elf_agree(elf_file(&e, sizeof(e), 0), ELF_SYMBOL, 0),
          "control: the smallest library is accepted");
    CHECK(elf_agree(elf_file(&e, sizeof(e) - 16, 0), ELF_SYMBOL, -1),
          "a truncated one is not");
    memset(e.dynstr, 'x', sizeof(e.dynstr));
    CHECK(elf_agree(elf_file(&e, sizeof(e), 0), ELF_SYMBOL, -1),
          "nor one whose strings don't end");
    CHECK(elf_agree(elf_file("not ELF", 7, 4096), ELF_SYMBOL, -1),
          "nor something else");

    /* 2^32 + 2 symbols are not 2. */
    tiny_elf_init(&e);
    e.sh[1].sh_size += (uint64_t)sizeof(Elf64_Sym) << 32;
    CHECK(elf_agree(elf_file(&e, sizeof(e), 0), ELF_SYMBOL, -1),
          "nor one with more symbols than fit in 32 bits");

    tiny_elf_init(&e);
    e.sh[1].sh_offset = 4096;
    e.sh[1].sh_size = big_syms;
    e.sh[2].sh_offset = 4096 + big_syms;
    e.sh[2].sh_size = big_str;
    memset(&last, 0, sizeof(last));
    last.st_name = (Elf64_Word)(big_str - sizeof(ELF_SYMBOL));
    last.st_value = ELF_SYM_ADDR;
    fd = elf_file(&e, sizeof(e), (off_t)(4096 + big_syms + big_str));
    CHECK(fd >= 0 &&
          pwrite(fd, &last, sizeof(last),
                 (off_t)(4096 + big_syms - sizeof(last))) == sizeof(last) &&
          pwrite(fd, ELF_SYMBOL, sizeof(ELF_SYMBOL),
                 (off_t)(4096 + big_syms + last.st_name)) ==
              sizeof(ELF_SYMBOL) &&
          elf_agree(fd, ELF_SYMBOL, 0),
          "the largest one the parser accepts fits the worker's limits");
}

/* How a worker that got this request ends. */
static int worker_exit(const char *cmd, const void *req, size_t len, int fd)
{
    struct timespec start;
    int sock, wstatus = 0, sent;
    pid_t pid;

    if (ac_worker_spawn(cmd, &sock, &pid) != 0)
        return -1;
    clock_gettime(CLOCK_MONOTONIC, &start);
    sent = fd >= 0 ? ac_worker_send_fd(sock, req, len, fd, &start, 900)
                   : ac_worker_send(sock, req, len, &start, 900);
    if (reap_bounded(pid, 6000, &wstatus, NULL) != 0) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }
    close(sock);
    return sent == 0 && WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1;
}

/* More than one descriptor at once. */
static int two_fds_refused(int fd)
{
    union {
        char buf[CMSG_SPACE(2 * sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    int fds[2] = { fd, fd }, sv[2], got = -1, before, after, refused;
    char byte = 'x';
    struct iovec iov = { &byte, 1 };
    struct msghdr msg;
    struct cmsghdr *c;

    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0)
        return 0;
    before = dup(fd);
    close(before);
    memset(&ctrl, 0, sizeof(ctrl));
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);
    c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(fds));
    memcpy(CMSG_DATA(c), fds, sizeof(fds));
    refused = sendmsg(sv[0], &msg, 0) == 1 &&
              ac_worker_recv_fd(sv[1], &byte, 1, &got) == -1 && got == -1;
    after = dup(fd);            /* the same number: none was left open */
    close(after);
    close(sv[0]);
    close(sv[1]);
    return refused && before == after;
}

static void test_elf_requests(void)
{
    struct ac_elf_request req;
    struct tiny_elf e;
    int fd, p[2];

    tiny_elf_init(&e);
    fd = elf_file(&e, sizeof(e), 0);
    memset(&req, 0, sizeof(req));
    req.magic = AC_ELF_WIRE_MAGIC;
    strcpy(req.symbol, ELF_SYMBOL);
    CHECK(fd >= 0 && worker_exit(AC_ELF_WORKER_CMD, &req, sizeof(req), fd) == 0,
          "control: a worker answers a good request and exits");
    CHECK(worker_exit(AC_ELF_WORKER_CMD, &req, sizeof(req), -1) == 125,
          "it refuses a request without a descriptor");
    CHECK(worker_exit(AC_ELF_WORKER_CMD, &req, sizeof(req) - 1, fd) == 125,
          "a short one");
    memset(req.symbol, 'x', sizeof(req.symbol));
    CHECK(worker_exit(AC_ELF_WORKER_CMD, &req, sizeof(req), fd) == 125,
          "a symbol name that doesn't end");
    strcpy(req.symbol, ELF_SYMBOL);
    req.magic++;
    CHECK(worker_exit(AC_ELF_WORKER_CMD, &req, sizeof(req), fd) == 125,
          "another magic");
    req.magic--;
    if (pipe2(p, O_CLOEXEC) == 0) {
        CHECK(worker_exit(AC_ELF_WORKER_CMD, &req, sizeof(req), p[0]) == 125,
              "and a descriptor that is no regular file");
        close(p[0]);
        close(p[1]);
    }
    CHECK(two_fds_refused(fd), "two descriptors are refused, and closed");
    close(fd);
}

/* A symbol in the only segment of its file. */
#define ELF_LOC(at, from, to) \
    { .file_off = (at), .seg_off = (from), .seg_end = (to), .nloads = 1, \
      .load = { { .off = (from), .end = (to) } } }

static void test_elf_fake_peers(void)
{
    static const struct {
        const char *what;
        struct ac_elf_reply rep;
        size_t len;             /* 0: exit without an answer */
        int want;
    } peers[] = {
        { "control: an ELF peer that follows the protocol is believed",
          { AC_ELF_WIRE_MAGIC, 1, ELF_LOC(5, 4, 7), 6 }, sizeof(struct ac_elf_reply), 0 },
        { "and when it found nothing",
          { AC_ELF_WIRE_MAGIC, 0, { 0 }, 0 }, sizeof(struct ac_elf_reply), -1 },
        { "one that exits is a failure", { 0, 0, { 0 }, 0 }, 0, -2 },
        { "a short ELF reply is refused",
          { AC_ELF_WIRE_MAGIC, 1, ELF_LOC(5, 4, 7), 6 }, sizeof(struct ac_elf_reply) - 1, -2 },
        { "an oversized one is refused",
          { AC_ELF_WIRE_MAGIC, 1, ELF_LOC(5, 4, 7), 6 }, sizeof(struct ac_elf_reply) + 1, -2 },
        { "another magic is refused",
          { AC_ELF_WIRE_MAGIC + 1, 1, ELF_LOC(5, 4, 7), 6 }, sizeof(struct ac_elf_reply), -2 },
        { "an unknown status is refused",
          { AC_ELF_WIRE_MAGIC, 2, ELF_LOC(5, 4, 7), 6 }, sizeof(struct ac_elf_reply), -2 },
        { "an offset in a \"not found\" reply is refused",
          { AC_ELF_WIRE_MAGIC, 0, { .file_off = 5 }, 0 }, sizeof(struct ac_elf_reply), -2 },
        { "segment bounds in one are refused",
          { AC_ELF_WIRE_MAGIC, 0, { .seg_end = 7 }, 0 },
          sizeof(struct ac_elf_reply), -2 },
        { "a found symbol before its segment is refused",
          { AC_ELF_WIRE_MAGIC, 1, ELF_LOC(3, 4, 7), 6 },
          sizeof(struct ac_elf_reply), -2 },
        { "and one at the segment's end",
          { AC_ELF_WIRE_MAGIC, 1, ELF_LOC(7, 4, 7), 6 },
          sizeof(struct ac_elf_reply), -2 },
        { "a list of segments without the symbol's is refused",
          { AC_ELF_WIRE_MAGIC, 1,
            { 5, 4, 7, 1, { { .off = 4, .end = 8 } } }, 6 },
          sizeof(struct ac_elf_reply), -2 },
        { "so is one that has it somewhere else",
          { AC_ELF_WIRE_MAGIC, 1,
            { 5, 4, 7, 1, { { .off = 4, .end = 7, .shift = 1 } } }, 6 },
          sizeof(struct ac_elf_reply), -2 },
        { "an empty segment",
          { AC_ELF_WIRE_MAGIC, 1,
            { 5, 4, 7, 2, { { .off = 4, .end = 7 }, { .off = 9, .end = 9 } } },
            6 }, sizeof(struct ac_elf_reply), -2 },
        { "and more segments than fit",
          { AC_ELF_WIRE_MAGIC, 1,
            { 5, 4, 7, AC_ELF_MAX_LOADS + 1, { { .off = 4, .end = 7 } } }, 6 },
          sizeof(struct ac_elf_reply), -2 },
    };
    size_t i;

    for (i = 0; i < sizeof(peers) / sizeof(peers[0]); i++) {
        struct ac_elf_loc loc = { 0 };
        uint64_t size = 0;
        int sv[2], rc = -99;
        pid_t pid;

        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) {
            CHECK(0, "socketpair for a fake ELF peer");
            return;
        }
        pid = fork();
        if (pid == 0) {
            char buf[sizeof(struct ac_elf_reply) + 1] = { 0 };
            struct ac_elf_request req;
            int fd;

            close(sv[0]);
            memcpy(buf, &peers[i].rep, sizeof(peers[i].rep));
            if (ac_worker_recv_fd(sv[1], &req, sizeof(req), &fd) < 0 ||
                strcmp(req.symbol, ELF_SYMBOL) != 0)
                _exit(1);
            if (peers[i].len && write(sv[1], buf, peers[i].len) < 0)
                _exit(1);
            _exit(0);
        }
        close(sv[1]);
        if (pid > 0) {
            rc = ac_elf_exchange(sv[0], 2, ELF_SYMBOL, &loc, &size);
            waitpid(pid, NULL, 0);
        }
        close(sv[0]);
        CHECK(rc == peers[i].want &&
              (rc == 0 ? loc.file_off == 5 && loc.seg_off == 4 &&
                         loc.seg_end == 7 && loc.nloads == 1 && size == 6
                       : !loc.file_off && !loc.nloads && !loc.seg_end && !size),
              peers[i].what);
    }
}

/* --- The render-hook check, on a library mapped into a child. ---------- */

#define HOOK_MAX_VMAS 512

static char hook_dir[PATH_MAX];         /* the libraries, and the links below */
static int hook_links;                  /* links stand in for map_files */
static int hook_lib_fd = -1;            /* the real library */
static struct ac_vma_info hook_vmas[HOOK_MAX_VMAS];
static unsigned int hook_n_vmas;
static int hook_truncated;              /* report a cut-off snapshot */
static unsigned int hook_get_fails_at;  /* a SCAN_GET index, or 0 */
static char hook_sub[160] = "";         /* where the libraries are, in hook_dir:
                                         * nothing, or a name and a slash */
static const char *hook_lib = "libEGL.so.1";    /* the library's file name */
static int hook_no_long_links;          /* long paths can't be read */
static char hook_path[AC_VMA_PATH];     /* the library's, as reported */

/* map_files needs CAP_SYS_ADMIN outside any user namespace. Where a test has
 * less, a directory of links in its form stands in for it. The library is
 * linked by descriptor, as its path may name another file by now, unless its
 * path is too long for the module, when the daemon needs it. */
static void hook_link(int pid, const struct ac_vma_info *vi, const char *path)
{
    char link[PATH_MAX + 128], target[PATH_MAX + 32];
    int is_long = strlen(path) >= AC_VMA_PATH;
    struct stat st;

    if (!is_long && hook_lib_fd >= 0 && fstat(hook_lib_fd, &st) == 0 &&
        st.st_ino == vi->inode)
        snprintf(target, sizeof(target), "/proc/self/fd/%d", hook_lib_fd);
    else
        snprintf(target, sizeof(target), "%s", path);
    snprintf(link, sizeof(link), "%s/%d/map_files/%llx-%llx", hook_dir, pid,
             vi->start, vi->end);
    unlink(link);
    if (is_long && hook_no_long_links)
        return;
    if (symlink(target, link) != 0)
        perror("symlink");
}

/* What the module reports, from /proc/<pid>/maps. */
static int hook_snapshot(int pid)
{
    char path[PATH_MAX + 64], line[PATH_MAX + 128];
    FILE *f;

    if (hook_links) {
        snprintf(path, sizeof(path), "%s/%d", hook_dir, pid);
        mkdir(path, 0700);
        snprintf(path, sizeof(path), "%s/%d/map_files", hook_dir, pid);
        mkdir(path, 0700);
    }
    hook_n_vmas = 0;
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    f = fopen(path, "r");
    if (!f)
        return -1;
    while (hook_n_vmas < HOOK_MAX_VMAS && fgets(line, sizeof(line), f)) {
        struct ac_vma_info *vi = &hook_vmas[hook_n_vmas++];
        char perms[8];
        int at = 0;

        memset(vi, 0, sizeof(*vi));
        line[strcspn(line, "\n")] = '\0';
        if (sscanf(line, "%llx-%llx %7s %llx %*s %llu %n", &vi->start,
                   &vi->end, perms, &vi->offset, &vi->inode, &at) < 5) {
            fclose(f);
            return -1;
        }
        if (perms[1] == 'w')
            vi->flags |= AC_VM_WRITE;
        if (perms[2] == 'x')
            vi->flags |= AC_VM_EXEC;
        if (line[at] == '/') {
            vi->is_file = 1;
            snprintf(vi->path, sizeof(vi->path), "%.*s",
                     (int)sizeof(vi->path) - 1, line + at);
            if (hook_links)
                hook_link(pid, vi, line + at);
        }
    }
    fclose(f);
    return 0;
}

static int test_ioctl(int fd, unsigned long req, void *arg)
{
    (void)fd;
    if (req == AC_IOCTL_SCAN_BEGIN) {
        struct ac_scan_begin *b = arg;

        if (hook_snapshot(b->pid) != 0)
            return -1;
        b->n_vmas = hook_n_vmas;
        b->truncated = (unsigned int)hook_truncated;
        return 0;
    }
    if (req == AC_IOCTL_SCAN_GET) {
        struct ac_scan_get *g = arg;

        if (g->index < hook_n_vmas &&
            (!hook_get_fails_at || g->index < hook_get_fails_at)) {
            g->vma = hook_vmas[g->index];
            return 0;
        }
        errno = EINVAL;
        return -1;
    }
    if (req == AC_IOCTL_SCAN_END)
        return 0;
    errno = ENOTTY;
    return -1;
}

/* What the child does with the library. */
#define HOOK_PATCH      0x0001          /* change the function */
#define HOOK_DECOY_RO   0x0002          /* a clean copy, mapped lower */
#define HOOK_DECOY_X    0x0004          /* the same, executable */
#define HOOK_DECOY_EVIL 0x0008          /* the same, of libEGL.so.evil */
#define HOOK_ANON       0x0010          /* its page is an anonymous copy */
#define HOOK_STRAY      0x0020          /* one other page elsewhere, next to
                                         * memory that isn't the library's */
#define HOOK_FLOOD      0x0040          /* more mappings than are tracked */
#define HOOK_NO_LIB     0x0080          /* only decoys */
#define HOOK_DELETED    0x0100          /* the file is unlinked */
#define HOOK_REPLACED   0x0200          /* its path has the patched file */
#define HOOK_NO_WORKERS 0x0400          /* the daemon can start none */
#define HOOK_STRAY_LEFT 0x0800          /* as HOOK_STRAY, with the text's first
                                         * page before the other memory */
#define HOOK_COPY_NEXT  0x1000          /* a clean executable copy on the other
                                         * side of that memory */
#define HOOK_HEADER     0x2000          /* the file's first segment too, in its
                                         * place, with memory up to the text */
#define HOOK_HEADER_OFF 0x4000          /* the same, one page too low */
#define HOOK_ANON_START 0x8000          /* the text's first page is anonymous */

static unsigned char *hook_map_text(unsigned char *at, int fd, int prot)
{
    unsigned char *p = mmap(at, ELF_TEXT_LEN, prot, MAP_PRIVATE | MAP_FIXED,
                            fd, ELF_TEXT_OFF);

    return p == MAP_FAILED ? NULL : p;
}

/* Returns 0 once the address space is as `what` says. */
static int hook_child_setup(int what, int fd, int evil_fd)
{
    const size_t page = 0x10000;        /* the largest there is */
    unsigned char *area, *text, *code;
    int i;

    /* Room for everything, with gaps in between. */
    area = mmap(NULL, 0x1000000, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (area == MAP_FAILED)
        return -1;
    area = (unsigned char *)(((uintptr_t)area + page) & ~(uintptr_t)(page - 1));
    if ((what & HOOK_DECOY_RO) && !hook_map_text(area, fd, PROT_READ))
        return -1;
    if ((what & HOOK_DECOY_X) &&
        !hook_map_text(area + 0x40000, fd, PROT_READ | PROT_EXEC))
        return -1;
    if ((what & HOOK_DECOY_EVIL) &&
        !hook_map_text(area + 0x80000, evil_fd, PROT_READ | PROT_EXEC))
        return -1;
    for (i = 0; (what & HOOK_FLOOD) && i <= AC_RENDER_MAX_MAPS; i++)
        if (!hook_map_text(area + 0x200000 + i * 0x40000, fd,
                           PROT_READ | PROT_EXEC))
            return -1;
    if (what & (HOOK_STRAY | HOOK_STRAY_LEFT)) {
        /* One page of the text, and next to it, where that page says the
         * function is, something else. Then a gap, or a whole copy. */
        unsigned char *other = area + 0x100000;
        int left = (what & HOOK_STRAY_LEFT) != 0;

        if (mmap(other, page, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED)
            return -1;
        memset(other, 0xcc, page);
        if (mmap(left ? other - page : other + page, page,
                 PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, fd,
                 ELF_TEXT_OFF + (left ? 0 : 2 * page)) == MAP_FAILED)
            return -1;
        if ((what & HOOK_COPY_NEXT) &&
            !hook_map_text(left ? other + page : other - ELF_TEXT_LEN, fd,
                           PROT_READ | PROT_EXEC))
            return -1;
    }
    if (what & HOOK_NO_LIB)
        return 0;
    text = hook_map_text(area + 0x800000, fd, PROT_READ | PROT_EXEC);
    if (!text)
        return -1;
    code = text + ELF_SYM_TEXT;
    if (what & (HOOK_HEADER | HOOK_HEADER_OFF)) {
        /* The rest up to the text stays as it is: memory without access. */
        unsigned char *at = text - ELF_TEXT_ADDR;

        if (what & HOOK_HEADER_OFF)
            at -= page;
        if (mmap(at, ELF_TEXT_OFF, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd,
                 0) == MAP_FAILED)
            return -1;
    }
    if ((what & HOOK_ANON_START) &&
        mmap(text, page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
             -1, 0) == MAP_FAILED)
        return -1;
    if (what & HOOK_ANON) {
        unsigned char *copy = malloc(page);

        if (!copy)
            return -1;
        memcpy(copy, text + page, page);
        if (mmap(text + page, page, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED)
            return -1;
        memcpy(text + page, copy, page);
        free(copy);
    }
    if (what & HOOK_PATCH) {
        if (mprotect(text + page, page, PROT_READ | PROT_WRITE) != 0)
            return -1;
        code[4] ^= 0xff;
    }
    return mprotect(text + page, page, PROT_READ | PROT_EXEC);
}

/* A library, with `patched` code or not. Returns its descriptor. */
static int hook_library(const char *name, int patched)
{
    unsigned char *text = malloc(ELF_TEXT_LEN);
    char path[PATH_MAX + 256];
    struct tiny_elf e;
    size_t i;
    int fd, ok;

    if (!text)
        return -1;
    for (i = 0; i < ELF_TEXT_LEN; i++)
        text[i] = (unsigned char)(i * 7 + (i >> 8));
    if (patched)
        text[ELF_SYM_TEXT + 4] ^= 0xff;
    tiny_elf_init(&e);
    snprintf(path, sizeof(path), "%s/%s%s", hook_dir, hook_sub, name);
    unlink(path);
    fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
    ok = fd >= 0 && write(fd, &e, sizeof(e)) == (ssize_t)sizeof(e) &&
         pwrite(fd, text, ELF_TEXT_LEN, ELF_TEXT_OFF) == ELF_TEXT_LEN;
    free(text);
    if (!ok && fd >= 0) {
        close(fd);
        fd = -1;
    }
    return fd;
}

/* The daemon's verdict on eglSwapBuffers in a child like that. */
static int hook_status(int what)
{
    int statuses[AC_RENDER_APIS_COUNT], i, p[2], evil_fd, rc = -100;
    char libpaths[AC_RENDER_APIS_COUNT][AC_VMA_PATH];
    char path[PATH_MAX + 256];
    char byte;
    pid_t pid;

    hook_lib_fd = hook_library(hook_lib, 0);
    evil_fd = hook_library("libEGL.so.evil", 0);
    if (hook_lib_fd < 0 || evil_fd < 0 || pipe2(p, O_CLOEXEC) != 0)
        return -100;
    pid = fork();
    if (pid == 0) {
        if (hook_child_setup(what, hook_lib_fd, evil_fd) != 0 ||
            write(p[1], "R", 1) != 1)
            _exit(1);
        for (;;)
            pause();
    }
    close(p[1]);
    if (pid > 0 && read(p[0], &byte, 1) == 1) {
        snprintf(path, sizeof(path), "%s/%s%s", hook_dir, hook_sub, hook_lib);
        if (what & HOOK_DELETED)
            unlink(path);
        if (what & HOOK_REPLACED)
            close(hook_library(hook_lib, 1));
        for (i = 0; (what & HOOK_NO_WORKERS) && i < AC_WORKER_MAX_STALE; i++)
            g_ac_worker_stale_pids[i] = pid;
        render_hook_statuses_for(pid, statuses, libpaths);
        for (i = 0; (what & HOOK_NO_WORKERS) && i < AC_WORKER_MAX_STALE; i++)
            g_ac_worker_stale_pids[i] = 0;
        for (i = 0; i < (int)AC_RENDER_APIS_COUNT; i++)
            if (strcmp(AC_RENDER_APIS[i].symbol, ELF_SYMBOL) == 0) {
                rc = statuses[i];
                strcpy(hook_path, libpaths[i]);
            }
    }
    close(p[0]);
    close(hook_lib_fd);
    close(evil_fd);
    hook_lib_fd = -1;
    if (pid > 0) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
    }
    return rc;
}

static void test_render_lib_names(void)
{
    static const struct {
        const char *name;
        int want;
    } t[] = {
        { "libEGL.so", 1 }, { "libEGL.so.1", 1 }, { "libEGL.so.1.10.275", 1 },
        { "libEGL.so (deleted)", 1 }, { "libEGL.so.1 (deleted)", 1 },
        { "libEGL.so.", 0 }, { "libEGL.so..1", 0 }, { "libEGL.so.1.", 0 },
        { "libEGL.so.1..2", 0 }, { "libEGL.so.1. (deleted)", 0 },
        { "libEGL.so.evil", 0 }, { "libEGL.so.1a", 0 }, { "libEGL.so1", 0 },
        { "libEGL.s", 0 },
    };
    char msg[96];
    size_t i;

    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        snprintf(msg, sizeof(msg), "\"%s\" is %sa name of libEGL.so",
                 t[i].name, t[i].want ? "" : "not ");
        CHECK(render_lib_name_matches(t[i].name, "libEGL.so",
                                      strlen("libEGL.so")) == t[i].want, msg);
    }
}

/* Puts the libraries where the module's copy of their path ends after `keep`
 * bytes of the name. Returns 0 if that worked. */
static int hook_long_dir(size_t keep)
{
    char path[PATH_MAX + 256];
    size_t pad = AC_VMA_PATH - 1 - keep - strlen(hook_dir) - 2;

    memset(hook_sub, 'd', pad);
    hook_sub[pad] = '\0';
    snprintf(path, sizeof(path), "%s/%s", hook_dir, hook_sub);
    strcat(hook_sub, "/");
    return mkdir(path, 0700);
}

/* Libraries whose path is too long for the module. */
static void test_hooks_long_paths(void)
{
    CHECK(hook_long_dir(0) == 0 && hook_status(0) == 0 &&
          hook_status(HOOK_PATCH) == 1,
          "a library is checked if its name is cut off");
    CHECK(strlen(hook_path) == AC_VMA_PATH - 1 &&
          strncmp(hook_path, "...", 3) == 0 &&
          strstr(hook_path, "d/libEGL.so.1") != NULL,
          "and the end of its path reported");
    CHECK(hook_status(HOOK_NO_LIB | HOOK_DECOY_EVIL) == -2,
          "and another file isn't taken for it");
    if (hook_links) {                   /* or else the kernel makes them */
        hook_no_long_links = 1;
        CHECK(hook_status(0) == -1,
              "a name that can't be read is inconclusive");
        hook_no_long_links = 0;
    }
    hook_lib = "libEGL.so.1.2";
    CHECK(hook_long_dir(strlen("libEGL.so.1.")) == 0 && hook_status(0) == 0 &&
          hook_status(HOOK_PATCH) == 1,
          "a library is checked if its name is cut after a dot");
    hook_lib = "libEGL.so.1evil";
    CHECK(hook_long_dir(strlen("libEGL.so.1")) == 0 && hook_status(0) == -2,
          "a file isn't the library if only the cut name is");
    hook_lib = "libEGL.so.1";
    hook_sub[0] = '\0';
}

static void test_elf_hooks(void)
{
    static const struct {
        int what;
        int want;
        const char *msg;
    } cases[] = {
        { HOOK_PATCH, 1, "a patched one is found" },
        { HOOK_PATCH | HOOK_DECOY_RO, 1,
          "a clean copy mapped lower doesn't hide it" },
        { HOOK_PATCH | HOOK_DECOY_X, 1, "nor an executable one" },
        { HOOK_PATCH | HOOK_DECOY_EVIL, 1,
          "nor a file whose name only starts the same" },
        { HOOK_PATCH | HOOK_ANON, 1,
          "a patched anonymous copy of its page is found" },
        { HOOK_ANON, 0, "an unpatched one is clean" },
        { HOOK_STRAY, 0,
          "another page of the library next to other memory is no hook" },
        { HOOK_PATCH | HOOK_STRAY, 1, "and hides none" },
        { HOOK_STRAY | HOOK_COPY_NEXT, 0,
          "nor with a clean copy on that memory's other side" },
        { HOOK_STRAY_LEFT | HOOK_COPY_NEXT, 0, "nor the other way around" },
        { HOOK_STRAY | HOOK_COPY_NEXT | HOOK_PATCH, 1, "and they hide none" },
        { HOOK_PATCH | HOOK_ANON | HOOK_ANON_START | HOOK_HEADER, 1,
          "a hook is found in a hole that starts after another segment" },
        { HOOK_PATCH | HOOK_ANON | HOOK_ANON_START | HOOK_HEADER_OFF, -1,
          "but one that isn't in its place bounds no hole" },
        { HOOK_FLOOD, -1, "too many mappings are inconclusive" },
        { HOOK_NO_LIB, -2, "without the library it is not loaded" },
        { HOOK_NO_LIB | HOOK_DECOY_EVIL, -2,
          "nor with only a file that can't be it" },
        { HOOK_NO_LIB | HOOK_DECOY_RO, -1,
          "without executable mappings of it there is nothing to compare" },
        { HOOK_DELETED, 0, "an unlinked library is checked" },
        { HOOK_PATCH | HOOK_DELETED, 1, "and a hook in it found" },
        { HOOK_REPLACED, 0, "a file put in its place is not read" },
        { HOOK_PATCH | HOOK_REPLACED, 1, "so it can't match a hook" },
    };
    struct ac_map_id id;
    size_t i;

    unsetenv("AC_PRIVSEP");
    g_privsep_mode = AC_PRIVSEP_UNSET;
    strcpy(hook_dir, "/tmp/ac_privsep_XXXXXX");
    if (!mkdtemp(hook_dir)) {
        CHECK(0, "a directory for the libraries");
        return;
    }
    /* A mapping of this program itself: can map_files be read here? */
    if (hook_snapshot(getpid()) != 0) {
        CHECK(0, "read /proc/self/maps");
        return;
    }
    for (i = 0; i < hook_n_vmas && !hook_vmas[i].is_file; i++)
        ;
    hook_links = i == hook_n_vmas ||
                 map_file_identity(getpid(), hook_vmas[i].start,
                                   hook_vmas[i].end, &id) != 0;
    if (hook_links)
        g_map_files_root = hook_dir;
    fprintf(stderr, "mapped files are opened through %s\n",
            hook_links ? "links, as map_files can't be read here"
                       : "map_files");

    if (getenv("AC_TEST_REQUIRE_MAP_FILES"))    /* CI, as real root */
        CHECK(!hook_links, "map_files itself is used");

    CHECK(hook_status(0) == 0 && ac_privsep_mode() == AC_PRIVSEP_WORKER,
          "an unpatched function is clean, through the worker");
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int got = hook_status(cases[i].what);

        if (got != cases[i].want)
            fprintf(stderr, "  wanted %d, got %d\n", cases[i].want, got);
        CHECK(got == cases[i].want, cases[i].msg);
    }
    hook_truncated = 1;
    CHECK(hook_status(0) == -1 && hook_status(HOOK_NO_LIB) == -1,
          "a cut-off list of mappings is inconclusive");
    CHECK(hook_status(HOOK_PATCH) == 1, "but what it has is checked");
    hook_truncated = 0;
    hook_get_fails_at = 1;
    CHECK(hook_status(HOOK_NO_LIB) == -1,
          "and so is one that can't be read to the end");
    hook_get_fails_at = 0;
    test_hooks_long_paths();

    CHECK(hook_status(HOOK_PATCH | HOOK_NO_WORKERS) == -1 &&
          ac_privsep_mode() == AC_PRIVSEP_WORKER,
          "without a worker a hook is inconclusive, not parsed in-process");
    g_privsep_mode = AC_PRIVSEP_REQUIRED;
    CHECK(hook_status(HOOK_PATCH | HOOK_NO_WORKERS) == -1,
          "and with \"required\"");
    g_privsep_mode = AC_PRIVSEP_OFF;
    CHECK(hook_status(HOOK_PATCH | HOOK_NO_WORKERS) == 1 &&
          hook_status(HOOK_NO_WORKERS) == 0,
          "\"off\" needs no worker for it");
    g_privsep_mode = AC_PRIVSEP_UNSET;
    g_map_files_root = "/proc";
    nftw(hook_dir, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
}

/* --- The environment reader. ------------------------------------------ */

/* The worker and this process say the same about these variables in fd, which
 * this closes: `want_rc`, and with -1 also `want_errno`. The result is in
 * vars. */
static int environ_agree(int fd, struct ac_environ_query *vars,
                         unsigned int nvars, int want_rc, int want_errno)
{
    static struct ac_environ_query here[AC_ENVIRON_MAX_VARS];
    int rc1, rc2, err1, err2, ok;
    unsigned int i;

    if (fd < 0)
        return 0;
    memcpy(here, vars, nvars * sizeof(*vars));
    errno = 0;
    rc1 = ac_read_environ_fd(fd, here, nvars);
    err1 = errno;
    errno = 0;
    rc2 = ac_environ_worker_read(fd, vars, nvars);
    err2 = errno;
    close(fd);
    ok = rc1 == want_rc && rc2 == want_rc &&
         (want_rc == 0 || (err1 == want_errno && err2 == want_errno));
    for (i = 0; i < nvars; i++)
        ok = ok && here[i].found == vars[i].found &&
             (!here[i].found ||
              (here[i].truncated == vars[i].truncated &&
               here[i].incomplete == vars[i].incomplete &&
               strcmp(here[i].value, vars[i].value) == 0));
    if (!ok)
        fprintf(stderr, "  wanted %d/%d: here %d/%d, worker %d/%d\n", want_rc,
                want_errno, rc1, err1, rc2, err2);
    return ok;
}

static void test_environ_reads(void)
{
    static const char env[] = "A=1\0\0EMPTY=\0AB=2\0A=3\0B=x=y";
    static const char *const names[AC_ENVIRON_MAX_VARS] = {
        "A", "EMPTY", "NONE", "B", "AB", "A", "=", "AC"
    };
    static struct ac_environ_query q[AC_ENVIRON_MAX_VARS];
    static char big[AC_ENVIRON_BUF + 64];
    int i, p[2];

    for (i = 0; i < AC_ENVIRON_MAX_VARS; i++)
        q[i].name = names[i];
    CHECK(environ_agree(elf_file(env, sizeof(env), 0), q, AC_ENVIRON_MAX_VARS,
                        0, 0) &&
          q[0].found && strcmp(q[0].value, "1") == 0 &&
          q[1].found && !q[1].value[0] && !q[2].found &&
          strcmp(q[3].value, "x=y") == 0 && strcmp(q[4].value, "2") == 0 &&
          q[5].found && strcmp(q[5].value, "1") == 0,
          "a worker looks up as many variables as fit, as this process does");
    CHECK(environ_agree(elf_file("", 0, 0), q, 2, 0, 0) && !q[0].found,
          "an empty environment has none");

    /* A value longer than the buffer for it. */
    memset(big, 'x', sizeof(big));
    memcpy(big, "A=", 2);
    big[2 + AC_ENVIRON_VAL_LEN] = '\0';
    CHECK(environ_agree(elf_file(big, AC_ENVIRON_VAL_LEN + 3, 0), q, 1, 0, 0) &&
          q[0].found && q[0].truncated && !q[0].incomplete &&
          strlen(q[0].value) == AC_ENVIRON_VAL_LEN - 1,
          "a long value is marked as cut");

    /* More than is read, with B's value across the limit. */
    memset(big, 'x', sizeof(big));
    memcpy(big, "A=1", 4);
    memcpy(big + AC_ENVIRON_BUF - 11, "\0B=", 3);
    q[1].name = "B";
    q[2].name = "NONE";
    CHECK(environ_agree(elf_file(big, sizeof(big), 0), q, 3, -1, EMSGSIZE) &&
          q[0].found && !q[0].incomplete && q[1].found && q[1].incomplete &&
          strcmp(q[1].value, "xxxxxxx") == 0 && !q[2].found,
          "what was read of one that is too large is still returned");

    if (pipe2(p, O_CLOEXEC) == 0) {
        CHECK(environ_agree(p[0], q, 1, -1, ESPIPE) && !q[0].found,
              "and a read error is passed on");
        close(p[1]);
    }
}

static void test_environ_requests(void)
{
    static struct ac_environ_request req, bad;
    int fd = elf_file("A=1", 4, 0);

    req.magic = AC_ENVIRON_WIRE_MAGIC;
    req.count = 1;
    strcpy(req.name[0], "A");
#define EXIT_OF(r, len, fd) worker_exit(AC_ENVIRON_WORKER_CMD, r, len, fd)
    CHECK(fd >= 0 && EXIT_OF(&req, sizeof(req), fd) == 0,
          "control: a worker answers a good request and exits");
    CHECK(EXIT_OF(&req, sizeof(req), -1) == 125,
          "it refuses a request without a descriptor");
    CHECK(EXIT_OF(&req, sizeof(req) - 1, fd) == 125, "a short one");
    bad = req;
    bad.magic++;
    CHECK(EXIT_OF(&bad, sizeof(bad), fd) == 125, "another magic");
    bad = req;
    bad.count = 0;
    CHECK(EXIT_OF(&bad, sizeof(bad), fd) == 125, "one for no variables");
    bad = req;
    bad.count = 2;
    CHECK(EXIT_OF(&bad, sizeof(bad), fd) == 125, "an empty name");
    memset(&bad.name, 'x', sizeof(bad.name));
    bad.count = 1;
    CHECK(EXIT_OF(&bad, sizeof(bad), fd) == 125, "a name that doesn't end");
    bad.count = AC_ENVIRON_MAX_VARS + 1;
    memset(&bad.name, 0, sizeof(bad.name));
    for (int i = 0; i < AC_ENVIRON_MAX_VARS; i++)
        bad.name[i][0] = 'A';
    CHECK(EXIT_OF(&bad, sizeof(bad), fd) == 125, "and too many");
#undef EXIT_OF
    close(fd);
}

/* What ac_environ_exchange() returns for two variables when the peer answers
 * with the first len bytes of rep. */
static int environ_from_peer(const struct ac_environ_reply *rep, size_t len,
                             struct ac_environ_query *q, int *err)
{
    static char buf[sizeof(*rep) + 1];
    int sv[2], rc;
    pid_t pid;

    memset(q, 0, 2 * sizeof(*q));
    q[0].name = "A";
    q[1].name = "B";
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0)
        return -99;
    memcpy(buf, rep, sizeof(*rep));
    pid = fork();
    if (pid == 0) {
        static struct ac_environ_request req;
        int fd;

        close(sv[0]);
        if (ac_worker_recv_fd(sv[1], &req, sizeof(req), &fd) < 0 ||
            (len && write(sv[1], buf, len) < 0))
            _exit(1);
        _exit(0);
    }
    close(sv[1]);
    errno = 0;
    rc = pid > 0 ? ac_environ_exchange(sv[0], 2, q, 2) : -99;
    *err = errno;
    close(sv[0]);
    if (pid > 0)
        waitpid(pid, NULL, 0);
    return rc;
}

static void test_environ_fake_peers(void)
{
    static struct ac_environ_reply good, r;
    static struct ac_environ_query q[2];
    const size_t size = sizeof(good);
    int err;

    good.magic = AC_ENVIRON_WIRE_MAGIC;
    good.var[0].found = 1;
    strcpy(good.var[0].value, "1");

    CHECK(environ_from_peer(&good, size, q, &err) == 0 && q[0].found &&
          strcmp(q[0].value, "1") == 0 && !q[1].found,
          "control: an environment peer that follows the protocol is believed");
    r = good;
    r.err = EMSGSIZE;
    r.var[0].incomplete = 1;
    CHECK(environ_from_peer(&r, size, q, &err) == -1 && err == EMSGSIZE &&
          q[0].found && q[0].incomplete, "and when it read only a part");
    memset(&r, 0, sizeof(r));
    r.magic = AC_ENVIRON_WIRE_MAGIC;
    r.err = EIO;
    CHECK(environ_from_peer(&r, size, q, &err) == -1 && err == EIO &&
          !q[0].found, "and when it couldn't read");

#define REFUSED(len, what) \
    CHECK(environ_from_peer(&r, len, q, &err) == -1 && \
          err == AC_ENVIRON_EWORKER && !q[0].found && !q[1].found, what)
    r = good;
    REFUSED(0, "one that exits is a failure");
    REFUSED(size - 1, "a short environment reply is refused");
    REFUSED(size + 1, "an oversized one is refused");
    r.magic++;
    REFUSED(size, "another magic is refused");
    r = good;
    r.err = 4096;
    REFUSED(size, "no errno is refused");
    r = good;
    r.err = EIO;
    REFUSED(size, "a value with a read error is refused");
    r = good;
    r.var[0].found = 2;
    REFUSED(size, "an unknown \"found\" is refused");
    r = good;
    r.var[0].found = 0;
    REFUSED(size, "a value of a variable that isn't set is refused");
    r = good;
    r.var[2] = good.var[0];
    REFUSED(size, "a variable that wasn't asked for is refused");
    r = good;
    r.var[0].truncated = 1;
    REFUSED(size, "a short value marked as cut is refused");
    r = good;
    r.var[0].incomplete = 1;
    REFUSED(size, "an incomplete value in a complete read is refused");
    r = good;
    r.var[0].value[9] = 'x';
    REFUSED(size, "bytes after a value are refused");
    r = good;
    memset(r.var[0].value, 'x', sizeof(r.var[0].value));
    REFUSED(size, "a value that doesn't end is refused");
#undef REFUSED
}

/* Starts exe_fd, a copy of this program, which waits after its exec. */
static pid_t spawn_ready(int exe_fd, char *const envp[])
{
    char *argv[] = { (char *)"privsep_test", (char *)"__ac_test_ready", NULL };
    int p[2], ready;
    pid_t pid;

    if (exe_fd < 0 || pipe2(p, O_CLOEXEC) != 0)
        return -1;
    pid = fork();
    if (pid == 0) {
        if (dup2(p[1], 1) == 1)
            fexecve(exe_fd, argv, envp);
        _exit(127);
    }
    close(p[1]);
    ready = pid > 0 && probe_wait_ready(p[0]);
    close(p[0]);
    if (pid > 0 && !ready) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        return -1;
    }
    return pid;
}

#define MANY_LAYERS 20

static void test_environ_routing(void)
{
    static struct ac_implicit_layer layers[MANY_LAYERS];
    static char vars[MANY_LAYERS][32];
    char *envp[MANY_LAYERS + 2];
    unsigned char disabled[MANY_LAYERS];
    char val[AC_ENVIRON_VAL_LEN];
    int i, n = 0, ok, exe = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    enum ac_value_cut cut;
    pid_t pid;

    /* Every other layer is turned off, but number 4 is also asked for. */
    envp[n++] = (char *)"VK_INSTANCE_LAYERS=VK_LAYER_M4";
    for (i = 0; i < MANY_LAYERS; i++) {
        snprintf(layers[i].name, sizeof(layers[i].name), "VK_LAYER_M%d", i);
        strcpy(layers[i].library_path, "/nonexistent.so");
        if (i != 6)             /* has no such variable */
            snprintf(layers[i].disable_env, sizeof(layers[i].disable_env),
                     "AC_M_OFF%d", i);
        snprintf(vars[i], sizeof(vars[i]), "AC_M_OFF%d=", i);
        if (i % 2 == 0)
            envp[n++] = vars[i];
    }
    envp[n] = NULL;
    pid = spawn_ready(exe, envp);
    close(exe);
    CHECK(pid > 0, "start a process with many disable variables");
    if (pid <= 0)
        return;

    g_privsep_mode = AC_PRIVSEP_REQUIRED;
    private_calls = 0;
    ac_find_disabled_layers(pid, layers, MANY_LAYERS, disabled);
    for (i = 0, ok = 1; i < MANY_LAYERS; i++)
        ok = ok && disabled[i] == (i % 2 == 0 && i != 4 && i != 6);
    CHECK(ok && private_calls == 3,
          "the disabled layers are found, with several in each read");
    CHECK(ac_read_ld_preload(pid, val, sizeof(val), &cut) == 0,
          "\"required\" reads an environment in a worker");

    g_environ_private_fn = env_not_private;
    private_calls = 0;
    ac_find_disabled_layers(pid, layers, MANY_LAYERS, disabled);
    for (i = 0, ok = 1; i < MANY_LAYERS; i++)
        ok = ok && !disabled[i];
    CHECK(ok && private_calls == 1,
          "after a failed read no more are tried, and no layer is disabled");
    errno = 0;
    CHECK(ac_read_ld_preload(pid, val, sizeof(val), &cut) == -1 &&
          errno == AC_ENVIRON_EWORKER,
          "\"required\" reads none where others could look into the worker");
    g_privsep_mode = AC_PRIVSEP_WORKER;
    CHECK(ac_read_ld_preload(pid, val, sizeof(val), &cut) == 0 &&
          strstr(ac_environ_where(), "this process") != NULL,
          "there, \"auto\" reads it in this process, and says so");
    g_environ_private_fn = env_private;

    for (i = 0; i < AC_WORKER_MAX_STALE; i++)
        g_ac_worker_stale_pids[i] = pid;
    errno = 0;
    CHECK(ac_read_ld_preload(pid, val, sizeof(val), &cut) == -1 &&
          errno == AC_ENVIRON_EWORKER && check_ld_preload(pid) == -1 &&
          check_vk_layer_env(pid) == -1,
          "a failed worker is inconclusive, not \"not set\"");
    for (i = 0; i < AC_WORKER_MAX_STALE; i++)
        g_ac_worker_stale_pids[i] = 0;
    g_privsep_mode = AC_PRIVSEP_UNSET;
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
}

/* A copy of this program with that mode, open for reading. */
static int exe_copy(mode_t mode)
{
    char path[] = "/tmp/ac_privsep_exe_XXXXXX", buf[65536];
    int in = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    int out = mkostemp(path, O_CLOEXEC), fd = -1;
    ssize_t n = -1;

    if (out < 0) {
        close(in);
        return -1;
    }
    while (in >= 0 && (n = read(in, buf, sizeof(buf))) > 0)
        if (write(out, buf, (size_t)n) != n)
            break;
    if (n == 0 && fchmod(out, mode) == 0)
        fd = open(path, O_RDONLY | O_CLOEXEC);
    close(out);
    close(in);
    unlink(path);
    return fd;
}

/* 1 if uid 65534 can look into a program with that file mode which it has
 * started, 0 if that is denied. */
static int can_look_into(mode_t mode)
{
    int wstatus = 0, fd = exe_copy(mode);
    pid_t pid = fork();

    if (pid == 0) {
        char *envp[] = { NULL };
        int err = 0, seen;
        pid_t child;

        if (probe_drop_worker_uid() != 0 || (child = spawn_ready(fd, envp)) < 0)
            _exit(9);
        seen = probe_environ(child, &err);
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        _exit(seen ? 1 : err == EACCES ? 0 : 9);
    }
    close(fd);
    if (pid <= 0 || waitpid(pid, &wstatus, 0) != pid || !WIFEXITED(wstatus))
        return -1;
    return WEXITSTATUS(wstatus);
}

static void test_environ_private(void)
{
    struct stat st;

    CHECK(ac_environ_private(1, 1, 0) && ac_environ_private(3, -1, 0),
          "a worker is private with Yama's ptrace_scope at 1 or more");
    CHECK(!ac_environ_private(0, 0, 0) && !ac_environ_private(-1, 2, 0),
          "without it, not if its file is readable");
    CHECK(ac_environ_private(0, 0, 1) && ac_environ_private(-1, 2, 1),
          "but if the file is not");
    CHECK(!ac_environ_private(0, 1, 1) && !ac_environ_private(0, -1, 1),
          "unless fs.suid_dumpable is 1 or unknown");

    memset(&st, 0, sizeof(st));
    st.st_mode = S_IFREG | 0711;
    CHECK(ac_exe_unreadable(&st, 0), "0711 is not readable");
    CHECK(!ac_exe_unreadable(&st, 1), "an access ACL may allow it");
    st.st_mode = S_IFREG | 0755;
    CHECK(!ac_exe_unreadable(&st, 0), "0755 is readable");
    st.st_mode = S_IFREG | 0751;
    CHECK(ac_exe_unreadable(&st, 0), "0751 is not");
    st.st_gid = AC_WORKER_GID;
    CHECK(!ac_exe_unreadable(&st, 0), "but is to its group");
    st.st_mode = S_IFREG | 0711;
    st.st_uid = AC_WORKER_UID;
    CHECK(!ac_exe_unreadable(&st, 0), "and 0711 to its owner");

    /* What the kernel really does. */
    CHECK(can_look_into(0755) == 1,
          "control: uid 65534 can look into its own process");
    CHECK(can_look_into(0711) ==
              (ac_read_sysctl_int("/proc/sys/fs/suid_dumpable") == 1),
          "but not when the program's file has mode 0711");
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "__ac_test_ready") == 0) {
        if (write(1, "R", 1) != 1)
            return 1;
        for (;;)
            pause();
    }
    if (argc == 3 && strcmp(argv[1], AC_ENVIRON_WORKER_CMD) == 0)
        ac_environ_worker_main(argv[2]);
    if (argc == 3 && strcmp(argv[1], AC_VKLAYER_WORKER_CMD) == 0)
        ac_vklayer_worker_main(argv[2]);
    if (argc == 3 && strcmp(argv[1], AC_ELF_WORKER_CMD) == 0)
        ac_elf_worker_main(argv[2]);
    if (argc == 4 && strcmp(argv[1], "__ac_test_forbidden") == 0) {
        long nr = strtol(argv[3], NULL, 10);

        if ((strcmp(argv[2], AC_VKLAYER_WORKER_CMD) != 0
                 ? ac_file_worker_seccomp_install()
                 : ac_vklayer_seccomp_install()) < 0)
            _exit(125);
        (void)syscall(nr, 0, 0, 0, 0, 0, 0);
        _exit(126);     /* the call returned instead of killing us */
    }

    if (geteuid() != 0) {
        fprintf(stderr, "FAIL: privsep_test must run as root\n");
        return 1;
    }
    /* As in the daemon. */
    signal(SIGPIPE, SIG_IGN);
    /* Not up to the system's sysctls. test_environ_private() and
     * test/privsep_test.sh check the real decision. */
    g_environ_private_fn = env_private;

    test_blocked_worker_status();
    test_non_dumpable_ancestor();
    test_forbidden(AC_VKLAYER_WORKER_CMD);
    test_forbidden(AC_ELF_WORKER_CMD);
    test_forbidden(AC_ENVIRON_WORKER_CMD);
    test_forbidden_exec(AC_VKLAYER_WORKER_CMD, SYS_mmap,
                        "mmap kills a manifest worker with SIGSYS");
    test_worker_entry_refusal();
    test_hung_worker();
    test_stopped_worker();
    test_round_trips();
    test_batch();
    test_leaked_fd();
    CHECK(in_child(closed_stdio), "a worker starts with stdio closed");
    CHECK(in_child(blocked_signals),
          "blocked and ignored signals don't disable its time limit");
    CHECK(in_child(close_range_fallback),
          "the close_range() fallback closes descriptors above the limit");
    test_stale_table();
    test_fake_peers();
    test_scans();
    test_elf_lookups();
    test_elf_translation();
    test_elf_requests();
    test_elf_fake_peers();
    test_render_lib_names();
    test_elf_hooks();
    test_environ_reads();
    test_environ_requests();
    test_environ_fake_peers();
    test_environ_routing();
    test_environ_private();

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    fprintf(stderr, "all privsep checks passed\n");
    return 0;
}
