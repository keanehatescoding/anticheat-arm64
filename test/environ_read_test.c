/*
 * environ_read_test.c -- regression tests for #172:
 *
 *  - when /proc/<pid>/environ is larger than AC_ENVIRON_BUF, a variable
 *    matched in the part that was read is still reported:
 *    ac_read_ld_preload() returns the LD_PRELOAD value instead of -1, and
 *    ac_read_environ_vars() fills vars[].found/value alongside its
 *    -1/EMSGSIZE.
 *  - a name that was NOT matched in a truncated read stays inconclusive
 *    (-1/EMSGSIZE), never a confident "not set".
 *  - a value cut in half by the read limit is flagged as incomplete,
 *    not reported as if it were the whole value; one that ends exactly at
 *    the limit is complete and is not flagged.
 *  - the "[value cut off]" marker survives logmsg()'s own length limit.
 *  - a small environment still reads cleanly (0, found or not found).
 *
 * Each case execs /bin/sleep with a crafted environment and reads that
 * child's real /proc/<pid>/environ. Needs no module and no root.
 *
 * Pulls anticheat_daemon.c in as-is (renaming its main() out of the way)
 * to test the real helpers, not duplicated copies.
 *
 * Build: make environ-read-test
 */
#define main ac_daemon_unused_main
#include "../src/anticheat_daemon.c"
#undef main

#include <sys/wait.h>

static int failures;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s\n", msg); \
        failures++; \
    } else { \
        fprintf(stderr, "PASS: %s\n", msg); \
    } \
} while (0)

/* Kernel MAX_ARG_STRLEN is 128 KiB per string, so pad with several
 * strings that together exceed AC_ENVIRON_BUF. */
#define PAD_STRS 3
#define PAD_LEN  (100 * 1024)

static char *make_pad(int idx)
{
    char *s = malloc(PAD_LEN + 16);
    int off;

    if (!s)
        return NULL;
    off = snprintf(s, 16, "AC_PAD%d=", idx);
    memset(s + off, 'x', PAD_LEN);
    s[off + PAD_LEN] = '\0';
    return s;
}

/* The line log_environ_observed() writes to stderr for an LD_PRELOAD value
 * of `len` bytes, or "" on error. */
static void logged_line(size_t len, int cut, char *out, size_t outlen)
{
    struct ac_prot_item item;
    char value[AC_LOGMSG_BUF];
    FILE *tmp = tmpfile();
    int saved = dup(STDERR_FILENO);
    size_t n = 0;

    out[0] = '\0';
    if (tmp && saved >= 0 && len < sizeof(value)) {
        memset(&item, 0, sizeof(item));
        item.pid = 4194304;
        memset(item.comm, 'c', sizeof(item.comm));
        memset(value, 'v', len);
        value[len] = '\0';
        fflush(stderr);
        dup2(fileno(tmp), STDERR_FILENO);
        log_environ_observed(&item, "LD_PRELOAD", value, cut, "note");
        fflush(stderr);
        dup2(saved, STDERR_FILENO);
        rewind(tmp);
        n = fread(out, 1, outlen - 1, tmp);
        out[n] = '\0';
    }
    if (saved >= 0)
        close(saved);
    if (tmp)
        fclose(tmp);
}

static void reap(pid_t pid)
{
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
}

/* The CLOEXEC pipe closes before the kernel has switched to the new image:
 * /proc/<pid>/environ may still show our own environment, and then reads as
 * empty until the new one is set up. Wait (up to 5 s) for `first`, the
 * child's first variable. */
static int wait_for_environ(pid_t pid, const char *first)
{
    size_t len = strlen(first) + 1;     /* with its NUL */
    char path[64], *buf = malloc(len);
    int tries, ok = 0;

    if (!buf)
        return -1;
    snprintf(path, sizeof(path), "/proc/%d/environ", (int)pid);
    for (tries = 0; !ok && tries < 5000; tries++) {
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        size_t got = 0;
        ssize_t n;

        if (fd >= 0) {
            while (got < len && (n = read(fd, buf + got, len - got)) > 0)
                got += (size_t)n;
            close(fd);
        }
        ok = got == len && memcmp(buf, first, len) == 0;
        if (!ok)
            usleep(1000);
    }
    free(buf);
    return ok ? 0 : -1;
}

/* Fork+exec /bin/sleep with exactly `envp`. Returns the child pid once it
 * has exec'd and its environment is readable, or -1. */
static pid_t spawn_with_env(char *const envp[])
{
    int pfd[2];
    pid_t pid;
    char c;

    if (pipe2(pfd, O_CLOEXEC) != 0)
        return -1;
    pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        char *const argv[] = { "sleep", "30", NULL };
        int devnull = open("/dev/null", O_WRONLY);

        /* ld.so complains about the (nonexistent) LD_PRELOAD object. */
        if (devnull >= 0)
            dup2(devnull, STDERR_FILENO);
        close(pfd[0]);
        execve("/bin/sleep", argv, envp);
        c = 1;
        (void)!write(pfd[1], &c, 1);
        _exit(127);
    }
    close(pfd[1]);
    if (read(pfd[0], &c, 1) != 0) {   /* exec failed */
        close(pfd[0]);
        waitpid(pid, NULL, 0);
        return -1;
    }
    close(pfd[0]);
    if (wait_for_environ(pid, envp[0]) != 0) {
        reap(pid);
        return -1;
    }
    return pid;
}

int main(void)
{
    char *pads[PAD_STRS];
    char *big_env[PAD_STRS + 3];
    char *small_env[] = { "LD_PRELOAD=/nonexistent/ac-test-small.so",
                          "VK_INSTANCE_LAYERS=VK_LAYER_AC_TEST_SMALL", NULL };
    char *big_nohit_env[PAD_STRS + 1];
    struct ac_environ_query q[2];
    char val[AC_ENVIRON_VAL_LEN];
    pid_t pid;
    enum ac_value_cut cut;
    int i, rc;

    /* The restricted process needs root: test/privsep_test.c covers it. */
    setenv("AC_PRIVSEP", "off", 1);
    for (i = 0; i < PAD_STRS; i++) {
        pads[i] = make_pad(i);
        if (!pads[i]) {
            fprintf(stderr, "FAIL: out of memory\n");
            return 1;
        }
    }

    /* --- Oversized environment, hits placed before the padding. --- */
    big_env[0] = "LD_PRELOAD=/nonexistent/ac-test-evil.so";
    big_env[1] = "VK_INSTANCE_LAYERS=VK_LAYER_AC_TEST_EVIL";
    for (i = 0; i < PAD_STRS; i++)
        big_env[2 + i] = pads[i];
    big_env[2 + PAD_STRS] = NULL;

    pid = spawn_with_env(big_env);
    CHECK(pid > 0, "spawned a child with an oversized environment");
    if (pid > 0) {
        rc = ac_read_ld_preload(pid, val, sizeof(val), &cut);
        CHECK(rc == 1, "truncated environ: LD_PRELOAD hit is still reported");
        CHECK(rc == 1 && strcmp(val, "/nonexistent/ac-test-evil.so") == 0,
              "truncated environ: LD_PRELOAD value is intact");
        CHECK(rc == 1 && cut == AC_CUT_NONE,
              "truncated environ: a value read in full is not flagged");

        memset(q, 0, sizeof(q));
        q[0].name = "VK_INSTANCE_LAYERS";
        q[1].name = "VK_LAYER_PATH";   /* not set */
        errno = 0;
        rc = ac_read_environ_vars(pid, q, 2);
        CHECK(rc == -1 && errno == EMSGSIZE,
              "truncated environ: reader still signals EMSGSIZE");
        CHECK(q[0].found &&
              strcmp(q[0].value, "VK_LAYER_AC_TEST_EVIL") == 0,
              "truncated environ: matched VK var is filled in");
        CHECK(!q[1].found,
              "truncated environ: unmatched VK var is not reported");
        CHECK(check_vk_layer_env(pid) == 1,
              "truncated environ: scan --check-vklayers reports the hit");
        reap(pid);
    }

    /* --- Oversized environment, no hit: stays inconclusive. --- */
    for (i = 0; i < PAD_STRS; i++)
        big_nohit_env[i] = pads[i];
    big_nohit_env[PAD_STRS] = NULL;

    pid = spawn_with_env(big_nohit_env);
    CHECK(pid > 0, "spawned a child with an oversized hit-free environment");
    if (pid > 0) {
        errno = 0;
        rc = ac_read_ld_preload(pid, val, sizeof(val), &cut);
        CHECK(rc == -1 && errno == EMSGSIZE,
              "truncated environ without LD_PRELOAD is inconclusive, "
              "not \"not set\"");
        CHECK(check_vk_layer_env(pid) == -1,
              "truncated environ without VK vars: scan is inconclusive");
        reap(pid);
    }

    /* --- Read limit falls inside the LD_PRELOAD value. --- */
    {
        /* Three pads put "LD_PRELOAD=" at CUT_AT bytes before the end of
         * what ac_read_environ_vars() reads (AC_ENVIRON_BUF - 1); a fourth
         * pad after it makes the environment overflow. Each pad is under
         * the kernel's 128 KiB per-string limit. */
        enum { CUT_AT = 20 };
        size_t start = (AC_ENVIRON_BUF - 1) - CUT_AT;
        size_t each = (start - 3) / 3;   /* string lengths, minus NULs */
        size_t lens[3] = { each, each, (start - 3) - 2 * each };
        char *cut_pads[3];
        char *cut_env[6];
        char expect[CUT_AT + 1];
        const char *full = "LD_PRELOAD=/nonexistent/ac-test-cut-at-the-boundary.so";

        for (i = 0; i < 3; i++) {
            cut_pads[i] = malloc(lens[i] + 1);
            if (!cut_pads[i]) {
                fprintf(stderr, "FAIL: out of memory\n");
                return 1;
            }
            memcpy(cut_pads[i], "AC_CUT=", 7);
            memset(cut_pads[i] + 7, 'y', lens[i] - 7);
            cut_pads[i][lens[i]] = '\0';
            cut_env[i] = cut_pads[i];
        }
        cut_env[3] = (char *)full;
        cut_env[4] = pads[0];
        cut_env[5] = NULL;
        /* What survives the cut: CUT_AT bytes of the entry, minus the name. */
        snprintf(expect, sizeof(expect), "%.*s", CUT_AT, full);

        pid = spawn_with_env(cut_env);
        CHECK(pid > 0, "spawned a child whose LD_PRELOAD straddles the read limit");
        if (pid > 0) {
            cut = AC_CUT_NONE;
            rc = ac_read_ld_preload(pid, val, sizeof(val), &cut);
            CHECK(rc == 1 && strcmp(val, expect + strlen("LD_PRELOAD=")) == 0,
                  "cut LD_PRELOAD: the prefix that was read is returned");
            CHECK(rc == 1 && cut == AC_CUT_READ,
                  "cut LD_PRELOAD: value is flagged as incomplete");
            reap(pid);
        }

        /* An entry of exactly CUT_AT bytes: only its NUL is past the limit. */
        cut_env[3] = (char *)"LD_PRELOAD=/ac-test.";
        pid = spawn_with_env(cut_env);
        CHECK(pid > 0 && strlen(cut_env[3]) == CUT_AT,
              "spawned a child whose LD_PRELOAD ends at the read limit");
        if (pid > 0) {
            cut = AC_CUT_READ;
            rc = ac_read_ld_preload(pid, val, sizeof(val), &cut);
            CHECK(rc == 1 && strcmp(val, "/ac-test.") == 0 && cut == AC_CUT_NONE,
                  "LD_PRELOAD ending at the limit is complete, not flagged");
            memset(q, 0, sizeof(q));
            q[0].name = "LD_PRELOAD";
            errno = 0;
            rc = ac_read_environ_vars(pid, q, 1);
            CHECK(rc == -1 && errno == EMSGSIZE,
                  "the rest of that environment still reads as truncated");
            reap(pid);
        }

        /* One byte longer: its last byte is past the limit. */
        cut_env[3] = (char *)"LD_PRELOAD=/ac-test.s";
        pid = spawn_with_env(cut_env);
        CHECK(pid > 0, "spawned a child whose LD_PRELOAD is one byte over");
        if (pid > 0) {
            cut = AC_CUT_NONE;
            rc = ac_read_ld_preload(pid, val, sizeof(val), &cut);
            CHECK(rc == 1 && strcmp(val, "/ac-test.") == 0 && cut == AC_CUT_READ,
                  "LD_PRELOAD one byte over the limit is flagged");
            reap(pid);
        }
        for (i = 0; i < 3; i++)
            free(cut_pads[i]);
    }

    /* --- The cut marker stays inside the log message. --- */
    {
        char line[2 * AC_LOGMSG_BUF];

        logged_line(AC_LOGMSG_BUF - 1, 1, line, sizeof(line));
        CHECK(strstr(line, "LD_PRELOAD [value cut off]=vvv") != NULL,
              "log: a cut value that fills the buffer keeps its marker");
        logged_line(AC_LOGMSG_BUF - 10, 0, line, sizeof(line));
        CHECK(strstr(line, "LD_PRELOAD [value cut off]=vvv") != NULL,
              "log: a complete value the log line cuts is marked");
        logged_line(40, 0, line, sizeof(line));
        CHECK(strstr(line, "LD_PRELOAD=vvv") != NULL &&
              strstr(line, "observed in environment -- note") != NULL,
              "log: a short complete value is logged whole, unmarked");
    }

    /* --- A complete read of a value longer than the value buffer. --- */
    {
        char longval[AC_ENVIRON_VAL_LEN + 64];
        char *long_env[] = { longval, NULL };

        memset(longval, 'z', sizeof(longval));
        memcpy(longval, "LD_PRELOAD=", 11);
        longval[sizeof(longval) - 1] = '\0';
        pid = spawn_with_env(long_env);
        CHECK(pid > 0, "spawned a child with a long LD_PRELOAD");
        if (pid > 0) {
            rc = ac_read_ld_preload(pid, val, sizeof(val), &cut);
            CHECK(rc == 1 && cut == AC_CUT_LENGTH,
                  "small environ: value longer than the buffer is flagged");
            reap(pid);
        }
    }

    /* --- Small environment: clean read. --- */
    pid = spawn_with_env(small_env);
    CHECK(pid > 0, "spawned a child with a small environment");
    if (pid > 0) {
        rc = ac_read_ld_preload(pid, val, sizeof(val), &cut);
        CHECK(rc == 1 && strcmp(val, "/nonexistent/ac-test-small.so") == 0,
              "small environ: LD_PRELOAD found");
        CHECK(rc == 1 && cut == AC_CUT_NONE,
              "small environ: complete value is not flagged");

        memset(q, 0, sizeof(q));
        q[0].name = "VK_INSTANCE_LAYERS";
        q[1].name = "VK_LAYER_PATH";
        rc = ac_read_environ_vars(pid, q, 2);
        CHECK(rc == 0 && q[0].found && !q[1].found,
              "small environ: complete read, set and unset vars correct");
        reap(pid);
    }

    for (i = 0; i < PAD_STRS; i++)
        free(pads[i]);

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    fprintf(stderr, "all checks passed\n");
    return 0;
}
