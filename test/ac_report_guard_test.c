/*
 * ac_report_guard_test.c -- regression test for the plaintext-key
 * delivery guard in ac_report(): AC_REPORT_KEY is a bearer token, so a
 * non-loopback plain-HTTP (TCP) AC_REPORT_URL must not receive it unless
 * the operator explicitly opts in with AC_REPORT_ALLOW_PLAINTEXT=1.
 *
 * The existing ac_report() tests (ac_report_url_test.c,
 * ac_report_cooldown_test.c, daemon_reporting_test.c) drive loopback
 * fixtures, which the guard always permits; this test pulls
 * anticheat_daemon.c in directly and exercises remote refusal, the exact
 * "1" override, the Unix-socket bypass, warn-once suppression, and that
 * refusal leaves ac_report_consec_fail / ac_report_cooldown_until
 * untouched.
 *
 * Network operations are stubbed at the linker level (-Wl,--wrap=...) so
 * permitted paths cannot send test credentials externally: socket() is
 * forced to fail, connect()/send()/sendto()/sendmsg() are no-ops, and a
 * permitted test asserts no payload was ever emitted. A remote host that
 * is not a literal IP would otherwise reach DNS; tests use the
 * non-routable TEST-NET-1 literal 192.0.2.1, and no name resolution
 * happens for literals.
 *
 * Build: make ac-report-guard-test
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <netdb.h>

#define main ac_daemon_unused_main
#include "../src/anticheat_daemon.c"
#undef main

/* ---- stubbed network ---- */
static int wrap_socket_calls;
static int wrap_connect_calls;
static int wrap_send_calls;

int __wrap_socket(int domain, int type, int protocol)
{
    (void)domain; (void)type; (void)protocol;
    wrap_socket_calls++;
    return -1;   /* no real socket is ever created */
}

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    (void)fd; (void)addr; (void)len;
    wrap_connect_calls++;
    return -1;   /* never reach a peer */
}

ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags)
{
    (void)fd; (void)buf; (void)len; (void)flags;
    wrap_send_calls++;
    return -1;   /* nothing is ever transmitted */
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *dest, socklen_t dlen)
{
    (void)fd; (void)buf; (void)len; (void)flags; (void)dest; (void)dlen;
    wrap_send_calls++;
    return -1;
}

ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags)
{
    (void)fd; (void)msg; (void)flags;
    wrap_send_calls++;
    return -1;
}

static int failures;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s\n", msg); \
        failures++; \
    } else { \
        fprintf(stderr, "PASS: %s\n", msg); \
    } \
} while (0)

#define REMOTE_URL "192.0.2.1:8787"   /* TEST-NET-1, no DNS, non-routable */

static void reset_report_state(void)
{
    ac_report_consec_fail = 0;
    ac_report_cooldown_until.tv_sec = 0;
    ac_report_cooldown_until.tv_nsec = 0;
    ac_report_plaintext_warned = 0;
    wrap_socket_calls = 0;
    wrap_connect_calls = 0;
    wrap_send_calls = 0;
}

/* Run ac_report() once with `url` + `key`, capturing stderr. Returns the
 * captured stderr in capbuf (NUL-terminated) when capbuf/caplen are
 * non-NULL. */
static void run_report(const char *url, const char *key,
                       const char *override, char *capbuf, size_t caplen)
{
    int saved_stderr;
    FILE *cap;

    setenv("AC_REPORT_URL", url, 1);
    setenv("AC_REPORT_KEY", key, 1);
    if (override)
        setenv("AC_REPORT_ALLOW_PLAINTEXT", override, 1);
    else
        unsetenv("AC_REPORT_ALLOW_PLAINTEXT");

    saved_stderr = dup(STDERR_FILENO);
    cap = tmpfile();
    if (saved_stderr >= 0 && cap != NULL) {
        fflush(stderr);
        dup2(fileno(cap), STDERR_FILENO);
        ac_report("TEST", "detail");
        fflush(stderr);
        dup2(saved_stderr, STDERR_FILENO);
        if (capbuf && caplen) {
            size_t n;
            rewind(cap);
            n = fread(capbuf, 1, caplen - 1, cap);
            capbuf[n] = '\0';
        }
    } else {
        ac_report("TEST", "detail");
    }
    if (cap) fclose(cap);
    if (saved_stderr >= 0) close(saved_stderr);
}

int main(void)
{
    char capbuf[4096];

    /* 1. remote plain-HTTP + key, no opt-in -> refused, no network, no
     *    state change, one warning. */
    reset_report_state();
    memset(capbuf, 0, sizeof(capbuf));
    run_report(REMOTE_URL, "secret-test-token", NULL,
               capbuf, sizeof(capbuf));
    CHECK(strstr(capbuf, "refusing to send AC_REPORT_KEY") != NULL,
          "remote plain HTTP with a key warns about refusal");
    CHECK(strstr(capbuf, "AC_REPORT_ALLOW_PLAINTEXT=1") != NULL,
          "refusal names the explicit opt-in override");
    CHECK(wrap_socket_calls == 0 && wrap_connect_calls == 0 &&
          wrap_send_calls == 0,
          "refused remote request creates no socket and sends nothing");
    CHECK(ac_report_consec_fail == 0,
          "refusal leaves the consecutive-failure counter unchanged");
    CHECK(ac_report_cooldown_until.tv_sec == 0 &&
          ac_report_cooldown_until.tv_nsec == 0,
          "refusal does not arm the cooldown");

    /* 2. warning suppressed after the first refusal (latch). */
    memset(capbuf, 0, sizeof(capbuf));
    run_report(REMOTE_URL, "secret-test-token", NULL,
               capbuf, sizeof(capbuf));
    CHECK(ac_report_plaintext_warned == 1,
          "warn-once latch is set after the first refusal");
    CHECK(strstr(capbuf, "refusing to send AC_REPORT_KEY") == NULL,
          "a second remote refusal does not warn again");

    /* 3. exact "1" override permits; network is still stubbed. */
    reset_report_state();
    memset(capbuf, 0, sizeof(capbuf));
    run_report(REMOTE_URL, "secret-test-token", "1",
               capbuf, sizeof(capbuf));
    CHECK(strstr(capbuf, "refusing to send AC_REPORT_KEY") == NULL,
          "AC_REPORT_ALLOW_PLAINTEXT=1 overrides the refusal");
    /* absence of a refusal message does not establish acceptance:
     * prove the permitted case proceeded past the guard. With the
     * failing network stubs, consec_fail==1 means delivery was
     * attempted and reached failure handling. */
    CHECK(ac_report_consec_fail == 1,
          "override case proceeds past the guard to delivery handling");
    CHECK(wrap_send_calls == 0,
          "even when permitted, no test credentials are sent externally");

    /* only exactly "1" overrides; other values still refuse */
    {
        const char *not_one[] = {
            "0", "true", "TRUE", "yes", "01", "1 ", " 1", "", NULL
        };
        int ok = 1;

        for (const char **v = not_one; *v; v++) {
            reset_report_state();
            memset(capbuf, 0, sizeof(capbuf));
            run_report(REMOTE_URL, "secret-test-token", *v,
                       capbuf, sizeof(capbuf));
            if (strstr(capbuf, "refusing to send AC_REPORT_KEY") == NULL) {
                fprintf(stderr,
                        "override value '%s' should not bypass the guard\n",
                        *v);
                ok = 0;
            }
        }
        CHECK(ok, "only an exact '1' override bypasses the refusal");
    }

    /* 4. unix:// bypasses the plaintext guard regardless of key. */
    reset_report_state();
    memset(capbuf, 0, sizeof(capbuf));
    run_report("unix:///run/anticheat/ac_server.sock", "secret-test-token",
               NULL, capbuf, sizeof(capbuf));
    CHECK(strstr(capbuf, "refusing to send AC_REPORT_KEY") == NULL,
          "unix-socket destination bypasses the plaintext-key guard");
    /* positive progress: permitted, not silently dropped. With the
     * failing network stubs, consec_fail==1 means delivery was
     * attempted and reached failure handling. */
    CHECK(ac_report_consec_fail == 1,
          "unix-socket case proceeds past the guard to delivery handling");
    CHECK(wrap_socket_calls == 1,
          "unix-socket permitted path attempts socket creation once");
    CHECK(wrap_send_calls == 0,
          "unix-socket permitted path sends nothing when stubbed");

    /* 5. loopback TCP is always allowed (no override needed). */
    reset_report_state();
    memset(capbuf, 0, sizeof(capbuf));
    run_report("127.0.0.1:8787", "secret-test-token", NULL,
               capbuf, sizeof(capbuf));
    CHECK(strstr(capbuf, "refusing to send AC_REPORT_KEY") == NULL,
          "loopback destination is not refused");
    /* positive progress: permitted, not silently dropped. With the
     * failing network stubs, consec_fail==1 means delivery was
     * attempted and reached failure handling. */
    CHECK(ac_report_consec_fail == 1,
          "loopback case proceeds past the guard to delivery handling");
    CHECK(wrap_send_calls == 0,
          "loopback permitted path sends nothing when stubbed");

    /* reset_report_state must leave no test pollution */
    reset_report_state();
    unsetenv("AC_REPORT_URL");
    unsetenv("AC_REPORT_KEY");
    unsetenv("AC_REPORT_ALLOW_PLAINTEXT");

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    fprintf(stderr, "all checks passed\n");
    return 0;
}
