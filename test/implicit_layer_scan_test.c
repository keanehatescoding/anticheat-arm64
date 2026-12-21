/*
 * implicit_layer_scan_test.c -- regression tests for #171: the implicit
 * Vulkan-layer scan must not be made inconclusive (or silently incomplete)
 * by things the target process controls.
 *
 *  - a self-referencing symlink listed in VK_ADD_IMPLICIT_LAYER_PATH is
 *    skipped (ELOOP), like the loader does, and a layer in the next entry
 *    is still found.
 *  - a long-but-legitimate XDG_DATA_DIRS (> 512 bytes, as on NixOS) is
 *    read in full and its layer found.
 *  - more manifests than the scan can hold makes the scan inconclusive
 *    with a reason, instead of silently dropping the ones past the cap.
 *  - a search-path variable too long to read in full is inconclusive with
 *    a reason.
 *
 * Each case execs /bin/sleep with a crafted environment and runs the real
 * ac_scan_active_implicit_layers() against it. Needs no module and no root.
 *
 * Pulls anticheat_daemon.c in as-is (renaming its main() out of the way)
 * to test the real helpers, not duplicated copies.
 *
 * Build: make implicit-layer-scan-test
 */
#define main ac_daemon_unused_main
#include "../src/anticheat_daemon.c"
#undef main

#include <sys/wait.h>

/* Fixture paths are built from a mkdtemp() dir far shorter than PATH_MAX;
 * GCC can't see that bound (same suppression as the daemon's own path
 * joins). */
#pragma GCC diagnostic ignored "-Wformat-truncation"

static int failures;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s\n", msg); \
        failures++; \
    } else { \
        fprintf(stderr, "PASS: %s\n", msg); \
    } \
} while (0)

static char tmpdir[PATH_MAX];

/* Fork+exec /bin/sleep with exactly `envp`. Returns the child pid once it
 * has exec'd (the CLOEXEC pipe closes on a successful exec), or -1. */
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
    return pid;
}

static void reap(pid_t pid)
{
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
}

static int mkdir_p(const char *path)
{
    char buf[PATH_MAX];
    char *p;

    snprintf(buf, sizeof(buf), "%s", path);
    for (p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0700) != 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    return (mkdir(buf, 0700) != 0 && errno != EEXIST) ? -1 : 0;
}

static int write_manifest(const char *dir, const char *file, const char *name)
{
    char path[PATH_MAX];
    FILE *f;

    snprintf(path, sizeof(path), "%s/%s", dir, file);
    f = fopen(path, "w");
    if (!f)
        return -1;
    fprintf(f, "{\"file_format_version\":\"1.0.0\",\"layer\":{"
               "\"name\":\"%s\",\"type\":\"GLOBAL\","
               "\"library_path\":\"/nonexistent/%s.so\","
               "\"api_version\":\"1.3.0\",\"implementation_version\":\"1\","
               "\"description\":\"ac test\"}}\n", name, name);
    return fclose(f);
}

static int has_layer(const struct ac_implicit_layer *l, int n, const char *name)
{
    int i;

    for (i = 0; i < n; i++)
        if (strcmp(l[i].name, name) == 0)
            return 1;
    return 0;
}

/* Run the real scan against a child started with `envp`. */
static int scan_child(char *const envp[], struct ac_implicit_layer *out)
{
    pid_t pid = spawn_with_env(envp);
    int n;

    if (pid <= 0)
        return -100;
    n = ac_scan_active_implicit_layers(pid, out, AC_MAX_IMPLICIT_LAYERS);
    reap(pid);
    return n;
}

int main(void)
{
    static struct ac_implicit_layer layers[AC_MAX_IMPLICIT_LAYERS];
    char home[PATH_MAX], loop[PATH_MAX], evil[PATH_MAX], many[PATH_MAX];
    char xdg_root[PATH_MAX], xdg_layer_dir[PATH_MAX];
    static char env_home[PATH_MAX + 8], env_add[2 * PATH_MAX + 64];
    static char env_xdg[8192], env_long[AC_ENVIRON_VAL_LEN + 64];
    const char *base = getenv("TMPDIR");
    size_t off;
    int i, n;

    snprintf(tmpdir, sizeof(tmpdir), "%s/ac_ilscan_XXXXXX",
             base && base[0] ? base : "/tmp");
    if (!mkdtemp(tmpdir)) {
        fprintf(stderr, "FAIL: mkdtemp: %s\n", strerror(errno));
        return 1;
    }
    /* Physical path: /proc/<pid>/root resolves the target's view, so a
     * symlinked $TMPDIR must not matter. */
    {
        char real[PATH_MAX];

        if (realpath(tmpdir, real))
            snprintf(tmpdir, sizeof(tmpdir), "%s", real);
    }

    snprintf(home, sizeof(home), "%s/home", tmpdir);
    snprintf(loop, sizeof(loop), "%s/loop", tmpdir);
    snprintf(evil, sizeof(evil), "%s/evil", tmpdir);
    snprintf(many, sizeof(many), "%s/many", tmpdir);
    snprintf(xdg_root, sizeof(xdg_root), "%s/xdg", tmpdir);
    snprintf(xdg_layer_dir, sizeof(xdg_layer_dir),
             "%s/vulkan/implicit_layer.d", xdg_root);
    if (mkdir_p(home) || mkdir_p(evil) || mkdir_p(many) ||
        mkdir_p(xdg_layer_dir) || symlink(loop, loop) != 0 ||
        write_manifest(evil, "evil.json", "VK_LAYER_AC_TEST_EVIL") ||
        write_manifest(xdg_layer_dir, "xdg.json", "VK_LAYER_AC_TEST_XDG")) {
        fprintf(stderr, "FAIL: fixture setup: %s\n", strerror(errno));
        return 1;
    }
    for (i = 0; i <= AC_MAX_IMPLICIT_LAYERS; i++) {
        char file[32], name[64];

        snprintf(file, sizeof(file), "decoy%03d.json", i);
        snprintf(name, sizeof(name), "VK_LAYER_AC_TEST_DECOY_%03d", i);
        if (write_manifest(many, file, name)) {
            fprintf(stderr, "FAIL: fixture setup: %s\n", strerror(errno));
            return 1;
        }
    }
    snprintf(env_home, sizeof(env_home), "HOME=%s", home);

    /* --- ELOOP entry before a real layer directory. --- */
    snprintf(env_add, sizeof(env_add), "VK_ADD_IMPLICIT_LAYER_PATH=%s:%s",
             loop, evil);
    {
        char *envp[] = { env_home, env_add, NULL };

        n = scan_child(envp, layers);
        CHECK(n >= 0, "self-referencing symlink entry does not make the "
                      "scan inconclusive");
        CHECK(n >= 0 && has_layer(layers, n, "VK_LAYER_AC_TEST_EVIL"),
              "layer listed after the symlink-loop entry is found");
    }

    /* --- Long but legitimate XDG_DATA_DIRS (> 512 bytes). --- */
    /* Built with strncat-style appends (no snprintf-return arithmetic), so
     * the offset can never run past the buffer. */
    snprintf(env_xdg, sizeof(env_xdg), "XDG_DATA_DIRS=");
    for (i = 0; i < 40; i++) {
        char entry[64];

        snprintf(entry, sizeof(entry),
                 "/nix/store/ac-test-nonexistent-%02d/share:", i);
        off = strlen(env_xdg);
        snprintf(env_xdg + off, sizeof(env_xdg) - off, "%s", entry);
    }
    off = strlen(env_xdg);
    snprintf(env_xdg + off, sizeof(env_xdg) - off, "%s", xdg_root);
    CHECK(strlen(env_xdg) > 512, "XDG_DATA_DIRS fixture is over 512 bytes");
    {
        char *envp[] = { env_home, env_xdg, NULL };

        n = scan_child(envp, layers);
        CHECK(n >= 0, "long XDG_DATA_DIRS is read in full, not inconclusive");
        CHECK(n >= 0 && has_layer(layers, n, "VK_LAYER_AC_TEST_XDG"),
              "layer under the last XDG_DATA_DIRS entry is found");
    }

    /* --- More manifests than the scan can hold. --- */
    snprintf(env_add, sizeof(env_add), "VK_ADD_IMPLICIT_LAYER_PATH=%s:%s",
             many, evil);
    {
        char *envp[] = { env_home, env_add, NULL };

        n = scan_child(envp, layers);
        CHECK(n == -1, "manifest overflow makes the scan inconclusive, not "
                       "silently truncated");
        CHECK(n == -1 && strstr(g_implicit_scan_why, "manifests") != NULL,
              "manifest overflow reports a reason");
    }

    /* --- Search-path variable too long to read in full. --- */
    snprintf(env_long, sizeof(env_long), "VK_ADD_IMPLICIT_LAYER_PATH=");
    off = strlen(env_long);
    while (off < sizeof(env_long) - 2)
        env_long[off++] = 'a';
    env_long[off] = '\0';
    {
        char *envp[] = { env_home, env_long, NULL };

        n = scan_child(envp, layers);
        CHECK(n == -1, "over-long search-path variable is inconclusive");
        CHECK(n == -1 && strstr(g_implicit_scan_why, "too long") != NULL,
              "over-long search-path variable reports a reason");
    }

    /* Cleanup (best effort). */
    {
        char cmd[PATH_MAX + 16];

        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmpdir);
        (void)!system(cmd);
    }

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    fprintf(stderr, "all checks passed\n");
    return 0;
}
