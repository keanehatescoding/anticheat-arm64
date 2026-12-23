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
 *  - layers found before the scan became inconclusive are still returned.
 *  - a directory with too many entries, or too many files that are not
 *    layers, stops the scan at a fixed limit.
 *  - a path the loader can open is scanned even when it is already at the
 *    kernel's path-length or symlink limit.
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

#include <ftw.h>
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

static int remove_entry(const char *path, const struct stat *st, int type,
                        struct FTW *ftw)
{
    (void)st;
    (void)type;
    (void)ftw;
    return remove(path);
}

/* `n` empty files in `dir`, named with `suffix`. */
static int make_files(const char *dir, int n, const char *suffix)
{
    char path[PATH_MAX];
    int i, fd;

    for (i = 0; i < n; i++) {
        snprintf(path, sizeof(path), "%s/f%05d%s", dir, i, suffix);
        fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd < 0)
            return -1;
        close(fd);
    }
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

    /* --- What was found before an overflow is still returned. --- */
    snprintf(env_add, sizeof(env_add), "VK_ADD_IMPLICIT_LAYER_PATH=%s:%s",
             evil, many);
    {
        char *envp[] = { env_home, env_add, NULL };

        n = scan_child(envp, layers);
        CHECK(n == -1 && has_layer(layers, (int)g_implicit_scan_partial,
                                   "VK_LAYER_AC_TEST_EVIL"),
              "a layer found before the overflow is still returned");
    }

    /* --- Work limits. --- */
    {
        char crowd[PATH_MAX], junk[PATH_MAX];
        char *envp[] = { env_home, env_add, NULL };

        snprintf(crowd, sizeof(crowd), "%s/crowd", tmpdir);
        snprintf(junk, sizeof(junk), "%s/junk", tmpdir);
        CHECK(mkdir_p(crowd) == 0 && mkdir_p(junk) == 0 &&
              make_files(crowd, AC_IMPLICIT_SCAN_MAX_ENTRIES, ".txt") == 0 &&
              make_files(junk, AC_IMPLICIT_SCAN_MAX_MANIFESTS + 1,
                         ".json") == 0, "work-limit fixtures");
        snprintf(env_add, sizeof(env_add), "VK_ADD_IMPLICIT_LAYER_PATH=%s:%s",
                 evil, crowd);
        n = scan_child(envp, layers);
        CHECK(n == -1 && strstr(g_implicit_scan_why, "entries") != NULL &&
              has_layer(layers, (int)g_implicit_scan_partial,
                        "VK_LAYER_AC_TEST_EVIL"),
              "too many directory entries stop the scan with a reason");
        snprintf(env_add, sizeof(env_add), "VK_ADD_IMPLICIT_LAYER_PATH=%s:%s",
                 evil, junk);
        n = scan_child(envp, layers);
        CHECK(n == -1 && strstr(g_implicit_scan_why, "files") != NULL &&
              has_layer(layers, (int)g_implicit_scan_partial,
                        "VK_LAYER_AC_TEST_EVIL"),
              "too many non-layer .json files stop the scan with a reason");
    }

    /* --- Paths exactly at the kernel's limits, which the loader opens. --- */
    {
        char deep[PATH_MAX], link_to[PATH_MAX], link_at[PATH_MAX];
        struct stat st;
        char *envp[] = { env_home, env_add, NULL };

        /* Leaves room for "/a.json" and nothing like a /proc prefix. */
        snprintf(deep, sizeof(deep), "%s", tmpdir);
        while ((off = strlen(deep)) < PATH_MAX - 11) {
            size_t part = PATH_MAX - 11 - off;

            if (part > 201)
                part = part < 203 ? 100 : 201;
            deep[off] = '/';
            memset(deep + off + 1, 'd', part - 1);
            deep[off + part] = '\0';
        }
        CHECK(mkdir_p(deep) == 0 &&
              write_manifest(deep, "a.json", "VK_LAYER_AC_TEST_DEEP") == 0,
              "path-length fixture");
        snprintf(env_add, sizeof(env_add), "VK_ADD_IMPLICIT_LAYER_PATH=%s", deep);
        n = scan_child(envp, layers);
        CHECK(n >= 0 && has_layer(layers, n, "VK_LAYER_AC_TEST_DEEP"),
              "layer in a directory at the path-length limit is found");

        /* 40 symlinks in a row is the most the kernel follows. */
        snprintf(link_at, sizeof(link_at), "%s", evil);
        for (i = 0; i < 40; i++) {
            snprintf(link_to, sizeof(link_to), "%s", link_at);
            snprintf(link_at, sizeof(link_at), "%s/link%02d", tmpdir, i);
            if (symlink(link_to, link_at) != 0)
                break;
        }
        CHECK(i == 40 && stat(link_at, &st) == 0, "symlink-chain fixture");
        snprintf(env_add, sizeof(env_add), "VK_ADD_IMPLICIT_LAYER_PATH=%s",
                 link_at);
        n = scan_child(envp, layers);
        CHECK(n >= 0 && has_layer(layers, n, "VK_LAYER_AC_TEST_EVIL"),
              "layer behind the longest allowed symlink chain is found");
    }

    /* --- Partial scans in the periodic check. --- */
    {
        struct ac_prot_item item;
        struct ac_implicit_layer_id id[2];
        struct ac_implicit_layer_baseline *b = &g_implicit_layer_baseline[0];

        memset(&item, 0, sizeof(item));
        memset(id, 0, sizeof(id));
        item.pid = 4194304;
        snprintf(id[0].name, sizeof(id[0].name), "A");
        snprintf(id[1].name, sizeof(id[1].name), "B");
        check_implicit_layers_partial(&item, 7, id, 2, "A, B");
        CHECK(!b->in_use, "a partial scan does not create a baseline");
        b->in_use = b->have_starttime = 1;
        b->pid = item.pid;
        b->starttime = 7;
        ac_implicit_baseline_store(b, id, 1);
        check_implicit_layers_partial(&item, 7, id, 2, "A, B");
        CHECK(b->nunknown == 2 && strcmp(b->ids[1].name, "B") == 0,
              "a partial scan adds a new layer to the baseline");
        check_implicit_layers_partial(&item, 7, id, 1, "A");
        CHECK(b->nunknown == 2, "a partial scan removes nothing from it");
        memset(b, 0, sizeof(*b));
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

    CHECK(nftw(tmpdir, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0,
          "fixtures removed");

    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    fprintf(stderr, "all checks passed\n");
    return 0;
}
