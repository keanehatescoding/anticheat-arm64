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
 *  - a manifest we can't open, or too large to read in full, is
 *    inconclusive; one the loader can't open either is skipped.
 *  - absolute symlinks and ".." are followed inside the target's root,
 *    from a working directory of any depth.
 *  - a path through a symlink in /proc is inconclusive even when it leads
 *    nowhere for the daemon; dangling links and loops are still skipped.
 *  - a new layer seen by partial scans is logged once, even when the
 *    baseline is full, and not again by the next complete scan.
 *  - a search-path variable too long to read in full is inconclusive with
 *    a reason.
 *  - a manifest can't make us look up another disable variable than the
 *    loader does, which would hide its layer.
 *  - every layer in a manifest is found, and member names the loader reads
 *    but we can't make the scan inconclusive.
 *  - XDG variables are split and joined as the loader does it: a .json
 *    entry is a manifest, and a path that gets too long is not cut short.
 *
 * Each case execs /bin/sleep with a crafted environment and runs the real
 * ac_scan_active_implicit_layers() against it. Needs no module and no root.
 *
 * Pulls anticheat_daemon.c in as-is (renaming its main() out of the way)
 * to test the real helpers, not duplicated copies.
 *
 * Build: make implicit-layer-scan-test
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <sys/inotify.h>
#include <sys/ioctl.h>

/* Stands in for the module, so that the periodic check can run. */
static int test_ioctl(int fd, unsigned long req, void *arg);
#define ioctl(fd, req, arg) test_ioctl(fd, req, arg)
#define main ac_daemon_unused_main
#include "../src/anticheat_daemon.c"
#undef main
#undef ioctl

#include <ftw.h>
#include <sys/resource.h>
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

static struct ac_prot_item listed;     /* the one protected process */

static int test_ioctl(int fd, unsigned long req, void *arg)
{
    struct ac_prot_list *pl = arg;

    (void)fd;
    if (req != AC_IOCTL_LIST_PROTECTED) {
        errno = ENOTTY;
        return -1;
    }
    pl->count = 1;
    pl->items[0] = listed;
    return 0;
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

/* A manifest whose file is exactly `size` bytes, padded at the end. */
static int write_padded_manifest(const char *dir, const char *name, long size)
{
    char path[PATH_MAX];
    FILE *f;
    long at;

    if (write_manifest(dir, "big.json", name) != 0)
        return -1;
    snprintf(path, sizeof(path), "%s/big.json", dir);
    f = fopen(path, "a");
    if (!f)
        return -1;
    for (at = ftell(f); at >= 0 && at < size; at++)
        if (fputc(' ', f) == EOF)
            break;
    return fclose(f) == 0 && at >= size ? 0 : -1;
}

/* Run the directory scan alone, with `root` as the target's root. */
static struct ac_implicit_scan scan_in_root(const char *root, const char *dir,
                                            struct ac_implicit_layer *out)
{
    struct ac_implicit_scan s = { .layers = out };
    struct ac_target_fs t = { .pid = getpid(), .cwdfd = -1 };

    t.rootfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    g_implicit_scan_why = "";
    if (t.rootfd < 0)
        s.incomplete = s.stop = 1;
    else
        ac_scan_implicit_layer_dir(&t, dir, &s);
    ac_implicit_scan_flush(&s);
    if (t.rootfd >= 0)
        close(t.rootfd);
    return s;
}

/* scan_in_root("/", dir) with only `nfds` (at most 7) free file
 * descriptors. */
static struct ac_implicit_scan scan_with_fds(const char *dir, int nfds,
                                             struct ac_implicit_layer *out)
{
    struct ac_implicit_scan s = { .incomplete = 0 };
    struct rlimit saved, low;
    int fds[8], i;

    /* The descriptor after the last one allowed is the new limit. */
    for (i = 0; i <= nfds; i++)
        fds[i] = open("/", O_PATH | O_CLOEXEC);
    i = fds[nfds];
    if (i < 0 || getrlimit(RLIMIT_NOFILE, &saved) != 0)
        return s;
    low = saved;
    low.rlim_cur = (rlim_t)i;
    for (i = 0; i <= nfds; i++)
        close(fds[i]);
    if (setrlimit(RLIMIT_NOFILE, &low) != 0)
        return s;
    s = scan_in_root("/", dir, out);
    (void)setrlimit(RLIMIT_NOFILE, &saved);
    return s;
}

/* The same for a relative `path`, from the working directory `cwd`. */
static struct ac_implicit_scan scan_from(const char *root, const char *cwd,
                                         const char *path,
                                         struct ac_implicit_layer *out)
{
    struct ac_implicit_scan s = { .layers = out };
    struct ac_target_fs t = { .pid = getpid() };

    t.rootfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    t.cwdfd = open(cwd, O_PATH | O_DIRECTORY | O_CLOEXEC);
    g_implicit_scan_why = "";
    if (t.rootfd < 0 || t.cwdfd < 0)
        s.incomplete = s.stop = 1;
    else
        ac_scan_implicit_layer_dir(&t, path, &s);
    ac_implicit_scan_flush(&s);
    if (t.rootfd >= 0)
        close(t.rootfd);
    if (t.cwdfd >= 0)
        close(t.cwdfd);
    return s;
}

/* Enter a new directory "end" whose path is `len` bytes, below tmpdir.
 * Returns how many directories were made, or -1. */
static int enter_deep_dir(size_t len)
{
    size_t left = len - strlen(tmpdir) - strlen("/end");
    char name[NAME_MAX + 1];
    int made = 0;

    if (chdir(tmpdir) != 0)
        return -1;
    while (left > 0) {
        size_t n = left > 201 ? 200 : left - 1;

        if (left - n - 1 == 1)      /* no room for a name after this one */
            n--;
        memset(name, 'w', n);
        name[n] = '\0';
        if (mkdir(name, 0700) != 0 || chdir(name) != 0)
            return -1;
        left -= n + 1;
        made++;
    }
    if (mkdir("end", 0700) != 0 || chdir("end") != 0)
        return -1;
    return made + 1;
}

/* Remove what enter_deep_dir() made, from the bottom up. */
static int leave_deep_dir(int made)
{
    char path[PATH_MAX];

    while (made-- > 0) {
        const char *name;

        if (!getcwd(path, sizeof(path)) || chdir("..") != 0)
            return -1;
        name = strrchr(path, '/') + 1;
        if (rmdir(name) != 0)
            return -1;
    }
    return 0;
}

static char logged[16384];      /* what partial_log_lines() last saw */

/* Lines logged by one periodic check, or for ids[0..n) by
 * check_implicit_layers_partial() when `item` is not NULL. */
static int partial_log_lines(const struct ac_prot_item *item,
                             const struct ac_implicit_layer_id *ids,
                             unsigned int n)
{
    FILE *f = tmpfile();
    int saved = dup(STDERR_FILENO), c, lines = 0;
    size_t n_logged = 0;

    if (!f || saved < 0)
        return -1;
    fflush(stderr);
    dup2(fileno(f), STDERR_FILENO);
    if (item)
        check_implicit_layers_partial(item, 7, ids, n);
    else
        check_implicit_layers_periodic();
    fflush(stderr);
    dup2(saved, STDERR_FILENO);
    close(saved);
    rewind(f);
    while ((c = fgetc(f)) != EOF) {
        lines += c == '\n';
        if (n_logged < sizeof(logged) - 1)
            logged[n_logged++] = (char)c;
    }
    logged[n_logged] = '\0';
    fclose(f);
    return lines;
}

#define T_NAME    "\"name\":\"VK_LAYER_T\""
#define T_LIB     "\"library_path\":\"/t.so\""
#define T_LAYER   T_NAME "," T_LIB
#define T_DIS(v)  "\"disable_environment\":{\"" v "\":\"1\"}"
#define T_K50     "KKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKK"
#define T_K255    T_K50 T_K50 T_K50 T_K50 T_K50 "KKKKK"

/* `honoured` is the variable that counts; NULL for none, so that the layer is
 * always reported. A plain text search finds one in every case. */
static void test_disable_variable(void)
{
    static const struct {
        const char *what, *json, *honoured;
    } t[] = {
        { "a plain one", "{\"layer\":{" T_LAYER "," T_DIS("OFF") "}}", "OFF" },
        { "one before the name", "{\"layer\":{" T_DIS("OFF") "," T_LAYER "}}",
          "OFF" },
        { "one in a \"layers\" array", "{\"file_format_version\":\"1.1.2\","
          "\"layers\" : [ {" T_LAYER " , " T_DIS("OFF") " } ] }", "OFF" },
        { "one among other fields", "{\"file_format_version\":\"1.0.0\","
          "\"layer\":{\"description\":\"a \\\"b\\\" {[\",\"functions\":{"
          "\"name\":\"x\"},\"instance_extensions\":[{\"name\":\"y\"}]," T_LAYER
          ",\"enable_environment\":{\"ON\":\"1\"}," T_DIS("OFF") "}}", "OFF" },
        { "255 bytes", "{\"layer\":{" T_LAYER "," T_DIS(T_K255) "}}", T_K255 },
        { "the first of two variables", "{\"layer\":{" T_LAYER ","
          "\"disable_environment\":{\"OFF\":\"1\",\"B\":\"1\"}}}", "OFF" },
        { "anything after the end is ignored", "{\"layer\":{" T_LAYER ","
          T_DIS("OFF") "}}{" T_DIS("SET") "}", "OFF" },

        { "256 bytes", "{\"layer\":{" T_LAYER "," T_DIS(T_K255 "K") "}}", NULL },
        { "an escape", "{\"layer\":{" T_LAYER "," T_DIS("X\\u0041") "}}", NULL },
        { "an escaped member name", "{\"layer\":{" T_LAYER ","
          "\"disable\\u005fenvironment\":{\"OFF\":\"1\"}," T_DIS("SET") "}}",
          NULL },
        { "one in an object before the layer", "{\"x\":{" T_DIS("SET") "},"
          "\"layer\":{" T_LAYER "," T_DIS("OFF") "}}", NULL },
        { "one in an object after the layer", "{\"layer\":{" T_LAYER "},"
          "\"x\":{" T_DIS("SET") "}}", NULL },
        { "one deeper in the layer", "{\"layer\":{\"x\":{" T_DIS("SET") "},"
          T_LAYER "}}", NULL },
        { "one outside the layer", "{" T_DIS("SET") ",\"layer\":{" T_LAYER "}}",
          NULL },
        { "one after an escaped quote", "{\"layer\":{\"q\\\""
          "disable_environment\":{\"SET\":\"1\"}," T_LAYER "}}", NULL },
        { "a repeated one", "{\"layer\":{" T_LAYER "," T_DIS("OFF") ","
          T_DIS("SET") "}}", NULL },
        { "one repeated in another case", "{\"layer\":{" T_LAYER ","
          "\"Disable_Environment\":{\"OFF\":\"1\"}," T_DIS("SET") "}}", NULL },
        { "a second layer in the array", "{\"layers\":[{" T_LAYER "},{"
          T_LAYER "," T_DIS("SET") "}]}", NULL },
        { "a repeated \"layer\"", "{\"layer\":{" T_LAYER "},\"layer\":{"
          T_DIS("SET") "}}", NULL },
        { "\"layers\" that is an object", "{\"layers\":{\"a\":{" T_LAYER ","
          T_DIS("SET") "}}}", NULL },
        { "both \"layer\" and \"layers\"", "{\"layer\":{" T_LAYER ","
          T_DIS("SET") "},\"layers\":[]}", NULL },
        { "a repeated name", "{\"layer\":{" T_NAME "," T_LAYER ","
          T_DIS("SET") "}}", NULL },
        { "a name with an escape", "{\"layer\":{\"name\":\"A\\u0042\"," T_LIB
          "," T_DIS("SET") "}}", NULL },
        { "a manifest cut short", "{\"layer\":{" T_LAYER "," T_DIS("SET") "}",
          NULL },
    };
    struct ac_manifest_layers m;
    const struct ac_implicit_layer *l = &m.layer[0];
    char msg[128], nul[256];
    size_t i, n;

    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        ac_parse_layer_manifest(t[i].json, strlen(t[i].json), &m);
        snprintf(msg, sizeof(msg), "disable variable %s: %s",
                 t[i].honoured ? "honoured" : "ignored", t[i].what);
        CHECK(m.count && strcmp(l->disable_env,
                              t[i].honoured ? t[i].honoured : "") == 0, msg);
    }
    /* The loader's whitespace includes bytes that isspace() doesn't. */
    static const char ctrl[] = "{\"layer\"\001:\002{" T_LAYER ","
        "\"disable_environment\"\003:{\"OFF\"\004:\"1\"}}}";
    /* The same around the fields of a manifest that isn't plain. */
    static const char ctrl_odd[] = "{\"layer\":{\"name\"\001:\002\"VK_LAYER_T\","
        "\"library_path\"\003:\004\"/t.so\"," T_DIS("X\\u0041") "}}";
    ac_parse_layer_manifest(ctrl, sizeof(ctrl) - 1, &m);
    CHECK(m.count && strcmp(l->disable_env, "OFF") == 0,
          "disable variable honoured: control characters between tokens");
    ac_parse_layer_manifest(ctrl_odd, sizeof(ctrl_odd) - 1, &m);
    CHECK(m.count && strcmp(l->name, "VK_LAYER_T") == 0 &&
          strcmp(l->library_path, "/t.so") == 0 && !l->disable_env[0],
          "control characters don't hide the layer of an unusual manifest");
    n = (size_t)snprintf(nul, sizeof(nul), "{\"layer\":{" T_LAYER ","
                         T_DIS("SET") "}} ");
    nul[n - 1] = '\0';
    ac_parse_layer_manifest(nul, n, &m);
    CHECK(m.count && !l->disable_env[0], "disable variable ignored: a NUL byte");
}

#define T_L(n)       "{\"name\":\"" n "\",\"library_path\":\"/" n ".so\"}"
#define T_LD(n, v)   "{\"name\":\"" n "\",\"library_path\":\"/" n ".so\"," \
                     T_DIS(v) "}"
#define T_V(v)       "\"file_format_version\":\"" v "\","

/* `want` is each layer's name, with "!" if it has no library path, ":" and its
 * disable variable if that counts, and "?" at the end if there may be more. */
static void test_manifest_layers(void)
{
    static const struct {
        const char *what, *json, *want;
    } t[] = {
        { "two in an array", "{" T_V("1.0.1") "\"layers\":[" T_L("A") ","
          T_L("B") "]}", "A B " },
        { "each with its own disable variable", "{" T_V("1.0.1") "\"layers\":["
          T_LD("A", "X") "," T_L("B") "," T_LD("C", "Y") "]}", "A:X B C:Y " },
        { "an odd one among them", "{\"layers\":[" T_LD("A", "X") ",{\"NAME\":"
          "\"B\",\"library_path\":\"/B.so\"}]}", "A B " },
        { "members after \"layer\"", "{" T_V("1.0.0") "\"layer\":"
          T_LD("A", "X") ",\"x\":" T_L("B") ",\"layer\":" T_L("C") "}",
          "A B C " },
        { "\"layers\" that is an object", "{\"layers\":{\"x\":" T_L("A")
          ",\"y\":" T_L("B") "}}", "A B " },
        { "\"Layers\" and \"LAYER\"", "{\"Layers\":[" T_L("A") "],\"LAYER\":"
          T_L("B") "}", "A B " },
        { "members in another case", "{\"layer\":{\"NAME\":\"A\","
          "\"Library_Path\":\"/A.so\"}}", "A " },
        { "the first of repeated members", "{\"layer\":{\"Name\":\"A\",\"name\":"
          "\"B\",\"LIBRARY_PATH\":\"/A.so\",\"library_path\":\"/B.so\"}}",
          "A " },
        { "names and paths from the same layer", "{\"layers\":[{\"name\":\"A\"},"
          "{\"library_path\":\"/B.so\"}," T_L("C") "]}", "C " },
        { "names outside the layer", "{\"name\":\"A\",\"layer\":{\"functions\":"
          "{\"name\":\"B\",\"library_path\":\"/B.so\"},\"name\":\"C\","
          "\"library_path\":\"/C.so\"}}", "C " },
        { "after a byte order mark", "\xEF\xBB\xBF{\"layer\":" T_L("A") "}",
          "A " },
        { "an escaped \"name\"", "{\"layer\":{\"n\\u0061me\":\"A\","
          "\"library_path\":\"/A.so\"}}", "?" },
        { "an escaped \"library_path\"", "{\"layers\":[" T_L("A") ",{\"name\":"
          "\"B\",\"librar\\u0079_path\":\"/B.so\"}]}", "A ?" },
        { "an escaped \"layers\"", "{\"l\\u0061yers\":[" T_L("A") "]}", "?" },
        { "an escape elsewhere", "{\"layer\":{\"functions\":{\"\\u0061\":\"b\"},"
          "\"description\":\"\\u0061\",\"name\":\"A\",\"library_path\":"
          "\"/A.so\"}}", "A " },
        { "as many as fit", "{\"layers\":[" T_L("1") "," T_L("2") "," T_L("3")
          "," T_L("4") "," T_L("5") "," T_L("6") "," T_L("7") "," T_L("8")
          "]}", "1 2 3 4 5 6 7 8 " },
        { "one more", "{\"layers\":[" T_L("1") "," T_L("2") "," T_L("3")
          "," T_L("4") "," T_L("5") "," T_L("6") "," T_L("7") "," T_L("8")
          "," T_L("9") "]}", "1 2 3 4 5 6 7 8 ?" },
        { "a meta-layer", "{\"layers\":[{\"name\":\"A\",\"component_layers\":["
          "\"B\",\"name\"]," T_DIS("X") "}," T_LD("B", "Y") "]}",
          "A!:X B:Y " },
        { "a meta-layer with a path that isn't a string", "{\"layer\":{"
          "\"name\":\"A\",\"library_path\":1,\"component_layers\":[]}}", "A! " },
        { "a meta-layer with odd members", "{\"layer\":{\"name\":\"A\","
          "\"Component_Layers\":[\"B\"]," T_DIS("X") "}}", "A! " },
        { "one with both a path and components", "{\"layer\":{\"name\":\"A\","
          "\"library_path\":\"/A.so\",\"component_layers\":[\"B\"]}}", "A " },
        { "none with components but no name", "{\"layer\":{"
          "\"component_layers\":[\"B\"]}}", "" },
        { "none without a path or components", "{\"layers\":[{\"name\":\"A\","
          "\"component_layers\":[\"B\"]},{\"name\":\"B\"}]}", "A! " },
        { "none in a driver's manifest", "{\"ICD\":{\"library_path\":"
          "\"/d.so\",\"api_version\":\"1.4.0\"}}", "" },
        { "none in other files", "[1, \"name\", {}]", "" },
    };
    struct ac_manifest_layers m;
    char got[AC_MANIFEST_MAX_LAYERS * 64 + 2], msg[128], lib[64];
    size_t i, j, off;
    int libs;

    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        ac_parse_layer_manifest(t[i].json, strlen(t[i].json), &m);
        got[0] = '\0';
        for (j = 0, off = 0, libs = 1; j < m.count; j++) {
            const struct ac_implicit_layer *l = &m.layer[j];
            int len = snprintf(got + off, sizeof(got) - off, "%.20s%s%s%.20s ",
                               l->name, l->library_path[0] ? "" : "!",
                               l->disable_env[0] ? ":" : "",
                               l->disable_env);

            if (len < 0 || (size_t)len >= sizeof(got) - off)
                break;
            off += (size_t)len;
            snprintf(lib, sizeof(lib), "/%.20s.so", l->name);
            libs &= !l->library_path[0] || strcmp(l->library_path, lib) == 0;
        }
        if (m.unread)
            snprintf(got + off, sizeof(got) - off, "?");
        snprintf(msg, sizeof(msg), "layers in a manifest: %s", t[i].what);
        CHECK(libs && strcmp(got, t[i].want) == 0, msg);
    }
}

static void test_meta_layer_manifest(void)
{
    /* A meta-layer names component_layers and has no library_path; the loader
     * accepts it (it needs library_path only when component_layers is absent,
     * v1.4.326) and loads the layers it names. It must be reported, with no
     * library path (#201). */
    static const char meta[] =
        "{\"file_format_version\":\"1.1.2\",\"layer\":{"
        "\"name\":\"VK_LAYER_AC_META\",\"type\":\"GLOBAL\","
        "\"api_version\":\"1.3.0\","
        "\"component_layers\":[\"VK_LAYER_A\",\"VK_LAYER_B\"],"
        "\"disable_environment\":{\"DISABLE_META\":\"1\"}}}";
    static const char meta_no_disable[] =
        "{\"file_format_version\":\"1.1.2\",\"layer\":{"
        "\"name\":\"VK_LAYER_AC_META2\",\"type\":\"GLOBAL\","
        "\"api_version\":\"1.3.0\","
        "\"component_layers\":[\"VK_LAYER_A\"]}}";
    /* A layer with neither library_path nor component_layers is not a layer
     * the loader can load, so it is skipped. */
    static const char neither[] =
        "{\"file_format_version\":\"1.1.2\",\"layer\":{"
        "\"name\":\"VK_LAYER_AC_BROKEN\",\"type\":\"GLOBAL\","
        "\"api_version\":\"1.3.0\"}}";
    /* A meta-layer alongside a regular layer in one manifest. */
    static const char mixed[] =
        "{\"file_format_version\":\"1.1.2\",\"layers\":["
        "{\"name\":\"VK_LAYER_AC_META3\",\"type\":\"GLOBAL\","
        "\"api_version\":\"1.3.0\",\"component_layers\":[\"VK_LAYER_A\"]},"
        "{\"name\":\"VK_LAYER_AC_REG\",\"type\":\"GLOBAL\","
        "\"api_version\":\"1.3.0\",\"library_path\":\"/reg.so\"}]}";
    struct ac_manifest_layers m;

    ac_parse_layer_manifest(meta, sizeof(meta) - 1, &m);
    CHECK(m.count == 1 && !m.unread, "meta-layer: parsed");
    CHECK(strcmp(m.layer[0].name, "VK_LAYER_AC_META") == 0,
          "meta-layer: name");
    CHECK(m.layer[0].library_path[0] == '\0',
          "meta-layer: no library path");
    CHECK(strcmp(m.layer[0].disable_env, "DISABLE_META") == 0,
          "meta-layer: disable variable kept");

    ac_parse_layer_manifest(meta_no_disable, sizeof(meta_no_disable) - 1, &m);
    CHECK(m.count == 1 && strcmp(m.layer[0].name, "VK_LAYER_AC_META2") == 0 &&
          m.layer[0].library_path[0] == '\0',
          "meta-layer without disable: reported");

    ac_parse_layer_manifest(neither, sizeof(neither) - 1, &m);
    CHECK(m.count == 0, "layer with neither library_path nor component_layers: skipped");

    ac_parse_layer_manifest(mixed, sizeof(mixed) - 1, &m);
    CHECK(m.count == 2, "mixed meta+regular: both reported");
    CHECK(strcmp(m.layer[0].name, "VK_LAYER_AC_META3") == 0 &&
          m.layer[0].library_path[0] == '\0',
          "mixed meta+regular: meta has no library path");
    CHECK(strcmp(m.layer[1].name, "VK_LAYER_AC_REG") == 0 &&
          strcmp(m.layer[1].library_path, "/reg.so") == 0,
          "mixed meta+regular: regular keeps library path");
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

    /* Parse here, not in a restricted process: that would be this test
     * binary again. test/privsep_test.c covers it. */
    setenv("AC_PRIVSEP", "off", 1);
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

    /* --- Which disable variable counts. --- */
    test_disable_variable();
    test_manifest_layers();
    test_meta_layer_manifest();
    {
        char dir[PATH_MAX], path[PATH_MAX];
        FILE *f;

        snprintf(dir, sizeof(dir), "%s/disable", tmpdir);
        snprintf(path, sizeof(path), "%s/a.json", dir);
        snprintf(env_add, sizeof(env_add), "VK_IMPLICIT_LAYER_PATH=%s", dir);
        for (i = 0; i < 2; i++) {
            char *envp[] = { env_home, env_add, "OFF=1", "Xu0041=1", NULL };

            f = mkdir_p(dir) == 0 ? fopen(path, "w") : NULL;
            if (!f)
                break;
            fprintf(f, "{\"layer\":{" T_LAYER ",\"disable_environment\":"
                       "{\"%s\":\"1\"}}}", i ? "X\\u0041" : "OFF");
            fclose(f);
            n = scan_child(envp, layers);
            CHECK(n == i, i ? "a target can't hide a layer with the altered "
                              "name of its disable variable"
                            : "a layer the target disabled is not reported");
        }
        CHECK(i == 2, "disable variable fixtures");

        /* Two layers in one file, the first disabled, then an escape. */
        for (i = 0; i < 2; i++) {
            char *envp[] = { env_home, env_add, "OFF=1", NULL };

            f = fopen(path, "w");
            if (!f)
                break;
            fprintf(f, "{\"layers\":[" T_LD("A", "OFF") "," T_L("B") ",{"
                       "\"%s\":\"C\",\"library_path\":\"/C.so\"}]}",
                    i ? "n\\u0061me" : "name");
            fclose(f);
            n = scan_child(envp, layers);
            if (i == 0)
                CHECK(n == 2 && has_layer(layers, n, "B") &&
                      has_layer(layers, n, "C"),
                      "every active layer of a manifest is reported");
            else
                CHECK(n == -1 && g_implicit_scan_partial >= 1 &&
                      has_layer(layers, (int)g_implicit_scan_partial, "B") &&
                      strstr(g_implicit_scan_why, "escaped") != NULL,
                      "an escaped member name is inconclusive, and the other "
                      "layers are still reported");
        }
        CHECK(i == 2, "several-layer fixtures");
    }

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
        CHECK(n == -1 && strstr(g_implicit_scan_why, "can hold") != NULL,
              "manifest overflow reports a reason");
    }

    /* --- With the table full, the next manifest is not opened. --- */
    {
        struct ac_implicit_scan s = { .layers = layers,
                                      .count = AC_MAX_IMPLICIT_LAYERS };
        struct ac_target_fs t = { .pid = getpid(), .cwdfd = -1 };
        char path[PATH_MAX + 16], ev[512];
        int ino = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);

        snprintf(path, sizeof(path), "%s/evil.json", evil);
        t.rootfd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
        CHECK(t.rootfd >= 0 && ino >= 0 &&
              inotify_add_watch(ino, path, IN_OPEN) >= 0,
              "full-table fixture");
        g_implicit_scan_why = "";
        ac_scan_implicit_layer_file(&t, -1, path, &s);
        CHECK(s.stop && s.count == AC_MAX_IMPLICIT_LAYERS &&
              strstr(g_implicit_scan_why, "can hold") != NULL,
              "a manifest past a full table stops the scan");
        CHECK(read(ino, ev, sizeof(ev)) < 0 && errno == EAGAIN,
              "without being opened");
        if (ino >= 0)
            close(ino);
        if (t.rootfd >= 0)
            close(t.rootfd);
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

    /* --- Paths exactly at the loader's and the kernel's limits. --- */
    {
        char deep[PATH_MAX], link_to[PATH_MAX], link_at[PATH_MAX];
        struct stat st;
        char *envp[] = { env_home, env_add, NULL };

        /* Leaves room for "/a.json" in the loader's buffer. */
        snprintf(deep, sizeof(deep), "%s", tmpdir);
        while ((off = strlen(deep)) < AC_LOADER_PATH_BUF - 8) {
            size_t part = AC_LOADER_PATH_BUF - 8 - off;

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
              "layer at the loader's path-length limit is found");
        CHECK(write_manifest(deep, "ab.json", "VK_LAYER_AC_TEST_OVER") == 0,
              "over-limit fixture");
        n = scan_child(envp, layers);
        CHECK(n == -1 && strstr(g_implicit_scan_why, "too long") != NULL &&
              has_layer(layers, (int)g_implicit_scan_partial,
                        "VK_LAYER_AC_TEST_DEEP") &&
              !has_layer(layers, (int)g_implicit_scan_partial,
                         "VK_LAYER_AC_TEST_OVER"),
              "one byte more is inconclusive, and that layer not reported");
        snprintf(env_add, sizeof(env_add),
                 "VK_ADD_IMPLICIT_LAYER_PATH=%s/a.json", deep);
        n = scan_child(envp, layers);
        CHECK(n >= 0 && has_layer(layers, n, "VK_LAYER_AC_TEST_DEEP"),
              "manifest named by a path at that limit is found");
        snprintf(env_add, sizeof(env_add),
                 "VK_ADD_IMPLICIT_LAYER_PATH=%s/ab.json", deep);
        n = scan_child(envp, layers);
        CHECK(n >= 0 && !has_layer(layers, n, "VK_LAYER_AC_TEST_OVER"),
              "one named by a longer path is skipped, as the loader does");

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

    /* --- Manifests that can't be opened or read in full. --- */
    {
        char dir[PATH_MAX], path[PATH_MAX];
        char *envp[] = { env_home, env_add, NULL };
        struct sockaddr_un sa = { .sun_family = AF_UNIX };
        struct ac_implicit_scan s;
        int sock, cwd;

        /* Out of file descriptors: the root and the directory open, the
         * manifest doesn't. */
        s = scan_with_fds(evil, 2, layers);
        CHECK(s.incomplete && s.count == 0 &&
              strstr(g_implicit_scan_why, "manifest") != NULL,
              "a manifest we have no descriptor for is inconclusive");
        snprintf(path, sizeof(path), "%s/evil.json", evil);
        s = scan_with_fds(path, 1, layers);
        CHECK(s.incomplete && s.count == 0 &&
              strstr(g_implicit_scan_why, "manifest") != NULL,
              "so is one named directly in the search path");
        /* Found with the third, but reading it takes a fourth. */
        s = scan_with_fds(evil, 3, layers);
        CHECK(s.incomplete && s.count == 0 &&
              strstr(g_implicit_scan_why, "manifest") != NULL,
              "a manifest that is found but can't be read is inconclusive");
        s = scan_with_fds(evil, 4, layers);
        CHECK(!s.incomplete && s.count == 1,
              "one more descriptor is enough to read it");

        snprintf(dir, sizeof(dir), "%s/unloadable", tmpdir);
        CHECK(mkdir_p(dir) == 0, "unloadable-entries directory");
        snprintf(path, sizeof(path), "%s/dangling.json", dir);
        CHECK(symlink("/nonexistent/x.json", path) == 0, "dangling symlink");
        snprintf(path, sizeof(path), "%s/loop.json", dir);
        CHECK(symlink("loop.json", path) == 0, "looping symlink");
        /* Bound by a relative name: $TMPDIR may be too long for sun_path. */
        sock = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        snprintf(sa.sun_path, sizeof(sa.sun_path), "sock.json");
        cwd = open(".", O_PATH | O_DIRECTORY | O_CLOEXEC);
        CHECK(cwd >= 0 && chdir(dir) == 0 &&
              bind(sock, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
              fchdir(cwd) == 0, "socket named *.json");
        close(cwd);
        close(sock);
        snprintf(env_add, sizeof(env_add), "VK_ADD_IMPLICIT_LAYER_PATH=%s:%s",
                 dir, evil);
        n = scan_child(envp, layers);
        CHECK(n >= 0 && has_layer(layers, n, "VK_LAYER_AC_TEST_EVIL"),
              "entries the loader can't open either don't make the scan "
              "inconclusive");

        snprintf(dir, sizeof(dir), "%s/big", tmpdir);
        snprintf(env_add, sizeof(env_add), "VK_ADD_IMPLICIT_LAYER_PATH=%s", dir);
        CHECK(mkdir_p(dir) == 0 &&
              write_padded_manifest(dir, "VK_LAYER_AC_TEST_BIG",
                                    AC_MANIFEST_MAX_BYTES - 1) == 0,
              "largest-manifest fixture");
        n = scan_child(envp, layers);
        CHECK(n >= 0 && has_layer(layers, n, "VK_LAYER_AC_TEST_BIG"),
              "the largest manifest that fits is read in full");
        CHECK(write_padded_manifest(dir, "VK_LAYER_AC_TEST_BIG",
                                    AC_MANIFEST_MAX_BYTES) == 0,
              "oversized-manifest fixture");
        n = scan_child(envp, layers);
        CHECK(n == -1 && strstr(g_implicit_scan_why, "too large") != NULL &&
              has_layer(layers, (int)g_implicit_scan_partial,
                        "VK_LAYER_AC_TEST_BIG"),
              "one byte more is inconclusive, and what was read is reported");
    }

    /* --- Symlinks and ".." inside the target's root. --- */
    {
        char root[PATH_MAX], path[PATH_MAX], dir[PATH_MAX];
        struct ac_implicit_scan s;
        char *envp[] = { env_home, env_add, NULL };
        int cwd;

        snprintf(root, sizeof(root), "%s/rootfs", tmpdir);
        snprintf(dir, sizeof(dir), "%s/ac171-real", root);
        CHECK(mkdir_p(dir) == 0 &&
              write_manifest(dir, "in.json", "VK_LAYER_AC_TEST_INROOT") == 0,
              "container-root fixture");
        /* Absolute links that only exist below this root. */
        snprintf(path, sizeof(path), "%s/dirlink", root);
        CHECK(symlink("/ac171-real", path) == 0, "directory link");
        snprintf(dir, sizeof(dir), "%s/links", root);
        snprintf(path, sizeof(path), "%s/file.json", dir);
        CHECK(mkdir_p(dir) == 0 &&
              symlink("/ac171-real/in.json", path) == 0, "manifest link");
        s = scan_in_root(root, "/dirlink", layers);
        CHECK(!s.incomplete && has_layer(layers, (int)s.count,
                                         "VK_LAYER_AC_TEST_INROOT"),
              "an absolute directory symlink is followed inside the "
              "target's root");
        s = scan_in_root(root, "/links", layers);
        CHECK(!s.incomplete && has_layer(layers, (int)s.count,
                                         "VK_LAYER_AC_TEST_INROOT"),
              "so is an absolute manifest symlink");
        s = scan_in_root(root, "/links/file.json", layers);
        CHECK(!s.incomplete && has_layer(layers, (int)s.count,
                                         "VK_LAYER_AC_TEST_INROOT"),
              "so is one named directly in the search path");

        /* A magic link can't be followed from here: not clean. */
        s = scan_in_root("/", "/proc/self/cwd", layers);
        CHECK(s.incomplete, "a /proc magic link is inconclusive, not clean");

        /* /proc/self is whoever looks: the target may have a descriptor
         * that the daemon doesn't, so "missing" is only our answer. */
        snprintf(path, sizeof(path), "%s/viaproc", tmpdir);
        CHECK(symlink("/proc/self/fd/1000000/layers", path) == 0,
              "link through /proc/self");
        s = scan_in_root("/", path, layers);
        CHECK(s.incomplete, "an absolute entry through a symlink to "
                            "/proc/self is inconclusive, not missing");
        s = scan_from("/", tmpdir, "viaproc", layers);
        CHECK(s.incomplete, "so is a relative one");
        s = scan_in_root("/", "/proc/self/fd/1000000/layers", layers);
        CHECK(s.incomplete, "so is one that names /proc/self itself");
        s = scan_from("/", "/proc", "self/fd/1000000/layers", layers);
        CHECK(s.incomplete, "so is one from a working directory in /proc");
        s = scan_in_root("/", "/proc/ac171-missing/layers", layers);
        CHECK(!s.incomplete && s.count == 0,
              "a path missing from /proc for everyone is skipped");
        CHECK(unlink(path) == 0 &&
              symlink("/ac171-missing/layers", path) == 0, "dangling link");
        s = scan_in_root("/", path, layers);
        CHECK(!s.incomplete && s.count == 0,
              "an absolute entry that is a dangling symlink is skipped");
        snprintf(path, sizeof(path), "%s/spin2", root);
        CHECK(symlink("/spin2", path) == 0, "absolute looping link");
        s = scan_in_root(root, "/spin2/layers", layers);
        CHECK(!s.incomplete && s.count == 0,
              "so is an absolute entry through a symlink loop");

        /* The same from a working directory inside that root. */
        snprintf(dir, sizeof(dir), "%s/links", root);
        s = scan_from(root, dir, "../dirlink", layers);
        CHECK(!s.incomplete && has_layer(layers, (int)s.count,
                                         "VK_LAYER_AC_TEST_INROOT"),
              "\"..\" then an absolute symlink stays inside the root");
        s = scan_from(root, dir, "file.json", layers);
        CHECK(!s.incomplete && has_layer(layers, (int)s.count,
                                         "VK_LAYER_AC_TEST_INROOT"),
              "a relative manifest that is an absolute symlink does too");
        s = scan_from(root, dir, "../../../ac171-real/", layers);
        CHECK(!s.incomplete && has_layer(layers, (int)s.count,
                                         "VK_LAYER_AC_TEST_INROOT"),
              "\"..\" stops at the root");
        s = scan_from(root, dir, "../../evil", layers);
        CHECK(!s.incomplete && s.count == 0,
              "\"..\" can't reach a directory outside the root");
        snprintf(path, sizeof(path), "%s/spin", root);
        CHECK(symlink("/spin", path) == 0, "looping link");
        s = scan_from(root, dir, "../spin", layers);
        CHECK(!s.incomplete && s.count == 0,
              "a looping link reached by \"..\" is skipped");
        s = scan_from(root, dir, "../links/file.json/x", layers);
        CHECK(!s.incomplete && s.count == 0,
              "so is a file used as a directory");
        {
            char up[3 * 64 + sizeof("proc/self/cwd")] = "";

            for (i = 0; i < 64; i++)
                memcpy(up + 3 * i, "../", 3);
            strcpy(up + 3 * 64, "proc/self/cwd");
            s = scan_from("/", dir, up, layers);
            CHECK(s.incomplete, "a /proc link reached by \"..\" is "
                                "inconclusive");
        }

        /* Relative entries, from the target's working directory. */
        snprintf(dir, sizeof(dir), "%s/work", tmpdir);
        snprintf(path, sizeof(path), "%s/work/abs", tmpdir);
        CHECK(mkdir_p(dir) == 0 && symlink(evil, path) == 0,
              "working-directory fixture");
        cwd = open(".", O_PATH | O_DIRECTORY | O_CLOEXEC);
        CHECK(cwd >= 0 && chdir(dir) == 0, "enter the working directory");
        snprintf(env_add, sizeof(env_add), "VK_ADD_IMPLICIT_LAYER_PATH=abs");
        n = scan_child(envp, layers);
        CHECK(n >= 0 && has_layer(layers, n, "VK_LAYER_AC_TEST_EVIL"),
              "a relative entry that is an absolute symlink is followed");
        snprintf(env_add, sizeof(env_add),
                 "VK_ADD_IMPLICIT_LAYER_PATH=../evil");
        n = scan_child(envp, layers);
        CHECK(n >= 0 && has_layer(layers, n, "VK_LAYER_AC_TEST_EVIL"),
              "a relative entry that leaves the working directory is "
              "followed");
        CHECK(unlink(path) == 0 && rmdir(dir) == 0,
              "delete the working directory");
        n = scan_child(envp, layers);
        CHECK(n >= 0 && has_layer(layers, n, "VK_LAYER_AC_TEST_EVIL"),
              "\"..\" still works from a deleted working directory, as it "
              "does for the target");

        /* The name of the working directory plus the entry is longer than
         * PATH_MAX, though the target can open the entry itself. */
        n = enter_deep_dir(4090);
        CHECK(n > 0 && write_manifest(".", "deep.json",
                                      "VK_LAYER_AC_TEST_DEEP") == 0,
              "deep working directory");
        snprintf(env_add, sizeof(env_add),
                 "VK_ADD_IMPLICIT_LAYER_PATH=../end");
        i = scan_child(envp, layers);
        CHECK(i >= 0 && has_layer(layers, i, "VK_LAYER_AC_TEST_DEEP"),
              "a relative entry is followed from a working directory near "
              "PATH_MAX");
        CHECK(unlink("deep.json") == 0 && leave_deep_dir(n) == 0,
              "remove the deep directory");
        CHECK(fchdir(cwd) == 0, "leave the working directory");
        close(cwd);
    }

    /* --- A manifest symlink that leaves a renamed search directory, and
     * the limit on path components. --- */
    {
        char dir[PATH_MAX], moved[PATH_MAX], path[PATH_MAX];
        struct ac_implicit_scan s = { .layers = layers };
        struct ac_target_fs t = { .pid = getpid(), .cwdfd = -1 };
        int dirfd;

        snprintf(dir, sizeof(dir), "%s/before", tmpdir);
        snprintf(moved, sizeof(moved), "%s/after", tmpdir);
        snprintf(path, sizeof(path), "%s/up.json", dir);
        CHECK(mkdir_p(dir) == 0 && symlink("../evil/evil.json", path) == 0,
              "escaping-symlink fixture");
        t.rootfd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
        dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        CHECK(t.rootfd >= 0 && dirfd >= 0 && rename(dir, moved) == 0,
              "rename the open search directory");
        ac_scan_implicit_layer_file(&t, dirfd, "up.json", &s);
        ac_implicit_scan_flush(&s);
        CHECK(!s.incomplete && has_layer(layers, (int)s.count,
                                         "VK_LAYER_AC_TEST_EVIL"),
              "a manifest symlink that leaves a renamed directory is "
              "followed");

        memset(&s, 0, sizeof(s));
        s.layers = layers;
        g_implicit_scan_why = "";
        t.steps = AC_TARGET_WALK_MAX_STEPS;
        ac_scan_implicit_layer_dir(&t, moved, &s);
        CHECK(s.stop && strstr(g_implicit_scan_why, "components") != NULL,
              "too many path components stop the scan with a reason");
        close(dirfd);
        close(t.rootfd);
    }

    /* --- Entries that end in .json, or only nearly do. --- */
    {
        char dir[PATH_MAX];
        char *envp[] = { env_home, env_add, NULL };
        int cwd = open(".", O_PATH | O_DIRECTORY | O_CLOEXEC);

        snprintf(dir, sizeof(dir), "%s/dir.json", tmpdir);
        CHECK(cwd >= 0 && mkdir_p(dir) == 0 &&
              write_manifest(dir, "in.json", "VK_LAYER_AC_TEST_IN") == 0 &&
              write_manifest(dir, "dir.json", "VK_LAYER_AC_TEST_TWICE") == 0,
              "directory named *.json");
        snprintf(env_add, sizeof(env_add), "VK_ADD_IMPLICIT_LAYER_PATH=%s",
                 dir);
        n = scan_child(envp, layers);
        CHECK(n >= 0 && !has_layer(layers, n, "VK_LAYER_AC_TEST_IN") &&
              !has_layer(layers, n, "VK_LAYER_AC_TEST_TWICE"),
              "a directory named *.json is not listed");
        snprintf(env_add, sizeof(env_add), "VK_ADD_IMPLICIT_LAYER_PATH=%s/",
                 dir);
        n = scan_child(envp, layers);
        CHECK(n >= 0 && has_layer(layers, n, "VK_LAYER_AC_TEST_IN"),
              "it is when the entry ends in a slash");
        CHECK(chdir(tmpdir) == 0, "enter its parent");
        snprintf(env_add, sizeof(env_add),
                 "VK_ADD_IMPLICIT_LAYER_PATH=dir.json");
        n = scan_child(envp, layers);
        CHECK(n >= 0 && has_layer(layers, n, "VK_LAYER_AC_TEST_TWICE") &&
              !has_layer(layers, n, "VK_LAYER_AC_TEST_IN"),
              "a bare x.json is looked for as x.json/x.json too");
        CHECK(fchdir(cwd) == 0, "leave it");
        close(cwd);
    }

    /* --- Files that must not be opened, or not read. --- */
    {
        char dir[PATH_MAX], fifo[PATH_MAX + 16], ev[512];
        char *envp[] = { env_home, env_add, NULL };
        int ino = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        int fd;

        /* A FIFO stands in for a device: neither is a regular file, and
         * inotify shows whether it was opened. */
        snprintf(dir, sizeof(dir), "%s/special", tmpdir);
        snprintf(fifo, sizeof(fifo), "%s/fifo.json", dir);
        CHECK(mkdir_p(dir) == 0 && mkfifo(fifo, 0600) == 0 && ino >= 0 &&
              inotify_add_watch(ino, fifo, IN_OPEN) >= 0, "FIFO fixture");
        snprintf(env_add, sizeof(env_add), "VK_ADD_IMPLICIT_LAYER_PATH=%s",
                 fifo);
        n = scan_child(envp, layers);
        CHECK(n >= 0 && read(ino, ev, sizeof(ev)) < 0 && errno == EAGAIN,
              "a non-regular file named directly is never opened");
        snprintf(env_add, sizeof(env_add), "VK_ADD_IMPLICIT_LAYER_PATH=%s",
                 dir);
        n = scan_child(envp, layers);
        CHECK(n >= 0 && read(ino, ev, sizeof(ev)) < 0 && errno == EAGAIN,
              "nor is one found in a directory");
        fd = open(fifo, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        CHECK(fd >= 0 && read(ino, ev, sizeof(ev)) > 0,
              "control: inotify does see an open");
        if (fd >= 0)
            close(fd);
        if (ino >= 0)
            close(ino);

        CHECK(unlink(fifo) == 0 && symlink("/proc/version", fifo) == 0,
              "link into /proc");
        n = scan_child(envp, layers);
        CHECK(n == -1 && strstr(g_implicit_scan_why, "/proc") != NULL,
              "a file in /proc is not read, and makes the scan inconclusive");
    }

    /* --- XDG variables, split and joined as the loader does it. --- */
    {
        static const char *const vars[] = {
            "XDG_CONFIG_DIRS", "XDG_DATA_DIRS", "XDG_CONFIG_HOME",
            "XDG_DATA_HOME"
        };
        static char env[AC_ENVIRON_VAL_LEN + 64];
        char *envp[] = { env_home, env, NULL };
        char cut[PATH_MAX], msg[128];
        const size_t want = PATH_MAX - 15;

        for (i = 0; i < 4; i++) {
            snprintf(env, sizeof(env), "%s=/nonexistent:%s/evil.json",
                     vars[i], evil);
            n = scan_child(envp, layers);
            snprintf(msg, sizeof(msg), "a manifest named in %s is found",
                     vars[i]);
            CHECK(n >= 0 && has_layer(layers, n, "VK_LAYER_AC_TEST_EVIL"),
                  msg);
            snprintf(env, sizeof(env), "%s=/nonexistent:%s/", vars[i],
                     xdg_root);
            n = scan_child(envp, layers);
            snprintf(msg, sizeof(msg), "a second directory in %s is scanned",
                     vars[i]);
            CHECK(n >= 0 && has_layer(layers, n, "VK_LAYER_AC_TEST_XDG"),
                  msg);
        }
        /* Cut at PATH_MAX, the joined path would be <tmpdir>/cut/vulkan/implic. */
        snprintf(cut, sizeof(cut), "%s/cut/vulkan/implic", tmpdir);
        CHECK(mkdir_p(cut) == 0 &&
              write_manifest(cut, "cut.json", "VK_LAYER_AC_TEST_CUT") == 0,
              "cut-path fixture");
        for (i = 0; i < 4; i++) {
            size_t start = strlen(vars[i]) + 1;

            snprintf(env, sizeof(env), "%s=%s/cut", vars[i], tmpdir);
            off = strlen(env);
            if ((want - (off - start)) % 2)
                env[off++] = '/';
            while (off - start < want) {
                env[off++] = '/';
                env[off++] = '.';
            }
            env[off] = '\0';
            n = scan_child(envp, layers);
            snprintf(msg, sizeof(msg), "a path from %s that gets too long is "
                     "skipped, not cut short", vars[i]);
            CHECK(n >= 0 && !has_layer(layers, n, "VK_LAYER_AC_TEST_CUT"),
                  msg);
        }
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
        /* No complete scan yet. */
        CHECK(partial_log_lines(&item, id, 1) == 2 &&
              strstr(logged, "inconclusive") && strstr(logged, "A [(no library_path)]"),
              "no baseline: the first partial scan warns and names its layer");
        CHECK(b->in_use && b->partial_only,
              "a partial scan does not create a baseline");
        CHECK(partial_log_lines(&item, id, 1) == 0,
              "no baseline: the same partial scan again is quiet");
        CHECK(partial_log_lines(&item, id, 2) == 1 &&
              strstr(logged, "B [(no library_path)]") && !strstr(logged, "A [(no library_path)]"),
              "no baseline: a new layer in a later partial scan is named");
        CHECK(partial_log_lines(&item, id, 2) == 0,
              "no baseline: and only once");
        b->starttime = 6;
        check_implicit_layers_partial(&item, 7, id, 1);
        CHECK(b->starttime == 7 && b->nunknown == 1 && b->partial_only &&
              !g_implicit_layer_baseline[1].in_use,
              "what an earlier process with the same pid had is dropped");
        memset(b, 0, sizeof(*b));
        b->in_use = b->have_starttime = 1;
        b->pid = item.pid;
        b->starttime = 7;
        ac_implicit_baseline_store(b, id, 1);
        check_implicit_layers_partial(&item, 7, id, 2);
        CHECK(b->nunknown == 2 && strcmp(b->ids[1].name, "B") == 0,
              "a partial scan adds a new layer to the baseline");
        check_implicit_layers_partial(&item, 7, id, 1);
        CHECK(b->nunknown == 2, "a partial scan removes nothing from it");

        /* A full baseline: new layers are still logged, but only once. */
        {
            static struct ac_implicit_layer_id full[AC_MAX_IMPLICIT_LAYERS];
            static struct ac_implicit_layer_id other[AC_MAX_IMPLICIT_LAYERS];
            const unsigned int max = AC_MAX_IMPLICIT_LAYERS;

            for (i = 0; i < AC_MAX_IMPLICIT_LAYERS; i++) {
                snprintf(full[i].name, sizeof(full[i].name), "full%d", i);
                snprintf(other[i].name, sizeof(other[i].name), "other%d", i);
            }
            ac_implicit_baseline_store(b, full, max);
            CHECK(partial_log_lines(&item, id, 1) == 1,
                  "full baseline: a new layer in a partial scan is logged");
            CHECK(partial_log_lines(&item, id, 1) == 0,
                  "full baseline: the same partial scan again is not");
            CHECK(partial_log_lines(&item, id, 2) == 1,
                  "full baseline: another new layer is logged");
            CHECK(partial_log_lines(&item, other, max) > 1 &&
                  strstr(logged, "other0 [(no library_path)]") && strstr(logged, "other63 [(no library_path)]"),
                  "every one of many new layers is logged");
            CHECK(partial_log_lines(&item, other, max) == 0,
                  "but not again while the scan stays the same");
            for (i = 0; i < 3; i++) {
                memset(&other[i], 'a' + i, sizeof(other[i]));
                other[i].name[sizeof(other[i].name) - 1] = '\0';
                other[i].lib[sizeof(other[i].lib) - 1] = '\0';
            }
            CHECK(partial_log_lines(&item, other, 3) == 3 &&
                  strstr(logged, other[0].name) &&
                  strstr(logged, other[1].name) &&
                  strstr(logged, other[2].name),
                  "the longest names are logged in full");
            CHECK(b->nunknown == max &&
                  memcmp(b->ids, full, sizeof(full)) == 0,
                  "full baseline: partial scans leave it as it was");
        }

        /* A complete scan after them, with the real periodic check: a layer
         * a partial scan reported, held in extra[], is not new. */
        {
            char *envp[] = { env_home, env_add, NULL };
            pid_t pid;

            snprintf(env_add, sizeof(env_add),
                     "VK_IMPLICIT_LAYER_PATH=%s:%s", evil, xdg_layer_dir);
            pid = spawn_with_env(envp);
            CHECK(pid > 0 && proc_starttime(pid, &b->starttime) == 0,
                  "process for the periodic check");
            listed.pid = b->pid = pid;
            for (i = 0; i < 2; i++) {
                const char *nm = i ? "VK_LAYER_AC_TEST_XDG"
                                   : "VK_LAYER_AC_TEST_EVIL";

                snprintf(id[i].name, sizeof(id[i].name), "%s", nm);
                snprintf(id[i].lib, sizeof(id[i].lib),
                         "/nonexistent/%s.so", nm);
            }
            b->nunknown = AC_MAX_IMPLICIT_LAYERS;
            b->ids[0] = id[0];
            b->extra[0] = id[1];
            b->nextra = 1;
            CHECK(partial_log_lines(NULL, NULL, 0) == 0,
                  "a complete scan doesn't repeat a layer that a partial "
                  "scan reported");
            CHECK(b->nunknown == 2 && b->nextra == 0 &&
                  partial_log_lines(NULL, NULL, 0) == 0,
                  "it then becomes the baseline");
            ac_implicit_baseline_store(b, id, 1);
            CHECK(partial_log_lines(NULL, NULL, 0) == 1,
                  "a layer in neither list is still logged");

            /* First complete scan after partial ones only. */
            ac_implicit_baseline_store(b, id, 1);
            b->partial_only = 1;
            CHECK(partial_log_lines(NULL, NULL, 0) == 1 &&
                  strstr(logged, "earlier incomplete scans") &&
                  strstr(logged, "VK_LAYER_AC_TEST_XDG") &&
                  !strstr(logged, "VK_LAYER_AC_TEST_EVIL"),
                  "the first complete scan names only what partial scans "
                  "missed");
            CHECK(!b->partial_only && b->nunknown == 2 &&
                  partial_log_lines(NULL, NULL, 0) == 0,
                  "and becomes the baseline");
            memset(b, 0, sizeof(*b));
            CHECK(partial_log_lines(NULL, NULL, 0) == 0 && b->in_use &&
                  !b->partial_only && b->nunknown == 2,
                  "with no scan before it, a complete scan is a silent "
                  "baseline");
            if (pid > 0)
                reap(pid);
        }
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
