// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// What a program sees of /proc/<pid>/task/<tid>/, soft-dirty tracking, PI
// futexes whose owner dies, and file locks in a circle. Passes on Linux
// (CONFIG_MEM_SOFT_DIRTY) and has to pass on NARF. Prints "proc-task-ok".
//
// Build: verification/build.rs (musl-gcc), or gcc -static -pthread for Linux.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define FUTEX_LOCK_PI_PRIVATE (6 | 128)
#define FUTEX_UNLOCK_PI_PRIVATE (7 | 128)
#define FUTEX_OWNER_DIED 0x40000000
#define FUTEX_TID_MASK 0x3fffffff

static int failures;
#define CHECK(cond, ...)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            printf("FAIL line %d: ", __LINE__);                                \
            printf(__VA_ARGS__);                                               \
            printf(" (errno %d)\n", errno);                                    \
            failures++;                                                        \
        }                                                                      \
    } while (0)

static void nap(long ms) {
    struct timespec t = {ms / 1000, ms % 1000 * 1000000};
    nanosleep(&t, 0);
}

static pid_t gettid_(void) { return syscall(SYS_gettid); }

// The whole file, or -1.
static long slurp(const char *path, char *out, size_t size) {
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    size_t at = 0;
    ssize_t n;
    while (at < size - 1 && (n = read(fd, out + at, size - 1 - at)) > 0)
        at += n;
    close(fd);
    out[at] = 0;
    return at;
}

static int put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -errno;
    ssize_t n = write(fd, text, strlen(text));
    int error = n < 0 ? -errno : 0;
    close(fd);
    return error;
}

static long field(const char *path, const char *name) {
    static char text[65536];
    if (slurp(path, text, sizeof text) < 0)
        return -1;
    for (char *line = strtok(text, "\n"); line; line = strtok(0, "\n")) {
        size_t len = strlen(name);
        if (!strncmp(line, name, len) && strchr(" \t:", line[len]))
            return strtol(strpbrk(line + len, "-0123456789"), 0, 0);
    }
    return -2;
}

// ── /proc/<pid>/task/<tid>/ ─────────────────────────────────────────────────

static volatile int worker_stop;
static volatile pid_t worker_tid;

static void *worker(void *arg) {
    (void)arg;
    worker_tid = gettid_();
    while (!worker_stop)
        nap(1);
    return 0;
}

static void thread_files(void) {
    static const char *const names[] = {
        "arch_status", "auxv", "cgroup", "children", "clear_refs", "cmdline",
        "comm", "environ", "gid_map", "io", "limits", "loginuid", "maps", "mem",
        "mountinfo", "mounts", "numa_maps", "oom_adj", "oom_score",
        "oom_score_adj", "pagemap", "personality", "projid_map", "sched",
        "schedstat", "sessionid", "setgroups", "smaps", "smaps_rollup", "stack",
        "stat", "statm", "status", "syscall", "uid_map", "wchan",
    };
    pthread_t t;
    char path[128], text[4096], other[4096];
    pthread_create(&t, 0, worker, 0);
    while (!worker_tid)
        nap(1);
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        snprintf(path, sizeof path, "/proc/self/task/%d/%s", worker_tid, names[i]);
        CHECK(!access(path, F_OK), "no %s", names[i]);
    }
    static const char *const same[] = {"mountinfo", "mounts", "cgroup", "limits"};
    for (size_t i = 0; i < 4; i++) {
        snprintf(path, sizeof path, "/proc/self/task/%d/%s", worker_tid, same[i]);
        CHECK(slurp(path, text, sizeof text) > 0, "%s", path);
        snprintf(path, sizeof path, "/proc/self/%s", same[i]);
        slurp(path, other, sizeof other);
        CHECK(!strcmp(text, other), "%s differs between thread and process", same[i]);
    }
    // sched names the thread, and counts its sleeps.
    snprintf(path, sizeof path, "/proc/self/task/%d/sched", worker_tid);
    long before = field(path, "nr_voluntary_switches");
    nap(50);
    long after = field(path, "nr_voluntary_switches");
    CHECK(before >= 0 && after > before, "voluntary switches %ld -> %ld", before, after);
    slurp(path, text, sizeof text);
    char want[64];
    snprintf(want, sizeof want, "(%d, #threads: 2)", worker_tid);
    CHECK(strstr(text, want), "first line of sched");
    CHECK(field(path, "prio") == 120 && field(path, "policy") == 0, "prio, policy");
    snprintf(path, sizeof path, "/proc/self/task/%d/status", worker_tid);
    CHECK(field(path, "voluntary_ctxt_switches") > 0, "voluntary_ctxt_switches");
    CHECK(field(path, "Pid") == worker_tid && field(path, "Tgid") == getpid(), "Pid, Tgid");

    // A child belongs to the thread that made it.
    pid_t child = fork();
    if (!child) {
        pause();
        _exit(0);
    }
    snprintf(path, sizeof path, "/proc/self/task/%d/children", getpid());
    snprintf(want, sizeof want, "%d ", child);
    CHECK(slurp(path, text, sizeof text) >= 0 && !strcmp(text, want), "children '%s'", text);
    snprintf(path, sizeof path, "/proc/self/task/%d/children", worker_tid);
    CHECK(slurp(path, text, sizeof text) == 0, "the other thread's children '%s'", text);
    kill(child, SIGKILL);
    waitpid(child, 0, 0);

    worker_stop = 1;
    pthread_join(t, 0);
}

static void settings(void) {
    char path[64];
    CHECK(put("/proc/self/oom_score_adj", "123") == 0, "oom_score_adj");
    CHECK(put("/proc/self/coredump_filter", "0x3f") == 0, "coredump_filter");
    pid_t child = fork();
    if (!child) {
        char text[64];
        int ok = slurp("/proc/self/oom_score_adj", text, sizeof text) > 0 &&
                 !strcmp(text, "123\n") &&
                 slurp("/proc/self/coredump_filter", text, sizeof text) > 0 &&
                 !strcmp(text, "0000003f\n");
        _exit(!ok);
    }
    int status = 0;
    waitpid(child, &status, 0);
    CHECK(status == 0, "a child starts with its parent's settings");
    CHECK(put("/proc/self/oom_score_adj", "2000") == -EINVAL, "oom_score_adj 2000");
    snprintf(path, sizeof path, "/proc/%d/comm", getppid());
    if (getppid() > 0 && !access(path, W_OK))
        CHECK(put(path, "stolen") == -EINVAL, "naming another process");
}

// ── Memory ──────────────────────────────────────────────────────────────────

#define PAGE 4096ul

static uint64_t page_entry(const void *at) {
    uint64_t entry = 0;
    int fd = open("/proc/self/pagemap", O_RDONLY);
    if (pread(fd, &entry, 8, (uintptr_t)at / PAGE * 8) != 8)
        entry = 0;
    close(fd);
    return entry;
}

static void memory(void) {
    const uint64_t present = 1ull << 63, soft_dirty = 1ull << 55;
    volatile char *map = mmap(0, 8 * PAGE, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    madvise((void *)map, 8 * PAGE, MADV_NOHUGEPAGE);
    for (int i = 0; i < 4; i++)
        map[i * PAGE] = 1;
    CHECK(page_entry((void *)map) & present, "a written page is present");
    CHECK(!(page_entry((void *)(map + 6 * PAGE)) & present), "an untouched page is not");
    CHECK(page_entry((void *)map) & soft_dirty, "a written page is soft-dirty");
    CHECK(put("/proc/self/clear_refs", "4") == 0, "clear_refs 4");
    for (int i = 0; i < 4; i++)
        CHECK(!(page_entry((void *)(map + i * PAGE)) & soft_dirty), "page %d after clear_refs", i);
    (void)map[0];
    map[2 * PAGE] = 2;
    for (int i = 0; i < 4; i++)
        CHECK(!!(page_entry((void *)(map + i * PAGE)) & soft_dirty) == (i == 2),
              "page %d after a store to page 2", i);
    CHECK(map[2 * PAGE] == 2 && map[3 * PAGE] == 1, "the pages kept their contents");

    // The kernel writes to a tracked page as well (copy_to_user).
    int fds[2];
    pipe(fds);
    write(fds[1], "x", 1);
    CHECK(read(fds[0], (void *)(map + PAGE), 1) == 1, "read into a tracked page");
    CHECK(page_entry((void *)(map + PAGE)) & soft_dirty, "the kernel's store counts");
    close(fds[0]);
    close(fds[1]);

    // A child's store changes the child's page only.
    put("/proc/self/clear_refs", "4");
    pid_t child = fork();
    if (!child) {
        map[0] = 9;
        _exit(!(page_entry((void *)map) & soft_dirty));
    }
    int status;
    waitpid(child, &status, 0);
    CHECK(status == 0, "a child's store in a page that was tracked");
    CHECK(map[0] == 1, "the parent's page after the child's store");
    map[0] = 3;
    CHECK(page_entry((void *)map) & soft_dirty, "a store after fork");

    // VmHWM and VmPeak remember, and "5" resets the first.
    char *big = mmap(0, 4096 * PAGE, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
    long full = field("/proc/self/status", "VmRSS");
    munmap(big, 4096 * PAGE);
    long now = field("/proc/self/status", "VmRSS");
    long peak = field("/proc/self/status", "VmHWM");
    CHECK(full - now > 12000 && peak >= full - 1024, "VmRSS %ld -> %ld, VmHWM %ld", full, now, peak);
    CHECK(field("/proc/self/status", "VmPeak") >= field("/proc/self/status", "VmSize") + 16000,
          "VmPeak");
    CHECK(put("/proc/self/clear_refs", "5") == 0, "clear_refs 5");
    peak = field("/proc/self/status", "VmHWM");
    CHECK(peak < full - 8000, "VmHWM %ld after its reset", peak);
    munmap((void *)map, 8 * PAGE);
}

// ── PI futexes ──────────────────────────────────────────────────────────────

static int futex(int *word, int op, int value, const struct timespec *timeout) {
    return syscall(SYS_futex, word, op, value, timeout, 0, 0) < 0 ? errno : 0;
}

static int pi_a, pi_b;
static volatile int stage;

static void *dies_with_lock(void *arg) {
    (void)arg;
    if (futex(&pi_a, FUTEX_LOCK_PI_PRIVATE, 0, 0))
        stage = -1;
    else
        stage = 1;
    nap(60);
    return 0; // without unlocking, and on no robust list
}

static void *locks_b_then_a(void *arg) {
    (void)arg;
    futex(&pi_b, FUTEX_LOCK_PI_PRIVATE, 0, 0);
    stage = 1;
    int error = futex(&pi_a, FUTEX_LOCK_PI_PRIVATE, 0, 0);
    if (!error)
        futex(&pi_a, FUTEX_UNLOCK_PI_PRIVATE, 0, 0);
    futex(&pi_b, FUTEX_UNLOCK_PI_PRIVATE, 0, 0);
    return (void *)(long)error;
}

static void pi_futexes(void) {
    pthread_t t;
    pthread_create(&t, 0, dies_with_lock, 0);
    while (!stage)
        nap(1);
    CHECK(stage == 1, "FUTEX_LOCK_PI");
    int error = futex(&pi_a, FUTEX_LOCK_PI_PRIVATE, 0, 0);
    CHECK(!error, "the lock of a thread that died: %d", error);
    CHECK((pi_a & FUTEX_TID_MASK) == gettid_() && pi_a & FUTEX_OWNER_DIED, "word %x", pi_a);
    pthread_join(t, 0);
    CHECK(futex(&pi_a, FUTEX_LOCK_PI_PRIVATE, 0, 0) == EDEADLK, "locking it twice");
    CHECK(!futex(&pi_a, FUTEX_UNLOCK_PI_PRIVATE, 0, 0), "unlock");
    pi_a = 0;

    // A circle of two.
    stage = 0;
    futex(&pi_a, FUTEX_LOCK_PI_PRIVATE, 0, 0);
    pthread_create(&t, 0, locks_b_then_a, 0);
    while (!stage)
        nap(1);
    nap(50);
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += 5;
    error = futex(&pi_b, FUTEX_LOCK_PI_PRIVATE, 0, &until);
    CHECK(error == EDEADLK, "a circle of two PI locks: %d", error);
    futex(&pi_a, FUTEX_UNLOCK_PI_PRIVATE, 0, 0);
    void *result;
    pthread_join(t, &result);
    CHECK(!result, "the other thread got the lock: %ld", (long)result);

    // A timeout leaves the lock with its owner.
    stage = 0;
    pi_a = 0;
    pthread_create(&t, 0, dies_with_lock, 0);
    while (!stage)
        nap(1);
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_nsec += 10 * 1000000;
    if (until.tv_nsec >= 1000000000)
        until.tv_sec++, until.tv_nsec -= 1000000000;
    error = futex(&pi_a, FUTEX_LOCK_PI_PRIVATE, 0, &until);
    CHECK(error == ETIMEDOUT, "a timeout: %d", error);
    pthread_join(t, 0);
}

// ── File locks ──────────────────────────────────────────────────────────────

static int lock(int fd, int cmd, short type, off_t at) {
    struct flock l = {.l_type = type, .l_whence = SEEK_SET, .l_start = at, .l_len = 1};
    return fcntl(fd, cmd, &l) ? errno : 0;
}

static void file_locks(void) {
    char name[] = "/tmp/proc-task-XXXXXX";
    int fd = mkstemp(name);
    if (fd < 0) {
        CHECK(0, "mkstemp");
        return;
    }
    // The child has byte 1 and waits for byte 0; the parent the other way round.
    CHECK(!lock(fd, F_SETLKW, F_WRLCK, 0), "F_SETLKW");
    int ready[2];
    pipe(ready);
    pid_t child = fork();
    if (!child) {
        int error = lock(fd, F_SETLKW, F_WRLCK, 1);
        write(ready[1], "x", 1);
        if (!error)
            error = lock(fd, F_SETLKW, F_WRLCK, 0);
        _exit(error);
    }
    char byte;
    read(ready[0], &byte, 1);
    nap(50);
    alarm(10);
    int error = lock(fd, F_SETLKW, F_WRLCK, 1);
    alarm(0);
    CHECK(error == EDEADLK, "a circle of two record locks: %d", error);
    lock(fd, F_SETLK, F_UNLCK, 0);
    int status;
    waitpid(child, &status, 0);
    CHECK(status == 0, "the child got the lock: %x", status);

    // The lock of an open file description ends with its last close.
    child = fork();
    if (!child) {
        int own = open(name, O_RDWR);
        error = lock(own, F_OFD_SETLK, F_WRLCK, 0);
        write(ready[1], "x", 1);
        nap(60);
        close(own);
        pause();
        _exit(error);
    }
    read(ready[0], &byte, 1);
    alarm(10);
    error = lock(fd, F_OFD_SETLKW, F_WRLCK, 0);
    alarm(0);
    CHECK(!error, "waiting for a lock whose file was closed: %d", error);
    kill(child, SIGKILL);
    waitpid(child, 0, 0);
    close(ready[0]);
    close(ready[1]);
    close(fd);
    unlink(name);
}

static void late(int signal) {
    (void)signal;
    static const char text[] = "FAIL: a lock was never granted\n";
    write(1, text, sizeof text - 1);
    _exit(1);
}

int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    signal(SIGALRM, late);
    thread_files();
    puts("thread files done");
    settings();
    memory();
    puts("memory done");
    pi_futexes();
    puts("PI futexes done");
    file_locks();
    if (failures) {
        printf("proc-task: %d failures\n", failures);
        return 1;
    }
    puts("proc-task-ok");
    return 0;
}
