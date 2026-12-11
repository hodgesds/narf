// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// The order in which threads that sleep on a futex are woken and requeued
// (__futex_queue in kernel/futex/core.c), with raw system calls: real-time
// threads by priority, then all others, and equals as they came. Passes on Linux
// and has to pass on NARF. Prints "futex-order-ok".
//
// Build: verification/build.rs (musl-gcc), or gcc -static -pthread for Linux.
// Linux needs the right to use SCHED_FIFO (ulimit -r).
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum {
    WAIT = 0,
    WAKE = 1,
    REQUEUE = 3,
    CMP_REQUEUE = 4,
    WAKE_OP = 5,
    WAIT_BITSET = 9,
    WAKE_BITSET = 10,
    WAIT_REQUEUE_PI = 11,
    CMP_REQUEUE_PI = 12,
    PRIVATE = 128,
    FUTEX2_U32 = 2,
    SYS_waitv = 449,
    SYS_wake2 = 454,
    SYS_wait2 = 455,
};

static int failures;
#define CHECK(cond, ...)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            printf("FAIL line %d: ", __LINE__);                                \
            printf(__VA_ARGS__);                                               \
            printf("\n");                                                      \
            failures++;                                                        \
        }                                                                      \
    } while (0)

static void nap(long ms) {
    struct timespec t = {ms / 1000, ms % 1000 * 1000000};
    nanosleep(&t, 0);
}

// The result, or the negated errno.
static long futex(unsigned *word, int op, unsigned val, long val2, unsigned *word2, unsigned val3) {
    long r = syscall(SYS_futex, word, op | PRIVATE, val, val2, word2, val3);
    return r < 0 ? -errno : r;
}

// SCHED_FIFO, or SCHED_OTHER for 0. musl's sched_setscheduler does nothing.
static long set_priority(pid_t tid, int priority) {
    struct sched_param p = {.sched_priority = priority};
    return syscall(SYS_sched_setscheduler, tid, priority ? SCHED_FIFO : SCHED_OTHER, &p);
}

// ── A thread that waits ─────────────────────────────────────────────────────

enum kind { PLAIN, BITSET, FUTEX2, VECTOR, REQUEUE_PI };

struct waiter {
    pthread_t thread;
    enum kind kind;
    int priority;
    unsigned *word;
    volatile pid_t tid;
    volatile int done;
    int gone;
    long result;
};

// Nobody waits on the first, and nobody has the second.
static unsigned unused, mutex;

static void *waiter_main(void *arg) {
    struct waiter *w = arg;
    struct {
        uint64_t val, uaddr;
        uint32_t flags, reserved;
    } words[2] = {
        {0, (uintptr_t)&unused, FUTEX2_U32 | PRIVATE, 0},
        {0, (uintptr_t)w->word, FUTEX2_U32 | PRIVATE, 0},
    };
    long r = set_priority(0, w->priority);
    CHECK(!r, "no SCHED_FIFO %d: %s", w->priority, strerror(errno));
    w->tid = syscall(SYS_gettid);
    switch (w->kind) {
    case PLAIN:
        r = futex(w->word, WAIT, 0, 0, 0, 0);
        break;
    case BITSET:
        r = futex(w->word, WAIT_BITSET, 0, 0, 0, 1);
        break;
    case FUTEX2:
        r = syscall(SYS_wait2, w->word, 0L, ~0u, FUTEX2_U32 | PRIVATE, 0L, 0L);
        break;
    case VECTOR:
        r = syscall(SYS_waitv, words, 2, 0, 0L, 0L);
        break;
    case REQUEUE_PI:
        r = futex(w->word, WAIT_REQUEUE_PI, 0, 0, &mutex, 0);
        break;
    }
    w->result = r == -1 ? -errno : r;
    w->done = 1;
    return 0;
}

static void until_asleep(pid_t tid) {
    char path[64], text[256];
    int asleep = 0;
    for (int i = 0; i < 5000 && asleep < 3; i++) {
        snprintf(path, sizeof path, "/proc/self/task/%d/stat", tid);
        int fd = open(path, O_RDONLY);
        ssize_t n = fd < 0 ? -1 : read(fd, text, sizeof text - 1);
        if (fd >= 0)
            close(fd);
        text[n < 0 ? 0 : n] = 0;
        char *state = strrchr(text, ')');
        asleep = state && state[2] == 'S' ? asleep + 1 : 0;
        nap(1);
    }
    CHECK(asleep, "%d does not sleep", tid);
}

static void start(struct waiter *w, enum kind kind, int priority, unsigned *word) {
    *w = (struct waiter){.kind = kind, .priority = priority, .word = word};
    int r = pthread_create(&w->thread, 0, waiter_main, w);
    CHECK(!r, "pthread_create: %d", r);
    while (!w->tid)
        nap(1);
    until_asleep(w->tid);
}

static void end(struct waiter *w) {
    pthread_join(w->thread, 0);
    w->gone = 1;
    long expected = w->kind == VECTOR;
    CHECK(w->result == expected, "a wait returned %ld", w->result);
}

// ── Orders ──────────────────────────────────────────────────────────────────

#define COUNT 8

// What a wake of one thread returned, and that it was the turn of `expected`.
static int woken(struct waiter *w, long count, int expected) {
    CHECK(count == 1, "a wake returned %ld", count);
    for (int ms = 0; ms < 5000 && !w[expected].done; ms++)
        nap(1);
    for (int i = 0; i < COUNT; i++)
        CHECK(!w[i].done || w[i].gone || i == expected, "%d woke instead of %d", i, expected);
    if (!w[expected].done)
        return 0;
    end(&w[expected]);
    return 1;
}

static const int priorities[COUNT] = {0, 20, 0, 50, 20, 99, 1, 0};
static const enum kind kinds[COUNT] = {PLAIN, BITSET, VECTOR, PLAIN, FUTEX2, VECTOR, PLAIN, FUTEX2};
static const int order[COUNT] = {5, 3, 1, 4, 6, 0, 2, 7};

static long wake_one(unsigned *word, int how) {
    switch (how) {
    case 0:
        return futex(word, WAKE, 1, 0, 0, 0);
    case 1:
        return futex(word, WAKE_BITSET, 1, 0, 0, 1);
    case 2:
        // `unused = 0`, and the second wake only if that was 1 before.
        return futex(word, WAKE_OP, 1, 1, &unused, 1);
    case 3:
        return futex(word, REQUEUE, 1, 0, &unused, 0);
    default:
        return syscall(SYS_wake2, word, ~0u, 1L, (long)(FUTEX2_U32 | PRIVATE));
    }
}

static void wakes(void) {
    for (int how = 0; how < 5; how++) {
        static struct waiter w[COUNT];
        unsigned word = 0;
        for (int i = 0; i < COUNT; i++)
            start(&w[i], kinds[i], priorities[i], &word);
        // Its place is that of the priority with which it went to sleep.
        CHECK(!set_priority(w[7].tid, 90), "no SCHED_FIFO 90: %s", strerror(errno));
        for (int i = 0; i < COUNT; i++)
            if (!woken(w, wake_one(&word, how), order[i]))
                return;
        CHECK(!wake_one(&word, how), "somebody was left");
    }
}

// Among equals the order depends on whether both words are in one hash bucket, so
// those that wait on the second word have other priorities.
static void requeues(void) {
    for (int op = REQUEUE; op <= CMP_REQUEUE; op++) {
        static struct waiter w[COUNT];
        unsigned words[2] = {0};
        static const int second[2] = {30, 10};
        for (int i = 0; i < COUNT; i++)
            start(&w[i], PLAIN, i < 6 ? priorities[i] : second[i - 6], &words[i >= 6]);
        long r = futex(&words[0], op, 0, 4, &words[1], 0);
        CHECK(r == 4, "a requeue of four returned %ld", r);
        // 5, 3, 1 and 4 were moved, and 6 and 7 were there.
        static const int there[] = {5, 3, 6, 1, 4, 7};
        for (int i = 0; i < 6; i++)
            if (!woken(w, wake_one(&words[1], 0), there[i]))
                return;
        if (!woken(w, wake_one(&words[0], 0), 0))
            return;
        if (!woken(w, wake_one(&words[0], 0), 2))
            return;
    }
}

// An operation fails at a waiter that is not for it, but only if that is next.
static void mixed(void) {
    static struct waiter w[COUNT];
    unsigned word = 0;
    start(&w[0], REQUEUE_PI, 10, &word);
    start(&w[1], PLAIN, 0, &word);
    start(&w[2], PLAIN, 50, &word);
    if (!woken(w, wake_one(&word, 0), 2))
        return;
    long r = wake_one(&word, 0);
    CHECK(r == -EINVAL, "a wake of a FUTEX_WAIT_REQUEUE_PI returned %ld", r);
    r = futex(&word, CMP_REQUEUE_PI, 1, 0, &mutex, 0);
    CHECK(r == 1, "a requeue to a PI futex returned %ld", r);
    end(&w[0]);
    CHECK(mutex == (unsigned)w[0].tid, "the PI futex has the wrong owner");
    if (!woken(w, wake_one(&word, 0), 1))
        return;
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    wakes();
    requeues();
    mixed();
    if (failures) {
        printf("futex-order: %d failures\n", failures);
        return 1;
    }
    printf("futex-order-ok\n");
    return 0;
}
