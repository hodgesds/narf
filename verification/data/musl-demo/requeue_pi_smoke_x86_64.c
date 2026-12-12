// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
//
// FUTEX_WAIT_REQUEUE_PI and FUTEX_CMP_REQUEUE_PI (kernel/futex/requeue.c) with
// raw system calls: a condition variable whose mutex is a PI futex. Passes on
// Linux and has to pass on NARF. Prints "requeue-pi-ok".
//
// Build: verification/build.rs (musl-gcc), or gcc -static -pthread for Linux.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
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

enum {
    WAIT = 0,
    WAKE = 1,
    REQUEUE = 3,
    CMP_REQUEUE = 4,
    WAKE_OP = 5,
    LOCK_PI = 6,
    UNLOCK_PI = 7,
    TRYLOCK_PI = 8,
    WAIT_REQUEUE_PI = 11,
    CMP_REQUEUE_PI = 12,
    PRIVATE = 128,
    REALTIME = 256,
};
#define WAITERS 0x80000000u
#define OWNER_DIED 0x40000000u
#define TID_MASK 0x3fffffffu

static int failures;
#define CHECK(cond, ...)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            printf("FAIL line %d: ", __LINE__);                                \
            printf(__VA_ARGS__);                                               \
            printf("\n");                                                      \
            __atomic_add_fetch(&failures, 1, __ATOMIC_SEQ_CST);                \
        }                                                                      \
    } while (0)

static void nap(long ms) {
    struct timespec t = {ms / 1000, ms % 1000 * 1000000};
    nanosleep(&t, 0);
}

static pid_t gettid_(void) { return syscall(SYS_gettid); }

// The result, or the negated errno. `arg` is the timeout or the second count.
static long futex(void *word, int op, unsigned val, const void *arg, void *word2, unsigned val3) {
    long r = syscall(SYS_futex, word, op, val, arg, word2, val3);
    return r < 0 ? -errno : r;
}

static unsigned load(unsigned *word) { return __atomic_load_n(word, __ATOMIC_SEQ_CST); }
static void store(unsigned *word, unsigned value) {
    __atomic_store_n(word, value, __ATOMIC_SEQ_CST);
}

static void lock(unsigned *mutex) {
    unsigned free = 0;
    if (__atomic_compare_exchange_n(mutex, &free, gettid_(), 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        return;
    long r = futex(mutex, LOCK_PI | PRIVATE, 0, 0, 0, 0);
    CHECK(!r, "FUTEX_LOCK_PI: %ld", r);
}

static void unlock(unsigned *mutex) {
    unsigned mine = gettid_();
    if (__atomic_compare_exchange_n(mutex, &mine, 0, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        return;
    long r = futex(mutex, UNLOCK_PI | PRIVATE, 0, 0, 0, 0);
    CHECK(!r, "FUTEX_UNLOCK_PI: %ld", r);
}

static int owns(unsigned *mutex) { return (load(mutex) & TID_MASK) == (unsigned)gettid_(); }

static long wait_for(unsigned *cond, unsigned val, unsigned *mutex, const struct timespec *until) {
    return futex(cond, WAIT_REQUEUE_PI | PRIVATE, val, until, mutex, 0);
}

static long requeue(unsigned *cond, unsigned val, unsigned *mutex, int wake, int move) {
    return futex(cond, CMP_REQUEUE_PI | PRIVATE, wake, (void *)(long)move, mutex, val);
}

static struct timespec in_ms(clockid_t clock, long ms) {
    struct timespec t;
    clock_gettime(clock, &t);
    t.tv_sec += ms / 1000;
    t.tv_nsec += ms % 1000 * 1000000;
    if (t.tv_nsec >= 1000000000)
        t.tv_sec++, t.tv_nsec -= 1000000000;
    return t;
}

// Until the thread or process sleeps.
static void until_asleep(pid_t pid, pid_t tid) {
    char path[64], text[256];
    int asleep = 0;
    for (int i = 0; i < 5000 && asleep < 3; i++) {
        snprintf(path, sizeof path, "/proc/%d/task/%d/stat", pid, tid);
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

// SCHED_FIFO, or SCHED_OTHER for 0. musl's sched_setscheduler does nothing.
static long set_priority(int priority) {
    struct sched_param p = {.sched_priority = priority};
    return syscall(SYS_sched_setscheduler, 0, priority ? SCHED_FIFO : SCHED_OTHER, &p);
}

// ── A thread that waits ─────────────────────────────────────────────────────

struct waiter {
    pthread_t thread;
    unsigned *cond, *mutex;
    unsigned val;
    long timeout_ms; // 0 for none
    int priority;    // SCHED_FIFO, 0 for SCHED_OTHER
    unsigned *holds; // a PI lock that it has while it waits
    volatile pid_t tid;
    volatile int done;
    long result;
    unsigned word; // the mutex when the wait was over
    int order;
};

static int arrivals;

static void *waits(void *arg) {
    struct waiter *w = arg;
    if (w->priority)
        set_priority(w->priority);
    if (w->holds)
        lock(w->holds);
    struct timespec until = in_ms(CLOCK_MONOTONIC, w->timeout_ms);
    w->tid = gettid_();
    w->result = wait_for(w->cond, w->val, w->mutex, w->timeout_ms ? &until : 0);
    w->word = load(w->mutex);
    if (!w->result) {
        w->order = __atomic_add_fetch(&arrivals, 1, __ATOMIC_SEQ_CST);
        CHECK(owns(w->mutex), "woken without the mutex: %x", w->word);
        unlock(w->mutex);
    }
    if (w->holds)
        unlock(w->holds);
    w->done = 1;
    return 0;
}

static void start(struct waiter *w) {
    w->tid = w->done = w->order = 0;
    pthread_create(&w->thread, 0, waits, w);
    while (!w->tid)
        nap(1);
    until_asleep(getpid(), w->tid);
}

static long finish(struct waiter *w) {
    pthread_join(w->thread, 0);
    return w->result;
}

// ── What the calls decide at once ───────────────────────────────────────────

static void arguments(void) {
    unsigned cond = 5, mutex = 0;
    struct timespec past = {1, 0}, invalid = {0, 1000000000};
    long r;

    r = wait_for(&cond, 5, &cond, 0);
    CHECK(r == -EINVAL, "a wait for a requeue to the same futex: %ld", r);
    r = wait_for(&cond, 4, &mutex, 0);
    CHECK(r == -EAGAIN, "a wait with a stale value: %ld", r);
    r = wait_for(&cond, 4, &mutex, &past);
    CHECK(r == -EAGAIN, "a stale value comes before the timeout: %ld", r);
    r = wait_for(&cond, 4, (unsigned *)((char *)&mutex + 1), 0);
    CHECK(r == -EINVAL, "a misaligned mutex comes before the value: %ld", r);
    r = wait_for(&cond, 5, &mutex, &past);
    CHECK(r == -ETIMEDOUT, "a wait whose time has passed: %ld", r);
    r = futex(&cond, WAIT_REQUEUE_PI | PRIVATE | REALTIME, 5, &past, &mutex, 0);
    CHECK(r == -ETIMEDOUT, "the same on CLOCK_REALTIME: %ld", r);
    // A time that has passed on CLOCK_MONOTONIC as on every machine, but not
    // on CLOCK_REALTIME.
    struct timespec soon = in_ms(CLOCK_REALTIME, 30), before = in_ms(CLOCK_MONOTONIC, 0);
    r = futex(&cond, WAIT_REQUEUE_PI | PRIVATE | REALTIME, 5, &soon, &mutex, 0);
    struct timespec after = in_ms(CLOCK_MONOTONIC, 0);
    long ms = (after.tv_sec - before.tv_sec) * 1000 + (after.tv_nsec - before.tv_nsec) / 1000000;
    CHECK(r == -ETIMEDOUT && ms >= 29 && ms < 20000, "a CLOCK_REALTIME wait: %ld after %ld ms", r, ms);
    r = wait_for(&cond, 4, &mutex, &invalid);
    CHECK(r == -EINVAL, "an invalid time: %ld", r);
    r = wait_for(&cond, 5, &mutex, (void *)8);
    CHECK(r == -EFAULT, "an unreadable time: %ld", r);
    r = wait_for((void *)8, 5, &mutex, 0);
    CHECK(r == -EFAULT, "an unreadable condition: %ld", r);

    r = requeue(&cond, 5, &cond, 1, 1);
    CHECK(r == -EINVAL, "a requeue to the same futex: %ld", r);
    r = requeue(&cond, 5, &mutex, 0, 1);
    CHECK(r == -EINVAL, "a requeue that wakes 0: %ld", r);
    r = requeue(&cond, 5, &mutex, 2, 1);
    CHECK(r == -EINVAL, "a requeue that wakes 2: %ld", r);
    r = requeue(&cond, 5, &mutex, 1, -1);
    CHECK(r == -EINVAL, "a requeue of -1: %ld", r);
    r = requeue(&cond, 4, &mutex, 1, 1);
    CHECK(r == -EAGAIN, "a requeue with a stale value: %ld", r);
    r = requeue(&cond, 5, &mutex, 1, INT_MAX);
    CHECK(r == 0 && !mutex, "a requeue without waiters: %ld, %x", r, mutex);
    r = requeue(&cond, 4, (void *)8, 1, 1);
    CHECK(r == -EAGAIN, "the value comes before the mutex: %ld", r);
    r = requeue(&cond, 5, (void *)8, 1, 1);
    CHECK(r == -EFAULT, "an unreadable mutex, without waiters: %ld", r);
    r = futex(&cond, CMP_REQUEUE_PI | PRIVATE | REALTIME, 1, 0, &mutex, 5);
    CHECK(r == -ENOSYS, "a requeue with FUTEX_CLOCK_REALTIME: %ld", r);

    // One word at two addresses is one shared futex.
    char name[] = "/tmp/requeue-pi-XXXXXX";
    int fd = mkstemp(name);
    unlink(name);
    CHECK(fd >= 0 && !ftruncate(fd, 4096), "a temporary file");
    unsigned *one = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    unsigned *two = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    unsigned *read_only = mmap(0, 4096, PROT_READ, MAP_SHARED, fd, 0);
    r = futex(one, WAIT_REQUEUE_PI, 0, &past, two, 0);
    CHECK(r == -EINVAL, "a wait, one futex at two addresses: %ld", r);
    r = futex(one, WAIT_REQUEUE_PI, 1, &past, two, 0);
    CHECK(r == -EAGAIN, "the same with a stale value: %ld", r);
    r = futex(one, CMP_REQUEUE_PI, 1, (void *)1, two, 0);
    CHECK(r == -EINVAL, "a requeue, one futex at two addresses: %ld", r);
    r = futex(one, CMP_REQUEUE_PI, 1, (void *)1, two, 1);
    CHECK(r == -EINVAL, "the same with a stale value: %ld", r);
    // The kernel will write the mutex.
    r = futex(one, WAIT_REQUEUE_PI, 1, &past, read_only + 1, 0);
    CHECK(r == -EFAULT, "a wait, read-only mutex: %ld", r);
    r = futex(one, CMP_REQUEUE_PI, 1, (void *)1, read_only + 1, 1);
    CHECK(r == -EFAULT, "a requeue, read-only mutex: %ld", r);
    r = futex(read_only + 1, WAIT_REQUEUE_PI, 0, &past, one, 0);
    CHECK(r == -ETIMEDOUT, "a wait, read-only condition: %ld", r);
    munmap(one, 4096);
    munmap(two, 4096);
    munmap(read_only, 4096);
    close(fd);
}

// ── Signal and broadcast ────────────────────────────────────────────────────

#define COUNT 8
static unsigned cond, mutex;

static void fresh(void) {
    store(&cond, 1);
    store(&mutex, 0);
    arrivals = 0;
}

static void broadcast(void) {
    struct waiter w[COUNT];
    // With the mutex locked, as POSIX recommends: everybody is moved.
    for (int held = 0; held < 2; held++) {
        fresh();
        for (int i = 0; i < COUNT; i++) {
            w[i] = (struct waiter){.cond = &cond, .mutex = &mutex, .val = 1};
            start(&w[i]);
        }
        if (held)
            lock(&mutex);
        store(&cond, 2);
        long r = requeue(&cond, 2, &mutex, 1, INT_MAX);
        CHECK(r == COUNT, "a broadcast, mutex %d: %ld", held, r);
        if (held) {
            CHECK(load(&mutex) == (gettid_() | WAITERS), "the word after it: %x", load(&mutex));
            nap(20);
            CHECK(!arrivals, "%d got a mutex that is held", arrivals);
            unlock(&mutex);
        }
        for (int i = 0; i < COUNT; i++)
            CHECK(!finish(&w[i]), "waiter %d: %ld", i, w[i].result);
        CHECK(arrivals == COUNT && !load(&mutex), "%d woken, %x", arrivals, load(&mutex));
    }

    // A signal of a free mutex wakes one, which has it without FUTEX_WAITERS.
    fresh();
    for (int i = 0; i < 3; i++) {
        w[i] = (struct waiter){.cond = &cond, .mutex = &mutex, .val = 1};
        start(&w[i]);
    }
    long r = requeue(&cond, 1, &mutex, 1, 0);
    CHECK(r == 1, "a signal: %ld", r);
    CHECK(!finish(&w[0]) && w[0].word == (unsigned)w[0].tid, "the first: %ld, word %x",
          w[0].result, w[0].word);
    CHECK(!w[1].done && !w[2].done, "a signal woke two");
    // Of a mutex that is held, it moves one.
    lock(&mutex);
    r = requeue(&cond, 1, &mutex, 1, 0);
    CHECK(r == 1 && load(&mutex) == (gettid_() | WAITERS), "a signal, held: %ld, %x", r, load(&mutex));
    unlock(&mutex);
    CHECK(!finish(&w[1]) && !w[2].done, "the second: %ld", w[1].result);
    // Two are the one to wake and another one, which find nobody else.
    r = requeue(&cond, 1, &mutex, 1, 1);
    CHECK(r == 1 && !finish(&w[2]), "the third: %ld, %ld", r, w[2].result);
    CHECK(w[2].word == (w[2].tid | WAITERS), "a requeue that may move others sets FUTEX_WAITERS: %x",
          w[2].word);
    CHECK(!load(&mutex), "the mutex in the end: %x", load(&mutex));
}

// ── Operations that do not go together ──────────────────────────────────────

static void *plain(void *arg) {
    (void)arg;
    struct timespec until = {20, 0};
    return (void *)futex(&cond, WAIT | PRIVATE, 1, &until, 0, 0);
}

static void mixed(void) {
    unsigned other = 0;
    fresh();
    struct waiter w = {.cond = &cond, .mutex = &mutex, .val = 1};
    start(&w);
    long r = requeue(&cond, 1, &other, 1, 1);
    CHECK(r == -EINVAL && !other, "a requeue to another mutex than it named: %ld", r);
    r = futex(&cond, WAKE | PRIVATE, 1, 0, 0, 0);
    CHECK(r == -EINVAL, "FUTEX_WAKE: %ld", r);
    r = futex(&cond, WAKE | PRIVATE, INT_MAX, 0, 0, 0);
    CHECK(r == -EINVAL, "FUTEX_WAKE of all: %ld", r);
    r = futex(&cond, REQUEUE | PRIVATE, 1, (void *)1, &mutex, 0);
    CHECK(r == -EINVAL, "FUTEX_REQUEUE: %ld", r);
    r = futex(&cond, CMP_REQUEUE | PRIVATE, 0, (void *)1, &mutex, 1);
    CHECK(r == -EINVAL, "FUTEX_CMP_REQUEUE: %ld", r);
    r = futex(&other, WAKE_OP | PRIVATE, 1, (void *)1, &cond, 1u << 28 | 1);
    CHECK(r == -EINVAL, "FUTEX_WAKE_OP: %ld", r);
    r = futex(&cond, TRYLOCK_PI | PRIVATE, 0, 0, 0, 0);
    CHECK(r == -EINVAL, "FUTEX_TRYLOCK_PI: %ld", r);
    CHECK(!w.done && load(&cond) == 1, "the waiter was disturbed");

    // Moved, it waits as FUTEX_LOCK_PI does.
    lock(&mutex);
    r = requeue(&cond, 1, &mutex, 1, 1);
    CHECK(r == 1, "the requeue to its mutex: %ld", r);
    r = futex(&mutex, WAKE | PRIVATE, 1, 0, 0, 0);
    CHECK(r == -EINVAL, "FUTEX_WAKE of the mutex: %ld", r);
    r = futex(&mutex, CMP_REQUEUE_PI | PRIVATE, 1, (void *)1, &other, load(&mutex));
    CHECK(r == -EINVAL, "a requeue from the mutex: %ld", r);
    unlock(&mutex);
    CHECK(!finish(&w), "the waiter: %ld", w.result);

    // A plain waiter in front, and behind.
    for (int behind = 0; behind < 2; behind++) {
        pthread_t t;
        fresh();
        if (behind)
            start(&w);
        pthread_create(&t, 0, plain, 0);
        nap(50);
        lock(&mutex);
        r = requeue(&cond, 1, &mutex, 1, INT_MAX);
        CHECK(r == -EINVAL, "a requeue of a plain waiter, behind %d: %ld", behind, r);
        CHECK(load(&mutex) == (gettid_() | (behind ? WAITERS : 0)), "the word: %x", load(&mutex));
        unlock(&mutex);
        if (behind)
            CHECK(!finish(&w), "what came before it stays moved: %ld", w.result);
        r = futex(&cond, WAKE | PRIVATE, 1, 0, 0, 0);
        CHECK(r == 1, "the plain waiter is still there: %ld", r);
        void *result;
        pthread_join(t, &result);
        CHECK(!result, "the plain waiter: %ld", (long)result);
    }
}

// ── Timeouts and signals ────────────────────────────────────────────────────

static volatile int handled;
static unsigned *volatile changed;
static void handler(int signal) {
    (void)signal;
    handled++;
    if (changed)
        store(changed, 9);
}

static void gives_up(void) {
    struct waiter w = {.cond = &cond, .mutex = &mutex, .val = 1, .timeout_ms = 40};
    fresh();
    start(&w);
    CHECK(finish(&w) == -ETIMEDOUT, "a timeout before the requeue: %ld", w.result);
    long r = requeue(&cond, 1, &mutex, 1, INT_MAX);
    CHECK(r == 0 && !load(&mutex), "a requeue after it left: %ld, %x", r, load(&mutex));

    fresh();
    lock(&mutex);
    w.timeout_ms = 500;
    start(&w);
    r = requeue(&cond, 1, &mutex, 1, 0);
    CHECK(r == 1, "a requeue before its time is up: %ld", r);
    CHECK(finish(&w) == -ETIMEDOUT, "a timeout after the requeue: %ld", w.result);
    CHECK(owns(&mutex), "the owner after it: %x", load(&mutex));
    unlock(&mutex);
    CHECK(!load(&mutex), "the mutex after it: %x", load(&mutex));

    // A signal before the requeue starts the call again, SA_RESTART or not.
    struct sigaction act = {.sa_handler = handler};
    sigaction(SIGUSR1, &act, 0);
    w.timeout_ms = 0;
    fresh();
    handled = 0;
    start(&w);
    pthread_kill(w.thread, SIGUSR1);
    while (!handled)
        nap(1);
    until_asleep(getpid(), w.tid);
    CHECK(!w.done, "a signal ended the wait: %ld", w.result);
    r = requeue(&cond, 1, &mutex, 1, 0);
    CHECK(r == 1 && !finish(&w), "a requeue after the signal: %ld, %ld", r, w.result);
    // It compares the value again.
    fresh();
    changed = &cond;
    start(&w);
    pthread_kill(w.thread, SIGUSR1);
    CHECK(finish(&w) == -EAGAIN, "a signal, and another value: %ld", w.result);
    changed = 0;

    // After the requeue it does not.
    fresh();
    lock(&mutex);
    start(&w);
    requeue(&cond, 1, &mutex, 1, 0);
    pthread_kill(w.thread, SIGUSR1);
    CHECK(finish(&w) == -EAGAIN, "a signal after the requeue: %ld", w.result);
    CHECK(owns(&mutex), "the owner after it: %x", load(&mutex));
    unlock(&mutex);
    CHECK(!load(&mutex), "the mutex after it: %x", load(&mutex));
}

// ── Owners that die, deadlocks ──────────────────────────────────────────────

static volatile int owner_stage;
static volatile pid_t owner_tid;
static void *owner(void *arg) {
    (void)arg;
    lock(&mutex);
    owner_tid = gettid_();
    while (!owner_stage)
        nap(1);
    return 0; // with the mutex
}

static void *owner_wants(void *arg) {
    lock(&mutex);
    owner_tid = gettid_();
    long r = futex(arg, LOCK_PI | PRIVATE, 0, 0, 0, 0);
    if (!r)
        unlock(arg);
    unlock(&mutex);
    return (void *)r;
}

static void owners(void) {
    struct waiter w[2];
    pthread_t t;
    fresh();
    owner_stage = owner_tid = 0;
    pthread_create(&t, 0, owner, 0);
    while (!owner_tid)
        nap(1);
    for (int i = 0; i < 2; i++) {
        w[i] = (struct waiter){.cond = &cond, .mutex = &mutex, .val = 1};
        start(&w[i]);
    }
    long r = requeue(&cond, 1, &mutex, 1, INT_MAX);
    CHECK(r == 2, "a broadcast by a thread without the mutex: %ld", r);
    owner_stage = 1;
    pthread_join(t, 0);
    CHECK(!finish(&w[0]) && w[0].word == (w[0].tid | WAITERS | OWNER_DIED),
          "the mutex of a thread that died: %ld, %x", w[0].result, w[0].word);
    CHECK(!finish(&w[1]), "the next one: %ld", w[1].result);

    // One that is dead already.
    fresh();
    start(&w[0]);
    store(&mutex, owner_tid);
    r = requeue(&cond, 1, &mutex, 1, 0);
    CHECK(r == -ESRCH, "a requeue to the mutex of a dead thread: %ld", r);
    CHECK(load(&mutex) == (owner_tid | WAITERS), "its word: %x", load(&mutex));
    // The robust list marked it.
    store(&mutex, OWNER_DIED | WAITERS);
    r = requeue(&cond, 1, &mutex, 1, 0);
    CHECK(r == 1 && !finish(&w[0]), "a requeue to a marked mutex: %ld, %ld", r, w[0].result);
    CHECK(w[0].word == (w[0].tid | OWNER_DIED), "its word: %x", w[0].word);

    // A waiter that has the mutex itself.
    fresh();
    start(&w[0]);
    store(&mutex, w[0].tid);
    r = requeue(&cond, 1, &mutex, 1, 0);
    CHECK(r == -EDEADLK && !w[0].done, "a requeue to a mutex that the waiter has: %ld", r);
    store(&mutex, 0);
    r = requeue(&cond, 1, &mutex, 1, 0);
    CHECK(r == 1 && !finish(&w[0]), "the waiter after it: %ld, %ld", r, w[0].result);

    // The owner of the mutex waits for a lock of the second waiter.
    unsigned held = 0;
    fresh();
    start(&w[0]);
    w[1].holds = &held;
    start(&w[1]);
    owner_tid = 0;
    pthread_create(&t, 0, owner_wants, &held);
    while (!owner_tid)
        nap(1);
    until_asleep(getpid(), owner_tid);
    r = requeue(&cond, 1, &mutex, 1, INT_MAX);
    CHECK(r == -EDEADLK, "a circle: %ld", r);
    // The first one was moved, the second one was not.
    r = futex(&cond, WAKE | PRIVATE, 1, 0, 0, 0);
    CHECK(r == -EINVAL && !w[1].done, "the waiter in the circle: %ld", r);
    store(&cond, 2);
    struct sigaction act = {.sa_handler = handler};
    sigaction(SIGUSR1, &act, 0);
    pthread_kill(w[1].thread, SIGUSR1);
    CHECK(finish(&w[1]) == -EAGAIN, "the waiter in the circle: %ld", w[1].result);
    void *result;
    pthread_join(t, &result);
    CHECK(!result, "the owner in the circle: %ld", (long)result);
    CHECK(!finish(&w[0]) && !load(&mutex), "the first waiter: %ld, %x", w[0].result, load(&mutex));
}

// ── Processes ───────────────────────────────────────────────────────────────

// Between processes, at another address in each; a waiter is killed in each of
// its two places.
static void processes(void) {
    unsigned *shared = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    unsigned *c = shared, *m = shared + 64;
    volatile int *ready = (int *)shared + 128;
    for (int moved = 0; moved < 2; moved++) {
        pid_t child[2];
        *c = 1;
        *m = gettid_();
        for (int i = 0; i < 2; i++) {
            ready[i] = 0;
            child[i] = fork();
            if (!child[i]) {
                unsigned *mine = mremap(shared, 4096, 4096, MREMAP_MAYMOVE | MREMAP_FIXED,
                                        (char *)mmap(0, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
                ((int *)mine)[128 + i] = 1;
                long r = futex(mine, WAIT_REQUEUE_PI, 1, 0, mine + 64, 0);
                if (!r && !owns(mine + 64))
                    r = -1;
                if (!r)
                    r = futex(mine + 64, UNLOCK_PI, 0, 0, 0, 0);
                _exit(r ? 1 : 0);
            }
            while (!ready[i])
                nap(1);
            until_asleep(child[i], child[i]);
        }
        long r;
        if (moved) {
            r = futex(c, CMP_REQUEUE_PI, 1, (void *)(long)INT_MAX, m, 1);
            CHECK(r == 2, "a broadcast to processes: %ld", r);
        }
        kill(child[0], SIGKILL);
        waitpid(child[0], 0, 0);
        if (!moved) {
            r = futex(c, CMP_REQUEUE_PI, 1, (void *)(long)INT_MAX, m, 1);
            CHECK(r == 1, "a broadcast after a waiter was killed: %ld", r);
        }
        r = futex(m, UNLOCK_PI, 0, 0, 0, 0);
        CHECK(!r, "FUTEX_UNLOCK_PI: %ld", r);
        int status;
        waitpid(child[1], &status, 0);
        CHECK(!status && !load(m), "the other waiter: %x, %x", status, load(m));
    }
    munmap(shared, 4096);
}

// ── Priorities ──────────────────────────────────────────────────────────────

static long sched_prio(pid_t tid) {
    char path[64], text[1024];
    snprintf(path, sizeof path, "/proc/self/task/%d/stat", tid);
    int fd = open(path, O_RDONLY);
    ssize_t n = read(fd, text, sizeof text - 1);
    close(fd);
    text[n < 0 ? 0 : n] = 0;
    char *at = strrchr(text, ')') + 2;
    for (int field = 3; field < 18; field++)
        at = strchr(at, ' ') + 1;
    return strtol(at, 0, 10);
}

static void priorities(void) {
    if (set_priority(40)) {
        puts("priorities skipped (no CAP_SYS_NICE)");
        return;
    }
    set_priority(0);
    static const int priority[] = {0, 10, 30, 20, 30, 0};
    static const int order[] = {5, 4, 1, 3, 2, 6};
    struct waiter w[6];
    fresh();
    for (int i = 0; i < 6; i++) {
        w[i] = (struct waiter){.cond = &cond, .mutex = &mutex, .val = 1, .priority = priority[i]};
        start(&w[i]);
    }
    lock(&mutex);
    // The most important one goes first, whoever came first.
    long r = requeue(&cond, 1, &mutex, 1, 0);
    CHECK(r == 1, "a signal: %ld", r);
    CHECK(sched_prio(gettid_()) == -31, "the owner's priority: %ld", sched_prio(gettid_()));
    r = requeue(&cond, 1, &mutex, 1, INT_MAX);
    CHECK(r == 5, "a broadcast: %ld", r);
    unlock(&mutex);
    for (int i = 0; i < 6; i++)
        CHECK(!finish(&w[i]) && w[i].order == order[i], "waiter %d, priority %d: %ld, number %d", i,
              priority[i], w[i].result, w[i].order);
    CHECK(sched_prio(gettid_()) == 20, "the priority after it: %ld", sched_prio(gettid_()));
}

// ── Waiters that give up while others requeue them ──────────────────────────

static volatile int stop;
static int holders;
static long successes, timeouts;

static void *hurried(void *arg) {
    unsigned seed = (uintptr_t)arg;
    while (!stop) {
        struct timespec until;
        clock_gettime(CLOCK_MONOTONIC, &until);
        until.tv_nsec += rand_r(&seed) % 200000;
        if (until.tv_nsec >= 1000000000)
            until.tv_sec++, until.tv_nsec -= 1000000000;
        long r = wait_for(&cond, load(&cond), &mutex, &until);
        if (r == -EAGAIN)
            continue;
        if (r == -ETIMEDOUT) {
            CHECK(!owns(&mutex), "it timed out and has the mutex: %x", load(&mutex));
            __atomic_add_fetch(&timeouts, 1, __ATOMIC_SEQ_CST);
            continue;
        }
        CHECK(!r && owns(&mutex), "a wait: %ld, %x", r, load(&mutex));
        if (r)
            break;
        CHECK(__atomic_add_fetch(&holders, 1, __ATOMIC_SEQ_CST) == 1, "two have the mutex");
        __atomic_sub_fetch(&holders, 1, __ATOMIC_SEQ_CST);
        unlock(&mutex);
        __atomic_add_fetch(&successes, 1, __ATOMIC_SEQ_CST);
    }
    return 0;
}

static void *requeues(void *arg) {
    unsigned seed = (uintptr_t)arg;
    while (!stop) {
        int held = rand_r(&seed) % 2;
        if (held) {
            lock(&mutex);
            CHECK(__atomic_add_fetch(&holders, 1, __ATOMIC_SEQ_CST) == 1, "two have the mutex");
        }
        long r = requeue(&cond, __atomic_add_fetch(&cond, 1, __ATOMIC_SEQ_CST), &mutex, 1,
                         rand_r(&seed) % 3);
        CHECK(r >= 0 || r == -EAGAIN, "a requeue: %ld", r);
        if (held) {
            __atomic_sub_fetch(&holders, 1, __ATOMIC_SEQ_CST);
            unlock(&mutex);
        }
        if (rand_r(&seed) % 4 == 0)
            sched_yield();
    }
    return 0;
}

static void races(void) {
    pthread_t t[8];
    fresh();
    for (long i = 0; i < 8; i++)
        pthread_create(&t[i], 0, i < 6 ? hurried : requeues, (void *)(i + 1));
    nap(1500);
    stop = 1;
    for (int i = 0; i < 8; i++)
        pthread_join(t[i], 0);
    CHECK(!load(&mutex), "the mutex in the end: %x", load(&mutex));
    CHECK(successes && timeouts, "%ld got the mutex, %ld timed out", successes, timeouts);
    printf("races: %ld got the mutex, %ld timed out\n", successes, timeouts);
}

static void late(int signal) {
    (void)signal;
    static const char text[] = "FAIL: a wait never ended\n";
    write(1, text, sizeof text - 1);
    _exit(1);
}

int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    signal(SIGALRM, late);
    alarm(60);
    arguments();
    puts("arguments done");
    broadcast();
    puts("broadcast done");
    mixed();
    puts("mixed operations done");
    gives_up();
    puts("timeouts and signals done");
    owners();
    puts("owners done");
    processes();
    puts("processes done");
    priorities();
    puts("priorities done");
    races();
    if (failures) {
        printf("requeue-pi: %d failures\n", failures);
        return 1;
    }
    puts("requeue-pi-ok");
    return 0;
}
