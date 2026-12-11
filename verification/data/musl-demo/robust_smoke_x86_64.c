/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

// Robust futexes. set_robust_list(2) / get_robust_list(2) round-trip a list
// head that points nowhere, and an exit with it does no harm. A robust mutex
// whose holder exits, is killed, or replaces its program goes to the process
// that waits for it, with EOWNERDEAD. Success token "robust-ok".
//
// Build: see REGEN_robust_smoke.sh (musl-gcc, static-PIE).
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void w(const char *m) { write(1, m, strlen(m)); }

static int fail(const char *m) {
    w("robust-fail: ");
    w(m);
    w("\n");
    return 1;
}

static int head_round_trip(void) {
    void *head = (void *)0x1234abcd0000UL;
    unsigned long len = 24;
    void *got_head = NULL;
    unsigned long got_len = 0;
    pid_t child = fork();
    if (child == 0) {
        if (syscall(SYS_set_robust_list, head, len) != 0)
            _exit(1);
        if (syscall(SYS_get_robust_list, 0, &got_head, &got_len) != 0)
            _exit(2);
        _exit(got_head == head && got_len == len ? 0 : 3);
    }
    int status = -1;
    if (child < 0 || waitpid(child, &status, 0) != child)
        return fail("fork or wait");
    if (status != 0)
        return fail("set_robust_list and get_robust_list");
    return 0;
}

static pthread_mutex_t *shared_mutex(void) {
    pthread_mutexattr_t attr;
    pthread_mutex_t *m = mmap(NULL, sizeof *m, PROT_READ | PROT_WRITE,
                              MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED || pthread_mutexattr_init(&attr) ||
        pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED) ||
        pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST) ||
        pthread_mutex_init(m, &attr))
        return NULL;
    return m;
}

static int held_pipe[2], stay_pipe[2];

// The holder: take the mutex, say so, and leave once somebody waits for it.
static void hold(pthread_mutex_t *m) {
    struct timespec while_parent_blocks = {0, 100 * 1000 * 1000};
    if (pthread_mutex_lock(m) != 0)
        _exit(10);
    write(held_pipe[1], "x", 1);
    nanosleep(&while_parent_blocks, NULL);
}

enum leave { EXIT, KILLED, EXEC, THREAD_EXIT };

static void *holding_thread(void *m) {
    hold(m);
    syscall(SYS_exit, 0);
    return NULL;
}

static int next_owner_is_told(enum leave how, const char *what) {
    char c;
    pthread_t thread;
    int status, ret;
    pid_t child = -1;
    pthread_mutex_t *m = shared_mutex();
    if (!m || pipe(held_pipe) || pipe(stay_pipe))
        return fail("setup");
    if (how == THREAD_EXIT) {
        if (pthread_create(&thread, NULL, holding_thread, m))
            return fail("pthread_create");
    } else if ((child = fork()) == 0) {
        close(stay_pipe[1]);
        hold(m);
        if (how == KILLED)
            kill(getpid(), SIGKILL);
        if (how == EXEC) {
            // The new program stays, so it is not its exit that frees the
            // mutex.
            dup2(stay_pipe[0], 0);
            execl("/proc/self/exe", "robust_smoke", "stay", (char *)NULL);
            _exit(11);
        }
        _exit(0);
    }
    if (read(held_pipe[0], &c, 1) != 1)
        return fail("the holder did not start");
    ret = pthread_mutex_lock(m);
    if (ret != EOWNERDEAD)
        return fail(what);
    if (how == EXEC && waitpid(child, &status, WNOHANG) != 0)
        return fail("the new program did not stay");
    if (pthread_mutex_consistent(m) || pthread_mutex_unlock(m) ||
        pthread_mutex_lock(m) || pthread_mutex_unlock(m))
        return fail("the mutex is not usable afterwards");
    close(stay_pipe[1]);
    if (child > 0 && waitpid(child, &status, 0) != child)
        return fail("wait");
    if (how == EXEC && status != 0)
        return fail("execve");
    close(stay_pipe[0]);
    close(held_pipe[0]);
    close(held_pipe[1]);
    munmap(m, sizeof *m);
    return 0;
}

int main(int argc, char **argv) {
    char c;
    if (argc > 1 && !strcmp(argv[1], "stay"))
        return read(0, &c, 1) == 0 ? 0 : 1;
    // A waiter that nobody wakes ends here.
    alarm(30);
    if (head_round_trip() ||
        next_owner_is_told(EXIT, "the holder exited") ||
        next_owner_is_told(KILLED, "the holder was killed") ||
        next_owner_is_told(EXEC, "the holder replaced its program") ||
        next_owner_is_told(THREAD_EXIT, "the holding thread exited"))
        return 1;
    w("robust-ok\n");
    return 0;
}
