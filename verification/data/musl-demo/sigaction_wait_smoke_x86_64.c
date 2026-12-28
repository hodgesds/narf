/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

// What sigaction() asks of a handler, and what a signal does to a wait for a
// child: a handler with SA_RESTART leaves waitpid() and waitid() waiting, one
// without it ends them with EINTR, and a stop and a continue do not end them.
// The signals in sa_mask wait until the handler returns. SA_NOCLDWAIT counts
// for a SIGCHLD left at its default. Success token "sigaction-wait-ok".
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *volatile step = "start";
static volatile int usr1, usr2, usr2_in_usr1;
static sigset_t in_handler;

static void on_alarm(int sig) {
    (void)sig;
    char buf[96];
    int n = snprintf(buf, sizeof buf, "sigaction-wait-fail: hung in %s\n", step);
    if (write(1, buf, n) < 0)
        _exit(2);
    _exit(1);
}

static void on_usr1(int sig) {
    (void)sig;
    sigprocmask(SIG_BLOCK, NULL, &in_handler);
    raise(SIGUSR2);
    usr2_in_usr1 = usr2;
    usr1++;
}

static void on_usr2(int sig) {
    (void)sig;
    usr2++;
}

static void on_usr1_plain(int sig) {
    (void)sig;
    usr1++;
}

static void handle(int sig, void (*fn)(int), int flags, int masked) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = fn;
    sa.sa_flags = flags;
    sigemptyset(&sa.sa_mask);
    if (masked)
        sigaddset(&sa.sa_mask, masked);
    sigaction(sig, &sa, NULL);
}

static int fail(const char *what) {
    printf("sigaction-wait-fail: %s (%s, errno %d)\n", step, what, errno);
    fflush(stdout);
    return 1;
}

// Wait until process `pid` sleeps, for up to 10 s.
static void until_asleep(pid_t pid) {
    char path[32], buf[256];
    snprintf(path, sizeof path, "/proc/%d/stat", (int)pid);
    for (int i = 0; i < 1000; i++) {
        usleep(10 * 1000);
        int fd = open(path, O_RDONLY);
        ssize_t n = fd < 0 ? 0 : read(fd, buf, sizeof buf - 1);
        if (fd >= 0)
            close(fd);
        buf[n < 0 ? 0 : n] = 0;
        char *end = strrchr(buf, ')');
        if (end && !strncmp(end, ") S", 3))
            return;
    }
}

// A child that signals its parent once that waits, and exits later.
static pid_t signalling_child(int first, int then) {
    pid_t parent = getpid(), pid = fork();
    if (pid == 0) {
        until_asleep(parent);
        kill(parent, first);
        usleep(150 * 1000);
        if (then) {
            kill(parent, then);
            usleep(150 * 1000);
        }
        _exit(7);
    }
    return pid;
}

static int exited_7(int status) {
    return WIFEXITED(status) && WEXITSTATUS(status) == 7;
}

static int restarts(void) {
    int status = 0;
    siginfo_t info;

    step = "waitpid with SA_RESTART";
    handle(SIGUSR1, on_usr1_plain, SA_RESTART, 0);
    usr1 = 0;
    pid_t pid = signalling_child(SIGUSR1, 0);
    if (waitpid(pid, &status, 0) != pid)
        return fail("did not go on waiting");
    if (usr1 != 1 || !exited_7(status))
        return fail("no handler, or a wrong status");

    step = "waitid with SA_RESTART";
    usr1 = 0;
    pid = signalling_child(SIGUSR1, 0);
    memset(&info, 0xff, sizeof info);
    if (syscall(SYS_waitid, P_PID, pid, &info, WEXITED, NULL) != 0)
        return fail("did not go on waiting");
    if (usr1 != 1 || info.si_pid != pid || info.si_status != 7)
        return fail("no handler, or a wrong siginfo");

    step = "waitpid without SA_RESTART";
    handle(SIGUSR1, on_usr1_plain, 0, 0);
    usr1 = 0;
    pid = signalling_child(SIGUSR1, 0);
    errno = 0;
    if (waitpid(pid, &status, 0) != -1 || errno != EINTR || usr1 != 1)
        return fail("was not interrupted");
    if (waitpid(pid, &status, 0) != pid || !exited_7(status))
        return fail("lost the child");

    step = "waitid without SA_RESTART";
    usr1 = 0;
    pid = signalling_child(SIGUSR1, 0);
    memset(&info, 0xff, sizeof info);
    errno = 0;
    if (syscall(SYS_waitid, P_PID, pid, &info, WEXITED, NULL) != -1 || errno != EINTR ||
        usr1 != 1)
        return fail("was not interrupted");
    if (info.si_signo != 0 || info.si_pid != 0)
        return fail("left the siginfo as it was");
    if (waitpid(pid, &status, 0) != pid || !exited_7(status))
        return fail("lost the child");

    step = "waitpid over a stop";
    pid = signalling_child(SIGSTOP, SIGCONT);
    if (waitpid(pid, &status, 0) != pid || !exited_7(status))
        return fail("did not go on waiting");
    return 0;
}

static int masks(void) {
    struct sigaction old;

    step = "sa_mask";
    handle(SIGUSR2, on_usr2, 0, 0);
    handle(SIGUSR1, on_usr1, 0, SIGUSR2);
    usr1 = usr2 = 0;
    raise(SIGUSR1);
    if (usr2_in_usr1 != 0 || usr1 != 1 || usr2 != 1)
        return fail("a masked signal ran inside the handler, or never");
    if (!sigismember(&in_handler, SIGUSR1) || !sigismember(&in_handler, SIGUSR2) ||
        sigismember(&in_handler, SIGTERM))
        return fail("wrong mask in the handler");
    sigprocmask(SIG_BLOCK, NULL, &in_handler);
    if (sigismember(&in_handler, SIGUSR1) || sigismember(&in_handler, SIGUSR2))
        return fail("the mask outlived the handler");

    step = "sa_mask with SA_NODEFER";
    handle(SIGUSR1, on_usr1, SA_NODEFER, SIGUSR2);
    raise(SIGUSR1);
    if (sigismember(&in_handler, SIGUSR1) || !sigismember(&in_handler, SIGUSR2))
        return fail("wrong mask in the handler");

    step = "oldact";
    handle(SIGUSR1, on_usr1_plain, SA_RESETHAND, SIGUSR2);
    raise(SIGUSR1);
    sigaction(SIGUSR1, NULL, &old);
    if (old.sa_handler != SIG_DFL || !(old.sa_flags & SA_RESETHAND) ||
        !sigismember(&old.sa_mask, SIGUSR2) || sigismember(&old.sa_mask, SIGTERM))
        return fail("wrong action after a one-shot handler");
    return 0;
}

static int nocldwait(void) {
    step = "SA_NOCLDWAIT with SIG_DFL";
    handle(SIGCHLD, SIG_DFL, SA_NOCLDWAIT, 0);
    pid_t pid = fork();
    if (pid == 0)
        _exit(0);
    errno = 0;
    if (waitpid(pid, NULL, 0) != -1 || errno != ECHILD)
        return fail("the child stayed a zombie");
    return 0;
}

int main(void) {
    // In a child, because one case stops it.
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGALRM, on_alarm);
        alarm(60);
        _exit(restarts() || masks() || nocldwait());
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("sigaction-wait-fail: status 0x%x\n", status);
        return 1;
    }
    puts("sigaction-wait-ok");
    return 0;
}
