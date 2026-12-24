/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

// Writes to a pty that have to wait, with processes that really sleep:
//   - a blocking write to the master, longer than the slave's queue, returns
//     once all of it is in, and two of them do not mix;
//   - a signal ends such a write with the count so far, or with EINTR;
//   - a full queue is waited for with no slave open as well;
//   - input written before the slave is opened is there when it is.
//
// Passes on Linux. Success token "pty-write-ok".
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#define BIG 40000

static int failed;

static void check(int ok, const char *what) {
    if (!ok) {
        printf("pty-write-fail: %s (errno %d)\n", what, errno);
        fflush(stdout);
        failed = 1;
    }
}

static char slave_name[64];

/* A master with its slave unlocked; `slave_name` is the slave's path. */
static int new_master(void) {
    int m = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (m < 0 || unlockpt(m) != 0 || ptsname_r(m, slave_name, sizeof slave_name) != 0) {
        printf("pty-write-fail: no pty (errno %d)\n", errno);
        exit(1);
    }
    return m;
}

static void set_raw(int fd) {
    struct termios t;
    if (tcgetattr(fd, &t) != 0)
        check(0, "tcgetattr");
    cfmakeraw(&t);
    check(tcsetattr(fd, TCSANOW, &t) == 0, "tcsetattr raw");
}

static int exited_with(pid_t pid) {
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st))
        return -1;
    return WEXITSTATUS(st);
}

static void on_alarm(int sig) { (void)sig; }

static void blocking_writes(void) {
    static char big[BIG], got[2 * BIG];
    int m = new_master();
    int s = open(slave_name, O_RDWR | O_NOCTTY);
    check(s >= 0, "open slave");
    set_raw(s);
    pid_t writers[2];
    for (int i = 0; i < 2; i++) {
        writers[i] = fork();
        if (writers[i] == 0) {
            memset(big, 'a' + i, BIG);
            _exit(write(m, big, BIG) == BIG ? 0 : 1);
        }
    }
    usleep(100000); /* both are waiting now */
    size_t n = 0;
    while (n < sizeof got) {
        struct pollfd p = {s, POLLIN, 0};
        if (poll(&p, 1, 5000) != 1)
            break;
        ssize_t r = read(s, got + n, sizeof got - n);
        if (r <= 0)
            break;
        n += r;
    }
    check(n == sizeof got, "the slave did not read all that was written");
    int changes = 0;
    for (size_t i = 1; i < n; i++)
        changes += got[i] != got[i - 1];
    check(changes == 1, "two writes to the master are mixed");
    for (int i = 0; i < 2; i++)
        check(exited_with(writers[i]) == 0, "a blocking write returned a short count");

    struct sigaction sa = {0};
    sa.sa_handler = on_alarm;
    sigaction(SIGALRM, &sa, NULL);
    struct itimerval in = {{0, 100000}, {0, 100000}};
    struct itimerval off = {{0, 0}, {0, 0}};
    setitimer(ITIMER_REAL, &in, NULL);
    ssize_t part = write(m, big, BIG);
    check(part > 0 && part < BIG, "an interrupted write did not return what it wrote");
    /* The queue may have a little room left still. */
    for (int i = 0; i < 8 && part > 0; i++)
        part = write(m, big, BIG);
    check(part == -1 && errno == EINTR, "a write into a full queue is not EINTR");
    /* Without the slave it still waits. */
    close(s);
    errno = 0;
    check(write(m, big, BIG) == -1 && errno == EINTR, "a full queue with no slave is not a wait");
    setitimer(ITIMER_REAL, &off, NULL);
    close(m);

    m = new_master();
    check(write(m, "early\n", 6) == 6, "a write before the slave is opened");
    s = open(slave_name, O_RDWR | O_NOCTTY);
    char line[16];
    check(read(s, line, sizeof line) == 6 && memcmp(line, "early\n", 6) == 0,
          "input written before the slave was opened is lost");
    close(s);
    close(m);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    blocking_writes();
    if (failed)
        return 1;
    printf("pty-write-ok\n");
    return 0;
}
