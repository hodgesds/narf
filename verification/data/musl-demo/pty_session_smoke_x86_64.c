/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

// What a terminal emulator, a login program and a job-control shell expect of
// a pty as a session's controlling terminal:
//   - a session leader that opens the slave has it as its controlling
//     terminal, unless it passes O_NOCTTY;
//   - when the leader exits, the foreground process group gets SIGHUP and the
//     terminal is free for the next session;
//   - closing the master sends the leader SIGHUP, and a foreground group that
//     is not the leader's gets it when the leader is gone;
//   - vhangup(2) ends every open file of the slave, and it can be opened again.
//
// Passes on Linux as root. Success token "pty-session-ok".
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static int failed;

static void check(int ok, const char *what) {
    if (!ok) {
        printf("pty-session-fail: %s (errno %d)\n", what, errno);
        fflush(stdout);
        failed = 1;
    }
}

static char slave_name[64];

/* A master with its slave unlocked; `slave_name` is the slave's path. */
static int new_master(void) {
    int m = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (m < 0 || unlockpt(m) != 0 || ptsname_r(m, slave_name, sizeof slave_name) != 0) {
        printf("pty-session-fail: no pty (errno %d)\n", errno);
        exit(1);
    }
    return m;
}

static int exited_with(pid_t pid) {
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st))
        return -1;
    return WEXITSTATUS(st);
}

/* A signal arrives within five seconds. */
static int wait_signal(int sig) {
    sigset_t set;
    struct timespec limit = {5, 0};
    sigemptyset(&set);
    sigaddset(&set, sig);
    return sigtimedwait(&set, NULL, &limit) == sig;
}

/* In a session of its own, `on_exit` of the leader and of the master. */
static void session(int close_master) {
    int m = new_master();
    int ready[2], result[2];
    if (pipe(ready) != 0 || pipe(result) != 0)
        exit(1);
    pid_t leader = fork();
    if (leader == 0) {
        close(m);
        sigset_t hup;
        sigemptyset(&hup);
        sigaddset(&hup, SIGHUP);
        sigprocmask(SIG_BLOCK, &hup, NULL);
        signal(SIGTTOU, SIG_IGN);
        setsid();
        int s = open(slave_name, O_RDWR | O_NOCTTY);
        check(tcgetpgrp(s) == -1 && open("/dev/tty", O_RDWR) == -1 && errno == ENXIO,
              "O_NOCTTY made the slave the controlling terminal");
        close(s);
        s = open(slave_name, O_RDWR);
        check(tcgetpgrp(s) == getpgrp() && tcgetsid(s) == getsid(0),
              "opening the slave did not make it the controlling terminal");
        pid_t job = fork();
        if (job == 0) {
            setpgid(0, 0);
            tcsetpgrp(s, getpgrp());
            char ok = 'x';
            check(tcgetpgrp(s) == getpgrp(), "tcsetpgrp");
            if (write(ready[1], &ok, 1) != 1)
                _exit(1);
            check(wait_signal(SIGHUP), "the foreground group got no SIGHUP");
            check(open("/dev/tty", O_RDWR) == -1 && errno == ENXIO,
                  "the session still has a terminal");
            ok = failed ? 'n' : 'y';
            _exit(write(result[1], &ok, 1) != 1);
        }
        char c;
        if (read(ready[0], &c, 1) != 1)
            _exit(1);
        if (close_master) {
            if (write(result[1], "m", 1) != 1)
                _exit(1);
            check(wait_signal(SIGHUP), "closing the master sent the leader no SIGHUP");
            check(read(s, &c, 1) == 0 && write(s, "x", 1) == -1 && errno == EIO,
                  "the slave is not hung up");
        }
        _exit(failed);
    }
    char c = 0;
    if (close_master) {
        check(read(result[0], &c, 1) == 1 && c == 'm', "the leader did not get that far");
        close(m);
    }
    check(exited_with(leader) == 0, "session leader");
    check(read(result[0], &c, 1) == 1 && c == 'y', "foreground job");
    if (!close_master) {
        /* The terminal is free for the next session. */
        pid_t next = fork();
        if (next == 0) {
            setsid();
            int s = open(slave_name, O_RDWR);
            _exit(tcgetpgrp(s) != getpgrp());
        }
        check(exited_with(next) == 0, "the next session could not have the terminal");
        close(m);
    }
    close(ready[0]);
    close(ready[1]);
    close(result[0]);
    close(result[1]);
}

/* What login(1) does. */
static void hang_up(void) {
    int m = new_master();
    pid_t pid = fork();
    if (pid == 0) {
        setsid();
        signal(SIGHUP, SIG_IGN);
        int s = open(slave_name, O_RDWR);
        check(vhangup() == 0, "vhangup");
        char c;
        struct termios t;
        check(read(s, &c, 1) == 0 && write(s, "x", 1) == -1 && errno == EIO &&
                  tcgetattr(s, &t) == -1 && errno == EIO,
              "vhangup left the slave's file open");
        check(open("/dev/tty", O_RDWR) == -1, "vhangup left the terminal with the session");
        int s2 = open(slave_name, O_RDWR);
        check(tcgetpgrp(s2) == getpgrp() && write(s2, "back", 4) == 4,
              "the slave cannot be used after vhangup");
        check(ioctl(s2, TIOCNOTTY) == 0 && tcgetpgrp(s2) == -1, "TIOCNOTTY");
        _exit(failed);
    }
    char back[8];
    check(exited_with(pid) == 0, "vhangup child");
    check(read(m, back, sizeof back) == 4 && memcmp(back, "back", 4) == 0,
          "the master did not read what was written after vhangup");
    close(m);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    session(0);
    session(1);
    hang_up();
    if (failed)
        return 1;
    printf("pty-session-ok\n");
    return 0;
}
