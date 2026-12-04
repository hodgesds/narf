/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

// socketpair(2)-across-fork(2) smoke. `sockpair_smoke` only round-trips
// bytes inside ONE process, which leaves the case every service manager
// actually depends on untested: create a pair, fork, and have the child
// write while the PARENT waits for readiness with poll(2)/epoll(7) before
// reading.
//
// This is dbus-daemon's babysitter protocol in miniature. dbus forks a
// babysitter, the babysitter forks the service and reports its exit status
// back over a socketpair, and dbus-daemon sits in epoll_wait for that
// report. If a child's write never makes the parent's end readable, every
// D-Bus service activation hangs forever — which is what wedged the KDE
// Plasma session on NARF.
//
// Success token "sockpairfork-ok".
//
// Build: see REGEN_sockpairfork_smoke.sh (musl-gcc, PIE).
#define _GNU_SOURCE 1
#include <sys/socket.h>
#include <sys/epoll.h>
#include <sys/wait.h>
#include <poll.h>
#include <unistd.h>
#include <string.h>
#include <time.h>

static void w(const char *m) { write(1, m, strlen(m)); }

int main(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0) {
        w("sockpairfork-fail: create\n");
        return 1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        w("sockpairfork-fail: fork\n");
        return 1;
    }
    if (pid == 0) {
        // Child: keep sv[1], report over it, exit.
        close(sv[0]);
        if (write(sv[1], "abcd", 4) != 4) {
            _exit(2);
        }
        _exit(0);
    }

    // Parent: keep sv[0]. The child's write must make it readable.
    close(sv[1]);

    // 1) poll(2) must report POLLIN within the timeout.
    struct pollfd pfd = { .fd = sv[0], .events = POLLIN };
    int pr = poll(&pfd, 1, 10000);
    if (pr <= 0 || !(pfd.revents & POLLIN)) {
        w("sockpairfork-fail: poll saw no POLLIN from the child's write\n");
        return 1;
    }

    // 2) epoll(7) must agree — this is the exact wait dbus-daemon uses.
    int ep = epoll_create1(0);
    if (ep < 0) {
        w("sockpairfork-fail: epoll_create1\n");
        return 1;
    }
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = sv[0] };
    if (epoll_ctl(ep, EPOLL_CTL_ADD, sv[0], &ev) < 0) {
        w("sockpairfork-fail: epoll_ctl\n");
        return 1;
    }
    struct epoll_event out[4];
    int er = epoll_wait(ep, out, 4, 10000);
    if (er <= 0) {
        w("sockpairfork-fail: epoll_wait saw no event from the child's write\n");
        return 1;
    }

    // 3) The bytes themselves survive the fork.
    char buf[8];
    memset(buf, 0, sizeof(buf));
    ssize_t n = read(sv[0], buf, 4);
    if (n != 4 || memcmp(buf, "abcd", 4) != 0) {
        w("sockpairfork-fail: payload wrong\n");
        return 1;
    }

    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        w("sockpairfork-fail: child status\n");
        return 1;
    }

    // 4) The ordering dbus-daemon actually uses: register the fd with epoll
    //    and ENTER a blocking epoll_wait BEFORE the writer exists, so the
    //    wait has to be woken by a write that arrives later, from a process
    //    forked after the registration. Phases 1-3 only proved epoll can
    //    observe data that was already queued when it was asked.
    int sv2[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv2) < 0) {
        w("sockpairfork-fail: create2\n");
        return 1;
    }
    int ep2 = epoll_create1(0);
    struct epoll_event ev2 = { .events = EPOLLIN, .data.fd = sv2[0] };
    if (ep2 < 0 || epoll_ctl(ep2, EPOLL_CTL_ADD, sv2[0], &ev2) < 0) {
        w("sockpairfork-fail: epoll_ctl2 (registered before the fork)\n");
        return 1;
    }
    pid_t pid2 = fork();
    if (pid2 < 0) {
        w("sockpairfork-fail: fork2\n");
        return 1;
    }
    if (pid2 == 0) {
        close(sv2[0]);
        // Let the parent reach epoll_wait first, so this write must WAKE a
        // parked waiter rather than be found already-queued.
        struct timespec ts = { .tv_sec = 1, .tv_nsec = 0 };
        nanosleep(&ts, 0);
        if (write(sv2[1], "wxyz", 4) != 4) {
            _exit(2);
        }
        _exit(0);
    }
    close(sv2[1]);
    struct epoll_event out2[4];
    int er2 = epoll_wait(ep2, out2, 4, 15000);
    if (er2 <= 0) {
        w("sockpairfork-fail: a blocked epoll_wait was not woken by a later write\n");
        return 1;
    }
    char b2[8];
    memset(b2, 0, sizeof(b2));
    if (read(sv2[0], b2, 4) != 4 || memcmp(b2, "wxyz", 4) != 0) {
        w("sockpairfork-fail: payload2 wrong\n");
        return 1;
    }
    int st2 = 0;
    if (waitpid(pid2, &st2, 0) != pid2 || !WIFEXITED(st2) || WEXITSTATUS(st2) != 0) {
        w("sockpairfork-fail: child2 status\n");
        return 1;
    }

    // 5) dbus-daemon's ACTUAL shape: the writer is not a direct child. dbus
    //    forks a babysitter, the babysitter forks the service and execs it,
    //    and only after reaping it does the BABYSITTER write the status back.
    //    So the socketpair end that reports must survive a second fork in the
    //    middle process (and that fork's child exec'ing, which CLOEXEC-closes
    //    its inherited copies). Phases 1-4 always wrote from a direct child.
    int sv3[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv3) < 0) {
        w("sockpairfork-fail: create3\n");
        return 1;
    }
    int ep3 = epoll_create1(0);
    struct epoll_event ev3 = { .events = EPOLLIN, .data.fd = sv3[0] };
    if (ep3 < 0 || epoll_ctl(ep3, EPOLL_CTL_ADD, sv3[0], &ev3) < 0) {
        w("sockpairfork-fail: epoll_ctl3\n");
        return 1;
    }
    pid_t bab = fork();
    if (bab < 0) {
        w("sockpairfork-fail: fork-babysitter\n");
        return 1;
    }
    if (bab == 0) {
        close(sv3[0]);
        pid_t svc = fork();
        if (svc < 0) {
            _exit(3);
        }
        if (svc == 0) {
            // Exec a real binary so CLOEXEC actually fires on this fd table.
            execl("/bin/hello", "hello", (char *)0);
            _exit(9); // exec failed
        }
        int cst = 0;
        if (waitpid(svc, &cst, 0) != svc) {
            _exit(4);
        }
        // Report the grandchild's status back up, as dbus's babysitter does.
        if (write(sv3[1], "done", 4) != 4) {
            _exit(5);
        }
        _exit(0);
    }
    close(sv3[1]);
    struct epoll_event out3[4];
    int er3 = epoll_wait(ep3, out3, 4, 20000);
    if (er3 <= 0) {
        w("sockpairfork-fail: babysitter report never reached the parent\n");
        return 1;
    }
    char b3[8];
    memset(b3, 0, sizeof(b3));
    if (read(sv3[0], b3, 4) != 4 || memcmp(b3, "done", 4) != 0) {
        w("sockpairfork-fail: payload3 wrong\n");
        return 1;
    }
    int bst = 0;
    if (waitpid(bab, &bst, 0) != bab || !WIFEXITED(bst) || WEXITSTATUS(bst) != 0) {
        w("sockpairfork-fail: babysitter status\n");
        return 1;
    }

    // 6) PEER EXIT must be an EOF, not silence. After the process holding
    //    the other end goes away, the surviving end has to report hangup:
    //    poll(2) wakes with POLLIN/POLLHUP and read(2) returns 0. The peer
    //    here never calls close(2) — it just _exit()s, so only fd-table
    //    teardown can mark the socket closed.
    //
    //    dbus-daemon waits for exactly this. Its babysitter reports the
    //    service's exit status over the socketpair and then exits; dbus
    //    reads the status, then waits for EOF to know the babysitter is
    //    gone and the activation is finished. With no EOF it sits in
    //    epoll_wait until the 120s service_start_timeout, so every failed
    //    D-Bus activation costs two minutes.
    int sv4[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv4) < 0) {
        w("sockpairfork-fail: create4\n");
        return 1;
    }
    pid_t pid4 = fork();
    if (pid4 < 0) {
        w("sockpairfork-fail: fork4\n");
        return 1;
    }
    if (pid4 == 0) {
        close(sv4[0]);
        write(sv4[1], "bye!", 4);
        _exit(0); // deliberately NO close(sv4[1])
    }
    close(sv4[1]);
    // Drain the payload first, so what follows can only be the hangup.
    char b4[8];
    memset(b4, 0, sizeof(b4));
    struct pollfd p4 = { .fd = sv4[0], .events = POLLIN };
    if (poll(&p4, 1, 10000) <= 0 || read(sv4[0], b4, 4) != 4) {
        w("sockpairfork-fail: payload4\n");
        return 1;
    }
    int st4 = 0;
    if (waitpid(pid4, &st4, 0) != pid4) {
        w("sockpairfork-fail: child4 status\n");
        return 1;
    }
    // Peer is now gone and the buffer is empty: this must be EOF.
    struct pollfd h4 = { .fd = sv4[0], .events = POLLIN };
    int hr = poll(&h4, 1, 10000);
    if (hr <= 0 || !(h4.revents & (POLLIN | POLLHUP))) {
        w("sockpairfork-fail: peer exit did not raise POLLIN/POLLHUP\n");
        return 1;
    }
    if (read(sv4[0], b4, sizeof(b4)) != 0) {
        w("sockpairfork-fail: read after peer exit did not report EOF\n");
        return 1;
    }

    w("sockpairfork-ok\n");
    return 0;
}
