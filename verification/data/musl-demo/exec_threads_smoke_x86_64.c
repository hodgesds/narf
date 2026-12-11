/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

// execve of a process that has threads (Linux fs/exec.c `de_thread`): the
// other threads end, and the new image is the same process whichever thread
// called. Every case also holds on Linux. Success token: "exec-threads-ok".
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define RAN_FD 100     // the new image writes one byte here
#define KEPT_FD 101    // open across the exec
#define CLOEXEC_FD 102 // not open after it
#define LOCK_FD 103    // a POSIX record lock is held through it

static char self[256];
static int blocker[2]; // nobody ever writes to it
static pthread_mutex_t held = PTHREAD_MUTEX_INITIALIZER;

static int gettid_(void) { return (int)syscall(SYS_gettid); }

static long status_field(const char *file, const char *name) {
    char line[256];
    long value = -1;
    FILE *f = fopen(file, "re");
    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f))
        if (strncmp(line, name, strlen(name)) == 0)
            value = strtol(line + strlen(name), NULL, 10);
    fclose(f);
    return value;
}

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "exec-threads: %s: errno %d\n", #cond, errno);     \
            return __LINE__ & 0xff ? __LINE__ & 0xff : 1;                      \
        }                                                                      \
    } while (0)

// The new image: `--image <mode> <pid> <ppid> <child>`.
static int image_main(char **argv) {
    const char *mode = argv[2];
    pid_t pid = atoi(argv[3]), ppid = atoi(argv[4]), child = atoi(argv[5]);
    CHECK(write(RAN_FD, "R", 1) == 1);
    CHECK(getpid() == pid);
    CHECK(gettid_() == pid);
    CHECK(getppid() == ppid);
    CHECK(status_field("/proc/self/status", "Threads:") == 1);
    if (strcmp(mode, "plain") == 0)
        return 0;

    CHECK(getpgrp() == pid);
    CHECK(getsid(0) == pid);
    CHECK(fcntl(KEPT_FD, F_GETFD) == 0);
    CHECK(fcntl(CLOEXEC_FD, F_GETFD) == -1 && errno == EBADF);
    mode_t mask = umask(022);
    CHECK(mask == 027);
    // What the calling thread had of its own.
    sigset_t set;
    CHECK(sigprocmask(SIG_SETMASK, NULL, &set) == 0);
    CHECK(sigismember(&set, SIGUSR1) && sigismember(&set, SIGUSR2));
    CHECK(sigismember(&set, SIGRTMIN + 3) && !sigismember(&set, SIGHUP));
    CHECK(sigpending(&set) == 0);
    CHECK(sigismember(&set, SIGUSR1) && sigismember(&set, SIGUSR2));
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN + 3);
    struct timespec now = {0, 0};
    siginfo_t info;
    for (int i = 0; i < 2; i++) {
        CHECK(sigtimedwait(&set, &info, &now) == SIGRTMIN + 3);
        CHECK(info.si_value.sival_int == 40 + i);
    }
    errno = 0;
    CHECK(getpriority(PRIO_PROCESS, 0) == 7 && errno == 0);
    CHECK(prctl(PR_GET_TIMERSLACK) == 123456);
    int death = 0;
    CHECK(prctl(PR_GET_PDEATHSIG, &death) == 0 && death == SIGHUP);
    CHECK(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);
    int subreaper = 0;
    CHECK(prctl(PR_GET_CHILD_SUBREAPER, &subreaper) == 0 && subreaper == 1);
    cpu_set_t cpus;
    CPU_ZERO(&cpus);
    CHECK(sched_getaffinity(0, sizeof(cpus), &cpus) == 0);
    CHECK(CPU_COUNT(&cpus) == 1);
    // The process's record lock, seen from another process.
    pid_t probe = fork();
    if (probe == 0) {
        struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
        _exit(fcntl(LOCK_FD, F_GETLK, &lock) == 0 && lock.l_type == F_WRLCK &&
                      lock.l_pid == pid
                  ? 0
                  : 1);
    }
    int status = -1;
    CHECK(waitpid(probe, &status, 0) == probe && status == 0);
    // A child the calling thread had forked.
    CHECK(kill(child, SIGTERM) == 0);
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
    return 0;
}

static void exec_image(const char *mode, pid_t child) {
    char pid[16], ppid[16], kid[16];
    snprintf(pid, sizeof(pid), "%d", getpid());
    snprintf(ppid, sizeof(ppid), "%d", getppid());
    snprintf(kid, sizeof(kid), "%d", child);
    char *argv[] = {self, "--image", (char *)mode, pid, ppid, kid, NULL};
    execv(self, argv);
}

// Siblings, each asleep in a different way, or running.
static void *sibling(void *arg) {
    char byte;
    struct pollfd p = {.fd = blocker[0], .events = POLLIN};
    for (;;)
        switch ((long)arg % 6) {
        case 0: pthread_mutex_lock(&held); break;
        case 1: (void)!read(blocker[0], &byte, 1); break;
        case 2: poll(&p, 1, -1); break;
        case 3: pause(); break;
        case 4: sleep(1000); break;
        default: sched_yield(); break;
        }
    return NULL;
}

static void *nothing(void *arg) { return arg; }

// Keeps starting threads, so that the exec meets some inside clone(2).
static void *cloner(void *arg) {
    pthread_t t;
    for (;;)
        if (pthread_create(&t, NULL, nothing, NULL) == 0)
            pthread_detach(t);
    return arg;
}

static void start(void *(*f)(void *), long arg) {
    pthread_t t;
    int err;
    // EAGAIN: another thread is in execve (`fs->in_exec`), which may fail.
    while ((err = pthread_create(&t, NULL, f, (void *)arg)) == EAGAIN)
        sched_yield();
    if (err != 0)
        _exit(90);
}

static void start_siblings(int n) {
    pthread_mutex_lock(&held);
    for (long i = 0; i < n; i++)
        start(sibling, i);
}

static void *plain_exec(void *arg) {
    exec_image("plain", 0);
    (void)arg;
    _exit(91);
}

static void *racing_exit(void *arg) {
    syscall(SYS_exit_group, 7);
    return arg;
}

static void *exec_after_main(void *arg) {
    char path[64];
    (void)arg;
    // Until the main thread is a zombie: the process keeps its identity.
    snprintf(path, sizeof(path), "/proc/self/task/%d/status", getpid());
    for (;;) {
        char line[128];
        int zombie = 0;
        FILE *f = fopen(path, "re");
        if (!f)
            _exit(92);
        while (fgets(line, sizeof(line), f))
            zombie |= strncmp(line, "State:\tZ", 8) == 0;
        fclose(f);
        if (zombie)
            break;
        usleep(1000);
    }
    if (getpgrp() != getpid() || getsid(0) != getpid())
        _exit(93);
    exec_image("plain", 0);
    _exit(91);
}

// Gives the calling thread a state unlike the main thread's, then execs.
static void *rich_exec(void *arg) {
    int tid = gettid_();
    sigset_t set;
    (void)arg;
    umask(027);
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigaddset(&set, SIGUSR2);
    sigaddset(&set, SIGRTMIN + 3);
    pthread_sigmask(SIG_SETMASK, &set, NULL);
    pthread_kill(pthread_self(), SIGUSR1);
    kill(getpid(), SIGUSR2);
    for (int i = 0; i < 2; i++) {
        siginfo_t info = {0};
        info.si_code = SI_QUEUE;
        info.si_pid = getpid();
        info.si_uid = getuid();
        info.si_value.sival_int = 40 + i;
        syscall(SYS_rt_tgsigqueueinfo, getpid(), tid, SIGRTMIN + 3, &info);
    }
    setpriority(PRIO_PROCESS, tid, 7);
    prctl(PR_SET_TIMERSLACK, 123456UL);
    prctl(PR_SET_PDEATHSIG, SIGHUP);
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    cpu_set_t cpus, one;
    sched_getaffinity(0, sizeof(cpus), &cpus);
    CPU_ZERO(&one);
    for (int cpu = 0; cpu < CPU_SETSIZE; cpu++)
        if (CPU_ISSET(cpu, &cpus)) {
            CPU_SET(cpu, &one);
            break;
        }
    sched_setaffinity(0, sizeof(one), &one);
    struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    if (fcntl(LOCK_FD, F_SETLK, &lock) != 0)
        _exit(94);
    pid_t child = fork();
    if (child == 0) {
        // Its parent is the calling thread, which does not die in the exec.
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        pthread_sigmask(SIG_UNBLOCK, &set, NULL);
        for (;;)
            pause();
    }
    // A failed exec leaves the process alone.
    execl("/nonexistent/program", "program", (char *)NULL);
    if (errno != ENOENT || status_field("/proc/self/status", "Threads:") != 8)
        _exit(95);
    exec_image("rich", child);
    _exit(91);
}

enum { LEADER, WORKER, RICH, MAIN_EXITED, CLONING, RACE_EXEC, RACE_EXIT, KILLED };
static const char *const names[] = {"leader",  "worker",    "rich",      "main-exited",
                                    "cloning", "race-exec", "race-exit", "killed"};

static void process_main(int kind) {
    if (pipe(blocker) != 0)
        _exit(96);
    setsid();
    switch (kind) {
    case LEADER:
        start_siblings(6);
        usleep(2000);
        plain_exec(NULL);
        break;
    case RICH: {
        char path[] = "/tmp/exec-threads-XXXXXX";
        int fd = mkstemp(path);
        if (fd < 0 || dup2(fd, LOCK_FD) < 0 || dup2(fd, KEPT_FD) < 0 ||
            // Another file: closing any descriptor of the locked one unlocks it.
            dup3(blocker[0], CLOEXEC_FD, O_CLOEXEC) < 0)
            _exit(97);
        unlink(path);
        prctl(PR_SET_CHILD_SUBREAPER, 1);
        // Blocked everywhere, or a sibling takes the one sent to the process.
        sigset_t set;
        sigemptyset(&set);
        sigaddset(&set, SIGUSR2);
        sigprocmask(SIG_BLOCK, &set, NULL);
        start_siblings(6);
        start(rich_exec, 0);
        break;
    }
    case MAIN_EXITED:
        start_siblings(3);
        start(exec_after_main, 0);
        pthread_exit(NULL);
    case CLONING:
        start(cloner, 0);
        start(cloner, 0);
        usleep(3000);
        start(plain_exec, 0);
        break;
    case RACE_EXEC:
        for (int i = 0; i < 4; i++)
            start(plain_exec, 0);
        break;
    case RACE_EXIT:
        start_siblings(2);
        start(plain_exec, 0);
        start(racing_exit, 0);
        break;
    default: // WORKER, KILLED
        start_siblings(5);
        start(plain_exec, 0);
        break;
    }
    for (;;)
        pause();
}

static int failed(int kind, int round, const char *what, long value) {
    printf("exec-threads-fail: %s round %d: %s %ld\n", names[kind], round, what, value);
    return 1;
}

static int run(int kind, int round) {
    int ran[2], status = -1;
    if (pipe(ran) != 0)
        return failed(kind, round, "pipe", errno);
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        dup2(ran[1], RAN_FD);
        close(ran[0]);
        close(ran[1]);
        process_main(kind);
    }
    close(ran[1]);
    int pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
    if (kind == KILLED) {
        usleep((round * 137) % 4000);
        kill(pid, SIGKILL);
    }
    struct pollfd p = {.fd = pidfd, .events = POLLIN};
    if (poll(&p, 1, 20000) != 1) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        return failed(kind, round, "did not finish; threads left", 0);
    }
    if (waitpid(pid, &status, 0) != pid)
        return failed(kind, round, "waitpid", errno);
    close(pidfd);
    // How many images ran.
    char byte;
    int images = 0;
    fcntl(ran[0], F_SETFL, O_NONBLOCK);
    while (read(ran[0], &byte, 1) == 1)
        images++;
    close(ran[0]);
    int ok;
    if (kind == KILLED)
        ok = images <= 1 && (status == SIGKILL || (images == 1 && status == 0));
    else if (kind == RACE_EXIT)
        ok = images == 0 ? status == 7 << 8 : images == 1 && status == 0;
    else
        ok = images == 1 && status == 0;
    if (!ok) {
        failed(kind, round, "images", images);
        return failed(kind, round, "wait status", status);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 6 && strcmp(argv[1], "--image") == 0)
        return image_main(argv);
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n <= 0) {
        puts("exec-threads-fail: /proc/self/exe");
        return 1;
    }
    self[n] = 0;
    int rounds = argc > 1 ? atoi(argv[1]) : 10;
    for (int kind = LEADER; kind <= KILLED; kind++) {
        for (int round = 0; round < rounds; round++)
            if (run(kind, round))
                return 1;
        if (argc > 1)
            printf("exec-threads: %s x%d\n", names[kind], rounds);
    }
    puts("exec-threads-ok");
    return 0;
}
