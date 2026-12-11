/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

// The timers of setitimer(2) and alarm(2) belong to the process (Linux
// kernel/time/itimer.c), clock_nanosleep(2) sleeps on CPU-time clocks and
// CLOCK_TAI (kernel/time/posix-cpu-timers.c), and the alarm clocks exist where
// an RTC can wake the machine (kernel/time/alarmtimer.c). Every case also holds
// on Linux, with and without privileges.
// Success token: "process-timers-ok".
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef CLOCK_TAI
#define CLOCK_TAI 11
#endif

#define MS 1000000LL
#define SEC 1000000000LL

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            printf("process-timers-fail: line %d: %s: errno %d\n", __LINE__,   \
                   #cond, errno);                                              \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static char self[256];

static long long now(clockid_t clock) {
    struct timespec t;
    if (clock_gettime(clock, &t) != 0)
        return -1;
    return t.tv_sec * SEC + t.tv_nsec;
}

static int set(int which, long long value, long long interval) {
    struct itimerval it = {
        .it_value = {value / SEC, value % SEC / 1000},
        .it_interval = {interval / SEC, interval % SEC / 1000},
    };
    return setitimer(which, &it, NULL);
}

static long long left(int which, long long *interval) {
    struct itimerval it;
    if (getitimer(which, &it) != 0)
        return -1;
    *interval = it.it_interval.tv_sec * SEC + it.it_interval.tv_usec * 1000;
    return it.it_value.tv_sec * SEC + it.it_value.tv_usec * 1000;
}

// The C libraries answer for some clocks themselves.
static int sleep_on(clockid_t clock, int flags, const struct timespec *req,
                    struct timespec *rem) {
    if (syscall(SYS_clock_nanosleep, clock, flags, req, rem) == 0)
        return 0;
    return errno;
}

static int sleep_ns(clockid_t clock, int flags, long long ns) {
    struct timespec req = {ns / SEC, ns % SEC};
    return sleep_on(clock, flags, &req, NULL);
}

// Waits up to ten seconds for a signal that every thread blocks.
static int wait_for(int signum) {
    sigset_t set;
    struct timespec limit = {10, 0};
    sigemptyset(&set);
    sigaddset(&set, signum);
    return sigtimedwait(&set, NULL, &limit) == signum;
}

static int in_thread(void *(*f)(void *), void *arg) {
    pthread_t t;
    void *result = (void *)1;
    if (pthread_create(&t, NULL, f, arg) != 0 || pthread_join(t, &result) != 0)
        return 0;
    return result == NULL;
}

static void *set_all(void *arg) {
    for (int which = ITIMER_REAL; which <= ITIMER_PROF; which++)
        if (set(which, 60 * SEC, 7 * SEC) != 0)
            return (void *)1;
    return arg;
}

static void *stop_all(void *arg) {
    long long interval;
    for (int which = ITIMER_REAL; which <= ITIMER_PROF; which++)
        if (left(which, &interval) < 50 * SEC || set(which, 0, 0) != 0)
            return (void *)1;
    return arg;
}

static void *set_soon(void *arg) {
    return set(ITIMER_REAL, 30 * MS, 30 * MS) == 0 ? arg : (void *)1;
}

static void *set_alarm(void *arg) { return alarm(1) == 0 ? arg : (void *)1; }

// Uses CPU time in user mode until told to stop.
struct spinner {
    pthread_t thread;
    volatile int stop;
};

static void *spin(void *arg) {
    struct spinner *s = arg;
    while (!s->stop)
        ;
    return NULL;
}

static int start(struct spinner *s) {
    s->stop = 0;
    return pthread_create(&s->thread, NULL, spin, s) == 0;
}

static void finish(struct spinner *s) {
    s->stop = 1;
    pthread_join(s->thread, NULL);
}

// What an exec keeps: `--image`.
static int image_main(void) {
    long long interval;
    for (int which = ITIMER_REAL; which <= ITIMER_PROF; which++) {
        CHECK(left(which, &interval) > 50 * SEC);
        CHECK(interval == 7 * SEC);
    }
    return 0;
}

static int timers_belong_to_the_process(void) {
    long long interval, rest;
    CHECK(in_thread(set_all, NULL));
    for (int which = ITIMER_REAL; which <= ITIMER_PROF; which++) {
        rest = left(which, &interval);
        CHECK(rest > 50 * SEC && rest < 61 * SEC && interval == 7 * SEC);
    }
    // fork(2) does not copy them, and execve(2) keeps them.
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        for (int which = ITIMER_REAL; which <= ITIMER_PROF; which++)
            if (left(which, &interval) != 0 || interval != 0)
                _exit(2);
        if (!in_thread(set_all, NULL))
            _exit(3);
        execl(self, self, "--image", (char *)NULL);
        _exit(4);
    }
    int status = -1;
    CHECK(waitpid(pid, &status, 0) == pid);
    if (status != 0)
        printf("process-timers: child status %#x\n", status);
    CHECK(status == 0);
    CHECK(left(ITIMER_REAL, &interval) > 50 * SEC);
    CHECK(in_thread(stop_all, NULL));
    for (int which = ITIMER_REAL; which <= ITIMER_PROF; which++)
        CHECK(left(which, &interval) == 0 && interval == 0);
    return 0;
}

static int timers_outlive_their_thread(void) {
    long long interval;
    CHECK(in_thread(set_soon, NULL));
    for (int i = 0; i < 3; i++)
        CHECK(wait_for(SIGALRM));
    // It does not run while its SIGALRM is pending.
    CHECK(sleep_ns(CLOCK_MONOTONIC, 0, 100 * MS) == 0);
    CHECK(left(ITIMER_REAL, &interval) == 0 && interval == 30 * MS);
    CHECK(wait_for(SIGALRM));
    CHECK(set(ITIMER_REAL, 0, SEC) == 0);
    CHECK(left(ITIMER_REAL, &interval) == 0 && interval == 0);
    struct timespec none = {0, 0};
    sigset_t alarms;
    sigemptyset(&alarms);
    sigaddset(&alarms, SIGALRM);
    (void)sigtimedwait(&alarms, NULL, &none);

    CHECK(in_thread(set_alarm, NULL));
    CHECK(wait_for(SIGALRM));
    CHECK(alarm(0) == 0);
    return 0;
}

// ITIMER_PROF and ITIMER_VIRTUAL run on the CPU time of all threads: the one
// that sets them here only waits.
static int cpu_timers_count_all_threads(void) {
    static const int signals[] = {0, SIGVTALRM, SIGPROF};
    struct spinner s;
    CHECK(start(&s));
    for (int which = ITIMER_VIRTUAL; which <= ITIMER_PROF; which++) {
        long long begin = now(CLOCK_PROCESS_CPUTIME_ID);
        CHECK(set(which, 40 * MS, 20 * MS) == 0);
        for (int i = 0; i < 3; i++)
            CHECK(wait_for(signals[which]));
        // Due after 40, 60 and 80 ms, which Linux counts in ticks.
        CHECK(now(CLOCK_PROCESS_CPUTIME_ID) - begin >= 50 * MS);
        CHECK(set(which, 0, 0) == 0);
        struct timespec none = {0, 0};
        sigset_t late;
        sigemptyset(&late);
        sigaddset(&late, signals[which]);
        (void)sigtimedwait(&late, NULL, &none);
    }
    finish(&s);
    return 0;
}

static int sleep_on_cpu_clocks(void) {
    struct spinner s;
    clockid_t thread;
    CHECK(start(&s));
    CHECK(pthread_getcpuclockid(s.thread, &thread) == 0);
    const clockid_t clocks[] = {CLOCK_PROCESS_CPUTIME_ID, thread};
    for (int i = 0; i < 2; i++) {
        long long begin = now(clocks[i]);
        CHECK(sleep_ns(clocks[i], 0, 40 * MS) == 0);
        long long end = now(clocks[i]);
        CHECK(end - begin >= 40 * MS);
        CHECK(sleep_ns(clocks[i], TIMER_ABSTIME, end + 30 * MS) == 0);
        CHECK(now(clocks[i]) >= end + 30 * MS);
        // A time that has come.
        CHECK(sleep_ns(clocks[i], TIMER_ABSTIME, end) == 0);
    }
    finish(&s);
    return 0;
}

static int sleep_on_other_clocks(void) {
    const clockid_t clocks[] = {CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_BOOTTIME,
                                CLOCK_TAI};
    for (int i = 0; i < 4; i++) {
        long long begin = now(CLOCK_MONOTONIC);
        long long until = now(clocks[i]) + 30 * MS;
        CHECK(sleep_ns(clocks[i], TIMER_ABSTIME, until) == 0);
        CHECK(now(clocks[i]) >= until);
        CHECK(sleep_ns(clocks[i], 0, 30 * MS) == 0);
        long long took = now(CLOCK_MONOTONIC) - begin;
        CHECK(took >= 59 * MS && took < 10 * SEC);
    }
    return 0;
}

static void on_signal(int signum) { (void)signum; }

// Nothing uses CPU time, so that only the signal ends the sleep.
static int interrupted_sleep(void) {
    struct sigaction act = {.sa_handler = on_signal, .sa_flags = SA_RESTART};
    struct timespec req = {100, 0}, rem = {-1, -1};
    sigset_t alarms;
    sigemptyset(&alarms);
    sigaddset(&alarms, SIGALRM);
    CHECK(sigaction(SIGALRM, &act, NULL) == 0);
    CHECK(pthread_sigmask(SIG_UNBLOCK, &alarms, NULL) == 0);
    CHECK(set(ITIMER_REAL, 30 * MS, 0) == 0);
    CHECK(sleep_on(CLOCK_PROCESS_CPUTIME_ID, 0, &req, &rem) == EINTR);
    long long rest = rem.tv_sec * SEC + rem.tv_nsec;
    CHECK(rest > 90 * SEC && rest <= 100 * SEC);
    // An absolute sleep has no remainder.
    rem.tv_sec = -1;
    req.tv_sec = 100000;
    CHECK(set(ITIMER_REAL, 30 * MS, 0) == 0);
    CHECK(sleep_on(CLOCK_PROCESS_CPUTIME_ID, TIMER_ABSTIME, &req, &rem) == EINTR);
    CHECK(rem.tv_sec == -1);
    CHECK(pthread_sigmask(SIG_BLOCK, &alarms, NULL) == 0);
    return 0;
}

// An expiry that finds SIGALRM ignored does not restart the timer, and neither
// does a handler after that. Taking some other SIGALRM does.
static int ignored_alarm(void) {
    struct sigaction act = {.sa_handler = SIG_IGN};
    const struct timespec none = {0, 0};
    long long interval;
    sigset_t alarms;
    sigemptyset(&alarms);
    sigaddset(&alarms, SIGALRM);
    CHECK(sigaction(SIGALRM, &act, NULL) == 0);
    CHECK(pthread_sigmask(SIG_UNBLOCK, &alarms, NULL) == 0);
    CHECK(set(ITIMER_REAL, 30 * MS, 30 * MS) == 0);
    CHECK(sleep_ns(CLOCK_MONOTONIC, 0, 100 * MS) == 0);
    CHECK(left(ITIMER_REAL, &interval) == 0 && interval == 30 * MS);
    CHECK(pthread_sigmask(SIG_BLOCK, &alarms, NULL) == 0);
    act.sa_handler = on_signal;
    CHECK(sigaction(SIGALRM, &act, NULL) == 0);
    CHECK(sleep_ns(CLOCK_MONOTONIC, 0, 100 * MS) == 0);
    CHECK(sigtimedwait(&alarms, NULL, &none) == -1 && errno == EAGAIN);
    CHECK(kill(getpid(), SIGALRM) == 0);
    CHECK(wait_for(SIGALRM));
    CHECK(wait_for(SIGALRM));
    CHECK(set(ITIMER_REAL, 0, 0) == 0);
    (void)sigtimedwait(&alarms, NULL, &none);
    return 0;
}

static int errors(void) {
    const struct timespec zero = {0, 0}, bad = {0, SEC};
    const clockid_t known[] = {0, 1, 2, 7, 8, 9, 11};
    for (size_t i = 0; i < sizeof(known) / sizeof(*known); i++) {
        CHECK(sleep_on(known[i], 0, NULL, NULL) == EFAULT);
        CHECK(sleep_on(known[i], 0, &bad, NULL) == EINVAL);
    }
    // CLOCK_THREAD_CPUTIME_ID, CLOCK_MONOTONIC_RAW, the coarse clocks, and the
    // clock of file descriptor 0.
    const clockid_t no_sleep[] = {3, 4, 5, 6, (clockid_t)(~0u << 3 | 3)};
    for (size_t i = 0; i < sizeof(no_sleep) / sizeof(*no_sleep); i++)
        CHECK(sleep_on(no_sleep[i], 0, NULL, NULL) == EOPNOTSUPP);
    CHECK(sleep_on(10, 0, NULL, NULL) == EINVAL);
    CHECK(sleep_on(12, 0, NULL, NULL) == EINVAL);

    // The caller's own clock stands still while it sleeps.
    clockid_t own;
    CHECK(pthread_getcpuclockid(pthread_self(), &own) == 0);
    CHECK(sleep_on(own, 0, &zero, NULL) == EINVAL);
    CHECK(sleep_on((clockid_t)(~0u << 3 | 4 | 2), 0, &zero, NULL) == EINVAL);
    // Another process's clock may be used, but not its threads'.
    pid_t child = fork();
    if (child == 0)
        for (;;)
            pause();
    clockid_t process = (clockid_t)(~(unsigned)child << 3 | 2);
    int by_process = sleep_on(process, 0, &zero, NULL);
    int by_thread = sleep_on(process | 4, 0, &zero, NULL);
    kill(child, SIGKILL);
    CHECK(waitpid(child, NULL, 0) == child);
    CHECK(by_process == 0);
    CHECK(by_thread == EINVAL);
    CHECK(sleep_on(process, 0, &zero, NULL) == EINVAL);
    return 0;
}

// The kernel's own answers; a C library may have the clock's id wrong or an
// answer of its own.
static int clock_call(long nr, clockid_t clock, long long *ns) {
    struct timespec t = {-1, -1};
    if (syscall(nr, clock, &t) != 0)
        return errno;
    *ns = t.tv_sec * SEC + t.tv_nsec;
    return 0;
}

static int create_timer(clockid_t clock, int *id) {
    struct sigevent event;
    memset(&event, 0, sizeof(event));
    event.sigev_notify = SIGEV_SIGNAL;
    event.sigev_signo = SIGALRM;
    return syscall(SYS_timer_create, clock, &event, id) == 0 ? 0 : errno;
}

static int set_timer(int id, int flags, long long value) {
    struct itimerspec new = {.it_value = {value / SEC, value % SEC}};
    return syscall(SYS_timer_settime, id, flags, &new, NULL) == 0 ? 0 : errno;
}

static int set_fd(int fd, int flags, long long value, long long interval) {
    struct itimerspec new = {
        .it_value = {value / SEC, value % SEC},
        .it_interval = {interval / SEC, interval % SEC},
    };
    return timerfd_settime(fd, flags, &new, NULL) == 0 ? 0 : errno;
}

// A clock without an RTC that can wake the machine, without CAP_WAKE_ALARM, or
// with both.
static int alarm_clock(clockid_t clock, clockid_t base, int rtc, int privileged) {
    long long time = -1, resolution = -1, base_resolution = -2;
    int refused = !rtc ? EOPNOTSUPP : privileged ? 0 : EPERM;
    int id = -1;
    long long before = now(base);
    int got = clock_call(SYS_clock_gettime, clock, &time);
    long long after = now(base);
    CHECK(got == (rtc ? 0 : EINVAL));
    CHECK(!rtc || (time >= before && time <= after));
    CHECK(clock_call(SYS_clock_getres, clock, &resolution) == got);
    CHECK(clock_call(SYS_clock_getres, base, &base_resolution) == 0);
    CHECK(!rtc || resolution == base_resolution);
    CHECK(create_timer(clock, &id) == refused);
    CHECK(sleep_ns(clock, 0, 0) == refused);
    // Other clocks ignore a flag that they do not know.
    CHECK(sleep_ns(clock, 4, 0) == (rtc ? EINVAL : EOPNOTSUPP));
    CHECK(sleep_ns(base, 4, 0) == 0);
    if (refused != 0)
        return 0;
    for (int absolute = 0; absolute <= 1; absolute++) {
        long long until = now(base) + 30 * MS;
        long long value = absolute ? until : 30 * MS;
        CHECK(set_timer(id, absolute ? TIMER_ABSTIME : 0, value) == 0);
        CHECK(wait_for(SIGALRM));
        CHECK(now(base) >= until);
        until = now(base) + 30 * MS;
        value = absolute ? until : 30 * MS;
        CHECK(sleep_ns(clock, absolute ? TIMER_ABSTIME : 0, value) == 0);
        CHECK(now(base) >= until);
    }
    CHECK(syscall(SYS_timer_delete, id) == 0);
    return 0;
}

static int drop_capabilities(void) {
    // struct __user_cap_header_struct with _LINUX_CAPABILITY_VERSION_3, and two
    // struct __user_cap_data_struct.
    struct {
        unsigned version;
        int pid;
    } header = {0x20080522, 0};
    const unsigned none[6] = {0};
    return syscall(SYS_capset, &header, none) == 0;
}

static int alarm_clocks(void) {
    const struct {
        clockid_t clock, base;
    } clocks[] = {{8, CLOCK_REALTIME}, {9, CLOCK_BOOTTIME}};
    long long time;
    int rtc = clock_call(SYS_clock_gettime, 8, &time) == 0;
    for (int i = 0; i < 2; i++) {
        clockid_t clock = clocks[i].clock;
        // This takes the capability, but no RTC.
        int fd = timerfd_create(clock, TFD_NONBLOCK | TFD_CLOEXEC);
        CHECK(fd >= 0 || errno == EPERM);
        if (alarm_clock(clock, clocks[i].base, rtc, fd >= 0))
            return 1;
        if (fd >= 0) {
            unsigned long long ticks = 0;
            CHECK(set_fd(fd, 0, 30 * MS, 30 * MS) == 0);
            CHECK(read(fd, &ticks, 8) == -1 && errno == EAGAIN);
            CHECK(sleep_ns(CLOCK_MONOTONIC, 0, 100 * MS) == 0);
            CHECK(read(fd, &ticks, 8) == 8 && ticks >= 3);
        }
        fflush(stdout);
        pid_t child = fork();
        if (child == 0) {
            if (!drop_capabilities() || alarm_clock(clock, clocks[i].base, rtc, 0))
                _exit(1);
            if (timerfd_create(clock, 0) != -1 || errno != EPERM)
                _exit(2);
            // Even if someone else had the capability to make it.
            if (fd >= 0 && set_fd(fd, 0, SEC, 0) != EPERM)
                _exit(3);
            _exit(0);
        }
        int status = -1;
        CHECK(waitpid(child, &status, 0) == child);
        CHECK(status == 0);
        if (fd >= 0)
            close(fd);
    }
    return 0;
}

static int fdinfo_has(int fd, const char *line) {
    char path[64], info[512];
    snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
    int file = open(path, O_RDONLY);
    if (file < 0)
        return 0;
    ssize_t n = read(file, info, sizeof(info) - 1);
    close(file);
    info[n > 0 ? n : 0] = 0;
    return strstr(info, line) != NULL;
}

static int timerfds(void) {
#ifndef TFD_IOC_SET_TICKS
#define TFD_IOC_SET_TICKS _IOW('T', 0, unsigned long long)
#endif
    unsigned long long ticks = 0, five = 5, none = 0;
    int cancel = TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET;
    int fd = timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK | TFD_CLOEXEC);
    CHECK(fd >= 0);
    // Too short a read is an error whatever the timer does.
    CHECK(read(fd, &ticks, 7) == -1 && errno == EINVAL);
    CHECK(read(fd, &ticks, 8) == -1 && errno == EAGAIN);
    CHECK(set_fd(fd, 4, SEC, 0) == EINVAL);
    CHECK(set_fd(fd, cancel, now(CLOCK_REALTIME) + 3600 * SEC, 30 * SEC) == 0);
    CHECK(fdinfo_has(fd, "clockid: 0\n"));
    CHECK(fdinfo_has(fd, "\nsettime flags: 03\n"));
    CHECK(fdinfo_has(fd, "\nit_interval: (30, 0)\n"));
    // CONFIG_CHECKPOINT_RESTORE.
    if (ioctl(fd, TFD_IOC_SET_TICKS, &five) == 0) {
        CHECK(read(fd, &ticks, 8) == 8 && ticks == 5);
        CHECK(ioctl(fd, TFD_IOC_SET_TICKS, &none) == -1 && errno == EINVAL);
        CHECK(ioctl(fd, TFD_IOC_SET_TICKS, NULL) == -1 && errno == EFAULT);
    } else {
        CHECK(errno == ENOTTY);
    }
    CHECK(ioctl(fd, TFD_IOC_SET_TICKS + 1, &five) == -1 && errno == ENOTTY);
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--image") == 0)
        return image_main();
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n <= 0) {
        puts("process-timers-fail: /proc/self/exe");
        return 1;
    }
    self[n] = 0;
    sigset_t timers;
    sigemptyset(&timers);
    sigaddset(&timers, SIGALRM);
    sigaddset(&timers, SIGVTALRM);
    sigaddset(&timers, SIGPROF);
    sigprocmask(SIG_BLOCK, &timers, NULL);
    if (timers_belong_to_the_process() || timers_outlive_their_thread() ||
        cpu_timers_count_all_threads() || sleep_on_cpu_clocks() ||
        sleep_on_other_clocks() || interrupted_sleep() || ignored_alarm() ||
        errors() || alarm_clocks() || timerfds())
        return 1;
    puts("process-timers-ok");
    return 0;
}
