/* TEMPORARY: slow QEMU's clock and its rdtsc by $SLOW once $SLOW_FILE exists, as the packager's patch does. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>
static volatile long long at; static long div_;
static long long now_ns(void) {
    struct timespec t; syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &t);
    long long now = t.tv_sec * 1000000000LL + t.tv_nsec;
    static volatile int n;
    if (!at && div_ > 1 && ++n % 64 == 0 && !access(getenv("SLOW_FILE"), F_OK)) at = now;
    return at && now > at ? at + (now - at) / div_ : now;
}
int clock_gettime(clockid_t c, struct timespec *t) {
    if (c != CLOCK_MONOTONIC) return syscall(SYS_clock_gettime, c, t);
    long long now = now_ns(); t->tv_sec = now / 1000000000LL; t->tv_nsec = now % 1000000000LL; return 0;
}
static void trap(int s, siginfo_t *i, void *v) {
    greg_t *r = ((ucontext_t *)v)->uc_mcontext.gregs; unsigned char *p = (void *)r[REG_RIP];
    int len = p[0] == 0x0f && p[1] == 0x31 ? 2 : p[0] == 0x0f && p[1] == 0x01 && p[2] == 0xf9 ? 3 : 0;
    if (!len) { signal(SIGSEGV, SIG_DFL); return; }
    unsigned long long now = now_ns(); r[REG_RAX] = now & 0xffffffff; r[REG_RDX] = now >> 32; if (len == 3) r[REG_RCX] = 0; r[REG_RIP] += len;
}
__attribute__((constructor)) static void start(void) {
    div_ = atol(getenv("SLOW") ?: "1");
    struct sigaction a = {.sa_sigaction = trap, .sa_flags = SA_SIGINFO | SA_NODEFER}; sigaction(SIGSEGV, &a, 0); prctl(PR_SET_TSC, PR_TSC_SIGSEGV);
}
