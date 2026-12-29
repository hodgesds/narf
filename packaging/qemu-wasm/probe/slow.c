/* TEMPORARY: slow CLOCK_MONOTONIC like the packager's patch, once $SLOW_FILE exists. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
static volatile long long at; static long div_;
int clock_gettime(clockid_t c, struct timespec *t) {
    int r = syscall(SYS_clock_gettime, c, t);
    if (r || c != CLOCK_MONOTONIC) return r;
    if (!div_) div_ = atol(getenv("SLOW") ?: "1");
    long long now = t->tv_sec * 1000000000LL + t->tv_nsec;
    if (!at) { static volatile int n; if (div_ > 1 && ++n % 64 == 0 && !access(getenv("SLOW_FILE"), F_OK)) at = now; else return r; }
    if (now > at) now = at + (now - at) / div_;
    t->tv_sec = now / 1000000000LL; t->tv_nsec = now % 1000000000LL; return 0;
}
