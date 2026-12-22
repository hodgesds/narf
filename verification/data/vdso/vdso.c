/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

// NARF vDSO — a real fast-path linux-vdso.so.1.
//
// The kernel maps this PIC shared object plus a read-only "vvar" page into
// every process and points AT_SYSINFO_EHDR at the ELF header here. libc
// (and the NARF vdso smoke) resolve the versioned symbols below and call
// them to read the clock WITHOUT a syscall: each reads the CPU counter
// (rdtsc / cntvct) and converts it with the timekeeper the kernel publishes
// in the vvar page (Linux `update_vsyscall`) — the NTP-steered
// cycle_last/base_ns/mult/shift for CLOCK_MONOTONIC, BOOTTIME and REALTIME,
// the counter's own raw_mult/raw_shift for CLOCK_MONOTONIC_RAW — the exact
// same arithmetic the clock_gettime syscall does, so results match
// bit-for-bit. Unsupported clocks fall back to the real syscall.
//
// The vvar page is mapped immediately before this object, so it lives at
// `__ehdr_start - 4096` (a hidden, PC-relative reference — no GOT, no
// runtime relocations).
//
// In a time namespace, the page there is one of the namespace's (Linux's
// TIMENS page): its `seq` is odd for good, and it holds what to add to the
// clocks. The vvar page is then the page before it.
//
// Built per-arch by verification/build.rs with clang + lld; see
// vdso_x86_64.lds / vdso_aarch64.lds for the layout + version script.

#include <stdint.h>

struct vvar {
    uint32_t seq; // seqlock: odd while the kernel is updating
    uint32_t cycles_per_ns; // legacy truncated cyc/ns (coarse fallback only)
    int64_t wall_offset_ns; // realtime_ns = monotonic_ns + wall_offset_ns
    uint32_t mult; // steered: ns = base_ns + ((cyc - cycle_last) * mult + base_frac) >> shift
    uint32_t shift; // == narf_time::steer::params()
    uint64_t suspended_cycles; // counter cycles spent suspended (MONOTONIC excludes them)
    uint64_t boot_offset_ns; // offs_boot: BOOTTIME = MONOTONIC + this
    uint64_t cycle_last; // steered timekeeper anchor (monotonic counter cycles)
    uint64_t base_ns; // steered CLOCK_MONOTONIC at cycle_last
    uint32_t raw_mult; // CLOCK_MONOTONIC_RAW: ns = (cyc * raw_mult) >> raw_shift
    uint32_t raw_shift; // == time crate C2N_MULT / C2N_SHIFT
    uint64_t base_frac; // sub-ns rest of base_ns, 2^-shift ns (Linux's shifted xtime_nsec)
    // Only set on a time namespace's page, along with an odd seq.
    uint32_t timens; // 1 (Linux's VDSO_CLOCKMODE_TIMENS)
    uint32_t pad;
    int64_t timens_monotonic_ns; // to add to CLOCK_MONOTONIC and CLOCK_MONOTONIC_RAW
    int64_t timens_boottime_ns; // to add to CLOCK_BOOTTIME
};

struct vdso_timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};
struct vdso_timeval {
    int64_t tv_sec;
    int64_t tv_usec;
};

#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#define CLOCK_MONOTONIC_RAW 4
#define CLOCK_BOOTTIME 7

#define NS_PER_SEC 1000000000ULL

// The vDSO ELF header address; the vvar page sits one page before it.
extern const char __ehdr_start[] __attribute__((visibility("hidden")));
#define VVAR ((const volatile struct vvar *)(__ehdr_start - 4096))
// Where the vvar page is in a time namespace.
#define TIMENS_VVAR ((const volatile struct vvar *)(__ehdr_start - 8192))

static inline uint64_t read_cycles(void) {
#if defined(__x86_64__)
    // `rdtsc_ordered`: the LFENCE keeps the read after the seqlock load
    // that precedes it, as the kernel's `raw_cycles` does.
    uint32_t lo, hi;
    __asm__ __volatile__("lfence\n\trdtsc" : "=a"(lo), "=d"(hi)::"memory");
    return ((uint64_t)hi << 32) | lo;
#elif defined(__aarch64__)
    uint64_t v;
    __asm__ __volatile__("isb\n\tmrs %0, cntvct_el0" : "=r"(v)::"memory");
    return v;
#else
    return 0;
#endif
}

// Read a stable (cycles_per_ns, wall_offset) snapshot under the seqlock,
// then convert the current counter to nanoseconds. Returns 0 and stores ns
// for a supported clock; returns -1 for clocks the fast path doesn't cover.
// In a time namespace a clock can be before its zero: the ns are then those of
// a negative int64_t.
static int vdso_now_ns(int clk, uint64_t *out_ns) {
    const volatile struct vvar *vv = VVAR;
    uint32_t cpns;
    int64_t off;
    uint32_t mult, shift, raw_mult, raw_shift;
    uint64_t suspended, boot_off, cycle_last, base_ns, base_frac, cyc;
    int64_t timens_monotonic = 0, timens_boottime = 0;
    for (;;) {
        uint32_t seq = __atomic_load_n(&vv->seq, __ATOMIC_ACQUIRE);
        if (seq & 1u) {
            if (vv->timens) {
                timens_monotonic = vv->timens_monotonic_ns;
                timens_boottime = vv->timens_boottime_ns;
                vv = TIMENS_VVAR;
            }
            continue; // or an update is in progress; retry
        }
        cpns = vv->cycles_per_ns;
        off = vv->wall_offset_ns;
        mult = vv->mult;
        shift = vv->shift;
        suspended = vv->suspended_cycles;
        boot_off = vv->boot_offset_ns;
        cycle_last = vv->cycle_last;
        base_ns = vv->base_ns;
        base_frac = vv->base_frac;
        raw_mult = vv->raw_mult;
        raw_shift = vv->raw_shift;
        // Read the counter inside the section, as the kernel does, so a
        // re-anchor between the snapshot and the read is retried and the
        // clock never steps back.
        // Monotonic counter time excludes time spent suspended, as the
        // kernel's `now_cycles()` does.
        cyc = read_cycles() - suspended;
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (seq == __atomic_load_n(&vv->seq, __ATOMIC_ACQUIRE)) {
            break;
        }
    }
    // Match the kernel bit-for-bit (exact to <1 ppm): the steered
    // `narf_time::steer` clock for MONOTONIC/BOOTTIME/REALTIME, the counter
    // clock `monotonic_ns()` for MONOTONIC_RAW. The truncated cyc/cpns is
    // only a pre-calibration fallback — using it for an absolute deadline
    // (TFD_TIMER_ABSTIME) skews the wakeup by ~0.1·uptime against the kernel
    // timerfd timebase.
    if (cpns == 0) {
        cpns = 1;
    }
    uint64_t ns;
    if (mult != 0) {
        uint64_t delta = cyc > cycle_last ? cyc - cycle_last : 0;
        ns = base_ns + (uint64_t)(((unsigned __int128)delta * mult + base_frac) >> shift);
    } else {
        ns = cyc / (uint64_t)cpns;
    }
    uint64_t raw_ns;
    if (raw_mult != 0) {
        raw_ns = (uint64_t)(((unsigned __int128)cyc * raw_mult) >> raw_shift);
    } else {
        raw_ns = cyc / (uint64_t)cpns;
    }
    switch (clk) {
    case CLOCK_MONOTONIC:
        ns += (uint64_t)timens_monotonic;
        break;
    case CLOCK_MONOTONIC_RAW:
        ns = raw_ns + (uint64_t)timens_monotonic;
        break;
    case CLOCK_BOOTTIME:
        ns += boot_off + (uint64_t)timens_boottime;
        break;
    case CLOCK_REALTIME:
        ns += (uint64_t)off;
        break;
    default:
        return -1;
    }
    *out_ns = ns;
    return 0;
}

// ── raw syscall fallback ────────────────────────────────────────────
#if defined(__x86_64__)
#define SYS_clock_gettime 228
#define SYS_gettimeofday 96
#define SYS_clock_getres 229
#define SYS_getcpu 309
#define SYS_time 201
#elif defined(__aarch64__)
#define SYS_clock_gettime 113
#define SYS_gettimeofday 169
#define SYS_clock_getres 114
#define SYS_getcpu 168
#endif

static long vdso_syscall2(long n, long a0, long a1) {
#if defined(__x86_64__)
    long ret;
    register long r10 __asm__("r10");
    (void)r10;
    __asm__ __volatile__("syscall"
                         : "=a"(ret)
                         : "a"(n), "D"(a0), "S"(a1)
                         : "rcx", "r11", "memory");
    return ret;
#elif defined(__aarch64__)
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    __asm__ __volatile__("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
    return x0;
#else
    (void)n;
    (void)a0;
    (void)a1;
    return -38; // -ENOSYS
#endif
}

static int impl_clock_gettime(int clk, struct vdso_timespec *ts) {
    uint64_t ns;
    if (vdso_now_ns(clk, &ns) == 0) {
        int64_t sec = (int64_t)ns / (int64_t)NS_PER_SEC;
        int64_t nsec = (int64_t)ns % (int64_t)NS_PER_SEC;
        if (nsec < 0) {
            sec -= 1;
            nsec += (int64_t)NS_PER_SEC;
        }
        ts->tv_sec = sec;
        ts->tv_nsec = nsec;
        return 0;
    }
    return (int)vdso_syscall2(SYS_clock_gettime, clk, (long)ts);
}

static int impl_gettimeofday(struct vdso_timeval *tv, void *tz) {
    uint64_t ns;
    if (tv && tz == 0 && vdso_now_ns(CLOCK_REALTIME, &ns) == 0) {
        tv->tv_sec = (int64_t)(ns / NS_PER_SEC);
        tv->tv_usec = (int64_t)((ns % NS_PER_SEC) / 1000);
        return 0;
    }
    return (int)vdso_syscall2(SYS_gettimeofday, (long)tv, (long)tz);
}

static int impl_clock_getres(int clk, struct vdso_timespec *res) {
    return (int)vdso_syscall2(SYS_clock_getres, clk, (long)res);
}

static int impl_getcpu(unsigned *cpu, unsigned *node) {
    if (!cpu && !node) {
        return 0;
    }
#if defined(__x86_64__)
    if (cpu && !node) {
        // BSP/AP bring-up writes NARF's logical CPU id to IA32_TSC_AUX.
        // Linux's x86 vDSO likewise reads its CPU cookie in userspace.  Musl's
        // sched_getcpu() uses this cpu-only form, so keep it syscall-free while
        // returning the real CPU on SMP rather than the old constant zero.
        uint32_t lo, hi, aux;
        __asm__ __volatile__("rdtscp" : "=a"(lo), "=d"(hi), "=c"(aux)::"memory");
        (void)lo;
        (void)hi;
        *cpu = aux;
        return 0;
    }
#endif
    // The kernel owns CPU-to-SRAT-node translation. Until TSC_AUX carries the
    // Linux cpu+node encoding, requests for a node (and every aarch64 request)
    // must use getcpu(2), preserving the exact live-topology ABI.
    return (int)vdso_syscall2(SYS_getcpu, (long)cpu, (long)node);
}

// ── exported, arch-named entry points ───────────────────────────────
#if defined(__x86_64__)
int __vdso_clock_gettime(int clk, struct vdso_timespec *ts) {
    return impl_clock_gettime(clk, ts);
}
int __vdso_gettimeofday(struct vdso_timeval *tv, void *tz) {
    return impl_gettimeofday(tv, tz);
}
int __vdso_clock_getres(int clk, struct vdso_timespec *res) {
    return impl_clock_getres(clk, res);
}
long __vdso_getcpu(unsigned *cpu, unsigned *node, void *unused) {
    (void)unused;
    return impl_getcpu(cpu, node);
}
int64_t __vdso_time(int64_t *tp) {
    uint64_t ns;
    if (vdso_now_ns(CLOCK_REALTIME, &ns) == 0) {
        int64_t s = (int64_t)(ns / NS_PER_SEC);
        if (tp) {
            *tp = s;
        }
        return s;
    }
    return vdso_syscall2(SYS_time, (long)tp, 0);
}
#elif defined(__aarch64__)
int __kernel_clock_gettime(int clk, struct vdso_timespec *ts) {
    return impl_clock_gettime(clk, ts);
}
int __kernel_gettimeofday(struct vdso_timeval *tv, void *tz) {
    return impl_gettimeofday(tv, tz);
}
int __kernel_clock_getres(int clk, struct vdso_timespec *res) {
    return impl_clock_getres(clk, res);
}
int __kernel_getcpu(unsigned *cpu, unsigned *node, void *unused) {
    (void)unused;
    return impl_getcpu(cpu, node);
}
#endif
