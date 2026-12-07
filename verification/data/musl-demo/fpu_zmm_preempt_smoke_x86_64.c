/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

// ZMM/opmask context-switch regression (#3108). Competing processes keep
// distinct ZMM0-31 + opmask k1-k7 values live across a raw sched_yield(2),
// forcing NARF to save and restore the complete XSAVE image across
// preemption, migration, and peer register use — and across a signal frame
// round-trip whose handler clobbers every ZMM and opmask register. A
// save/restore path that covers only the 512-byte FXSAVE legacy region, or
// only the low ZMM_Hi half, passes the YMM smoke and silently corrupts ZMM
// state here.
//
// Legs:
//   * fork inheritance (live ZMM/opmask across the raw fork syscall),
//   * preemption (16 workers x 1024 yields, distinct values per worker),
//   * migration (ZMMs live across an explicit affinity hop to another CPU),
//   * signal (handler clobbers all ZMMs/k regs; interrupted code must
//     observe its own values afterwards).
// The S3 leg (ZMM live across suspend/resume) is NOT in this file: it waits
// on #2709 (S3 resume loses XCR0), which is still open.
//
// The test is conditional on AVX-512 being usable (CPUID leaf 7 EBX:16 +
// XCR0 bits 5,6,7 via XGETBV). Where the CPU does not expose it, the test
// prints `fpu-zmm-preempt-skip` and exits 0 — the same clean-skip shape as
// the virgl3d smoke. The `fpu-zmm-preempt-done` token is printed on pass
// AND on clean skip, and is absent on any real failure, so the harness
// gates correctness wherever it runs. A green CI run therefore does NOT
// prove the ZMM path (CI runs TCG, whose CPU may not advertise AVX-512);
// the verdict is the run on the AMD 7600X host.
//
// Opmask note: k0 is architecturally all-ones and is never saved/restored,
// so only k1-k7 are tested.
//
// Build: see REGEN_fpu_zmm_preempt_smoke.sh (musl-gcc, PIE). The AVX-512
// code lives in functions tagged with the target attribute, so the rest of
// the file (and the REGEN flags) stays at the baseline ISA.
#define _GNU_SOURCE
#include <stdint.h>
#include <string.h>
#include <sched.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define WORKERS 16
#define ROUNDS 1024
#define SIG_ROUNDS 64
#define MIG_ATTEMPTS 8

#define AVX512_TARGET __attribute__((target("avx512f,avx512bw,avx512dq,avx512vl")))

static void w(const char *s) { write(STDOUT_FILENO, s, strlen(s)); }

/*
 * One load/store line per register, generated from the register number so
 * an offset typo cannot silently test the wrong slot. Expands to e.g.
 *   vmovdqu64 1088(%[zin]), %zmm17
 * for ZMM_LOAD(17, "zin"), and
 *   kmovw 6(%[kin]), %k3
 * for K_LOAD(3, "kin") (opmask k_n lives at kin[n]; kin[0] is unused).
 */
#define ZMM_LOAD(n, base) "vmovdqu64 " #n "*64(%[" base "]), %%zmm" #n "\n\t"
#define ZMM_STORE(n, base) "vmovdqu64 %%zmm" #n ", " #n "*64(%[" base "])\n\t"
#define K_LOAD(n, base) "kmovw " #n "*2(%[" base "]), %%k" #n "\n\t"
#define K_STORE(n, base) "kmovw %%k" #n ", " #n "*2(%[" base "])\n\t"

#define ZMM_LOAD_ALL(base) \
    ZMM_LOAD(0, base) ZMM_LOAD(1, base) ZMM_LOAD(2, base) ZMM_LOAD(3, base) \
    ZMM_LOAD(4, base) ZMM_LOAD(5, base) ZMM_LOAD(6, base) ZMM_LOAD(7, base) \
    ZMM_LOAD(8, base) ZMM_LOAD(9, base) ZMM_LOAD(10, base) ZMM_LOAD(11, base) \
    ZMM_LOAD(12, base) ZMM_LOAD(13, base) ZMM_LOAD(14, base) ZMM_LOAD(15, base) \
    ZMM_LOAD(16, base) ZMM_LOAD(17, base) ZMM_LOAD(18, base) ZMM_LOAD(19, base) \
    ZMM_LOAD(20, base) ZMM_LOAD(21, base) ZMM_LOAD(22, base) ZMM_LOAD(23, base) \
    ZMM_LOAD(24, base) ZMM_LOAD(25, base) ZMM_LOAD(26, base) ZMM_LOAD(27, base) \
    ZMM_LOAD(28, base) ZMM_LOAD(29, base) ZMM_LOAD(30, base) ZMM_LOAD(31, base)
#define ZMM_STORE_ALL(base) \
    ZMM_STORE(0, base) ZMM_STORE(1, base) ZMM_STORE(2, base) ZMM_STORE(3, base) \
    ZMM_STORE(4, base) ZMM_STORE(5, base) ZMM_STORE(6, base) ZMM_STORE(7, base) \
    ZMM_STORE(8, base) ZMM_STORE(9, base) ZMM_STORE(10, base) ZMM_STORE(11, base) \
    ZMM_STORE(12, base) ZMM_STORE(13, base) ZMM_STORE(14, base) ZMM_STORE(15, base) \
    ZMM_STORE(16, base) ZMM_STORE(17, base) ZMM_STORE(18, base) ZMM_STORE(19, base) \
    ZMM_STORE(20, base) ZMM_STORE(21, base) ZMM_STORE(22, base) ZMM_STORE(23, base) \
    ZMM_STORE(24, base) ZMM_STORE(25, base) ZMM_STORE(26, base) ZMM_STORE(27, base) \
    ZMM_STORE(28, base) ZMM_STORE(29, base) ZMM_STORE(30, base) ZMM_STORE(31, base)
#define K_LOAD_ALL(base) \
    K_LOAD(1, base) K_LOAD(2, base) K_LOAD(3, base) K_LOAD(4, base) \
    K_LOAD(5, base) K_LOAD(6, base) K_LOAD(7, base)
#define K_STORE_ALL(base) \
    K_STORE(1, base) K_STORE(2, base) K_STORE(3, base) K_STORE(4, base) \
    K_STORE(5, base) K_STORE(6, base) K_STORE(7, base)

/* AVX-512 is usable only when the CPU advertises AVX512F and the OS has
 * enabled the opmask + ZMM_Hi + Hi16 components in XCR0. Executing a zmm
 * instruction with any of those bits clear #UDs, so the check must come
 * first and the AVX-512 code must never run when it fails. */
static int avx512_usable(void) {
    unsigned int eax, ebx, ecx, edx;
    __asm__ volatile("cpuid"
                     : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                     : "a"(0u), "c"(0u));
    if (eax < 7u)
        return 0;
    __asm__ volatile("cpuid"
                     : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                     : "a"(1u), "c"(0u));
    if ((ecx & (1u << 26)) == 0 || (ecx & (1u << 27)) == 0)
        return 0; /* XSAVE + OSXSAVE */
    __asm__ volatile("cpuid"
                     : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                     : "a"(7u), "c"(0u));
    if ((ebx & (1u << 16)) == 0)
        return 0; /* AVX512F */
    unsigned int lo, hi;
    __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0u));
    return (lo & 0xe0u) == 0xe0u; /* XCR0 bits 5,6,7: opmask, ZMM_Hi, Hi16 */
}

static void fill_patterns(unsigned worker, unsigned round,
                          uint64_t in[32][8], uint16_t kin[8]) {
    for (unsigned r = 0; r < 32; r++)
        for (unsigned q = 0; q < 8; q++)
            in[r][q] = 0x9e3779b97f4a7c15ULL * (worker + 1u) ^
                       0xd1b54a32d192ed03ULL * (round + 1u) ^
                       0x123456789abcdef0ULL * (r + 1u) ^
                       0x1111111111111111ULL * (q + 1u);
    kin[0] = 0;
    for (unsigned k = 1; k < 8; k++) {
        uint16_t v = (uint16_t)(0x1357u * (worker + 1u) +
                                0x2468u * (round + 1u) + 0x1111u * k);
        kin[k] = v != 0 ? v : 0x5555;
    }
}

static int patterns_intact(const uint64_t in[32][8], const uint64_t out[32][8],
                           const uint16_t kin[8], const uint16_t kout[8]) {
    return memcmp(in, out, sizeof(uint64_t) * 32 * 8) == 0 &&
           memcmp(kin, kout, sizeof(uint16_t) * 8) == 0;
}

/*
 * Load all ZMMs + k1-k7, run one syscall with them live, store them back.
 * The syscall number and its rdi/rsi arguments are operands so the same
 * block serves fork, sched_yield, and rt_sigsuspend. The kernel must
 * preserve the whole image across the trap; the compiler cannot spill the
 * registers to the stack because the values are only communicated through
 * the asm block's memory operands.
 *
 * The "=a" output is early-clobber ("=&a"): the template writes %rax
 * (syscall number) before the [zout] pointer is consumed by the stores,
 * so an input must never be allocated to %rax. Without the marker GCC
 * put [zout] itself in %rax and the stores landed at the syscall's
 * return value. */
static AVX512_TARGET long zmm_live_syscall(const void *zin, void *zout,
                                           const void *kin, void *kout,
                                           long nr, long a1, long a2) {
    long ret;
    __asm__ volatile(
        ZMM_LOAD_ALL("zin")
        K_LOAD_ALL("kin")
        "mov %[nr], %%rax\n\t"
        "syscall\n\t"
        ZMM_STORE_ALL("zout")
        K_STORE_ALL("kout")
        "vzeroupper\n\t"
        : [ret] "=&a"(ret), [a1] "+D"(a1), [a2] "+S"(a2)
        : [zin] "r"(zin), [zout] "r"(zout), [kin] "r"(kin), [kout] "r"(kout),
          [nr] "r"(nr)
        : "rcx", "r11", "memory",
          "zmm0", "zmm1", "zmm2", "zmm3", "zmm4", "zmm5", "zmm6", "zmm7",
          "zmm8", "zmm9", "zmm10", "zmm11", "zmm12", "zmm13", "zmm14", "zmm15",
          "zmm16", "zmm17", "zmm18", "zmm19", "zmm20", "zmm21", "zmm22", "zmm23",
          "zmm24", "zmm25", "zmm26", "zmm27", "zmm28", "zmm29", "zmm30", "zmm31",
          "k1", "k2", "k3", "k4", "k5", "k6", "k7");
    return ret;
}

/*
 * Migration variant: load all ZMMs + k1-k7, sched_setaffinity to the
 * target CPU, sched_yield (the move happens at the next cooperative
 * yield), then store them back. The stores execute on the new CPU, so a
 * save area that is per-CPU rather than per-task is caught here.
 */
static AVX512_TARGET long zmm_migrate_syscall(const void *zin, void *zout,
                                              const void *kin, void *kout,
                                              long pid, long setsize,
                                              const cpu_set_t *target) {
    long ret;
    __asm__ volatile(
        ZMM_LOAD_ALL("zin")
        K_LOAD_ALL("kin")
        "mov %[set_nr], %%eax\n\t"
        "syscall\n\t"
        "mov %[yield_nr], %%eax\n\t"
        "syscall\n\t"
        ZMM_STORE_ALL("zout")
        K_STORE_ALL("kout")
        "vzeroupper\n\t"
        : [ret] "=&a"(ret), [pid] "+D"(pid), [setsize] "+S"(setsize),
          [target] "+d"(target)
        : [zin] "r"(zin), [zout] "r"(zout), [kin] "r"(kin), [kout] "r"(kout),
          [set_nr] "i"(SYS_sched_setaffinity), [yield_nr] "i"(SYS_sched_yield)
        : "rcx", "r11", "memory",
          "zmm0", "zmm1", "zmm2", "zmm3", "zmm4", "zmm5", "zmm6", "zmm7",
          "zmm8", "zmm9", "zmm10", "zmm11", "zmm12", "zmm13", "zmm14", "zmm15",
          "zmm16", "zmm17", "zmm18", "zmm19", "zmm20", "zmm21", "zmm22", "zmm23",
          "zmm24", "zmm25", "zmm26", "zmm27", "zmm28", "zmm29", "zmm30", "zmm31",
          "k1", "k2", "k3", "k4", "k5", "k6", "k7");
    return ret;
}

/* Clobber every ZMM and opmask register with garbage. Used by the signal
 * handler: the interrupted context's values must survive the handler's
 * execution, which is only true if the kernel saved them into the signal
 * frame and restored them on sigreturn. */
static AVX512_TARGET void clobber_zmm(void) {
    __attribute__((aligned(64))) static const uint64_t garbage[8] = {
        0xdeadbeefdeadbeefULL, 0xcafebabecafebabeULL,
        0x0123456789abcdefULL, 0xfedcba9876543210ULL,
        0xaaaaaaaaaaaaaaaaULL, 0x5555555555555555ULL,
        0x8000000000000000ULL, 0x0000000000000001ULL,
    };
    __attribute__((aligned(64))) static const uint16_t garbage_k[8] = {
        0, 0xffff, 0xaaaa, 0x5555, 0x0001, 0x8000, 0x00ff, 0xff00,
    };
    __asm__ volatile(
        ZMM_LOAD_ALL("g")
        K_LOAD_ALL("gk")
        "vzeroupper\n\t"
        :
        : [g] "r"(garbage), [gk] "r"(garbage_k)
        : "memory",
          "zmm0", "zmm1", "zmm2", "zmm3", "zmm4", "zmm5", "zmm6", "zmm7",
          "zmm8", "zmm9", "zmm10", "zmm11", "zmm12", "zmm13", "zmm14", "zmm15",
          "zmm16", "zmm17", "zmm18", "zmm19", "zmm20", "zmm21", "zmm22", "zmm23",
          "zmm24", "zmm25", "zmm26", "zmm27", "zmm28", "zmm29", "zmm30", "zmm31",
          "k1", "k2", "k3", "k4", "k5", "k6", "k7");
}

static int zmm_round_trip(unsigned worker, unsigned round) {
    __attribute__((aligned(64))) uint64_t zin[32][8];
    __attribute__((aligned(64))) uint64_t zout[32][8];
    __attribute__((aligned(64))) uint16_t kin[8] = {0};
    __attribute__((aligned(64))) uint16_t kout[8] = {0};
    fill_patterns(worker, round, zin, kin);
    memset(zout, 0, sizeof zout);
    memset(kout, 0, sizeof kout);
    zmm_live_syscall(zin, zout, kin, kout, SYS_sched_yield, 0, 0);
    return patterns_intact(zin, zout, kin, kout);
}

/*
 * Keep ZMMs + opmasks live across the raw fork syscall itself. A libc
 * fork() call is allowed to clobber caller-saved vector registers, so it
 * cannot test the kernel ABI. Both parent and child must observe these
 * values, which is only true if the kernel's fork path copies the exact
 * live xstate at syscall entry.
 */
static int fork_zmm_inherit(void) {
    __attribute__((aligned(64))) uint64_t zin[32][8];
    __attribute__((aligned(64))) uint64_t zout[32][8];
    __attribute__((aligned(64))) uint16_t kin[8] = {0};
    __attribute__((aligned(64))) uint16_t kout[8] = {0};
    fill_patterns(0, 0, zin, kin);
    memset(zout, 0, sizeof zout);
    memset(kout, 0, sizeof kout);
    long pid = zmm_live_syscall(zin, zout, kin, kout, SYS_fork, 0, 0);
    const int intact = patterns_intact(zin, zout, kin, kout);
    if (pid == 0)
        _exit(intact ? 0 : 1);
    if (pid < 0 || !intact)
        return 0;
    int status = 0;
    return waitpid((pid_t)pid, &status, 0) == pid && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
}

static volatile sig_atomic_t sig_seen = 0;

static void zmm_sig_handler(int sig) {
    (void)sig;
    sig_seen = 1;
    clobber_zmm();
}

/* One signal round-trip: SIGUSR1 is pending (blocked) on entry; the
 * rt_sigsuspend inside the live block unblocks it, the handler runs and
 * clobbers every ZMM/k register, and sigsuspend returns -EINTR. The
 * interrupted values must be intact afterwards.
 *
 * The size argument is the KERNEL sigset size (8 bytes, one word), not
 * sizeof(sigset_t): musl's sigset_t is 16 bytes and the kernel rejects
 * anything but 8 with -EINVAL. */
#define KERNEL_SIGSET_BYTES 8
static int zmm_signal_round_trip(const sigset_t *wait_mask, unsigned round) {
    __attribute__((aligned(64))) uint64_t zin[32][8];
    __attribute__((aligned(64))) uint64_t zout[32][8];
    __attribute__((aligned(64))) uint16_t kin[8] = {0};
    __attribute__((aligned(64))) uint16_t kout[8] = {0};
    fill_patterns(0, round, zin, kin);
    memset(zout, 0, sizeof zout);
    memset(kout, 0, sizeof kout);
    long ret = zmm_live_syscall(zin, zout, kin, kout, SYS_rt_sigsuspend,
                                (long)wait_mask, (long)KERNEL_SIGSET_BYTES);
    return ret == -4 /* -EINTR */ && patterns_intact(zin, zout, kin, kout);
}

static int current_cpu(void) {
    unsigned cpu = (unsigned)-1;
    if (syscall(SYS_getcpu, &cpu, NULL, NULL) != 0)
        return -1;
    return (int)cpu;
}

static int wait_for_cpu(int wanted) {
    for (int attempt = 0; attempt < 4096; attempt++) {
        if (current_cpu() == wanted)
            return 0;
        if (sched_yield() != 0)
            return -1;
    }
    return -1;
}

static int zmm_migrate_round_trip(unsigned round, int other) {
    __attribute__((aligned(64))) uint64_t zin[32][8];
    __attribute__((aligned(64))) uint64_t zout[32][8];
    __attribute__((aligned(64))) uint16_t kin[8] = {0};
    __attribute__((aligned(64))) uint16_t kout[8] = {0};
    cpu_set_t target;
    CPU_ZERO(&target);
    CPU_SET(other, &target);
    fill_patterns(0, round, zin, kin);
    memset(zout, 0, sizeof zout);
    memset(kout, 0, sizeof kout);
    zmm_migrate_syscall(zin, zout, kin, kout, 0, (long)sizeof(cpu_set_t),
                        &target);
    return patterns_intact(zin, zout, kin, kout) && current_cpu() == other;
}

/* Migration leg, run single-threaded before the workers fork. Pins to the
 * first CPU in the affinity set, then hops to the second with the ZMMs
 * live. Returns 0 on pass or clean single-CPU skip, -1 on failure. The
 * original affinity is restored whatever happened. A round that fails
 * only because the move did not land yet is retried; a real ZMM
 * corruption fails every attempt. */
static int zmm_migration_check(void) {
    cpu_set_t orig, home_set;
    if (sched_getaffinity(0, sizeof(orig), &orig) != 0)
        return -1;
    int home = -1, other = -1;
    for (int c = 0; c < CPU_SETSIZE; c++) {
        if (!CPU_ISSET(c, &orig))
            continue;
        if (home < 0)
            home = c;
        else {
            other = c;
            break;
        }
    }
    if (other < 0) {
        w("fpu-zmm-preempt-note: single CPU, migration leg skipped\n");
        return 0;
    }
    CPU_ZERO(&home_set);
    CPU_SET(home, &home_set);
    int ok = 0;
    for (int attempt = 0; attempt < MIG_ATTEMPTS && !ok; attempt++) {
        if (sched_setaffinity(0, sizeof(home_set), &home_set) != 0)
            break;
        if (wait_for_cpu(home) != 0)
            continue;
        if (zmm_migrate_round_trip((unsigned)attempt, other))
            ok = 1;
    }
    sched_setaffinity(0, sizeof(orig), &orig);
    return ok ? 0 : -1;
}

static int run_worker(unsigned worker) {
    for (unsigned round = 0; round < ROUNDS; round++) {
        if (!zmm_round_trip(worker, round))
            return 1;
    }
    return 0;
}

int main(void) {
    if (!avx512_usable()) {
        w("fpu-zmm-preempt-skip: AVX-512 not usable (CPUID leaf 7 / XCR0)\n");
        w("fpu-zmm-preempt-done\n");
        return 0;
    }

    if (!fork_zmm_inherit()) {
        w("fpu-zmm-preempt-fail: fork did not inherit ZMM/opmask state\n");
        return 1;
    }

    if (zmm_migration_check() != 0) {
        w("fpu-zmm-preempt-fail: ZMM/opmask state changed across migration\n");
        return 1;
    }

    /* Signal leg: block SIGUSR1, install the clobbering handler, then
     * per round raise it (stays pending while blocked) and let the
     * rt_sigsuspend inside the live block deliver it. The block ->
     * raise -> sigsuspend idiom is required: a plain raise + pause races
     * and hangs. See signal_smoke_x86_64.c. */
    sigset_t block, old;
    sigemptyset(&block);
    sigaddset(&block, SIGUSR1);
    if (sigprocmask(SIG_BLOCK, &block, &old) != 0) {
        w("fpu-zmm-preempt-fail: sigprocmask\n");
        return 1;
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = zmm_sig_handler;
    sa.sa_flags = 0;
    if (sigaction(SIGUSR1, &sa, NULL) != 0) {
        w("fpu-zmm-preempt-fail: sigaction\n");
        return 1;
    }
    for (unsigned round = 0; round < SIG_ROUNDS; round++) {
        sig_seen = 0;
        long tid = syscall(SYS_gettid);
        if (syscall(SYS_tkill, tid, SIGUSR1) != 0) {
            w("fpu-zmm-preempt-fail: tkill\n");
            return 1;
        }
        if (!zmm_signal_round_trip(&old, round) || !sig_seen) {
            w("fpu-zmm-preempt-fail: ZMM/opmask state changed across signal delivery\n");
            return 1;
        }
    }
    sigprocmask(SIG_SETMASK, &old, NULL);

    pid_t children[WORKERS];
    for (unsigned i = 0; i < WORKERS; i++) {
        pid_t pid = fork();
        if (pid < 0) {
            w("fpu-zmm-preempt-fail: fork\n");
            return 1;
        }
        if (pid == 0)
            _exit(run_worker(i + 1u));
        children[i] = pid;
    }

    int failed = run_worker(0);
    for (unsigned i = 0; i < WORKERS; i++) {
        int status = 0;
        if (waitpid(children[i], &status, 0) != children[i] ||
            !WIFEXITED(status) || WEXITSTATUS(status) != 0)
            failed = 1;
    }

    if (failed) {
        w("fpu-zmm-preempt-fail: ZMM/opmask state changed across sched_yield\n");
        return 1;
    }
    w("fpu-zmm-preempt-ok\n");
    w("fpu-zmm-preempt-done\n");
    return 0;
}
