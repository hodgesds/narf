/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SPDX-FileCopyrightText: NARF contributors */
/* Linux kernel credits: see LICENSES.md. */

// Protection-keys smoke: the allocator, the register's life (a new program, a
// thread, a child, a signal handler), and what a key does to a load, a store
// and a system call. Success token "pkey-ok", also on a CPU without keys, where
// there are none to allocate.
//
// Build: see REGEN_pkey_smoke.sh (musl-gcc, static-PIE).
// musl gates the pkey_* wrappers behind a version this toolchain lacks,
// so issue them raw via syscall(2).
#define _GNU_SOURCE
#include <cpuid.h>
#include <errno.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define PAGE 4096UL
#define NO_ACCESS 1UL
#define NO_WRITE 2UL
#define PKRU_INIT 0x55555554u

static void w(const char *m) { (void)!write(1, m, strlen(m)); }

#define CHECK(what, cond)                  \
    do {                                   \
        if (!(cond)) {                     \
            w("pkey-fail: " what "\n");    \
            return 1;                      \
        }                                  \
    } while (0)

static unsigned rdpkru(void) {
    unsigned eax, edx;
    __asm__ volatile("rdpkru" : "=a"(eax), "=d"(edx) : "c"(0));
    return eax;
}

static void wrpkru(unsigned v) {
    __asm__ volatile("wrpkru" : : "a"(v), "c"(0), "d"(0) : "memory");
}

static unsigned rights(long key, unsigned long r) {
    return (rdpkru() & ~(3u << (2 * key))) | (unsigned)r << (2 * key);
}

static long key_alloc(unsigned long r) { return syscall(SYS_pkey_alloc, 0UL, r); }
static long key_free(long k) { return syscall(SYS_pkey_free, k); }
static long protect(void *p, unsigned long len, long prot, long k) {
    return syscall(SYS_pkey_mprotect, p, len, prot, k);
}

static void *map(int prot) {
    return mmap(NULL, 2 * PAGE, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

// ── Faults ───────────────────────────────────────────────────────────

static sigjmp_buf back;
static volatile int code;
static volatile unsigned pkey, handler_pkru;
static void *volatile address;

static void on_segv(int sig, siginfo_t *si, void *uc) {
    (void)sig;
    (void)uc;
    handler_pkru = rdpkru();
    code = si->si_code;
    address = si->si_addr;
    // si_pkey, after si_addr and its padding.
    memcpy((void *)&pkey, (char *)si + 32, sizeof(pkey));
    siglongjmp(back, 1);
}

// The si_code of an access, 0 when it works. siglongjmp leaves PKRU as the
// handler had it.
static int try_access(volatile char *p, int store) {
    unsigned pkru = rdpkru();
    code = 0;
    if (sigsetjmp(back, 1) == 0) {
        if (store)
            *p = 1;
        else
            (void)*p;
    }
    wrpkru(pkru);
    return code;
}

static int faults(long k) {
    char *p = map(PROT_READ | PROT_WRITE);
    CHECK("mmap", p != MAP_FAILED);
    // One page is there when it gets the key, and the other is not.
    p[0] = 7;
    CHECK("mprotect", protect(p, 2 * PAGE, PROT_READ | PROT_WRITE, k) == 0);

    wrpkru(rights(k, NO_ACCESS));
    for (int page = 0; page < 2; page++) {
        char *at = p + page * PAGE + 8;
        CHECK("load", try_access(at, 0) == SEGV_PKUERR);
        CHECK("si_addr", address == at);
        CHECK("si_pkey", pkey == (unsigned)k);
        CHECK("store", try_access(at, 1) == SEGV_PKUERR);
    }
    CHECK("handler-pkru", handler_pkru == PKRU_INIT);

    wrpkru(rights(k, NO_WRITE));
    CHECK("load-only", try_access(p, 0) == 0 && p[0] == 7);
    CHECK("store-refused", try_access(p, 1) == SEGV_PKUERR);
    CHECK("load-lazy", try_access(p + PAGE, 0) == 0);

    // The kernel is held to the same.
    int fd[2];
    CHECK("pipe", pipe(fd) == 0);
    CHECK("pipe-write", write(fd[1], p, 1) == 1);
    CHECK("read-refused", read(fd[0], p, 1) == -1 && errno == EFAULT);
    wrpkru(rights(k, NO_ACCESS));
    CHECK("write-refused", write(fd[1], p, 1) == -1 && errno == EFAULT);
    wrpkru(rights(k, 0));
    CHECK("read", write(fd[1], p, 1) == 1 && read(fd[0], p, 1) == 1);
    close(fd[0]);
    close(fd[1]);

    // mprotect keeps the key, and a missing permission is not its doing.
    CHECK("keep", mprotect(p, PAGE, PROT_READ) == 0);
    CHECK("accerr", try_access(p, 1) == SEGV_ACCERR);
    wrpkru(rights(k, NO_ACCESS));
    CHECK("kept", try_access(p, 0) == SEGV_PKUERR);
    CHECK("reset", protect(p, 2 * PAGE, PROT_READ | PROT_WRITE, 0) == 0);
    CHECK("key-0", try_access(p, 1) == 0);
    wrpkru(rights(k, 0));
    munmap(p, 2 * PAGE);
    return 0;
}

// ── Populating ───────────────────────────────────────────────────────

// How many of three pages are there.
static int resident(void *p) {
    unsigned char v[3] = {0, 0, 0};
    (void)!mincore(p, 3 * PAGE, v);
    return (v[0] & 1) + (v[1] & 1) + (v[2] & 1);
}

// Three pages, of which those from `first` to before `end` have the key.
static char *keyed(int first, int end, int prot, long k) {
    char *p = mmap(NULL, 3 * PAGE, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED || protect(p + first * PAGE, (end - first) * PAGE, prot, k))
        return NULL;
    return p;
}

// No fault asks for the key when the kernel populates a mapping, so the call
// does. mlock stops at the first mapping that is closed, and fails even if every
// page is there already.
static int populates(long k) {
    const int RW = PROT_READ | PROT_WRITE;
    char *p;
#define TRY(what, p, call, err, pages)                                         \
    do {                                                                       \
        errno = 0;                                                             \
        CHECK("map " what, p != NULL);                                         \
        int r = call;                                                          \
        CHECK(what, r == (err ? -1 : 0) && errno == err);                      \
        CHECK("pages " what, resident(p) == pages);                            \
        munmap(p, 3 * PAGE);                                                   \
    } while (0)

    wrpkru(rights(k, NO_ACCESS));
    p = keyed(1, 2, RW, k);
    TRY("mlock", p, mlock(p, 3 * PAGE), ENOMEM, 1);
    p = keyed(1, 2, RW, k);
    TRY("populate-read", p, madvise(p, 3 * PAGE, 22), EINVAL, 1);
    p = mmap(NULL, 3 * PAGE, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK("fill", p != MAP_FAILED && memset(p, 1, 3 * PAGE) == p);
    CHECK("fill-key", protect(p, 3 * PAGE, RW, k) == 0);
    TRY("mlock-there", p, mlock(p, 3 * PAGE), ENOMEM, 3);

    // A private writable mapping is populated by stores, another by loads.
    wrpkru(rights(k, NO_WRITE));
    p = keyed(0, 3, RW, k);
    TRY("mlock-store", p, mlock(p, 3 * PAGE), ENOMEM, 0);
    p = keyed(0, 3, PROT_READ, k);
    TRY("mlock-load", p, mlock(p, 3 * PAGE), 0, 3);
    p = keyed(0, 3, RW, k);
    TRY("populate-load", p, madvise(p, 3 * PAGE, 22), 0, 3);
    p = keyed(0, 3, RW, k);
    TRY("populate-write", p, madvise(p, 3 * PAGE, 23), EINVAL, 0);

    // Execute-only memory is closed to its own program too.
    p = mmap(NULL, 3 * PAGE, PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
    TRY("mlock-x", p, mlock(p, 3 * PAGE), ENOMEM, 0);
    p = mmap(NULL, 3 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    TRY("mlock-none", p, mlock(p, 3 * PAGE), ENOMEM, 0);
#undef TRY
    wrpkru(rights(k, 0));
    return 0;
}

// ── Execute-only ─────────────────────────────────────────────────────

static int execute_only(void) {
    char *p = map(PROT_READ | PROT_WRITE);
    CHECK("x-mmap", p != MAP_FAILED);
    p[0] = (char)0xc3; // ret
    CHECK("x-mprotect", mprotect(p, PAGE, PROT_EXEC) == 0);
    ((void (*)(void))(uintptr_t)p)();
    CHECK("x-load", try_access(p, 0) == SEGV_PKUERR);
    long k = pkey;
    CHECK("x-key", k > 0 && key_free(k) == -1 && errno == EINVAL);
    CHECK("x-name", protect(p, PAGE, PROT_READ, k) == -1 && errno == EINVAL);
    CHECK("x-back", mprotect(p, PAGE, PROT_READ) == 0);
    CHECK("x-readable", try_access(p, 0) == 0 && p[0] == (char)0xc3);
    munmap(p, 2 * PAGE);
    return 0;
}

// ── The register in threads, children and handlers ───────────────────

static volatile unsigned seen;
static void *thread(void *arg) {
    (void)arg;
    seen = rdpkru();
    wrpkru(PKRU_INIT);
    return NULL;
}

static void on_usr1(int sig) {
    (void)sig;
    seen = rdpkru();
    wrpkru(0x55555550u);
}

static int registers(long k) {
    unsigned mine = rights(k, NO_WRITE);
    wrpkru(mine);
    pthread_t t;
    CHECK("thread", pthread_create(&t, NULL, thread, NULL) == 0);
    pthread_join(t, NULL);
    CHECK("thread-pkru", seen == mine && rdpkru() == mine);

    pid_t child = fork();
    CHECK("fork", child >= 0);
    if (child == 0)
        _exit(rdpkru() == mine && key_free(k) == 0 ? 0 : 1);
    int status = -1;
    CHECK("wait", waitpid(child, &status, 0) == child && status == 0);

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    CHECK("sigaction", sigaction(SIGUSR1, &sa, NULL) == 0);
    CHECK("raise", raise(SIGUSR1) == 0);
    CHECK("usr1-pkru", seen == PKRU_INIT && rdpkru() == mine);

    // A handler on a stack that the interrupted code may not touch.
    char *alt = mmap(NULL, 16 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK("alt-mmap", alt != MAP_FAILED);
    stack_t ss = {.ss_sp = alt, .ss_size = 16 * PAGE};
    CHECK("sigaltstack", sigaltstack(&ss, NULL) == 0);
    sa.sa_flags = SA_ONSTACK;
    CHECK("sigaction-alt", sigaction(SIGUSR1, &sa, NULL) == 0);
    seen = 0;
    wrpkru(rights(k, NO_ACCESS));
    mine = rdpkru();
    CHECK("raise-alt", raise(SIGUSR1) == 0);
    CHECK("alt-pkru", seen == PKRU_INIT && rdpkru() == mine);
    ss.ss_flags = SS_DISABLE;
    CHECK("alt-off", sigaltstack(&ss, NULL) == 0);
    munmap(alt, 16 * PAGE);
    wrpkru(rights(k, 0));
    return 0;
}

// `ProtectionKey:` of the mapping at `p`, -1 without one.
static int smaps_key(const void *p) {
    FILE *f = fopen("/proc/self/smaps", "r");
    char line[512];
    int here = 0, found = -1;
    while (f && fgets(line, sizeof line, f)) {
        unsigned long lo, hi;
        int k;
        if (sscanf(line, "%lx-%lx ", &lo, &hi) == 2)
            here = lo <= (unsigned long)p && (unsigned long)p < hi;
        else if (here && sscanf(line, "ProtectionKey: %d", &k) == 1)
            found = k;
    }
    if (f)
        fclose(f);
    return found;
}

static int has_keys(void) {
    unsigned a, b, c = 0, d;
    const unsigned OSPKE = 1u << 4;
    return __get_cpuid_count(7, 0, &a, &b, &c, &d) && (c & OSPKE);
}

int main(void) {
    CHECK("flags", syscall(SYS_pkey_alloc, 1UL, 0UL) == -1 && errno == EINVAL);
    CHECK("rights", key_alloc(4) == -1 && errno == EINVAL);
    if (!has_keys()) {
        CHECK("no-keys", key_alloc(0) == -1 && errno == ENOSPC);
        w("pkey-ok\n");
        return 0;
    }
    CHECK("init-pkru", rdpkru() == PKRU_INIT);

    long k = key_alloc(0);
    CHECK("alloc", k > 0);
    CHECK("alloc-rights", (rdpkru() >> (2 * k) & 3) == 0);
    long other = key_alloc(NO_WRITE);
    CHECK("alloc-other", other > 0 && other != k);
    CHECK("other-rights", (rdpkru() >> (2 * other) & 3) == NO_WRITE);

    char *p = map(PROT_READ | PROT_WRITE);
    CHECK("mmap", p != MAP_FAILED);
    CHECK("smaps-0", smaps_key(p) == 0);
    CHECK("protect", protect(p, 2 * PAGE, PROT_READ, k) == 0);
    CHECK("smaps-key", smaps_key(p) == k);
    // An unallocated key must be rejected with EINVAL.
    CHECK("badkey", protect(p, PAGE, PROT_READ, 9) == -1 && errno == EINVAL);
    CHECK("bigkey", protect(p, PAGE, PROT_READ, 16) == -1 && errno == EINVAL);
    CHECK("no-key", protect(p, PAGE, PROT_READ, -1) == 0);
    CHECK("no-key-keeps", smaps_key(p) == k);
    munmap(p, 2 * PAGE);

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO;
    CHECK("sigaction", sigaction(SIGSEGV, &sa, NULL) == 0);
    if (faults(k) || populates(k) || execute_only() || registers(k))
        return 1;

    CHECK("free", key_free(other) == 0 && key_free(k) == 0);
    CHECK("free-twice", key_free(k) == -1 && errno == EINVAL);
    w("pkey-ok\n");
    return 0;
}
