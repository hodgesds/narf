// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — async group.
use crate::abi_test_support::*;

// ════════════════════════════════════════════════════════════════════
// poll(2) — sys_poll(pollfds_ptr, nfds, timeout_ms)
//
// Handler: crate::poll::sys_poll. nfds==0 is legal — there is simply nothing
// to watch, so the call waits out its timeout and returns 0. Only timeout==0
// returns immediately: `do_sys_poll` answers 0 when a timeout EXPIRED, and an
// indefinite wait has none to expire, so it blocks until a signal. A null
// pollfd ptr with nfds>0 is -EFAULT from the import.
// ════════════════════════════════════════════════════════════════════

fn smoke_abi_async_poll_pos() -> TestResult {
    with_setup(|| {
        // poll(NULL, 0, 0): empty set, non-blocking → 0 ready.
        match call(Syscall::Poll.raw(), a2(0, 0, 0)) {
            Some(0) => Ok(()),
            other => {
                let _ = other;
                Err("poll(NULL,0,0) should return 0")
            }
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_poll_pos);

fn smoke_abi_async_poll_neg() -> TestResult {
    with_setup(|| {
        // poll(NULL, 1, 0): nfds>0 with a null array pointer → parse fails.
        // `SYSCALL_DEFINE3(poll)` imports the pollfd array before anything
        // else, so a NULL array with a non-zero count is -EFAULT.
        match call(Syscall::Poll.raw(), a2(0, 1, 0)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("poll(NULL,1,0) must be -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_poll_neg);

/// `do_sys_poll`: a set may be as big as RLIMIT_NOFILE, and `nfds` is an
/// `unsigned int`; every entry of a big one is polled.
fn smoke_abi_async_poll_set_size() -> TestResult {
    const LIMIT: usize = 200;
    const NOT_OPEN: i32 = 190;
    const AT: [usize; 5] = [0, 63, 64, 130, LIMIT - 1];
    with_setup(|| {
        let limits = [LIMIT as u64, 4096];
        // RLIMIT_NOFILE is 7.
        if call(Syscall::Setrlimit.raw(), a1(7, limits.as_ptr() as u64)) != Some(0) {
            return Err("setrlimit failed");
        }
        // struct pollfd { int fd; short events; short revents; }
        let mut set = alloc::vec![[-1i32, 0x7FFF_0000u32 as i32]; LIMIT + 1];
        for at in AT {
            set[at] = [NOT_OPEN, 1];
        }
        let poll = |set: &mut [[i32; 2]], nfds: u64| {
            call(Syscall::Poll.raw(), a2(set.as_mut_ptr() as u64, nfds, 0))
        };
        if poll(&mut set, LIMIT as u64 + 1) != Some(EINVAL) {
            return Err("poll of more than RLIMIT_NOFILE entries was not EINVAL");
        }
        for nfds in [LIMIT as u64, (1 << 32) | LIMIT as u64] {
            if poll(&mut set, nfds) != Some(AT.len() as i64) {
                return Err("poll of RLIMIT_NOFILE entries has a wrong count");
            }
            for (at, [_, events]) in set[..LIMIT].iter_mut().enumerate() {
                let revents = (*events as u32) >> 16;
                *events = i32::from(AT.contains(&at));
                let want = if AT.contains(&at) { 0x20 } else { 0 }; // POLLNVAL
                if revents != want {
                    return Err("an entry of a big set has wrong revents");
                }
            }
        }
        if set[LIMIT][1] as u32 != 0x7FFF_0000 {
            return Err("poll wrote past its set");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_poll_set_size);

/// `poll(2)` must refuse a kernel-half `pollfd*` — it was an unprivileged
/// arbitrary kernel write.
///
/// `poll_common` took `args.arg0` straight to `parse_pollfds` /
/// `write_pollfds` on a `// SAFETY: user pointer in the active AS` comment that
/// nothing enforced. Both open a SMAP bracket, so with `EFLAGS.AC` set a
/// `CPL=0` access to a kernel page succeeds *silently* — SMAP only guards
/// `PTE.U=1`. That made the parse an arbitrary kernel read and `revents` —
/// two bytes at `ptr + i*8 + 6`, once per entry — an arbitrary kernel write.
///
/// Worse than the `bpf(2)` gadget of the same class, which needs euid 0:
/// `poll(2)` and `ppoll(2)` take no credential at all.
///
/// `with_setup_strict`, not `with_setup`: the ordinary harness holds the
/// kernel-buffers guard so its tests can hand kernel pointers to syscalls, and
/// under it this test would pass no matter what the code did.
fn smoke_abi_async_poll_kernel_ptr_neg() -> TestResult {
    with_setup_strict(|| {
        // A canonical kernel-half address. Never dereferenced: the point is
        // that validation rejects it before anything touches it.
        const KERNEL_PTR: u64 = 0xFFFF_8000_0000_0000;
        if call(Syscall::Poll.raw(), a2(KERNEL_PTR, 1, 0)) != Some(EFAULT) {
            return Err("poll() with a kernel-half pollfd array was not EFAULT");
        }
        // The last byte matters as much as the first: a base one entry below
        // the boundary whose array crosses it must go too.
        const NEAR_TOP: u64 = (1u64 << 47) - 8;
        if call(Syscall::Poll.raw(), a2(NEAR_TOP, 4, 0)) != Some(EFAULT) {
            return Err("poll() with an array crossing out of the user half was not EFAULT");
        }
        // ppoll(2) shares `poll_common`, so it inherits the check. Four args
        // is all the harness carries and all this needs: sigsetsize (arg4) is
        // only consulted when sigmask (arg3) is non-null.
        if call(Syscall::Ppoll.raw(), a3(KERNEL_PTR, 1, 0, 0)) != Some(EFAULT) {
            return Err("ppoll() with a kernel-half pollfd array was not EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_poll_kernel_ptr_neg);

// ════════════════════════════════════════════════════════════════════
// ppoll(2) — sys_ppoll(fds, nfds, timespec*, sigmask, sigsetsize)
//
// A NULL timespec (arg2==0) means wait forever, so only a ZERO timespec
// returns at once — with nfds==0 just as with any other set.
// ════════════════════════════════════════════════════════════════════

fn smoke_abi_async_ppoll_pos() -> TestResult {
    with_setup(|| {
        // ppoll(NULL, 0, {0,0}, NULL, 0): empty set, already-expired timeout
        // → 0 at once.
        //
        // This asked with a NULL timespec and expected 0, which encoded the
        // defect it should have caught: a NULL timespec means WAIT FOREVER, so
        // on Linux that call blocks until a signal and can never return 0.
        // When the kernel was corrected to wait, this test hung the whole
        // suite — the harness has no per-test timeout — which is the shape to
        // remember: a test that asserts a blocking call returns immediately
        // keeps passing for exactly as long as the bug survives.
        //
        // A ZERO timespec is the way to ask for the non-blocking answer, and
        // it still covers what this test is for: nfds==0 is legal and reports
        // nothing ready. The blocking half is covered end-to-end by
        // `fedora-poll-probe.py` (`ppoll-empty-null`), which bounds it with
        // SIGALRM instead of trusting it to return.
        let ts: [u64; 2] = [0, 0];
        match call(Syscall::Ppoll.raw(), a3(0, 0, ts.as_ptr() as u64, 0)) {
            Some(0) => Ok(()),
            _ => Err("ppoll(NULL,0,{0,0},..) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_ppoll_pos);

fn smoke_abi_async_ppoll_neg() -> TestResult {
    with_setup(|| {
        // ppoll(NULL, 1, NULL, ..): null fds array with nfds>0 → fail.
        // Same import, same answer as `poll` above.
        match call(Syscall::Ppoll.raw(), a3(0, 1, 0, 0)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("ppoll(NULL,1,NULL,..) must be -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_ppoll_neg);

fn smoke_abi_async_ppoll_exact_errnos() -> TestResult {
    with_setup(|| {
        const BAD_USER_PTR: u64 = 1 << 47;

        // 1. Timespec validation outranks fds buffer check:
        // Faulting timespec pointer returns -EFAULT even with bad fds pointer.
        let args = SyscallArgs {
            arg0: BAD_USER_PTR,
            arg1: 1,
            arg2: BAD_USER_PTR,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        };
        if call(Syscall::Ppoll.raw(), args) != Some(EFAULT) {
            return Err("ppoll faulting timespec pointer did not return EFAULT");
        }

        // Invalid timespec returns -EINVAL before fds buffer check.
        let bad_nsec: [i64; 2] = [0, 1_000_000_000];
        let args = SyscallArgs {
            arg0: BAD_USER_PTR,
            arg1: 1,
            arg2: bad_nsec.as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        };
        if call(Syscall::Ppoll.raw(), args) != Some(EINVAL) {
            return Err("ppoll invalid tv_nsec did not return EINVAL before fds check");
        }

        let bad_sec: [i64; 2] = [-1, 0];
        let args = SyscallArgs {
            arg0: BAD_USER_PTR,
            arg1: 1,
            arg2: bad_sec.as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        };
        if call(Syscall::Ppoll.raw(), args) != Some(EINVAL) {
            return Err("ppoll negative tv_sec did not return EINVAL before fds check");
        }

        // 2. Sigmask validation outranks fds buffer check:
        // Non-null sigmask pointer with sigsetsize != 8 returns -EINVAL.
        let args = SyscallArgs {
            arg0: BAD_USER_PTR,
            arg1: 1,
            arg2: 0,
            arg3: 0x1000,
            arg4: 4, // size != 8
            arg5: 0,
        };
        if call(Syscall::Ppoll.raw(), args) != Some(EINVAL) {
            return Err("ppoll sigsetsize != 8 did not return EINVAL");
        }

        // Faulting sigmask pointer returns -EFAULT.
        let args = SyscallArgs {
            arg0: BAD_USER_PTR,
            arg1: 1,
            arg2: 0,
            arg3: BAD_USER_PTR,
            arg4: 8,
            arg5: 0,
        };
        if call(Syscall::Ppoll.raw(), args) != Some(EFAULT) {
            return Err("ppoll faulting sigmask pointer did not return EFAULT");
        }

        // 3. When timeout and sigmask are valid, bad fds buffer with nfds > 0 returns -EFAULT.
        let args = SyscallArgs {
            arg0: BAD_USER_PTR,
            arg1: 1,
            arg2: 0,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        };
        if call(Syscall::Ppoll.raw(), args) != Some(EFAULT) {
            return Err("ppoll bad fds pointer did not return EFAULT");
        }

        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_ppoll_exact_errnos);

// ════════════════════════════════════════════════════════════════════
// select(2) — sys_select(nfds, rfds, wfds, efds, timeval*)
//
// An empty set with a zero timeout returns immediately. A null timeout is an
// interruptible infinite wait and is covered by the stackful userspace tests.
// ════════════════════════════════════════════════════════════════════

fn smoke_abi_async_select_pos() -> TestResult {
    with_setup(|| {
        let tv = [0i64, 0];
        let mut args = a3(0, 0, 0, 0);
        args.arg4 = tv.as_ptr() as u64;
        match call(Syscall::Select.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("select(0,NULL...,{0,0}) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_select_pos);

fn smoke_abi_async_select_neg() -> TestResult {
    with_setup(|| {
        // select(-1, ..): negative nfds → -EINVAL.
        match call(Syscall::Select.raw(), a3(u64::from(u32::MAX), 0, 0, 0)) {
            Some(EINVAL) => Ok(()),
            _ => Err("select(nfds<0) must return EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_select_neg);

// ════════════════════════════════════════════════════════════════════
// pselect6(2) — sys_pselect6(nfds, rfds, wfds, efds, timespec*, sigmask)
//
// Same shape as select with a timespec. Negative nfds is EINVAL.
// ════════════════════════════════════════════════════════════════════

fn smoke_abi_async_pselect6_pos() -> TestResult {
    with_setup(|| {
        let ts = [0i64, 0];
        let mut args = a3(0, 0, 0, 0);
        args.arg4 = ts.as_ptr() as u64;
        match call(Syscall::Pselect6.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("pselect6(0,NULL...,{0,0},NULL) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_pselect6_pos);

fn smoke_abi_async_pselect6_neg() -> TestResult {
    with_setup(|| {
        // pselect6(-1, ..): negative nfds → -EINVAL.
        match call(Syscall::Pselect6.raw(), a3(u64::from(u32::MAX), 0, 0, 0)) {
            Some(EINVAL) => Ok(()),
            _ => Err("pselect6(nfds<0) must return EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_pselect6_neg);

fn smoke_abi_async_pselect6_exact_errnos() -> TestResult {
    with_setup(|| {
        const BAD_USER_PTR: u64 = 1 << 47;

        // 1. Sigmask argpack pointer copy outranks timespec read and nfds check:
        // A faulting argpack pointer returns -EFAULT immediately.
        let args = SyscallArgs {
            arg0: u64::from(u32::MAX), // nfds = -1
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: 0,
            arg5: BAD_USER_PTR,
        };
        if call(Syscall::Pselect6.raw(), args) != Some(EFAULT) {
            return Err(
                "pselect6 faulting sigmask argpack did not return EFAULT before nfds check",
            );
        }

        // 2. Timespec pointer copy and validation outrank the nfds check:
        // A faulting timespec pointer returns -EFAULT before nfds < 0 is checked.
        let args = SyscallArgs {
            arg0: u64::from(u32::MAX),
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: BAD_USER_PTR,
            arg5: 0,
        };
        if call(Syscall::Pselect6.raw(), args) != Some(EFAULT) {
            return Err(
                "pselect6 faulting timespec pointer did not return EFAULT before nfds check",
            );
        }

        // Invalid timespec (tv_nsec >= 1e9 or tv_sec < 0) returns -EINVAL before nfds check.
        let bad_nsec: [i64; 2] = [0, 1_000_000_000];
        let args = SyscallArgs {
            arg0: u64::from(u32::MAX),
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: bad_nsec.as_ptr() as u64,
            arg5: 0,
        };
        if call(Syscall::Pselect6.raw(), args) != Some(EINVAL) {
            return Err("pselect6 invalid tv_nsec did not return EINVAL before nfds check");
        }

        let bad_sec: [i64; 2] = [-1, 0];
        let args = SyscallArgs {
            arg0: u64::from(u32::MAX),
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: bad_sec.as_ptr() as u64,
            arg5: 0,
        };
        if call(Syscall::Pselect6.raw(), args) != Some(EINVAL) {
            return Err("pselect6 negative tv_sec did not return EINVAL before nfds check");
        }

        // 3. Sigmask validation:
        // Non-null sigmask pointer with sigsetsize != 8 returns -EINVAL.
        let bad_size_pack: [u64; 2] = [0x1000, 4]; // size != 8
        let args = SyscallArgs {
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: 0,
            arg5: bad_size_pack.as_ptr() as u64,
        };
        if call(Syscall::Pselect6.raw(), args) != Some(EINVAL) {
            return Err("pselect6 sigsetsize != 8 did not return EINVAL");
        }

        // Non-null sigmask pointer with faulting sigset pointer returns -EFAULT.
        let bad_mask_pack: [u64; 2] = [BAD_USER_PTR, 8];
        let args = SyscallArgs {
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: 0,
            arg5: bad_mask_pack.as_ptr() as u64,
        };
        if call(Syscall::Pselect6.raw(), args) != Some(EFAULT) {
            return Err("pselect6 faulting sigmask pointer did not return EFAULT");
        }

        // 4. Finally, nfds < 0 returns -EINVAL when all earlier checks pass.
        let args = SyscallArgs {
            arg0: u64::from(u32::MAX),
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        };
        if call(Syscall::Pselect6.raw(), args) != Some(EINVAL) {
            return Err("pselect6 negative nfds did not return EINVAL");
        }

        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_pselect6_exact_errnos);

// ════════════════════════════════════════════════════════════════════
// epoll_create1(2) — sys_epoll_create1(flags)
//
// Allocates an EpollInstance + installs a fresh fd. No reachable error
// path in the harness (EMFILE would need an exhausted fd table), so this
// is positive-only.
// ════════════════════════════════════════════════════════════════════

fn smoke_abi_async_epoll_create_pos() -> TestResult {
    with_setup(|| {
        // epoll_create1(0) → a non-negative fd.
        match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => Ok(()),
            _ => Err("epoll_create1(0) should return an fd"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_epoll_create_pos);

fn smoke_abi_async_epoll_create_cloexec() -> TestResult {
    with_setup(|| {
        // epoll_create1(O_CLOEXEC) also yields a valid fd (flag accepted).
        match call(Syscall::EpollCreate.raw(), a0(crate::fd::O_CLOEXEC as u64)) {
            Some(fd) if fd >= 0 => Ok(()),
            _ => Err("epoll_create1(O_CLOEXEC) should return an fd"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_epoll_create_cloexec);

// ════════════════════════════════════════════════════════════════════
// epoll_ctl(2) — sys_epoll_ctl(epfd, op, fd, epoll_event*)
//
// EPOLL_CTL_ADD resolves and retains the target open-file description.
// A bad epfd or target fd fails.
// ════════════════════════════════════════════════════════════════════

const EPOLL_CTL_ADD: u64 = 1;
const EPOLL_CTL_DEL: u64 = 2;
const EPOLL_CTL_MOD: u64 = 3;
const EPOLLIN_EV: u32 = 0x1;
const EPOLLET_EV: u32 = 1 << 31;
const EPOLLEXCLUSIVE_EV: u32 = 1 << 28;

fn smoke_abi_async_epoll_ctl_pos() -> TestResult {
    with_setup(|| {
        let epfd = match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("epoll_create1 failed"),
        };
        let target_fd = match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("target epoll_create1 failed"),
        };
        // struct epoll_event { u32 events; u64 data; } — read as 12 bytes.
        let mut ev = [0u8; 12];
        ev[0..4].copy_from_slice(&(0x1u32).to_ne_bytes()); // EPOLLIN
        let args = a3(epfd, EPOLL_CTL_ADD, target_fd, ev.as_ptr() as u64);
        match call(Syscall::EpollCtl.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("epoll_ctl(ADD) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_epoll_ctl_pos);

fn smoke_abi_async_epoll_ctl_close_reuse() -> TestResult {
    with_setup(|| {
        let epfd = call(Syscall::EpollCreate.raw(), a0(0))
            .filter(|fd| *fd >= 0)
            .ok_or("epoll_create1 failed")? as u64;
        let old_fd = call(
            Syscall::Signalfd.raw(),
            a3(
                u64::MAX,
                &0u64 as *const u64 as u64,
                8,
                crate::fd::O_CLOEXEC as u64,
            ),
        )
        .filter(|fd| *fd >= 0)
        .ok_or("first signalfd failed")? as u64;
        let mut ev = [0u8; 12];
        ev[0..4].copy_from_slice(&0x1u32.to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd, EPOLL_CTL_ADD, old_fd, ev.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("initial epoll_ctl(ADD signalfd) failed");
        }
        if call(Syscall::Close.raw(), a0(old_fd)) != Some(0) {
            return Err("close of watched signalfd failed");
        }
        let new_fd = call(
            Syscall::Signalfd.raw(),
            a3(
                u64::MAX,
                &0u64 as *const u64 as u64,
                8,
                crate::fd::O_CLOEXEC as u64,
            ),
        )
        .filter(|fd| *fd >= 0)
        .ok_or("replacement signalfd failed")? as u64;
        if new_fd != old_fd {
            return Err("closed descriptor number was not reused");
        }
        match call(
            Syscall::EpollCtl.raw(),
            a3(epfd, EPOLL_CTL_ADD, new_fd, ev.as_ptr() as u64),
        ) {
            Some(0) => Ok(()),
            _ => Err("stale epoll interest rejected a reused descriptor"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_epoll_ctl_close_reuse);

/// `EPOLLEXCLUSIVE` on an epoll target must be `-EINVAL` (Linux
/// `do_epoll_ctl` rejects nested exclusive wakeups). NARF used to accept
/// the ADD, leaving a registration the caller never removes — so the next
/// `test_eloop()` ADD of the same fd spuriously returned `EEXIST`, the
/// stress-ng epoll-unix failure. This mirrors that sequence: an eloop
/// ADD/DEL pass, an exclusive ADD, then the eloop re-ADD.
fn smoke_abi_async_epoll_exclusive_epoll_target_pollutes() -> TestResult {
    with_setup(|| {
        let epfd = call(Syscall::EpollCreate.raw(), a0(0))
            .filter(|fd| *fd >= 0)
            .ok_or("epoll_create1 failed")? as u64;
        let efd2 = call(Syscall::EpollCreate.raw(), a0(0))
            .filter(|fd| *fd >= 0)
            .ok_or("second epoll_create1 failed")? as u64;
        // test_eloop() pass: ADD then DEL, edge-triggered interest.
        let mut ev = [0u8; 12];
        ev[0..4].copy_from_slice(&(EPOLLIN_EV | EPOLLET_EV).to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd, EPOLL_CTL_ADD, efd2, ev.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("eloop ADD of an epoll target failed");
        }
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd, EPOLL_CTL_DEL, efd2, ev.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("eloop DEL of an epoll target failed");
        }
        // test_epoll_exclusive(): ADD the same target with EPOLLEXCLUSIVE.
        // Capture the result but do NOT assert it yet: the re-ADD below is
        // asserted first, so a pre-fix CI failure names the reported
        // symptom (EEXIST) instead of the exclusive ADD itself.
        ev[0..4].copy_from_slice(&(EPOLLIN_EV | EPOLLET_EV | EPOLLEXCLUSIVE_EV).to_ne_bytes());
        let exclusive = call(
            Syscall::EpollCtl.raw(),
            a3(epfd, EPOLL_CTL_ADD, efd2, ev.as_ptr() as u64),
        );
        // Next test_eloop() ADD of the same fd: EEXIST pre-fix, 0 post-fix.
        ev[0..4].copy_from_slice(&(EPOLLIN_EV | EPOLLET_EV).to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd, EPOLL_CTL_ADD, efd2, ev.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("epoll_ctl(ADD) after an exclusive ADD returned EEXIST");
        }
        if exclusive != Some(EINVAL) {
            return Err("epoll_ctl(ADD EPOLLEXCLUSIVE of an epoll target) must be -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_epoll_exclusive_epoll_target_pollutes
);

/// MOD of an `EPOLLEXCLUSIVE` registration — and MOD carrying the
/// `EPOLLEXCLUSIVE` bit itself — must both be `-EINVAL` (Linux
/// `do_epoll_ctl` / `ep_modify`). The rejected MODs must leave the
/// registration intact, so DEL + re-ADD still work afterwards.
fn smoke_abi_async_epoll_exclusive_mod_einval() -> TestResult {
    with_setup(|| {
        let epfd = call(Syscall::EpollCreate.raw(), a0(0))
            .filter(|fd| *fd >= 0)
            .ok_or("epoll_create1 failed")? as u64;
        let target = call(
            Syscall::Signalfd.raw(),
            a3(
                u64::MAX,
                &0u64 as *const u64 as u64,
                8,
                crate::fd::O_CLOEXEC as u64,
            ),
        )
        .filter(|fd| *fd >= 0)
        .ok_or("signalfd failed")? as u64;
        // ADD with EPOLLEXCLUSIVE on a non-epoll target is legal.
        let mut ev = [0u8; 12];
        ev[0..4].copy_from_slice(&(EPOLLIN_EV | EPOLLEXCLUSIVE_EV).to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd, EPOLL_CTL_ADD, target, ev.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("epoll_ctl(ADD EPOLLEXCLUSIVE signalfd) failed");
        }
        // MOD dropping the flag must be -EINVAL: the flag is fixed at ADD.
        ev[0..4].copy_from_slice(&EPOLLIN_EV.to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd, EPOLL_CTL_MOD, target, ev.as_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("epoll_ctl(MOD of an exclusive registration) must be -EINVAL");
        }
        // MOD carrying the flag must be -EINVAL as well.
        ev[0..4].copy_from_slice(&(EPOLLIN_EV | EPOLLEXCLUSIVE_EV).to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd, EPOLL_CTL_MOD, target, ev.as_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("epoll_ctl(MOD with EPOLLEXCLUSIVE) must be -EINVAL");
        }
        // The rejected MODs left the registration intact: DEL works, and a
        // plain re-ADD succeeds.
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd, EPOLL_CTL_DEL, target, ev.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("epoll_ctl(DEL) after rejected MODs failed");
        }
        ev[0..4].copy_from_slice(&EPOLLIN_EV.to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd, EPOLL_CTL_ADD, target, ev.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("epoll_ctl(re-ADD) after DEL failed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_epoll_exclusive_mod_einval
);

fn smoke_abi_async_epoll_ctl_neg() -> TestResult {
    with_setup(|| {
        let mut ev = [0u8; 12];
        ev[0..4].copy_from_slice(&(0x1u32).to_ne_bytes());
        // epoll_ctl on an epfd that was never created → fail.
        // `do_epoll_ctl` resolves epfd through `fdget` first: a closed
        // descriptor is -EBADF before the op or the event are looked at.
        let args = a3(999, EPOLL_CTL_ADD, 5, ev.as_ptr() as u64);
        match call(Syscall::EpollCtl.raw(), args) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("epoll_ctl on a bad epfd must be -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_epoll_ctl_neg);

// ════════════════════════════════════════════════════════════════════
// epoll_wait(2) — sys_epoll_wait(epfd, events, maxevents, timeout)
//
// With no live user task (the harness has none), epoll_wait can't park —
// it does one non-blocking readiness pass. An empty instance → 0.
// maxevents==0 is -EINVAL. A null events ptr is -EFAULT only once there is
// an event to copy out; with none ready it is 0 like any other buffer.
// ════════════════════════════════════════════════════════════════════

fn smoke_abi_async_epoll_wait_pos() -> TestResult {
    with_setup(|| {
        let epfd = match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("epoll_create1 failed"),
        };
        // events buffer (one struct epoll_event), maxevents=1, timeout=0.
        let mut evbuf = [0u8; 12];
        let args = a3(epfd, evbuf.as_mut_ptr() as u64, 1, 0);
        match call(Syscall::EpollWait.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("epoll_wait on empty set should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_epoll_wait_pos);

fn smoke_abi_async_epoll_wait_neg() -> TestResult {
    with_setup(|| {
        let epfd = match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("epoll_create1 failed"),
        };
        // `ep_check_params` looks at the events buffer with `access_ok`,
        // which only asks whether the range is in user space: address 0 is.
        // So a NULL buffer is no error while there is nothing to write,
        let args = a3(epfd, 0, 1, 0);
        if call(Syscall::EpollWait.raw(), args) != Some(0) {
            return Err("epoll_wait(NULL events) with nothing ready must be 0");
        }
        // and -EFAULT from the copy in `ep_send_events` once there is.
        let ready = call(Syscall::Eventfd.raw(), a1(1, 0))
            .filter(|fd| *fd >= 0)
            .ok_or("eventfd failed")? as u64;
        let mut ev = [0u8; 16];
        ev[0..4].copy_from_slice(&EPOLLIN_EV.to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd, EPOLL_CTL_ADD, ready, ev.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("epoll_ctl(ADD eventfd) failed");
        }
        match call(Syscall::EpollWait.raw(), args) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("epoll_wait(NULL events) with an event ready must be -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_epoll_wait_neg);

// ════════════════════════════════════════════════════════════════════
// epoll_pwait(2) — wired to sys_epoll_pwait so the temporary signal mask is
// validated, installed for the wait, and restored before return.
// ════════════════════════════════════════════════════════════════════

fn smoke_abi_async_epoll_pwait_pos() -> TestResult {
    with_setup(|| {
        let epfd = match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("epoll_create1 failed"),
        };
        let mut evbuf = [0u8; 12];
        // epoll_pwait(epfd, events, 1, 0, NULL, 0).
        let args = SyscallArgs {
            arg0: epfd,
            arg1: evbuf.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        };
        match call(Syscall::EpollPwait.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("epoll_pwait on empty set should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_epoll_pwait_pos);

fn smoke_abi_async_epoll_pwait_neg() -> TestResult {
    with_setup(|| {
        // Bad epfd (never created) with a valid events buffer.
        // Same `fdget` on epfd as `epoll_ctl`.
        let mut evbuf = [0u8; 12];
        let args = a3(999, evbuf.as_mut_ptr() as u64, 1, 0);
        match call(Syscall::EpollPwait.raw(), args) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("epoll_pwait on a bad epfd must be -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_epoll_pwait_neg);

/// The syscall table must route epoll_pwait through the pwait-aware wrapper,
/// not plain epoll_wait. A bad non-null sigmask pointer is a deterministic
/// discriminator: epoll_pwait must inspect it and fail, while epoll_wait would
/// ignore arg4/arg5 and incorrectly report the empty instance as ready with
/// zero events.
fn smoke_abi_async_epoll_pwait_validates_sigmask() -> TestResult {
    with_setup(|| {
        const BAD_PTR: u64 = 0x0001_0000_0000_0000;
        let epfd = match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("epoll_create1 failed"),
        };
        let mut evbuf = [0u8; 12];
        let args = SyscallArgs {
            arg0: epfd,
            arg1: evbuf.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            arg4: BAD_PTR,
            arg5: 8,
        };
        match call(Syscall::EpollPwait.raw(), args) {
            Some(v) if v < 0 => Ok(()),
            _ => Err("epoll_pwait ignored its non-null signal-mask argument"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_epoll_pwait_validates_sigmask
);

// ════════════════════════════════════════════════════════════════════
// epoll_pwait2(2) — sys_epoll_pwait2. Like epoll_pwait but arg3 is a
// `const struct timespec *timeout` instead of an int ms. A NULL timeout
// means block-forever; in the in-kernel harness (no user task to park)
// the wait falls back to a single non-blocking readiness poll, so an
// empty set returns 0 regardless of the timeout.
// ════════════════════════════════════════════════════════════════════

fn smoke_abi_async_epoll_pwait2_null_timeout() -> TestResult {
    with_setup(|| {
        let epfd = match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("epoll_create1 failed"),
        };
        let mut evbuf = [0u8; 12];
        // epoll_pwait2(epfd, events, 1, NULL timeout, NULL sigmask, 0):
        // NULL timeout → block forever, but the empty set is immediately
        // "ready with nothing" → 0 events.
        let args = SyscallArgs {
            arg0: epfd,
            arg1: evbuf.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0, // NULL timespec*
            arg4: 0,
            arg5: 0,
        };
        match call(Syscall::EpollPwait2.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("epoll_pwait2(NULL timeout) on empty set should return 0"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_epoll_pwait2_null_timeout
);

fn smoke_abi_async_epoll_pwait2_timespec() -> TestResult {
    with_setup(|| {
        let epfd = match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("epoll_create1 failed"),
        };
        let mut evbuf = [0u8; 12];
        // A {0 sec, 1 ns} timeout: the ns remainder must round UP to a
        // 1 ms wait, not truncate to a 0-ms poll. On an empty set the
        // harness still returns 0 immediately.
        let ts: [i64; 2] = [0, 1];
        let args = SyscallArgs {
            arg0: epfd,
            arg1: evbuf.as_mut_ptr() as u64,
            arg2: 1,
            arg3: ts.as_ptr() as u64,
            arg4: 0,
            arg5: 0,
        };
        match call(Syscall::EpollPwait2.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("epoll_pwait2(1ns timeout) on empty set should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_epoll_pwait2_timespec);

fn smoke_abi_async_epoll_pwait2_neg() -> TestResult {
    with_setup(|| {
        // Bad epfd (never created) with a valid events buffer.
        // Same `fdget` on epfd as `epoll_pwait`.
        let mut evbuf = [0u8; 12];
        let args = SyscallArgs {
            arg0: 999,
            arg1: evbuf.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0, // NULL timeout
            arg4: 0,
            arg5: 0,
        };
        match call(Syscall::EpollPwait2.raw(), args) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("epoll_pwait2 on a bad epfd must be -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_epoll_pwait2_neg);

fn smoke_abi_async_epoll_pwait2_exact_errnos() -> TestResult {
    with_setup(|| {
        // A pointer outside the user half: the events buffer must fail
        // access_ok() with -EFAULT before the epfd lookup. The user half
        // ends at TASK_SIZE_MAX — 1 << 47 on x86_64, 1 << VA_BITS = 1 << 48
        // on aarch64 (48-bit VA). Unlike the ppoll/pselect6 tests in this
        // file, which deliberately use 1 << 47 to exercise the fault-guarded
        // copy on an in-range but unmapped address (#3088), this test needs
        // the pointer rejected by validation itself.
        #[cfg(target_arch = "aarch64")]
        const BAD_USER_PTR: u64 = 1 << 48;
        #[cfg(not(target_arch = "aarch64"))]
        const BAD_USER_PTR: u64 = 1 << 47;
        let mut evbuf = [0u8; 12];

        // 1. Timeout pointer copy and validation outrank the descriptor lookup:
        // Faulting timeout pointer returns -EFAULT even with bad epfd.
        let args = SyscallArgs {
            arg0: 9999, // bad epfd
            arg1: evbuf.as_mut_ptr() as u64,
            arg2: 1,
            arg3: BAD_USER_PTR,
            arg4: 0,
            arg5: 0,
        };
        if call(Syscall::EpollPwait2.raw(), args) != Some(EFAULT) {
            return Err("epoll_pwait2 faulting timeout did not return EFAULT before epfd check");
        }

        // Invalid timespec returns -EINVAL before epfd check.
        let bad_nsec: [i64; 2] = [0, 1_000_000_000];
        let args = SyscallArgs {
            arg0: 9999,
            arg1: evbuf.as_mut_ptr() as u64,
            arg2: 1,
            arg3: bad_nsec.as_ptr() as u64,
            arg4: 0,
            arg5: 0,
        };
        if call(Syscall::EpollPwait2.raw(), args) != Some(EINVAL) {
            return Err("epoll_pwait2 invalid tv_nsec did not return EINVAL before epfd check");
        }

        let bad_sec: [i64; 2] = [-1, 0];
        let args = SyscallArgs {
            arg0: 9999,
            arg1: evbuf.as_mut_ptr() as u64,
            arg2: 1,
            arg3: bad_sec.as_ptr() as u64,
            arg4: 0,
            arg5: 0,
        };
        if call(Syscall::EpollPwait2.raw(), args) != Some(EINVAL) {
            return Err("epoll_pwait2 negative tv_sec did not return EINVAL before epfd check");
        }

        // 2. Sigmask validation outranks descriptor lookup:
        // Non-null sigmask pointer with sigsetsize != 8 returns -EINVAL.
        let args = SyscallArgs {
            arg0: 9999,
            arg1: evbuf.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            arg4: 0x1000,
            arg5: 4, // size != 8
        };
        if call(Syscall::EpollPwait2.raw(), args) != Some(EINVAL) {
            return Err("epoll_pwait2 sigsetsize != 8 did not return EINVAL before epfd check");
        }

        // Faulting sigmask pointer returns -EFAULT before epfd check.
        let args = SyscallArgs {
            arg0: 9999,
            arg1: evbuf.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            arg4: BAD_USER_PTR,
            arg5: 8,
        };
        if call(Syscall::EpollPwait2.raw(), args) != Some(EFAULT) {
            return Err("epoll_pwait2 faulting sigmask did not return EFAULT before epfd check");
        }

        // 3. Descriptor lookup occurs next: bad epfd returns -EBADF.
        let args = SyscallArgs {
            arg0: 9999,
            arg1: evbuf.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        };
        if call(Syscall::EpollPwait2.raw(), args) != Some(EBADF) {
            return Err("epoll_pwait2 bad epfd did not return EBADF");
        }

        // Non-epoll descriptor returns -EINVAL (from ep_check_params).
        let mut pipefd = [0u8; 8];
        if call(Syscall::Pipe2.raw(), a1(pipefd.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 setup failed");
        }
        let pipe_fd = i32::from_ne_bytes(pipefd[..4].try_into().unwrap()) as u64;
        let args = SyscallArgs {
            arg0: pipe_fd,
            arg1: evbuf.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        };
        if call(Syscall::EpollPwait2.raw(), args) != Some(EINVAL) {
            return Err("epoll_pwait2 on non-epoll fd did not return EINVAL");
        }

        // 4. On a valid epfd: maxevents <= 0 returns -EINVAL.
        let epfd = match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("epoll_create failed"),
        };
        let args = SyscallArgs {
            arg0: epfd,
            arg1: evbuf.as_mut_ptr() as u64,
            arg2: 0, // maxevents = 0
            arg3: 0,
            arg4: 0,
            arg5: 0,
        };
        if call(Syscall::EpollPwait2.raw(), args) != Some(EINVAL) {
            return Err("epoll_pwait2 maxevents=0 did not return EINVAL");
        }

        // Faulting events buffer returns -EFAULT.
        let args = SyscallArgs {
            arg0: epfd,
            arg1: BAD_USER_PTR,
            arg2: 1,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        };
        if call(Syscall::EpollPwait2.raw(), args) != Some(EFAULT) {
            return Err("epoll_pwait2 faulting events buffer did not return EFAULT");
        }

        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_epoll_pwait2_exact_errnos
);

// ════════════════════════════════════════════════════════════════════
// futex(2) — sys_futex(uaddr, op, val, timeout, uaddr2, val3)
//
// kernel/futex/syscalls.c::do_futex. The errno is the whole interface
// here: EAGAIN says "the word moved, re-read it", ETIMEDOUT says "the
// deadline won", EINVAL says "this request is malformed", ENOSYS says
// "fall back to the older op". The bare -1 sentinel arrived at libc as
// EPERM, which no mutex/condvar fast path has a rule for.
//
// Order matters as much as the value: Linux decodes the timespec in the
// syscall wrapper (EFAULT/EINVAL), then rejects FUTEX_CLOCK_REALTIME on
// a non-absolute op (ENOSYS), then an empty bitset (EINVAL), and only
// then keys the address (EINVAL misaligned / EFAULT unreadable) and
// compares the word (EAGAIN).
// ════════════════════════════════════════════════════════════════════

const FUTEX_WAIT: u64 = 0;
const FUTEX_WAKE: u64 = 1;
const FUTEX_REQUEUE: u64 = 3;
const FUTEX_CMP_REQUEUE: u64 = 4;
const FUTEX_WAIT_BITSET: u64 = 9;
const FUTEX_WAKE_BITSET: u64 = 10;
const FUTEX_PRIVATE: u64 = 0x80;
const FUTEX_CLOCK_REALTIME: u64 = 0x100;
const FUTEX_BITSET_MATCH_ANY: u64 = 0xffff_ffff;
// futex2 `flags`: FUTEX2_SIZE_U32 is the only access width Linux
// implements (`futex_flags_valid`), FUTEX2_PRIVATE aliases
// FUTEX_PRIVATE_FLAG, and 0x10 is outside FUTEX2_VALID_MASK (0x8f).
const FUTEX2_SIZE_U32: u64 = 0x02;
const FUTEX2_SIZE_U64: u64 = 0x03;
const FUTEX2_BAD_BIT: u64 = 0x10;
// Not in the shared errno table.
// A canonical-hole pointer: 8-byte aligned (so it clears the futex
// alignment gate) but unmapped, which is what makes it an EFAULT probe.
const FUTEX_BAD_PTR: u64 = 0x0001_0000_0000_0000;

fn futex6(uaddr: u64, op: u64, val: u64, timeout: u64, uaddr2: u64, val3: u64) -> Option<i64> {
    call(
        Syscall::Futex.raw(),
        SyscallArgs {
            arg0: uaddr,
            arg1: op,
            arg2: val,
            arg3: timeout,
            arg4: uaddr2,
            arg5: val3,
        },
    )
}

fn smoke_abi_async_futex_pos() -> TestResult {
    with_setup(|| {
        let word: u32 = 0;
        // futex(&word, FUTEX_WAKE, 1, 0): no waiters parked → 0 woken.
        let args = a3(&word as *const u32 as u64, FUTEX_WAKE, 1, 0);
        match call(Syscall::Futex.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("futex(FUTEX_WAKE) with no waiters should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_pos);

fn smoke_abi_async_classic_futex_wait_stale_eagain() -> TestResult {
    with_setup(|| {
        let word: u32 = 7;
        let args = a3(&word as *const u32 as u64, 0, 1, 0);
        match call(Syscall::Futex.raw(), args) {
            Some(-11) => Ok(()),
            _ => Err("classic FUTEX_WAIT on a stale value must return -EAGAIN"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_async_classic_futex_wait_stale_eagain
);

fn smoke_abi_async_futex_timespec_timeout() -> TestResult {
    with_setup(|| {
        let word: u32 = 0;
        let expired = [0i64, 0i64];
        let args = a3(
            &word as *const u32 as u64,
            FUTEX_WAIT | FUTEX_PRIVATE,
            0,
            expired.as_ptr() as u64,
        );
        if call(Syscall::Futex.raw(), args) != Some(ETIMEDOUT) {
            return Err("FUTEX_WAIT did not parse an expired relative timespec");
        }

        let invalid = [0i64, 1_000_000_000i64];
        if futex6(
            &word as *const u32 as u64,
            FUTEX_WAIT_BITSET | FUTEX_PRIVATE,
            0,
            invalid.as_ptr() as u64,
            0,
            FUTEX_BITSET_MATCH_ANY,
        ) != Some(EINVAL)
        {
            return Err("FUTEX_WAIT_BITSET accepted an invalid timespec");
        }
        // The timespec is decoded in SYSCALL_DEFINE6(futex), BEFORE
        // do_futex sees the op: an invalid timespec beats the -ENOSYS
        // that FUTEX_CLOCK_REALTIME|FUTEX_WAIT would otherwise get.
        if futex6(
            &word as *const u32 as u64,
            FUTEX_WAIT | FUTEX_CLOCK_REALTIME,
            0,
            invalid.as_ptr() as u64,
            0,
            0,
        ) != Some(EINVAL)
        {
            return Err("a bad timespec must outrank the CLOCK_REALTIME -ENOSYS");
        }
        // A faulting timespec pointer is -EFAULT, not -EINVAL.
        if futex6(
            &word as *const u32 as u64,
            FUTEX_WAIT | FUTEX_PRIVATE,
            0,
            FUTEX_BAD_PTR,
            0,
            0,
        ) != Some(EFAULT)
        {
            return Err("FUTEX_WAIT with a faulting timespec must return -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_timespec_timeout);

fn smoke_abi_async_futex_neg() -> TestResult {
    with_setup(|| {
        let word: u32 = 0;
        // `do_futex` falls off the end of its switch with -ENOSYS. That is
        // the word a libc probe looks for before falling back to an older
        // op; as EPERM it read as "you are not allowed to lock".
        let args = a3(&word as *const u32 as u64, 99, 0, 0);
        match call(Syscall::Futex.raw(), args) {
            Some(v) if v == ENOSYS => Ok(()),
            _ => Err("futex(unknown op) must return -ENOSYS"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_neg);

fn smoke_abi_async_futex_clockrt_enosys() -> TestResult {
    with_setup(|| {
        let word: u32 = 0;
        let p = &word as *const u32 as u64;
        // do_futex: `if (flags & FLAGS_CLOCKRT) { if (cmd != FUTEX_WAIT_BITSET
        // && cmd != FUTEX_WAIT_REQUEUE_PI && cmd != FUTEX_LOCK_PI2)
        // return -ENOSYS; }` — the bit is only defined for the ops that take
        // an ABSOLUTE deadline.
        if futex6(p, FUTEX_WAKE | FUTEX_CLOCK_REALTIME, 1, 0, 0, 0) != Some(ENOSYS) {
            return Err("FUTEX_WAKE|FUTEX_CLOCK_REALTIME must return -ENOSYS");
        }
        if futex6(p, FUTEX_WAIT | FUTEX_CLOCK_REALTIME, 0, 0, 0, 0) != Some(ENOSYS) {
            return Err("FUTEX_WAIT|FUTEX_CLOCK_REALTIME must return -ENOSYS");
        }
        // FUTEX_WAIT_BITSET is on the allowed list, so the bit must NOT
        // turn a legitimate call into ENOSYS: it falls through to the
        // stale-value EAGAIN instead.
        let stale: u32 = 7;
        if futex6(
            &stale as *const u32 as u64,
            FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME,
            1,
            0,
            0,
            FUTEX_BITSET_MATCH_ANY,
        ) != Some(EAGAIN)
        {
            return Err("FUTEX_WAIT_BITSET|FUTEX_CLOCK_REALTIME must still be honoured");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_clockrt_enosys);

fn smoke_abi_async_futex_bitset_zero_einval() -> TestResult {
    with_setup(|| {
        // `futex_wake()` and `__futex_wait()` both open with
        // `if (!bitset) return -EINVAL;` — BEFORE get_futex_key, so the
        // empty bitset outranks even a stale word value.
        let stale: u32 = 7;
        let p = &stale as *const u32 as u64;
        if futex6(p, FUTEX_WAIT_BITSET, 1, 0, 0, 0) != Some(EINVAL) {
            return Err("FUTEX_WAIT_BITSET with an empty bitset must return -EINVAL");
        }
        if futex6(p, FUTEX_WAKE_BITSET, 1, 0, 0, 0) != Some(EINVAL) {
            return Err("FUTEX_WAKE_BITSET with an empty bitset must return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_futex_bitset_zero_einval
);

fn smoke_abi_async_futex_bitset_match_any_pos() -> TestResult {
    with_setup(|| {
        // The positive side of the bitset gate: FUTEX_BITSET_MATCH_ANY (what
        // glibc and musl actually pass) must sail through to the normal
        // wake/compare paths.
        let stale: u32 = 7;
        let p = &stale as *const u32 as u64;
        if futex6(p, FUTEX_WAKE_BITSET, 1, 0, 0, FUTEX_BITSET_MATCH_ANY) != Some(0) {
            return Err("FUTEX_WAKE_BITSET with MATCH_ANY should wake 0 and succeed");
        }
        if futex6(p, FUTEX_WAIT_BITSET, 1, 0, 0, FUTEX_BITSET_MATCH_ANY) != Some(EAGAIN) {
            return Err("FUTEX_WAIT_BITSET with MATCH_ANY should reach the stale-value EAGAIN");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_futex_bitset_match_any_pos
);

fn smoke_abi_async_futex_misaligned_einval() -> TestResult {
    with_setup(|| {
        // get_futex_key(): "The futex address must be naturally aligned" —
        // `if (unlikely((address % size) != 0)) return -EINVAL;`, checked
        // BEFORE access_ok's -EFAULT. A caller whose lock struct is laid
        // out wrong must be able to tell that apart from a vanished page.
        let word: u32 = 0;
        let skewed = (&word as *const u32 as u64) + 1;
        if futex6(skewed, FUTEX_WAKE, 1, 0, 0, 0) != Some(EINVAL) {
            return Err("FUTEX_WAKE on a misaligned word must return -EINVAL");
        }
        if futex6(skewed, FUTEX_WAIT, 0, 0, 0, 0) != Some(EINVAL) {
            return Err("FUTEX_WAIT on a misaligned word must return -EINVAL");
        }
        let dst: u32 = 0;
        if futex6(
            skewed,
            FUTEX_CMP_REQUEUE,
            0,
            0,
            &dst as *const u32 as u64,
            0,
        ) != Some(EINVAL)
        {
            return Err("FUTEX_CMP_REQUEUE on a misaligned source must return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_misaligned_einval);

fn smoke_abi_async_futex_wait_fault_efault() -> TestResult {
    with_setup(|| {
        // futex_wait_setup() re-reads the word with get_user() and returns
        // its -EFAULT. A caller whose lock page was reclaimed can fault it
        // back in and retry; EPERM told it to give up instead.
        if futex6(FUTEX_BAD_PTR, FUTEX_WAIT, 0, 0, 0, 0) != Some(EFAULT) {
            return Err("FUTEX_WAIT on an unreadable word must return -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_wait_fault_efault);

fn smoke_abi_async_futex_requeue_negative_einval() -> TestResult {
    with_setup(|| {
        // futex_requeue(): `if (nr_wake < 0 || nr_requeue < 0) return -EINVAL;`
        // — both counts are `int`, and it is the first thing checked.
        let src: u32 = 0;
        let dst: u32 = 0;
        let sp = &src as *const u32 as u64;
        let dp = &dst as *const u32 as u64;
        let neg = (-1i32) as u32 as u64;
        if futex6(sp, FUTEX_CMP_REQUEUE, neg, 0, dp, 0) != Some(EINVAL) {
            return Err("FUTEX_CMP_REQUEUE with nr_wake<0 must return -EINVAL");
        }
        if futex6(sp, FUTEX_CMP_REQUEUE, 0, neg, dp, 0) != Some(EINVAL) {
            return Err("FUTEX_CMP_REQUEUE with nr_requeue<0 must return -EINVAL");
        }
        // Positive control: legal counts still reach the *uaddr == val3
        // compare and succeed.
        if futex6(sp, FUTEX_CMP_REQUEUE, 1, 1, dp, 0) != Some(0) {
            return Err("FUTEX_CMP_REQUEUE with legal counts should succeed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_futex_requeue_negative_einval
);

fn smoke_abi_async_futex_op_upper_bits_pos() -> TestResult {
    with_setup(|| {
        // Linux declares the op as `int`, so only the low 32 bits reach
        // do_futex. A caller that left junk in the upper half of the
        // register (a sign-extended int in a hand-written stub) must still
        // get FUTEX_WAKE, not the unknown-op -ENOSYS.
        let word: u32 = 0;
        let op = 0xFFFF_FFFF_0000_0000u64 | FUTEX_WAKE;
        match futex6(&word as *const u32 as u64, op, 1, 0, 0, 0) {
            Some(0) => Ok(()),
            _ => Err("futex op must be decoded from its low 32 bits only"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_op_upper_bits_pos);

// ════════════════════════════════════════════════════════════════════
// futex_wake(2) [futex2] — sys_futex_wake(uaddr, mask, nr, flags)
//
// kernel/futex/syscalls.c::SYSCALL_DEFINE4(futex_wake): flags outside
// FUTEX2_VALID_MASK → EINVAL, an access width other than FUTEX2_SIZE_U32
// → EINVAL, an empty mask → EINVAL, a misaligned uaddr → EINVAL, and
// `nr == 0` → 0 (FLAGS_STRICT makes it a legal no-op).
// ════════════════════════════════════════════════════════════════════

fn smoke_abi_async_futex_wake_pos() -> TestResult {
    with_setup(|| {
        let word: u32 = 0;
        // futex_wake(&word, mask=MATCH_ANY, nr=1, FUTEX2_SIZE_U32) with
        // nobody queued → 0. `futex_wake` returns `ret`, the number it
        // actually woke (`kernel/futex/waitwake.c`), not the `nr` asked for;
        // this used to assert 1, pinning NARF's echo of `nr`.
        let args = a3(
            &word as *const u32 as u64,
            FUTEX_BITSET_MATCH_ANY,
            1,
            FUTEX2_SIZE_U32,
        );
        match call(Syscall::FutexWake.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("futex_wake(nr=1) with no waiters should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_wake_pos);

fn smoke_abi_async_futex_wake_null() -> TestResult {
    with_setup(|| {
        // Without FUTEX2_PRIVATE `get_futex_key` looks up the page
        // (`get_user_pages_fast`), and nothing is mapped at address 0.
        // That takes a process with an address space, as every caller is.
        install_test_address_space()?;
        let args = a3(0, FUTEX_BITSET_MATCH_ANY, 5, FUTEX2_SIZE_U32);
        match call(Syscall::FutexWake.raw(), args) {
            Some(-14) => Ok(()),
            Some(0) => Err("futex_wake(NULL) reported success instead of -EFAULT"),
            _ => Err("futex_wake(NULL) should be -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_wake_null);

fn smoke_abi_async_futex_wake_zero_nr_pos() -> TestResult {
    with_setup(|| {
        // `if ((flags & FLAGS_STRICT) && !nr_wake) return 0;` — futex2 sets
        // FLAGS_STRICT, so a zero count is a success, not an error.
        let word: u32 = 0;
        let args = a3(
            &word as *const u32 as u64,
            FUTEX_BITSET_MATCH_ANY,
            0,
            FUTEX2_SIZE_U32,
        );
        match call(Syscall::FutexWake.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("futex_wake(nr=0) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_wake_zero_nr_pos);

fn smoke_abi_async_futex_wake_neg() -> TestResult {
    with_setup(|| {
        let word: u32 = 0;
        let p = &word as *const u32 as u64;
        // A flag bit outside FUTEX2_VALID_MASK (0x8f).
        if call(
            Syscall::FutexWake.raw(),
            a3(p, FUTEX_BITSET_MATCH_ANY, 1, FUTEX2_BAD_BIT),
        ) != Some(EINVAL)
        {
            return Err("futex_wake with an unknown flag bit must return -EINVAL");
        }
        // futex_flags_valid(): "Only 32bit futexes are implemented". A
        // silently-accepted 64-bit width would compare half a word.
        if call(
            Syscall::FutexWake.raw(),
            a3(p, FUTEX_BITSET_MATCH_ANY, 1, FUTEX2_SIZE_U64),
        ) != Some(EINVAL)
        {
            return Err("futex_wake with FUTEX2_SIZE_U64 must return -EINVAL");
        }
        // futex_wake(): `if (!bitset) return -EINVAL;`
        if call(Syscall::FutexWake.raw(), a3(p, 0, 1, FUTEX2_SIZE_U32)) != Some(EINVAL) {
            return Err("futex_wake with an empty mask must return -EINVAL");
        }
        // get_futex_key(): misaligned is EINVAL, not EFAULT.
        if call(
            Syscall::FutexWake.raw(),
            a3(p + 1, FUTEX_BITSET_MATCH_ANY, 1, FUTEX2_SIZE_U32),
        ) != Some(EINVAL)
        {
            return Err("futex_wake on a misaligned word must return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_wake_neg);

// ════════════════════════════════════════════════════════════════════
// futex_wait(2) [futex2] — sys_futex_wait(uaddr, val, mask, flags,
// timeout, clockid)
//
// kernel/futex/syscalls.c::SYSCALL_DEFINE6(futex_wait), in order: flags
// → futex_validate_input(val) → futex2_setup_timeout (bad clockid
// EINVAL, then the timespec) → empty mask EINVAL → alignment EINVAL →
// fault EFAULT → stale value EAGAIN.
// ════════════════════════════════════════════════════════════════════

fn futex2_wait(uaddr: u64, val: u64, mask: u64, flags: u64, to: u64, clk: u64) -> Option<i64> {
    call(
        Syscall::FutexWait.raw(),
        SyscallArgs {
            arg0: uaddr,
            arg1: val,
            arg2: mask,
            arg3: flags,
            arg4: to,
            arg5: clk,
        },
    )
}

fn smoke_abi_async_futex_wait_pos() -> TestResult {
    with_setup(|| {
        // futex_wait(NULL, 0) is -EFAULT — see the class test below.
        if futex2_wait(0, 0, FUTEX_BITSET_MATCH_ANY, FUTEX2_SIZE_U32, 0, 0) != Some(-14) {
            return Err("futex_wait(NULL) should be -EFAULT");
        }
        // A matching value parks; the harness has no task to park, so the
        // match branch falls through to a synchronous 0. This is the
        // positive control for every EINVAL gate above it.
        let word: u32 = 0xAAAA;
        if futex2_wait(
            &word as *const u32 as u64,
            0xAAAA,
            FUTEX_BITSET_MATCH_ANY,
            FUTEX2_SIZE_U32,
            0,
            0,
        ) != Some(0)
        {
            return Err("futex_wait on a matching value should park (0)");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_wait_pos);

fn smoke_abi_async_futex_wait_neg() -> TestResult {
    with_setup(|| {
        let word: u32 = 7;
        let p = &word as *const u32 as u64;
        // futex_wait(&word, val=1) where *word(7) != 1 → -EAGAIN. This is
        // the retry signal a pthread mutex fast path branches on.
        if futex2_wait(p, 1, FUTEX_BITSET_MATCH_ANY, FUTEX2_SIZE_U32, 0, 0) != Some(EAGAIN) {
            return Err("futex_wait on a stale value must return -EAGAIN");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_wait_neg);

fn smoke_abi_async_futex_wait_flags_neg() -> TestResult {
    with_setup(|| {
        let word: u32 = 7;
        let p = &word as *const u32 as u64;
        if futex2_wait(p, 1, FUTEX_BITSET_MATCH_ANY, FUTEX2_BAD_BIT, 0, 0) != Some(EINVAL) {
            return Err("futex_wait with an unknown flag bit must return -EINVAL");
        }
        if futex2_wait(p, 1, FUTEX_BITSET_MATCH_ANY, FUTEX2_SIZE_U64, 0, 0) != Some(EINVAL) {
            return Err("futex_wait with FUTEX2_SIZE_U64 must return -EINVAL");
        }
        // futex_validate_input(): an expected value wider than the futex
        // word can never compare equal — parking on it would strand the
        // caller forever, so Linux refuses it.
        if futex2_wait(p, 1u64 << 32, FUTEX_BITSET_MATCH_ANY, FUTEX2_SIZE_U32, 0, 0) != Some(EINVAL)
        {
            return Err("futex_wait with a >32-bit val must return -EINVAL");
        }
        // futex2_setup_timeout() checks the clock id BEFORE reading the
        // timespec, so a bogus clockid is EINVAL even with a good pointer.
        let ts = [1i64, 0i64];
        if futex2_wait(
            p,
            1,
            FUTEX_BITSET_MATCH_ANY,
            FUTEX2_SIZE_U32,
            ts.as_ptr() as u64,
            99,
        ) != Some(EINVAL)
        {
            return Err("futex_wait with a bad clockid must return -EINVAL");
        }
        // …and a faulting timespec with a good clockid is EFAULT.
        if futex2_wait(
            p,
            1,
            FUTEX_BITSET_MATCH_ANY,
            FUTEX2_SIZE_U32,
            FUTEX_BAD_PTR,
            0,
        ) != Some(EFAULT)
        {
            return Err("futex_wait with a faulting timespec must return -EFAULT");
        }
        // __futex_wait(): `if (!bitset) return -EINVAL;` outranks the
        // stale-value EAGAIN this call would otherwise get.
        if futex2_wait(p, 1, 0, FUTEX2_SIZE_U32, 0, 0) != Some(EINVAL) {
            return Err("futex_wait with an empty mask must return -EINVAL");
        }
        // …and the alignment gate outranks it too.
        if futex2_wait(p + 1, 1, FUTEX_BITSET_MATCH_ANY, FUTEX2_SIZE_U32, 0, 0) != Some(EINVAL) {
            return Err("futex_wait on a misaligned word must return -EINVAL");
        }
        // An already-expired absolute deadline is -ETIMEDOUT, not a park.
        if futex2_wait(
            p,
            7,
            FUTEX_BITSET_MATCH_ANY,
            FUTEX2_SIZE_U32,
            [0i64, 0i64].as_ptr() as u64,
            1,
        ) != Some(ETIMEDOUT)
        {
            return Err("futex_wait with an expired deadline must return -ETIMEDOUT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_wait_flags_neg);

// ════════════════════════════════════════════════════════════════════
// futex_requeue(2) [futex2] — sys_futex_requeue(waiters, flags, nr_wake,
// nr_requeue)
//
// `waiters` points at two `struct futex_waitv` (24B each): [0] source,
// [1] destination. kernel/futex/syscalls.c::SYSCALL_DEFINE4(futex_requeue)
// rejects a non-zero syscall-level `flags`, a null array, a malformed
// entry, mismatched entry flags, and a negative count — each -EINVAL —
// before it wakes anything.
// ════════════════════════════════════════════════════════════════════

/// Build a two-entry `futex_waitv` array: `{ u64 val; u64 uaddr; u32
/// flags; u32 __reserved; }`.
fn waitv_pair(src: u64, dst: u64, src_flags: u64, dst_flags: u64) -> [u8; 48] {
    let mut w = [0u8; 48];
    w[8..16].copy_from_slice(&src.to_ne_bytes());
    w[16..20].copy_from_slice(&(src_flags as u32).to_ne_bytes());
    w[32..40].copy_from_slice(&dst.to_ne_bytes());
    w[40..44].copy_from_slice(&(dst_flags as u32).to_ne_bytes());
    w
}

fn smoke_abi_async_futex_requeue_pos() -> TestResult {
    with_setup(|| {
        let src: u32 = 0;
        let dst: u32 = 0;
        let waitv = waitv_pair(
            &src as *const u32 as u64,
            &dst as *const u32 as u64,
            FUTEX2_SIZE_U32,
            FUTEX2_SIZE_U32,
        );
        // futex_requeue(waiters, flags=0, nr_wake=1, nr_requeue=0) with
        // nobody waiting → 0: `futex_requeue` returns `task_count`, the
        // waiters actually woken plus requeued, never the requested count.
        let args = a3(waitv.as_ptr() as u64, 0, 1, 0);
        if call(Syscall::FutexRequeue.raw(), args) != Some(0) {
            return Err("futex_requeue with no waiters should return 0");
        }
        // `cmpval = futexes[0].w.val`: a source word that moved since the
        // caller read it (val 1, *uaddr1 0) is -EAGAIN.
        let mut stale = waitv;
        stale[0..8].copy_from_slice(&1u64.to_ne_bytes());
        if call(
            Syscall::FutexRequeue.raw(),
            a3(stale.as_ptr() as u64, 0, 1, 0),
        ) != Some(EAGAIN)
        {
            return Err("futex_requeue with a moved source word should return -EAGAIN");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_requeue_pos);

fn smoke_abi_async_futex_requeue_null() -> TestResult {
    with_setup(|| {
        // `if (!waiters) return -EINVAL;` — a null array is malformed, not
        // a no-op that still claims nr_wake waiters were released. musl's
        // pthread_cond_broadcast reads a non-error as "handoff done" and
        // leaves the next waiter parked forever.
        let args = a3(0, 0, 2, 0);
        match call(Syscall::FutexRequeue.raw(), args) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("futex_requeue(NULL) must return -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_requeue_null);

fn smoke_abi_async_futex_requeue_neg() -> TestResult {
    with_setup(|| {
        let src: u32 = 0;
        let dst: u32 = 0;
        let sp = &src as *const u32 as u64;
        let dp = &dst as *const u32 as u64;
        let ok = waitv_pair(sp, dp, FUTEX2_SIZE_U32, FUTEX2_SIZE_U32);
        // "This syscall supports no flags for now": `if (flags) return -EINVAL;`
        if call(Syscall::FutexRequeue.raw(), a3(ok.as_ptr() as u64, 1, 1, 0)) != Some(EINVAL) {
            return Err("futex_requeue with a non-zero flags word must return -EINVAL");
        }
        // futex_parse_waitv(): a faulting array is -EFAULT.
        if call(Syscall::FutexRequeue.raw(), a3(FUTEX_BAD_PTR, 0, 1, 0)) != Some(EFAULT) {
            return Err("futex_requeue with a faulting array must return -EFAULT");
        }
        // futex_parse_waitv(): per-entry flags are validated too.
        let bad_entry = waitv_pair(sp, dp, FUTEX2_BAD_BIT, FUTEX2_BAD_BIT);
        if call(
            Syscall::FutexRequeue.raw(),
            a3(bad_entry.as_ptr() as u64, 0, 1, 0),
        ) != Some(EINVAL)
        {
            return Err("futex_requeue with a bad entry flag must return -EINVAL");
        }
        // "For now mandate both flags are identical".
        let mismatch = waitv_pair(sp, dp, FUTEX2_SIZE_U32, FUTEX2_SIZE_U32 | 0x80);
        if call(
            Syscall::FutexRequeue.raw(),
            a3(mismatch.as_ptr() as u64, 0, 1, 0),
        ) != Some(EINVAL)
        {
            return Err("futex_requeue with mismatched entry flags must return -EINVAL");
        }
        // `__reserved` must be zero — it is how futex2 grows.
        let mut reserved = ok;
        reserved[20..24].copy_from_slice(&1u32.to_ne_bytes());
        if call(
            Syscall::FutexRequeue.raw(),
            a3(reserved.as_ptr() as u64, 0, 1, 0),
        ) != Some(EINVAL)
        {
            return Err("futex_requeue with a non-zero __reserved must return -EINVAL");
        }
        // futex_requeue(): `if (nr_wake < 0 || nr_requeue < 0) return -EINVAL;`
        let neg = (-1i32) as u32 as u64;
        if call(
            Syscall::FutexRequeue.raw(),
            a3(ok.as_ptr() as u64, 0, neg, 0),
        ) != Some(EINVAL)
        {
            return Err("futex_requeue with nr_wake<0 must return -EINVAL");
        }
        if call(
            Syscall::FutexRequeue.raw(),
            a3(ok.as_ptr() as u64, 0, 1, neg),
        ) != Some(EINVAL)
        {
            return Err("futex_requeue with nr_requeue<0 must return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_requeue_neg);

// ════════════════════════════════════════════════════════════════════
// futex_waitv(2) [futex2] — sys_futex_waitv(waiters, nr, flags, timeout,
// clockid)
//
// kernel/futex/syscalls.c::SYSCALL_DEFINE5(futex_waitv): non-zero flags,
// nr==0, nr>FUTEX_WAITV_MAX, or a null array → EINVAL; then the timeout;
// then futex_parse_waitv validates EVERY entry (-EFAULT on a faulting
// array, -EINVAL on a malformed one) BEFORE any word is read.
// ════════════════════════════════════════════════════════════════════

/// One `struct futex_waitv` entry.
fn waitv_one(val: u64, uaddr: u64, flags: u64) -> [u8; 24] {
    let mut w = [0u8; 24];
    w[0..8].copy_from_slice(&val.to_ne_bytes());
    w[8..16].copy_from_slice(&uaddr.to_ne_bytes());
    w[16..20].copy_from_slice(&(flags as u32).to_ne_bytes());
    w
}

fn smoke_abi_async_futex_waitv_pos() -> TestResult {
    with_setup(|| {
        // One futex_waitv entry whose expected val(1) != live *uaddr(0):
        // `futex_wait_multiple_setup` returns -EWOULDBLOCK (a moved word is
        // not a woken one; only an entry a wake dequeued has an index).
        let word: u32 = 0;
        let p = &word as *const u32 as u64;
        let waitv = waitv_one(1, p, FUTEX2_SIZE_U32);
        if call(Syscall::FutexWaitv.raw(), a2(waitv.as_ptr() as u64, 1, 0)) != Some(EAGAIN) {
            return Err("futex_waitv with a moved word should return -EAGAIN");
        }
        // Every word matching parks (0 in the harness) — the positive
        // control for the validation gates below.
        let matching = waitv_one(0, p, FUTEX2_SIZE_U32);
        if call(
            Syscall::FutexWaitv.raw(),
            a2(matching.as_ptr() as u64, 1, 0),
        ) != Some(0)
        {
            return Err("futex_waitv on a matching word should park (0)");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_waitv_pos);

fn smoke_abi_async_futex_waitv_neg() -> TestResult {
    with_setup(|| {
        let word: u32 = 0;
        let p = &word as *const u32 as u64;
        let ok = waitv_one(1, p, FUTEX2_SIZE_U32);
        // futex_waitv(NULL, 0, ..): nr==0 (and null waiters) → -EINVAL.
        if call(Syscall::FutexWaitv.raw(), a2(0, 0, 0)) != Some(EINVAL) {
            return Err("futex_waitv(nr=0) must return -EINVAL");
        }
        // `if (nr_futexes > FUTEX_WAITV_MAX)` → -EINVAL.
        if call(Syscall::FutexWaitv.raw(), a2(ok.as_ptr() as u64, 129, 0)) != Some(EINVAL) {
            return Err("futex_waitv(nr>128) must return -EINVAL");
        }
        // "This syscall supports no flags for now" — a flags word that is
        // accepted and then ignored is the silent-divergence case.
        if call(Syscall::FutexWaitv.raw(), a2(ok.as_ptr() as u64, 1, 1)) != Some(EINVAL) {
            return Err("futex_waitv with a non-zero flags word must return -EINVAL");
        }
        // futex_parse_waitv(): a faulting array is -EFAULT, NOT -EINVAL —
        // the caller has to know whether to fix its pointer or its layout.
        if call(Syscall::FutexWaitv.raw(), a2(FUTEX_BAD_PTR, 1, 0)) != Some(EFAULT) {
            return Err("futex_waitv with a faulting array must return -EFAULT");
        }
        // Per-entry flags and __reserved.
        let bad_flags = waitv_one(1, p, FUTEX2_SIZE_U64);
        if call(
            Syscall::FutexWaitv.raw(),
            a2(bad_flags.as_ptr() as u64, 1, 0),
        ) != Some(EINVAL)
        {
            return Err("futex_waitv with FUTEX2_SIZE_U64 must return -EINVAL");
        }
        let mut reserved = ok;
        reserved[20..24].copy_from_slice(&1u32.to_ne_bytes());
        if call(
            Syscall::FutexWaitv.raw(),
            a2(reserved.as_ptr() as u64, 1, 0),
        ) != Some(EINVAL)
        {
            return Err("futex_waitv with a non-zero __reserved must return -EINVAL");
        }
        // Every entry is validated before ANY word is compared: entry 0
        // has already moved, but the malformed entry 1 still wins.
        let mut two = [0u8; 48];
        two[..24].copy_from_slice(&ok);
        two[24..].copy_from_slice(&waitv_one(0, p, FUTEX2_BAD_BIT));
        if call(Syscall::FutexWaitv.raw(), a2(two.as_ptr() as u64, 2, 0)) != Some(EINVAL) {
            return Err("futex_waitv must validate every entry before reading any word");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_waitv_neg);

// ════════════════════════════════════════════════════════════════════
// set_robust_list(2) / get_robust_list(2) — kernel/futex/syscalls.c
//
// The round-trip is covered in abi_sched_tests.rs; these cover the two
// errno arms. set_robust_list's length is the ABI-version handshake:
// `if (unlikely(len != sizeof(*head))) return -EINVAL;`. get_robust_list
// writes the LENGTH first and treats that write's failure as fatal:
// `if (put_user(sizeof(*head), len_ptr)) return -EFAULT;`.
// ════════════════════════════════════════════════════════════════════

const ROBUST_LIST_HEAD_SIZE: u64 = 24;

fn smoke_abi_async_set_robust_list_len_neg() -> TestResult {
    with_setup(|| {
        // A length other than sizeof(struct robust_list_head) means the
        // caller's layout disagrees with the kernel's. Accepting it makes
        // the exit-time walk read futex_offset from the wrong offset and
        // mark the wrong words FUTEX_OWNER_DIED — silent corruption.
        for len in [0u64, 16, 23, 25, 32] {
            if call(Syscall::SetRobustList.raw(), a1(0xCAFE_1000, len)) != Some(EINVAL) {
                return Err("set_robust_list with a mismatched len must return -EINVAL");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_set_robust_list_len_neg);

fn smoke_abi_async_get_robust_list_len_pos() -> TestResult {
    with_setup(|| {
        if call(
            Syscall::SetRobustList.raw(),
            a1(0xCAFE_1000, ROBUST_LIST_HEAD_SIZE),
        ) != Some(0)
        {
            return Err("set_robust_list(len=24) should return 0");
        }
        let mut head = [0u8; 8];
        let mut len = [0u8; 8];
        let args = a3(0, head.as_mut_ptr() as u64, len.as_mut_ptr() as u64, 0);
        if call(Syscall::GetRobustList.raw(), args) != Some(0) {
            return Err("get_robust_list should return 0");
        }
        if u64::from_ne_bytes(head) != 0xCAFE_1000 {
            return Err("get_robust_list did not read back the registered head");
        }
        // Linux always reports sizeof(*head), never a stored length.
        if u64::from_ne_bytes(len) != ROBUST_LIST_HEAD_SIZE {
            return Err("get_robust_list must report sizeof(struct robust_list_head)");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_get_robust_list_len_pos);

fn smoke_abi_async_get_robust_list_len_neg() -> TestResult {
    with_setup(|| {
        // The len write comes FIRST and its failure is fatal. Swallowing it
        // reported success with `len` never written, and the caller then
        // walked the robust list with an uninitialised stride.
        let mut head = [0u8; 8];
        let args = a3(0, head.as_mut_ptr() as u64, FUTEX_BAD_PTR, 0);
        match call(Syscall::GetRobustList.raw(), args) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("get_robust_list with a faulting len pointer must return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_get_robust_list_len_neg);

// ════════════════════════════════════════════════════════════════════
// inotify_init1(2) — sys_inotify_init1(flags)
//
// Always creates a group + installs an fd. No reachable error path in the
// harness (EBADF only if the fd table is exhausted), so positive-only.
// ════════════════════════════════════════════════════════════════════

fn smoke_abi_async_inotify_init1_pos() -> TestResult {
    with_setup(|| {
        // inotify_init1(0) → a non-negative fd.
        match call(Syscall::InotifyInit1.raw(), a0(0)) {
            Some(fd) if fd >= 0 => Ok(()),
            _ => Err("inotify_init1(0) should return an fd"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_inotify_init1_pos);

fn smoke_abi_async_inotify_init1_nonblock() -> TestResult {
    with_setup(|| {
        // inotify_init1(IN_NONBLOCK=0o4000) also yields a valid fd.
        match call(Syscall::InotifyInit1.raw(), a0(0o4000)) {
            Some(fd) if fd >= 0 => Ok(()),
            _ => Err("inotify_init1(IN_NONBLOCK) should return an fd"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_inotify_init1_nonblock);

#[cfg(target_arch = "x86_64")]
fn smoke_abi_async_inotify_init_legacy_alias() -> TestResult {
    with_setup(|| {
        // Linux fs/notify/inotify/inotify_user.c::inotify_init dispatches
        // exactly as inotify_init1(0). The legacy entry is x86_64-only.
        match call(Syscall::InotifyInit.raw(), SyscallArgs::default()) {
            Some(fd) if fd >= 0 => Ok(()),
            _ => Err("legacy inotify_init() should return an fd"),
        }
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_inotify_init_legacy_alias
);

// ════════════════════════════════════════════════════════════════════
// inotify_add_watch(2) — sys_inotify_add_watch(fd, path, mask)
//
// Validates the mask (-EINVAL) before the fd (-EBADF), then requires an
// inotify instance (-EINVAL otherwise), then looks the path up (-ENOENT /
// -ENOTDIR / -EACCES) and allocates a watch descriptor (wd >= 1).
// ════════════════════════════════════════════════════════════════════

fn smoke_abi_async_inotify_add_watch_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        let fd = match call(Syscall::InotifyInit1.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("inotify_init1 failed"),
        };
        // inotify_add_watch(fd, "/abi/f", IN_MODIFY=0x2) → wd >= 1.
        let path = b"/abi/f\0";
        let args = a2(fd, path.as_ptr() as u64, 0x2);
        match call(Syscall::InotifyAddWatch.raw(), args) {
            Some(wd) if wd >= 1 => Ok(()),
            _ => Err("inotify_add_watch should return wd>=1"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_inotify_add_watch_pos);

fn smoke_abi_async_inotify_add_watch_neg() -> TestResult {
    with_setup(|| {
        // fd 999 is not an inotify instance → -EBADF.
        let path = b"/abi/f\0";
        let args = a2(999, path.as_ptr() as u64, 0x2);
        match call(Syscall::InotifyAddWatch.raw(), args) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("inotify_add_watch on a bad fd must return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_inotify_add_watch_neg);

/// `inotify_add_watch` errno ORDER (probed on Linux 6.18): a mask with no
/// valid bit is -EINVAL even on a bad fd; an open fd that is not an inotify
/// instance is -EINVAL, not -EBADF; a missing name is -ENOENT (it used to be
/// watched anyway); IN_ONLYDIR on a file is -ENOTDIR; IN_MASK_CREATE on an
/// existing watch is -EEXIST.
fn smoke_abi_async_inotify_add_watch_errno_order() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        let f = b"/abi/f\0";
        if call(
            Syscall::InotifyAddWatch.raw(),
            a2(999, f.as_ptr() as u64, 0),
        ) != Some(EINVAL)
        {
            return Err("mask 0 on a bad fd must be -EINVAL");
        }
        let ifd = match call(Syscall::InotifyInit1.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("inotify_init1 failed"),
        };
        let file_fd = match call_open(f.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open of the watch target failed"),
        };
        if call(
            Syscall::InotifyAddWatch.raw(),
            a2(file_fd, f.as_ptr() as u64, 0x2),
        ) != Some(EINVAL)
        {
            return Err("a non-inotify fd must be -EINVAL");
        }
        let missing = b"/abi/nope\0";
        if call(
            Syscall::InotifyAddWatch.raw(),
            a2(ifd, missing.as_ptr() as u64, 0x2),
        ) != Some(ENOENT)
        {
            return Err("watching a missing path must be -ENOENT");
        }
        const IN_ONLYDIR: u64 = 0x0100_0000;
        if call(
            Syscall::InotifyAddWatch.raw(),
            a2(ifd, f.as_ptr() as u64, 0x2 | IN_ONLYDIR),
        ) != Some(ENOTDIR)
        {
            return Err("IN_ONLYDIR on a regular file must be -ENOTDIR");
        }
        if !matches!(
            call(Syscall::InotifyAddWatch.raw(), a2(ifd, f.as_ptr() as u64, 0x2)),
            Some(wd) if wd >= 1
        ) {
            return Err("inotify_add_watch on an existing file failed");
        }
        const IN_MASK_CREATE: u64 = 0x1000_0000;
        if call(
            Syscall::InotifyAddWatch.raw(),
            a2(ifd, f.as_ptr() as u64, 0x2 | IN_MASK_CREATE),
        ) != Some(EEXIST)
        {
            return Err("IN_MASK_CREATE on a watched inode must be -EEXIST");
        }
        if call(Syscall::InotifyRmWatch.raw(), a1(file_fd, 1)) != Some(EINVAL) {
            return Err("inotify_rm_watch on a non-inotify fd must be -EINVAL");
        }
        // inotify_init1 rejects unknown flags up front.
        if call(Syscall::InotifyInit1.raw(), a0(1)) != Some(EINVAL) {
            return Err("inotify_init1 with an unknown flag must be -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_inotify_add_watch_errno_order
);

// ════════════════════════════════════════════════════════════════════
// inotify_rm_watch(2) — sys_inotify_rm_watch(fd, wd)
//
// Removes a watch by descriptor (→ 0). Unknown wd → -EINVAL; bad fd →
// -EBADF.
// ════════════════════════════════════════════════════════════════════

fn smoke_abi_async_inotify_rm_watch_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        let fd = match call(Syscall::InotifyInit1.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("inotify_init1 failed"),
        };
        let path = b"/abi/f\0";
        let wd = match call(
            Syscall::InotifyAddWatch.raw(),
            a2(fd, path.as_ptr() as u64, 0x2),
        ) {
            Some(wd) if wd >= 1 => wd as u64,
            _ => return Err("inotify_add_watch failed"),
        };
        // inotify_rm_watch(fd, wd) → 0.
        match call(Syscall::InotifyRmWatch.raw(), a1(fd, wd)) {
            Some(0) => Ok(()),
            _ => Err("inotify_rm_watch should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_inotify_rm_watch_pos);

fn smoke_abi_async_inotify_rm_watch_neg() -> TestResult {
    with_setup(|| {
        // fd 999 is not an inotify instance → -EBADF.
        match call(Syscall::InotifyRmWatch.raw(), a1(999, 1)) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("inotify_rm_watch on a bad fd must return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_inotify_rm_watch_neg);

// ════════════════════════════════════════════════════════════════════
// inotify event delivery — a filesystem mutation on a watched directory
// (or file) queues a `struct inotify_event` that read(2) returns and
// poll(2) reports readable. These drive the real syscall handlers, so
// the notify hooks in the mutation paths fire exactly as they do for a
// userspace program (systemd/udev watching /run, /etc, cgroup dirs).
// ════════════════════════════════════════════════════════════════════

// inotify mask + open flag constants used by the delivery tests.
const IN_MODIFY: u64 = 0x0000_0002;
const IN_MOVED_FROM: u64 = 0x0000_0040;
const IN_MOVED_TO: u64 = 0x0000_0080;
const IN_CREATE: u64 = 0x0000_0100;
const IN_DELETE: u64 = 0x0000_0200;
const O_CREAT: u64 = 0o100;
const O_WRONLY: u64 = 0o1;

/// One decoded `struct inotify_event` header (16 bytes) plus its name.
struct Event {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: alloc::string::String,
}

/// Decode the queued records in `buf[..n]` into events. Mirrors the
/// serialization in `fsnotify::inotify`: 16-byte header
/// (wd,mask,cookie,len) followed by `len` NUL-padded name bytes.
fn decode_events(buf: &[u8], n: usize) -> alloc::vec::Vec<Event> {
    let mut out = alloc::vec::Vec::new();
    let mut i = 0usize;
    while i + 16 <= n {
        let wd = i32::from_ne_bytes(buf[i..i + 4].try_into().unwrap());
        let mask = u32::from_ne_bytes(buf[i + 4..i + 8].try_into().unwrap());
        let cookie = u32::from_ne_bytes(buf[i + 8..i + 12].try_into().unwrap());
        let len = u32::from_ne_bytes(buf[i + 12..i + 16].try_into().unwrap()) as usize;
        i += 16;
        if i + len > n {
            break;
        }
        let name_bytes = &buf[i..i + len];
        let end = name_bytes.iter().position(|&b| b == 0).unwrap_or(len);
        let name = alloc::string::String::from_utf8_lossy(&name_bytes[..end]).into_owned();
        out.push(Event {
            wd,
            mask,
            cookie,
            name,
        });
        i += len;
    }
    out
}

/// Init an inotify instance and add a watch on `path` for `mask`; returns
/// (inotify_fd, wd).
fn watch(path: &[u8], mask: u64) -> Result<(u64, i32), &'static str> {
    let ifd = match call(Syscall::InotifyInit1.raw(), a0(0)) {
        Some(fd) if fd >= 0 => fd as u64,
        _ => return Err("inotify_init1 failed"),
    };
    match call(
        Syscall::InotifyAddWatch.raw(),
        a2(ifd, path.as_ptr() as u64, mask),
    ) {
        Some(wd) if wd >= 1 => Ok((ifd, wd as i32)),
        _ => Err("inotify_add_watch failed"),
    }
}

/// Drain the inotify fd once into a fresh buffer and decode the records.
fn read_events(ifd: u64) -> alloc::vec::Vec<Event> {
    let mut buf = [0u8; 512];
    let n = match call(
        Syscall::Read.raw(),
        a2(ifd, buf.as_mut_ptr() as u64, buf.len() as u64),
    ) {
        Some(n) if n > 0 => n as usize,
        _ => 0,
    };
    decode_events(&buf, n)
}

// (a) create a file in a watched dir → IN_CREATE with the child's name.
fn smoke_abi_async_inotify_fire_create() -> TestResult {
    with_memfs("/ino", "ino", &[], || {
        let (ifd, wd) = watch(b"/ino\0", IN_CREATE)?;
        // open(O_CREAT) a new child.
        let path = b"/ino/newf\0";
        if call_open(path.as_ptr() as u64, O_CREAT | O_WRONLY).is_none() {
            return Err("create open failed");
        }
        let evs = read_events(ifd);
        match evs.first() {
            Some(e) if e.wd == wd && e.mask & IN_CREATE as u32 != 0 && e.name == "newf" => Ok(()),
            _ => Err("expected IN_CREATE with name=newf"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_inotify_fire_create);

/// A pathname AF_UNIX bind creates an S_IFSOCK inode and must deliver the
/// same IN_CREATE event as every other filesystem-node creation.  systemd's
/// `sd_bus_set_watch_bind()` relies on this edge while waiting for
/// `/run/dbus/system_bus_socket` to appear.
fn smoke_abi_async_inotify_fire_unix_socket_bind() -> TestResult {
    with_memfs("/ino", "ino", &[], || {
        let (ifd, wd) = watch(b"/ino\0", IN_CREATE)?;
        let fd = match call(Syscall::SocketOpen.raw(), a2(1, 1, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("socket(AF_UNIX, SOCK_STREAM) failed"),
        };
        let path = b"/ino/system_bus_socket";
        let mut addr = [0u8; 128];
        addr[..2].copy_from_slice(&1u16.to_le_bytes());
        addr[2..2 + path.len()].copy_from_slice(path);
        if call(
            Syscall::SocketBind.raw(),
            a2(fd, addr.as_ptr() as u64, (2 + path.len()) as u64),
        ) != Some(0)
        {
            return Err("pathname AF_UNIX bind failed");
        }
        let evs = read_events(ifd);
        match evs.first() {
            Some(e)
                if e.wd == wd
                    && e.mask & IN_CREATE as u32 != 0
                    && e.name == "system_bus_socket" =>
            {
                Ok(())
            }
            _ => Err("AF_UNIX bind did not deliver IN_CREATE"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_inotify_fire_unix_socket_bind
);

/// Watch identity follows the resolved filesystem node, not the spelling the
/// caller used: a chrooted task names `/` what others have another path for.
fn smoke_abi_async_inotify_chroot_resolved_identity() -> TestResult {
    with_memfs("/ino-root", "ino-root", &[], || {
        if !crate::handlers::install_root_dir(FAKE_TASK, "/ino-root") {
            return Err("chroot fixture setup failed");
        }
        let result = (|| {
            let (ifd, wd) = watch(b"/\0", IN_CREATE)?;
            if call_open(c"/child".as_ptr() as u64, O_CREAT | O_WRONLY).is_none() {
                return Err("chrooted create open failed");
            }
            let evs = read_events(ifd);
            match evs.first() {
                Some(e) if e.wd == wd && e.mask & IN_CREATE as u32 != 0 && e.name == "child" => {
                    Ok(())
                }
                _ => Err("chrooted mutation did not reach its inotify watch"),
            }
        })();
        crate::handlers::__test_root_dir_reset();
        result
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_inotify_chroot_resolved_identity
);

// (b) modify a watched file → IN_MODIFY on the watched file (no name).
fn smoke_abi_async_inotify_fire_modify() -> TestResult {
    with_memfs("/ino", "ino", &[("f", b"....")], || {
        let (ifd, wd) = watch(b"/ino/f\0", IN_MODIFY)?;
        // Open the file for writing and write.
        let path = b"/ino/f\0";
        let fd = match call_open(path.as_ptr() as u64, O_WRONLY) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open for write failed"),
        };
        let data = *b"XY";
        if call(Syscall::Write.raw(), a2(fd, data.as_ptr() as u64, 2)) != Some(2) {
            return Err("write failed");
        }
        let evs = read_events(ifd);
        match evs.iter().find(|e| e.mask & IN_MODIFY as u32 != 0) {
            Some(e) if e.wd == wd && e.name.is_empty() => Ok(()),
            _ => Err("expected IN_MODIFY on the watched file"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_inotify_fire_modify);

/// What an object has to be watched for (`i_fsnotify_mask`) is exact across every
/// watch lifecycle edge. A watch on a directory asks for its children as well;
/// `inotify_rm_watch` and the instance's last close take that back; a write to an
/// unwatched sibling queues nothing.
#[cfg(feature = "kernel-test")]
fn smoke_abi_fsnotify_filter_follows_watch_lifetime() -> TestResult {
    with_memfs(
        "/inofast",
        "inofast",
        &[("a", b"...."), ("b", b"....")],
        || {
            use crate::fsnotify::{bits, hooks, mark, object::Object};
            let mask = |path: &str| {
                let inode = hooks::inode_at(path);
                inode.map_or(0, |inode| mark::mask_of(&Object::Inode(inode)))
            };
            let watched =
                |path: &str| mask(path) != 0 || mask("/inofast") & bits::EVENT_ON_CHILD != 0;
            if watched("/inofast/a") || watched("/inofast/b") {
                return Err("files that nobody watches have a mask");
            }
            let (ifd, wd) = watch(b"/inofast/a\0", IN_MODIFY)?;
            if !watched("/inofast/a") || watched("/inofast/b") {
                return Err("a file watch did not mark exactly its object");
            }
            let write = |path: &[u8]| -> Result<(), &'static str> {
                let fd = match call_open(path.as_ptr() as u64, O_WRONLY) {
                    Some(fd) if fd >= 0 => fd as u64,
                    _ => return Err("open for write failed"),
                };
                let data = *b"XY";
                let wrote = call(Syscall::Write.raw(), a2(fd, data.as_ptr() as u64, 2));
                let _ = call(Syscall::Close.raw(), a0(fd));
                if wrote != Some(2) {
                    return Err("write failed");
                }
                Ok(())
            };
            write(b"/inofast/b\0")?;
            if !read_events(ifd).is_empty() {
                return Err("a write to an unwatched sibling queued an event");
            }
            write(b"/inofast/a\0")?;
            match read_events(ifd)
                .iter()
                .find(|e| e.mask & IN_MODIFY as u32 != 0)
            {
                Some(e) if e.wd == wd && e.name.is_empty() => {}
                _ => return Err("IN_MODIFY did not fire on the watched file"),
            }
            if call(Syscall::InotifyRmWatch.raw(), a2(ifd, wd as u64, 0)) != Some(0) {
                return Err("inotify_rm_watch failed");
            }
            if watched("/inofast/a") {
                return Err("inotify_rm_watch left the object marked");
            }
            // A directory watch covers its children (the parent half of the
            // test), and the instance's last close removes it.
            let dir_wd = match call(
                Syscall::InotifyAddWatch.raw(),
                a2(ifd, c"/inofast".as_ptr() as u64, IN_MODIFY),
            ) {
                Some(wd) if wd >= 1 => wd as i32,
                _ => return Err("directory watch failed"),
            };
            if !watched("/inofast/a") || !watched("/inofast/b") {
                return Err("a directory watch did not cover its children");
            }
            write(b"/inofast/b\0")?;
            match read_events(ifd)
                .iter()
                .find(|e| e.mask & IN_MODIFY as u32 != 0)
            {
                Some(e) if e.wd == dir_wd && e.name == "b" => {}
                _ => return Err("a directory watch missed its child's IN_MODIFY"),
            }
            let _ = call(Syscall::Close.raw(), a0(ifd));
            if watched("/inofast/a") || watched("/inofast/b") {
                return Err("closing the instance left its watches marked");
            }
            Ok(())
        },
    )
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/fsnotify_fast",
    smoke_abi_fsnotify_filter_follows_watch_lifetime
);

/// One write reaches a file watch and its directory's watch in the same instance,
/// in descriptor order, the directory's naming the child. A removed watch stops receiving;
/// the path re-added gets a fresh descriptor that does receive, and adding it
/// once more returns that descriptor. A rename reaches both watches the same
/// way, the directory's with IN_MOVED_FROM and the file's with IN_MOVE_SELF.
#[cfg(feature = "kernel-test")]
fn smoke_abi_fsnotify_object_and_parent_watch_index() -> TestResult {
    const IN_MOVE_SELF: u64 = 0x0000_0800;
    with_memfs("/inoidx", "inoidx", &[("f", b"....")], || {
        let mask = IN_MODIFY | IN_MOVED_FROM | IN_MOVE_SELF;
        let (ifd, dir_wd) = watch(b"/inoidx\0", mask)?;
        let add = |path: &[u8]| match call(
            Syscall::InotifyAddWatch.raw(),
            a2(ifd, path.as_ptr() as u64, mask),
        ) {
            Some(wd) if wd >= 1 => Ok(wd as i32),
            _ => Err("inotify_add_watch failed"),
        };
        let modified = || -> Result<alloc::vec::Vec<(i32, alloc::string::String)>, &'static str> {
            let fd = match call_open(c"/inoidx/f".as_ptr() as u64, O_WRONLY) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => return Err("open for write failed"),
            };
            let wrote = call(Syscall::Write.raw(), a2(fd, b"XY".as_ptr() as u64, 2));
            let _ = call(Syscall::Close.raw(), a0(fd));
            if wrote != Some(2) {
                return Err("write failed");
            }
            Ok(read_events(ifd)
                .into_iter()
                .filter(|e| e.mask & IN_MODIFY as u32 != 0)
                .map(|e| (e.wd, e.name))
                .collect())
        };
        let file_wd = add(b"/inoidx/f\0")?;
        if modified()? != [(dir_wd, "f".into()), (file_wd, "".into())] {
            return Err("a write missed the file or its directory watch, or reordered them");
        }
        if call(Syscall::InotifyRmWatch.raw(), a2(ifd, file_wd as u64, 0)) != Some(0) {
            return Err("inotify_rm_watch failed");
        }
        if modified()? != [(dir_wd, "f".into())] {
            return Err("a removed watch still received");
        }
        let again = add(b"/inoidx/f\0")?;
        if again == file_wd || modified()? != [(dir_wd, "f".into()), (again, "".into())] {
            return Err("a re-added watch did not receive under its new descriptor");
        }
        if add(b"/inoidx/f\0")? != again {
            return Err("adding a watched path again did not return its descriptor");
        }
        if call_rename(c"/inoidx/f".as_ptr() as u64, c"/inoidx/g".as_ptr() as u64).unwrap_or(-1) < 0
        {
            return Err("rename failed");
        }
        let moved: alloc::vec::Vec<(i32, u64, alloc::string::String)> = read_events(ifd)
            .into_iter()
            .map(|e| (e.wd, u64::from(e.mask), e.name))
            .collect();
        let _ = call(Syscall::Close.raw(), a0(ifd));
        let want = [
            (dir_wd, IN_MOVED_FROM, alloc::string::String::from("f")),
            (again, IN_MOVE_SELF, alloc::string::String::new()),
        ];
        if moved != want {
            return Err("a rename missed the file or its directory watch");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/fsnotify_fast",
    smoke_abi_fsnotify_object_and_parent_watch_index
);

/// A kernel-side `cgroup.events` transition must traverse the same inotify
/// queue that systemd reads.  Unlike an ordinary file write, moving a task
/// into or out of a cgroup has no syscall write path on which to emit
/// `IN_MODIFY`; cgroupfs therefore calls the filesystem modify notifier.
///
/// Exercise both edges because the populated-to-empty edge is the one a
/// `Type=forking` start job waits for after its parent process exits.
#[cfg(feature = "cgroup")]
fn smoke_abi_async_inotify_cgroup_events_modify() -> TestResult {
    with_setup(|| {
        const PID: u64 = 909_102;
        let dir = b"/sys/fs/cgroup/t_ino_events\0";
        let events = b"/sys/fs/cgroup/t_ino_events/cgroup.events\0";

        // A filesystem-only test may have installed its observation callback
        // earlier in the shared kernel-test image. Restore the production
        // userspace bridge so this test covers actual inotify delivery.
        narf_filesystem::set_modify_notifier(crate::notify_modify_inode);

        narf_filesystem::cgroupfs::task_exited(PID);
        narf_filesystem::cgroupfs::task_released(PID);
        let _ = call_rmdir(dir.as_ptr() as u64);
        if call_mkdir(dir.as_ptr() as u64, 0o755) != Some(0) {
            return Err("mkdir of inotify test cgroup failed");
        }

        let outcome = (|| {
            let (ifd, wd) = watch(events, IN_MODIFY)?;

            narf_filesystem::cgroupfs::attach_by_path("/t_ino_events", PID)
                .map_err(|_| "attaching pid to inotify test cgroup failed")?;
            let populated = read_events(ifd);
            if !populated
                .iter()
                .any(|e| e.wd == wd && e.mask & IN_MODIFY as u32 != 0 && e.name.is_empty())
            {
                return Err("cgroup populated transition did not queue IN_MODIFY");
            }

            // Changes within 10 ms are told together, later (`cgroup_file_notify`).
            let end = narf_time::monotonic_ns() + 11_000_000;
            while narf_time::monotonic_ns() < end {
                core::hint::spin_loop();
            }
            narf_filesystem::cgroupfs::task_exited(PID);
            narf_filesystem::cgroupfs::task_released(PID);
            let empty = read_events(ifd);
            if !empty
                .iter()
                .any(|e| e.wd == wd && e.mask & IN_MODIFY as u32 != 0 && e.name.is_empty())
            {
                return Err("cgroup empty transition did not queue IN_MODIFY");
            }
            Ok(())
        })();

        // Keep the global cgroup hierarchy clean even if an assertion above
        // fails after attaching the synthetic process.
        narf_filesystem::cgroupfs::task_exited(PID);
        narf_filesystem::cgroupfs::task_released(PID);
        let _ = call_rmdir(dir.as_ptr() as u64);
        outcome
    })
}
#[cfg(feature = "cgroup")]
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_inotify_cgroup_events_modify
);

// (c) delete a file in a watched dir → IN_DELETE with the child's name.
fn smoke_abi_async_inotify_fire_delete() -> TestResult {
    with_memfs("/ino", "ino", &[("gone", b"x")], || {
        let (ifd, wd) = watch(b"/ino\0", IN_DELETE)?;
        let path = b"/ino/gone\0";
        if call_unlink(path.as_ptr() as u64).unwrap_or(-1) < 0 {
            return Err("unlink failed");
        }
        let evs = read_events(ifd);
        match evs.iter().find(|e| e.mask & IN_DELETE as u32 != 0) {
            Some(e) if e.wd == wd && e.name == "gone" => Ok(()),
            _ => Err("expected IN_DELETE with name=gone"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_inotify_fire_delete);

// (d) rename within a watched dir → paired IN_MOVED_FROM / IN_MOVED_TO
// carrying the SAME cookie and the old/new leaf names.
fn smoke_abi_async_inotify_fire_rename() -> TestResult {
    with_memfs("/ino", "ino", &[("old", b"x")], || {
        let (ifd, wd) = watch(b"/ino\0", IN_MOVED_FROM | IN_MOVED_TO)?;
        let old = b"/ino/old\0";
        let new = b"/ino/new\0";
        if call_rename(old.as_ptr() as u64, new.as_ptr() as u64).unwrap_or(-1) < 0 {
            return Err("rename failed");
        }
        let evs = read_events(ifd);
        let from = evs.iter().find(|e| e.mask & IN_MOVED_FROM as u32 != 0);
        let to = evs.iter().find(|e| e.mask & IN_MOVED_TO as u32 != 0);
        match (from, to) {
            (Some(f), Some(t))
                if f.wd == wd
                    && t.wd == wd
                    && f.name == "old"
                    && t.name == "new"
                    && f.cookie != 0
                    && f.cookie == t.cookie =>
            {
                Ok(())
            }
            _ => Err("expected paired IN_MOVED_FROM/IN_MOVED_TO with a shared cookie"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_inotify_fire_rename);

// (e) poll(2) on the inotify fd is NOT readable while the queue is empty
// and BECOMES readable after a watched mutation queues an event.
fn smoke_abi_async_inotify_poll_readiness() -> TestResult {
    with_memfs("/ino", "ino", &[], || {
        let (ifd, _wd) = watch(b"/ino\0", IN_CREATE)?;
        // pollfd { fd: ifd, events: POLLIN(0x1), revents: 0 } — 8 bytes.
        let mut pfd = [0u8; 8];
        pfd[0..4].copy_from_slice(&(ifd as i32).to_ne_bytes());
        pfd[4..6].copy_from_slice(&0x1u16.to_ne_bytes());
        // Empty queue → poll(timeout=0) reports 0 ready.
        if call(Syscall::Poll.raw(), a2(pfd.as_mut_ptr() as u64, 1, 0)) != Some(0) {
            return Err("empty inotify fd should not be readable");
        }
        // Queue an event, then poll must report 1 ready with POLLIN set.
        let path = b"/ino/x\0";
        if call_open(path.as_ptr() as u64, O_CREAT | O_WRONLY).is_none() {
            return Err("create open failed");
        }
        pfd[6..8].copy_from_slice(&0u16.to_ne_bytes()); // clear revents
        match call(Syscall::Poll.raw(), a2(pfd.as_mut_ptr() as u64, 1, 0)) {
            Some(1) if u16::from_ne_bytes(pfd[6..8].try_into().unwrap()) & 0x1 != 0 => Ok(()),
            _ => Err("queued inotify fd should be POLLIN-readable"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_inotify_poll_readiness);

/// Qt probes a ready inotify fd with `FIONREAD` before allocating its read
/// buffer. The count must cover exactly the queued serialized records; an
/// ENOTTY or zero count leaves a genuine POLLIN level unconsumed and turns the
/// caller's ppoll/ioctl loop into a CPU spin.
fn smoke_abi_async_inotify_fionread() -> TestResult {
    with_memfs("/ino", "ino", &[], || {
        const FIONREAD: u64 = 0x541b;
        let (ifd, _wd) = watch(b"/ino\0", IN_CREATE)?;
        if call_open(c"/ino/x".as_ptr() as u64, O_CREAT | O_WRONLY).is_none() {
            return Err("create open failed");
        }
        let mut available = -1i32;
        if call(
            Syscall::Ioctl.raw(),
            a2(ifd, FIONREAD, (&mut available as *mut i32) as u64),
        ) != Some(0)
            || available <= 0
        {
            return Err("FIONREAD did not report queued inotify bytes");
        }
        let mut buf = [0u8; 128];
        let read = call(
            Syscall::Read.raw(),
            a2(ifd, buf.as_mut_ptr() as u64, buf.len() as u64),
        );
        if read != Some(available as i64) {
            return Err("FIONREAD count did not match the drained inotify stream");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_inotify_fionread);

/// Linux's inotify file operations expose only FIONREAD plus the optional
/// checkpoint/restore cursor setter. The latter takes an integer directly in
/// the ioctl argument despite its `_IOW` encoding; the next new watch must use
/// the requested descriptor. Zero and values beyond a signed `int` are EINVAL.
fn smoke_abi_async_inotify_setnextwd() -> TestResult {
    with_memfs("/ino", "ino", &[], || {
        const FIONBIO: u64 = 0x5421;
        const F_GETFL: u64 = 3;
        const O_NONBLOCK: i64 = 0o4000;
        const INOTIFY_IOC_SETNEXTWD: u64 = 0x4004_4900;
        let ifd = match call(Syscall::InotifyInit1.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("inotify_init1 failed"),
        };
        // FIONBIO is handled by the generic VFS ioctl layer before the
        // inotify file operation. Exercise it on the actual inotify fd,
        // rather than relying solely on the equivalent pipe coverage.
        let mut nonblocking = 1i32;
        if call(
            Syscall::Ioctl.raw(),
            a2(ifd, FIONBIO, (&mut nonblocking as *mut i32) as u64),
        ) != Some(0)
        {
            return Err("FIONBIO(1) on inotify was not 0");
        }
        if !matches!(
            call(Syscall::Fcntl.raw(), a2(ifd, F_GETFL, 0)),
            Some(flags) if flags & O_NONBLOCK != 0
        ) {
            return Err("FIONBIO(1) did not set O_NONBLOCK on inotify");
        }
        nonblocking = 0;
        if call(
            Syscall::Ioctl.raw(),
            a2(ifd, FIONBIO, (&mut nonblocking as *mut i32) as u64),
        ) != Some(0)
        {
            return Err("FIONBIO(0) on inotify was not 0");
        }
        if !matches!(
            call(Syscall::Fcntl.raw(), a2(ifd, F_GETFL, 0)),
            Some(flags) if flags & O_NONBLOCK == 0
        ) {
            return Err("FIONBIO(0) did not clear O_NONBLOCK on inotify");
        }
        if call(Syscall::Ioctl.raw(), a2(ifd, INOTIFY_IOC_SETNEXTWD, 77)) != Some(0) {
            return Err("INOTIFY_IOC_SETNEXTWD failed");
        }
        let wd = call(
            Syscall::InotifyAddWatch.raw(),
            a2(ifd, c"/ino".as_ptr() as u64, IN_CREATE),
        );
        if wd != Some(77) {
            return Err("SETNEXTWD did not select the requested watch descriptor");
        }
        if call_open(c"/ino/second".as_ptr() as u64, O_CREAT | O_WRONLY).is_none() {
            return Err("create second watched file failed");
        }
        // Starting from an occupied cursor must skip the existing watch and
        // allocate cyclically, as Linux's idr_alloc_cyclic does.
        if call(Syscall::Ioctl.raw(), a2(ifd, INOTIFY_IOC_SETNEXTWD, 77)) != Some(0)
            || call(
                Syscall::InotifyAddWatch.raw(),
                a2(ifd, c"/ino/second".as_ptr() as u64, IN_CREATE),
            ) != Some(78)
        {
            return Err("SETNEXTWD did not skip an occupied watch descriptor");
        }
        for invalid in [0, i32::MAX as u64 + 1] {
            if call(
                Syscall::Ioctl.raw(),
                a2(ifd, INOTIFY_IOC_SETNEXTWD, invalid),
            ) != Some(EINVAL)
            {
                return Err("SETNEXTWD invalid cursor was not EINVAL");
            }
        }
        if call(Syscall::Ioctl.raw(), a2(ifd, 0xdead_beef, 0)) != Some(-25) {
            return Err("unknown inotify ioctl was not ENOTTY");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_inotify_setnextwd);

fn smoke_abi_async_inotify_epollet_hidden_refill() -> TestResult {
    with_memfs("/ino", "ino", &[], || {
        let (ifd, _wd) = watch(b"/ino\0", IN_CREATE)?;
        let epfd = call(Syscall::EpollCreate.raw(), a0(0))
            .filter(|fd| *fd >= 0)
            .ok_or("epoll_create1 failed")? as u64;
        let mut event = [0u8; 12];
        event[0..4].copy_from_slice(&(0x1u32 | (1u32 << 31)).to_ne_bytes());
        event[4..12].copy_from_slice(&ifd.to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            a3(epfd, 1, ifd, event.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("epoll_ctl(ADD inotify EPOLLET) failed");
        }
        let mut out = [0u8; 12];

        if call_open(c"/ino/first".as_ptr() as u64, O_CREAT | O_WRONLY).is_none()
            || call(
                Syscall::EpollWait.raw(),
                a3(epfd, out.as_mut_ptr() as u64, 1, 0),
            ) != Some(1)
        {
            return Err("initial inotify edge was not delivered");
        }
        if read_events(ifd).is_empty() {
            return Err("failed to drain first inotify event");
        }
        // Refill before epoll gets a chance to observe the empty queue.
        if call_open(c"/ino/second".as_ptr() as u64, O_CREAT | O_WRONLY).is_none()
            || call(
                Syscall::EpollWait.raw(),
                a3(epfd, out.as_mut_ptr() as u64, 1, 0),
            ) != Some(1)
        {
            return Err("EPOLLET lost hidden inotify refill edge");
        }
        if call(
            Syscall::EpollWait.raw(),
            a3(epfd, out.as_mut_ptr() as u64, 1, 0),
        ) != Some(0)
        {
            return Err("inotify refill edge was delivered more than once");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_inotify_epollet_hidden_refill
);

// (f) IN_ATTRIB — a chmod on a watched file queues an attribute event.
fn smoke_abi_async_inotify_fire_attrib() -> TestResult {
    with_memfs("/ino", "ino", &[("f", b"x")], || {
        const IN_ATTRIB: u64 = 0x0000_0004;
        const AT_FDCWD: u64 = 0xffff_ffff_ffff_ff9c;
        let (ifd, wd) = watch(b"/ino/f\0", IN_ATTRIB)?;
        let path = b"/ino/f\0";
        // fchmodat(AT_FDCWD, path, 0o600, 0) routes to sys_fchmodat.
        if call(
            Syscall::Fchmodat.raw(),
            a3(AT_FDCWD, path.as_ptr() as u64, 0o600, 0),
        )
        .unwrap_or(-1)
            < 0
        {
            return Err("fchmodat failed");
        }
        let evs = read_events(ifd);
        match evs.iter().find(|e| e.mask & IN_ATTRIB as u32 != 0) {
            Some(e) if e.wd == wd => Ok(()),
            _ => Err("expected IN_ATTRIB on the watched file"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_inotify_fire_attrib);

// ════════════════════════════════════════════════════════════════════
// fanotify_init(2) — sys_fanotify_init(flags, event_f_flags)
//
// Creates a group + installs an fd. No reachable error path in the
// harness, so positive-only.
// ════════════════════════════════════════════════════════════════════

fn smoke_abi_async_fanotify_init_pos() -> TestResult {
    with_setup(|| {
        // fanotify_init(0, 0) → a non-negative group fd.
        match call(Syscall::FanotifyInit.raw(), a1(0, 0)) {
            Some(fd) if fd >= 0 => Ok(()),
            _ => Err("fanotify_init(0,0) should return an fd"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_fanotify_init_pos);

fn smoke_abi_async_fanotify_init_cloexec() -> TestResult {
    with_setup(|| {
        // fanotify_init(FAN_CLOEXEC=0x1, 0) also yields a valid fd.
        match call(Syscall::FanotifyInit.raw(), a1(0x1, 0)) {
            Some(fd) if fd >= 0 => Ok(()),
            _ => Err("fanotify_init(FAN_CLOEXEC,0) should return an fd"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_fanotify_init_cloexec);

// ════════════════════════════════════════════════════════════════════
// fanotify_mark(2) — sys_fanotify_mark(fd, flags, mask, dirfd, path)
//
// FAN_MARK_ADD (0x1) stores an inode mark on an existing path (→ 0). A bad
// fd → -EBADF; an open non-fanotify fd → -EINVAL.
// ════════════════════════════════════════════════════════════════════

const FAN_MARK_ADD: u64 = 0x1;

fn smoke_abi_async_fanotify_mark_pos() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        let fd = match call(Syscall::FanotifyInit.raw(), a1(0, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("fanotify_init failed"),
        };
        // fanotify_mark(fd, FAN_MARK_ADD, FAN_MODIFY=0x2, AT_FDCWD, "/abi/f") → 0.
        let path = b"/abi/f\0";
        let args = SyscallArgs {
            arg0: fd,
            arg1: FAN_MARK_ADD,
            arg2: 0x2,
            arg3: 0,
            arg4: path.as_ptr() as u64,
            arg5: 0,
        };
        match call(Syscall::FanotifyMark.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("fanotify_mark(ADD) should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_fanotify_mark_pos);

fn smoke_abi_async_fanotify_mark_neg() -> TestResult {
    with_setup(|| {
        // fd 999 is not a fanotify group → -EBADF.
        let path = b"/abi/f\0";
        let args = SyscallArgs {
            arg0: 999,
            arg1: FAN_MARK_ADD,
            arg2: 0x2,
            arg3: 0,
            arg4: path.as_ptr() as u64,
            arg5: 0,
        };
        match call(Syscall::FanotifyMark.raw(), args) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("fanotify_mark on a bad fd must return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_fanotify_mark_neg);

/// `do_fanotify_mark` errno shape (probed on Linux 6.18): argument checks
/// precede the fd (-EINVAL even on a bad fd), a missing name is -ENOENT, and
/// removing a mark that was never added is -ENOENT (was -EINVAL).
fn smoke_abi_async_fanotify_mark_errno_order() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"x")], || {
        const FAN_MARK_REMOVE: u64 = 0x2;
        let mark = |fd: u64, flags: u64, mask: u64, path: &[u8]| {
            call(
                Syscall::FanotifyMark.raw(),
                SyscallArgs {
                    arg0: fd,
                    arg1: flags,
                    arg2: mask,
                    arg3: (-100i64) as u64,
                    arg4: path.as_ptr() as u64,
                    arg5: 0,
                },
            )
        };
        let f = b"/abi/f\0";
        if mark(999, FAN_MARK_ADD, 0, f) != Some(EINVAL) {
            return Err("FAN_MARK_ADD with mask 0 on a bad fd must be -EINVAL");
        }
        if mark(999, 0, 0x2, f) != Some(EINVAL) {
            return Err("fanotify_mark with no command on a bad fd must be -EINVAL");
        }
        let fan = match call(Syscall::FanotifyInit.raw(), a1(0, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("fanotify_init failed"),
        };
        if mark(fan, FAN_MARK_ADD, 0x2, b"/abi/nope\0") != Some(ENOENT) {
            return Err("marking a missing path must be -ENOENT");
        }
        if mark(fan, FAN_MARK_REMOVE, 0x2, f) != Some(ENOENT) {
            return Err("removing an absent mark must be -ENOENT");
        }
        // Unknown fanotify_init flag bits are -EINVAL.
        if call(Syscall::FanotifyInit.raw(), a1(0x8000_0000, 0)) != Some(EINVAL) {
            return Err("fanotify_init with an unknown flag must be -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_fanotify_mark_errno_order
);

fn smoke_abi_async_fanotify_read_efault_does_not_publish_fd() -> TestResult {
    with_memfs("/fan", "fan", &[("f", b"x")], || {
        let fanfd = match call(Syscall::FanotifyInit.raw(), a1(0, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("fanotify_init failed"),
        };
        let path = b"/fan/f\0";
        let mark = SyscallArgs {
            arg0: fanfd,
            arg1: FAN_MARK_ADD,
            arg2: 0x2, // FAN_MODIFY
            arg3: 0,
            arg4: path.as_ptr() as u64,
            arg5: 0,
        };
        if call(Syscall::FanotifyMark.raw(), mark) != Some(0) {
            return Err("fanotify_mark failed");
        }
        let filefd = match call_open(path.as_ptr() as u64, crate::fd::O_RDWR as u64) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("fanotify target open failed"),
        };
        let byte = [b'y'];
        if call(Syscall::Write.raw(), a2(filefd, byte.as_ptr() as u64, 1)) != Some(1) {
            return Err("fanotify target write failed");
        }

        let task = crate::handlers::current_task_id();
        let before = crate::fd::with_table(task, |table| table.open_fd_numbers().len())
            .ok_or("missing fd table")?;
        // 0x1000 passes the range-shape check but is unmapped, so the guarded
        // copy faults only after fanotify has selected the queued event.
        match call_raw(Syscall::Read.raw(), a2(fanfd, 0x1000, 24)) {
            r if r.status == SyscallReturn::OK && r.value as i64 == -14 => {}
            _ => return Err("fanotify read to unmapped user buffer was not EFAULT"),
        }
        let after = crate::fd::with_table(task, |table| table.open_fd_numbers().len())
            .ok_or("missing fd table after fanotify read")?;
        if after != before {
            return Err("fanotify EFAULT published/leaked an object fd");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_fanotify_read_efault_does_not_publish_fd
);

const FAN_OPEN: u64 = 0x20;
const FAN_REPORT_FID: u64 = 0x200;

fn fan_group(flags: u64) -> Result<u64, &'static str> {
    match call(Syscall::FanotifyInit.raw(), a1(flags, 0)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("fanotify_init failed"),
    }
}

/// `fanotify_mark(group, FAN_MARK_ADD, FAN_OPEN, dirfd, path)`; no path marks
/// what `dirfd` refers to.
fn fan_mark_open(group: u64, dirfd: u64, path: Option<&[u8]>) -> Option<i64> {
    call(
        Syscall::FanotifyMark.raw(),
        SyscallArgs {
            arg0: group,
            arg1: FAN_MARK_ADD,
            arg2: FAN_OPEN,
            arg3: dirfd,
            arg4: path.map_or(0, |path| path.as_ptr() as u64),
            arg5: 0,
        },
    )
}

/// Read one FAN_OPEN event of `group`; its descriptor. What reports file ids has
/// one after the metadata.
fn fan_event_fd(group: u64) -> Result<i32, &'static str> {
    let mut event = [0u8; 64];
    let args = a2(group, event.as_mut_ptr() as u64, event.len() as u64);
    if call(Syscall::Read.raw(), args).is_none_or(|read| read < 24) {
        return Err("a queued fanotify event was not read");
    }
    if u64::from_ne_bytes(event[8..16].try_into().unwrap()) != FAN_OPEN {
        return Err("the event is not the one the mark asked for");
    }
    Ok(i32::from_ne_bytes(event[16..20].try_into().unwrap()))
}

fn open_path(path: &[u8], flags: u32) -> Result<u64, &'static str> {
    match call_open(path.as_ptr() as u64, u64::from(flags)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("open failed"),
    }
}

/// Become an ordinary user, until `__test_uidgid_reset`.
fn drop_to_user(uid: u32) {
    let task = crate::handlers::current_task_id();
    crate::handlers::__test_set_fsids(task, uid, uid);
    crate::handlers::__test_set_caps(task, 0, 0);
}

/// An event's descriptor is of the object that was marked, whatever its path
/// leads to by the time the event is read.
fn smoke_abi_async_fanotify_descriptor_is_the_marked_object() -> TestResult {
    with_memfs("/fano", "fano", &[("f", b"mark"), ("g", b"else")], || {
        let path = b"/fano/f\0";
        let group = fan_group(0)?;
        if fan_mark_open(group, AT_FDCWD, Some(path)) != Some(0) {
            return Err("fanotify_mark failed");
        }
        let _opened = open_path(path, 0)?;
        if call_unlink(path.as_ptr() as u64) != Some(0)
            || call_symlink(c"/fano/g".as_ptr() as u64, path.as_ptr() as u64) != Some(0)
        {
            return Err("could not put a link in the marked file's place");
        }
        let fd = fan_event_fd(group)?;
        if fd < 0 {
            return Err("a privileged group's event must carry a descriptor");
        }
        let mut buf = [0u8; 8];
        let read = call(
            Syscall::Read.raw(),
            a2(fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
        );
        if read != Some(4) || &buf[..4] != b"mark" {
            return Err("the event's descriptor is not of the marked file");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_fanotify_descriptor_is_the_marked_object
);

/// A group that reports file ids gets no descriptors (`FAN_NOFD`), and an
/// unprivileged caller can make no other group.
fn smoke_abi_async_fanotify_fid_group_gets_no_descriptor() -> TestResult {
    let result = with_memfs("/fanu", "fanu", &[("f", b"x")], || {
        let path = b"/fanu/f\0";
        let privileged = fan_group(FAN_REPORT_FID)?;
        drop_to_user(958);
        if call(Syscall::FanotifyInit.raw(), a1(0, 0)) != Some(EPERM) {
            return Err("an unprivileged group without file ids must be EPERM");
        }
        let unprivileged = fan_group(FAN_REPORT_FID)?;
        for group in [privileged, unprivileged] {
            if fan_mark_open(group, AT_FDCWD, Some(path)) != Some(0) {
                return Err("marking a readable file failed");
            }
        }
        let _opened = open_path(path, 0)?;
        for group in [privileged, unprivileged] {
            if fan_event_fd(group)? != -1 {
                return Err("an event of a file-id group must say FAN_NOFD");
            }
        }
        Ok(())
    });
    crate::handlers::__test_uidgid_reset();
    result
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_fanotify_fid_group_gets_no_descriptor
);

/// `fanotify_find_path`: a mark needs read permission on the object also when
/// a descriptor names it, and an `O_PATH` descriptor names none.
fn smoke_abi_async_fanotify_mark_by_descriptor_asks_for_read() -> TestResult {
    let result = with_memfs("/fanp", "fanp", &[("f", b"x"), ("g", b"x")], || {
        if call_chmod(c"/fanp/f".as_ptr() as u64, 0o600) != Some(0) {
            return Err("chmod setup failed");
        }
        let private = open_path(b"/fanp/f\0", 0)?;
        let public = open_path(b"/fanp/g\0", 0)?;
        let path_only = open_path(b"/fanp/g\0", crate::fd::O_PATH)?;
        drop_to_user(959);
        let group = fan_group(FAN_REPORT_FID)?;
        for (dirfd, expected) in [(private, EACCES), (path_only, EBADF), (public, 0)] {
            if fan_mark_open(group, dirfd, None) != Some(expected) {
                return Err("a mark by descriptor answered with the wrong errno");
            }
        }
        Ok(())
    });
    crate::handlers::__test_uidgid_reset();
    result
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_fanotify_mark_by_descriptor_asks_for_read
);

/// `may_open` is asked again when a file that no path leads to is opened
/// through its descriptor: here one that a fanotify event handed out for a file that
/// was removed. A memfd is in no directory and stays open to whoever holds it.
fn smoke_abi_async_unnamed_file_reopen_asks_the_inode() -> TestResult {
    let result = with_memfs("/fanr", "fanr", &[("f", b"x")], || {
        let reopen = |fd: u64, flags: u32| {
            let link = alloc::format!("/proc/self/fd/{fd}\0");
            call_open(link.as_ptr() as u64, u64::from(flags))
        };
        let path = b"/fanr/f\0";
        let group = fan_group(0)?;
        if call_chmod(path.as_ptr() as u64, 0o644) != Some(0)
            || fan_mark_open(group, AT_FDCWD, Some(path)) != Some(0)
        {
            return Err("fanotify_mark failed");
        }
        let _opened = open_path(path, 0)?;
        if call_unlink(path.as_ptr() as u64) != Some(0) {
            return Err("unlink failed");
        }
        let fd = match fan_event_fd(group)? {
            fd if fd >= 0 => fd as u64,
            _ => return Err("a privileged group's event must carry a descriptor"),
        };
        if !matches!(reopen(fd, crate::fd::O_RDWR), Some(new) if new >= 0) {
            return Err("a privileged reopen for writing failed");
        }
        drop_to_user(960);
        if !matches!(reopen(fd, 0), Some(new) if new >= 0) {
            return Err("a readable file could not be reopened for reading");
        }
        for flags in [crate::fd::O_RDWR, crate::fd::O_WRONLY] {
            if reopen(fd, flags) != Some(EACCES) {
                return Err("reopening for writing must ask for write permission");
            }
        }
        let memfd = match call(Syscall::MemfdCreate.raw(), a1(c"m".as_ptr() as u64, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("memfd_create failed"),
        };
        if !matches!(reopen(memfd, crate::fd::O_RDWR), Some(new) if new >= 0) {
            return Err("a memfd could not be reopened by its holder");
        }
        Ok(())
    });
    crate::handlers::__test_uidgid_reset();
    result
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_unnamed_file_reopen_asks_the_inode
);

/// So it is when `.` below the descriptor of a detached mount opens its root
/// for reading. `O_PATH` opens nothing and asks nothing.
fn smoke_abi_async_detached_mount_reopen_asks_the_inode() -> TestResult {
    const OPEN_TREE_CLONE: u64 = 1;
    const O_DIRECTORY: u64 = 0o200_000;
    let result = with_memfs("/fand", "fand", &[("f", b"x")], || {
        let path = c"/fand/d".as_ptr() as u64;
        if call_mkdir(path, 0o700) != Some(0) {
            return Err("mkdir setup failed");
        }
        let tree = match call(Syscall::OpenTree.raw(), a2(AT_FDCWD, path, OPEN_TREE_CLONE)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open_tree(OPEN_TREE_CLONE) failed"),
        };
        let reopen = |flags: u64| {
            let dot = c".".as_ptr() as u64;
            call(Syscall::Openat.raw(), a3(tree, dot, O_DIRECTORY | flags, 0))
        };
        if !matches!(reopen(0), Some(fd) if fd >= 0) {
            return Err("the owner could not reopen a detached directory");
        }
        drop_to_user(961);
        if reopen(0) != Some(EACCES) {
            return Err("reopening a detached directory must ask for read permission");
        }
        if !matches!(reopen(u64::from(crate::fd::O_PATH)), Some(fd) if fd >= 0) {
            return Err("an O_PATH reopen of a detached directory failed");
        }
        Ok(())
    });
    crate::handlers::__test_uidgid_reset();
    result
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_detached_mount_reopen_asks_the_inode
);

// ─────────────────────────────────────────────────────────────────────
// CLASS TEST: every futex entry point treats a null user word alike
//
// `get_futex_key` resolves every futex address before the operation runs.
// `access_ok` lets a null address through, because it is in user space. A
// shared op then looks up the page there and fails with -EFAULT. A private op
// keys on the address alone, so it only fails once it reads the word: a wait
// and a compare do. A wake and a plain requeue (`cmpval` NULL) do not: they
// find nobody and return 0.
//
// NARF had its own shortcut for a null word in THREE places (the classic
// FUTEX_WAIT arm, the shared `futex_block` the FUTEX2 path uses, and
// `futex_wake`'s zero-count arm), each added separately and each justified by
// its own comment. Fixing one left the others, because nothing tied them
// together.
//
// This test is that tie. It enumerates every futex entry point rather than
// spot-checking one, so a new op — or a new shortcut added to an existing
// one — fails here rather than shipping a fourth copy of the same bug.
// ─────────────────────────────────────────────────────────────────────

fn smoke_abi_async_futex_null_word() -> TestResult {
    with_setup(|| {
        // A shared op looks the page up in the caller's address space.
        install_test_address_space()?;
        // `futex(uaddr, op, ...)` — every op that takes a user word, with
        // and without the PRIVATE bit, since the private path is a separate
        // branch in the handler.
        //
        // arg5 carries a NON-ZERO bitset for all of them. `futex_wake`
        // opens `if (!bitset) return -EINVAL;` BEFORE get_futex_key, so a
        // zero bitset masks the fault under EINVAL and the loop would pass
        // without testing anything. It did exactly that on the first run —
        // the ordering claim is load-bearing, not decorative.
        for base in [
            FUTEX_WAIT,
            FUTEX_WAKE,
            FUTEX_REQUEUE,
            FUTEX_CMP_REQUEUE,
            FUTEX_WAIT_BITSET,
            FUTEX_WAKE_BITSET,
        ] {
            for op in [base, base | FUTEX_PRIVATE] {
                let args = SyscallArgs {
                    arg0: 0,
                    arg1: op,
                    arg2: 1,
                    arg3: 0,
                    arg4: 0,
                    arg5: FUTEX_BITSET_MATCH_ANY,
                };
                // `futex_wake` never reads the word, and `futex_requeue`
                // does only to compare it.
                let unread = op & FUTEX_PRIVATE != 0
                    && matches!(base, FUTEX_WAKE | FUTEX_WAKE_BITSET | FUTEX_REQUEUE);
                let want = if unread { 0 } else { EFAULT };
                match call(Syscall::Futex.raw(), args) {
                    Some(v) if v == want => {}
                    Some(0) => return Err("a futex op accepted a null word and reported success"),
                    _ if unread => return Err(
                        "a private wake or requeue on a null word must find nobody and return 0",
                    ),
                    _ => return Err("a futex op on a null word did not report -EFAULT"),
                }
            }
        }

        // The inverse of that ordering, pinned so it cannot drift: a zero
        // bitset IS -EINVAL, and it outranks the bad address.
        let zero_bitset = SyscallArgs {
            arg0: 0,
            arg1: FUTEX_WAIT_BITSET,
            arg2: 1,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        };
        match call(Syscall::Futex.raw(), zero_bitset) {
            Some(-22) => {}
            Some(v) if v == EFAULT => {
                return Err("a null address outranked the zero-bitset EINVAL")
            }
            _ => return Err("FUTEX_WAIT_BITSET with a zero bitset should be -EINVAL"),
        }

        // The futex2 syscalls reach a different code path (the shared
        // `futex_block`), which is precisely why fixing the classic arm
        // alone left this half broken.
        if futex2_wait(0, 0, FUTEX_BITSET_MATCH_ANY, FUTEX2_SIZE_U32, 0, 0) != Some(EFAULT) {
            return Err("futex_wait(NULL) must be -EFAULT");
        }
        match call(
            Syscall::FutexWake.raw(),
            a3(0, FUTEX_BITSET_MATCH_ANY, 1, FUTEX2_SIZE_U32),
        ) {
            Some(v) if v == EFAULT => {}
            _ => return Err("futex_wake(NULL) must be -EFAULT"),
        }
        // Private, it keys on the address alone, as the classic op does.
        if call(
            Syscall::FutexWake.raw(),
            a3(
                0,
                FUTEX_BITSET_MATCH_ANY,
                1,
                FUTEX2_SIZE_U32 | FUTEX_PRIVATE,
            ),
        ) != Some(0)
        {
            return Err("a private futex_wake(NULL) must wake nobody and return 0");
        }

        // And a zero count must NOT excuse the null address: Linux resolves
        // the key first and only then honours the FLAGS_STRICT shortcut, so
        // the count cannot mask a bad pointer. This is the exact inversion
        // the old `nr == 0 || uaddr == 0` arm had.
        match call(
            Syscall::FutexWake.raw(),
            a3(0, FUTEX_BITSET_MATCH_ANY, 0, FUTEX2_SIZE_U32),
        ) {
            Some(v) if v == EFAULT => Ok(()),
            Some(0) => Err("a zero wake count masked a null futex address"),
            _ => Err("futex_wake(NULL, nr=0) must be -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi/async", smoke_abi_async_futex_null_word);

fn smoke_abi_async_futex_valid_word_still_works() -> TestResult {
    with_setup(|| {
        // The other half of the class: making null faulting must not make
        // every futex call fault. A real word still behaves.
        let word: u32 = 0xAAAA;
        let uaddr = &word as *const u32 as u64;

        // A mismatched value is -EAGAIN, not -EFAULT.
        match call(Syscall::Futex.raw(), a3(uaddr, FUTEX_WAIT, 0x1234, 0)) {
            Some(-11) => {}
            Some(-14) => return Err("a valid futex word reported -EFAULT"),
            _ => return Err("FUTEX_WAIT on a mismatched word should be -EAGAIN"),
        }
        // A wake on a real word with nobody parked reports 0 woken.
        match call(Syscall::Futex.raw(), a3(uaddr, FUTEX_WAKE, 1, 0)) {
            Some(0) => Ok(()),
            Some(-14) => Err("a valid futex word reported -EFAULT on wake"),
            _ => Err("FUTEX_WAKE on a real word should report 0 waiters"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_futex_valid_word_still_works
);

// `fs.inotify.max_queued_events` bounds the per-instance queue.
//
// The queue was a plain `VecDeque` with no length check, so the knob capped
// nothing and a watched path under churn grew it without limit while the
// reader was away. Linux drops the event at the ceiling and queues one
// `IN_Q_OVERFLOW` record (wd = -1, no name) in its place, so a reader learns
// its stream has a hole rather than losing events silently.
//
// Linux ref: `fsnotify_add_event()` in fs/notify/notification.c.
fn smoke_abi_async_inotify_max_queued_events_overflows() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_filesystem::procfs::sys_fs::INOTIFY_MAX_QUEUED_EVENTS;

    const IN_Q_OVERFLOW: u32 = 0x0000_4000;

    with_memfs("/inoq", "inoq", &[("f", b"...."), ("g", b"....")], || {
        let restore = INOTIFY_MAX_QUEUED_EVENTS.load(Ordering::Relaxed);
        INOTIFY_MAX_QUEUED_EVENTS.store(2, Ordering::Relaxed);

        let result = (|| {
            let (ifd, _) = watch(b"/inoq/f\0", IN_MODIFY)?;
            let other = a2(ifd, c"/inoq/g".as_ptr() as u64, IN_MODIFY);
            if call(Syscall::InotifyAddWatch.raw(), other).is_none_or(|wd| wd < 1) {
                return Err("inotify_add_watch failed");
            }
            let open = |path: &[u8]| match call_open(path.as_ptr() as u64, O_WRONLY) {
                Some(fd) if fd >= 0 => Ok(fd as u64),
                _ => Err("open for write failed"),
            };
            let files = [open(b"/inoq/f\0")?, open(b"/inoq/g\0")?];
            // Six writes against a ceiling of two, to each file in turn: two in a row
            // to the same one are a single event.
            let data = *b"XY";
            for fd in files.into_iter().cycle().take(6) {
                if call(Syscall::Write.raw(), a2(fd, data.as_ptr() as u64, 2)) != Some(2) {
                    return Err("write failed");
                }
            }

            let evs = read_events(ifd);
            let overflow = evs
                .iter()
                .filter(|e| e.mask & IN_Q_OVERFLOW != 0)
                .collect::<alloc::vec::Vec<_>>();
            let real = evs
                .iter()
                .filter(|e| e.mask & IN_MODIFY as u32 != 0)
                .count();

            if real > 2 {
                return Err("queue grew past fs.inotify.max_queued_events");
            }
            if real == 0 {
                return Err("no events queued at all");
            }
            if overflow.len() != 1 {
                return Err("expected exactly one IN_Q_OVERFLOW record");
            }
            // Linux reports the overflow against no watch, with no name.
            if overflow[0].wd != -1 {
                return Err("IN_Q_OVERFLOW did not carry wd = -1");
            }
            if !overflow[0].name.is_empty() {
                return Err("IN_Q_OVERFLOW carried a name");
            }
            Ok(())
        })();

        INOTIFY_MAX_QUEUED_EVENTS.store(restore, Ordering::Relaxed);
        result
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_inotify_max_queued_events_overflows
);

// `fs.aio-max-nr` bounds the sum of every live AIO context's nr_events.
//
// The reservation was stored per context and never read — the field was
// literally named `_nr_events` — so the knob bounded nothing and a task could
// mint contexts reserving any number of events. Linux keeps a global `aio_nr`
// against the ceiling and answers EAGAIN from `io_setup` when a new context
// would push the total over.
//
// Linux ref: `ioctx_alloc()` in fs/aio.c.
fn smoke_abi_async_aio_max_nr_limits_contexts() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_filesystem::procfs::sys_fs::AIO_MAX_NR;

    with_setup(|| {
        let restore = AIO_MAX_NR.load(Ordering::Relaxed);
        // Earlier cases may still hold contexts, and their reservations are
        // legitimately charged, so the ceiling has to be set relative to the
        // live total rather than to an absolute the suite order decides.
        let base = crate::handlers::aio_test_nr();
        AIO_MAX_NR.store(base + 64, Ordering::Relaxed);

        let mut id: u64 = 0;
        let setup = |nr: u64, out: &mut u64| {
            *out = 0;
            call(Syscall::IoSetup.raw(), a1(nr, out as *mut u64 as u64))
        };

        // Half the ceiling is fine.
        let first = setup(32, &mut id) == Some(0);
        let first_id = id;
        // The rest of it is fine too.
        let mut id2: u64 = 0;
        let second = setup(32, &mut id2) == Some(0);
        // One more event now exceeds it.
        let mut id3: u64 = 0;
        let refused = setup(1, &mut id3) == Some(EAGAIN);

        // Destroying a context refunds its reservation, so the same request
        // succeeds afterwards — the counter tracks live contexts, not a
        // high-water mark.
        let destroyed = call(Syscall::IoDestroy.raw(), a0(first_id)) == Some(0);
        let mut id4: u64 = 0;
        let after_refund = setup(32, &mut id4) == Some(0);

        let _ = call(Syscall::IoDestroy.raw(), a0(id2));
        let _ = call(Syscall::IoDestroy.raw(), a0(id4));
        AIO_MAX_NR.store(restore, Ordering::Relaxed);

        if !first || !second {
            return Err("io_setup within fs.aio-max-nr was refused");
        }
        if !refused {
            return Err("io_setup past fs.aio-max-nr was not -EAGAIN");
        }
        if !destroyed {
            return Err("io_destroy failed");
        }
        if !after_refund {
            return Err("io_destroy did not refund its aio-max-nr reservation");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_aio_max_nr_limits_contexts
);

/// inotify close events follow Linux's `fsnotify_close`, sent from `__fput`
/// when the LAST reference to the open file description goes: IN_CLOSE_WRITE
/// only for a description opened for writing (FMODE_WRITE), IN_CLOSE_NOWRITE
/// otherwise, and nothing for an O_PATH description (FMODE_NONOTIFY). NARF sent
/// IN_CLOSE_WRITE from every close(2) — read-only and dup'd ones included — so
/// avahi-daemon, which reloads on IN_CLOSE_WRITE in /etc/avahi and re-reads
/// those files while reloading, reloaded itself in a loop.
fn smoke_abi_async_inotify_close_events_follow_fput() -> TestResult {
    const IN_NONBLOCK: u64 = 0o4000;
    const IN_CLOSE_WRITE: u32 = 0x8;
    const IN_CLOSE_NOWRITE: u32 = 0x10;
    const O_WRONLY: u64 = 1;
    const O_PATH: u64 = 0o10000000;
    /// Masks of the queued events naming `f`.
    fn drain(ifd: u64) -> alloc::vec::Vec<u32> {
        let mut buf = [0u8; 1024];
        let mut out = alloc::vec::Vec::new();
        let Some(n) = call(
            Syscall::Read.raw(),
            a2(ifd, buf.as_mut_ptr() as u64, buf.len() as u64),
        ) else {
            return out;
        };
        let mut at = 0usize;
        while n > 0 && at + 16 <= n as usize {
            let mask = u32::from_ne_bytes(buf[at + 4..at + 8].try_into().unwrap());
            let len = u32::from_ne_bytes(buf[at + 12..at + 16].try_into().unwrap()) as usize;
            let name = &buf[at + 16..at + 16 + len];
            if name.split(|&b| b == 0).next() == Some(&b"f"[..]) {
                out.push(mask);
            }
            at += 16 + len;
        }
        out
    }
    with_memfs("/abi-close", "abi-close", &[("f", b"x")], || {
        let ifd = match call(Syscall::InotifyInit1.raw(), a0(IN_NONBLOCK)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("inotify_init1 failed"),
        };
        let dir = b"/abi-close\0";
        let mask = u64::from(IN_CLOSE_WRITE | IN_CLOSE_NOWRITE);
        match call(
            Syscall::InotifyAddWatch.raw(),
            a2(ifd, dir.as_ptr() as u64, mask),
        ) {
            Some(wd) if wd >= 1 => {}
            _ => return Err("inotify_add_watch on the directory failed"),
        }
        let path = b"/abi-close/f\0";
        let open = |flags: u64| match call_open(path.as_ptr() as u64, flags) {
            Some(fd) if fd >= 0 => Ok(fd as u64),
            _ => Err("open of the watched file failed"),
        };

        let ro = open(0)?;
        let _ = call(Syscall::Close.raw(), a0(ro));
        if drain(ifd) != [IN_CLOSE_NOWRITE] {
            return Err("closing a read-only open must queue exactly IN_CLOSE_NOWRITE");
        }

        let wr = open(O_WRONLY)?;
        let dup = match call(Syscall::Dup.raw(), a0(wr)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("dup failed"),
        };
        let _ = call(Syscall::Close.raw(), a0(wr));
        if !drain(ifd).is_empty() {
            return Err("closing one of two descriptors of a description queued a close event");
        }
        let _ = call(Syscall::Close.raw(), a0(dup));
        if drain(ifd) != [IN_CLOSE_WRITE] {
            return Err("the last close of a write open must queue exactly IN_CLOSE_WRITE");
        }

        let opath = open(O_PATH)?;
        let _ = call(Syscall::Close.raw(), a0(opath));
        if !drain(ifd).is_empty() {
            return Err("closing an O_PATH descriptor queued a close event");
        }
        let _ = call(Syscall::Close.raw(), a0(ifd));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/async",
    smoke_abi_async_inotify_close_events_follow_fput
);
