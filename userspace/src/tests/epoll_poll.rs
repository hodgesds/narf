// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `epoll_poll` test group (mechanically split from the original flat `tests` module).

#![allow(unused_imports)]
use super::*;
use narf_lib::tcb_arena::TcbArc;

// A canonical-hole address on x86_64 and outside NARF's user range on every
// supported architecture. Unlike address 1, this remains invalid in the
// kernel-test identity map and cannot accidentally name boot memory.
const BAD_USER_PTR: u64 = 0x0000_8000_0000_0000;

// ── Poll tests (≥ 6) ─────────────────────────────────────────────────

/// poll: 1 fd, 0 timeout, data ready → returns 1
fn smoke_poll_one_fd_ready_returns_one() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // hands it a kernel-stack `pollfd` array as a stand-in user buffer.
    // `poll_common` confines the array to the user half, so the scoped opt-in
    // is what keeps the fixture working without weakening the production
    // predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let fd = install_ready_file(task, narf_filesystem::POLL_IN);

    // pollfd: { fd=fd, events=POLLIN, revents=0 }
    let mut pfd: [u8; 8] = [0; 8];
    pfd[..4].copy_from_slice(&(fd as i32).to_ne_bytes());
    pfd[4..6].copy_from_slice(&(narf_filesystem::POLL_IN as u16).to_ne_bytes());

    let r = call(
        Syscall::Poll,
        SyscallArgs {
            arg0: pfd.as_ptr() as u64,
            arg1: 1,
            arg2: 0, // timeout_ms = 0 = nonblock
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK {
        return TestResult::Fail("poll returned non-OK status");
    }
    if r.value != 1 {
        return TestResult::Fail("poll should return 1 for one ready fd");
    }
    // Check revents was written.
    let revents = u16::from_ne_bytes([pfd[6], pfd[7]]);
    if revents == 0 {
        return TestResult::Fail("poll did not write revents");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_poll_one_fd_ready_returns_one);

/// poll: 1 fd, 0 timeout, no data → returns 0 immediately
fn smoke_poll_one_fd_not_ready_returns_zero() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // hands it a kernel-stack `pollfd` array as a stand-in user buffer.
    // `poll_common` confines the array to the user half, so the scoped opt-in
    // is what keeps the fixture working without weakening the production
    // predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let fd = install_ready_file(task, 0); // not ready

    let mut pfd: [u8; 8] = [0; 8];
    pfd[..4].copy_from_slice(&(fd as i32).to_ne_bytes());
    pfd[4..6].copy_from_slice(&(narf_filesystem::POLL_IN as u16).to_ne_bytes());

    let r = call(
        Syscall::Poll,
        SyscallArgs {
            arg0: pfd.as_ptr() as u64,
            arg1: 1,
            arg2: 0, // nonblock
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK {
        return TestResult::Fail("poll returned non-OK");
    }
    if r.value != 0 {
        return TestResult::Fail("poll should return 0 when fd is not ready (nonblocking)");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_poll_one_fd_not_ready_returns_zero);

/// ppoll: an eventfd whose counter is nonzero is POLLIN-ready, so ppoll
/// returns it (revents POLLIN), never parks. This is the EXACT shape a Qt
/// event dispatcher relies on: it writes its wakeup eventfd, then the loop's
/// ppoll must observe it readable and return to run posted events. If ppoll
/// on a readable eventfd parked instead, any Qt nested `QEventLoop` would
/// strand — which is the failure mode the CachyOS greeter
/// (startplasma-login-wayland, blocked in KUpdateLaunchEnvironmentJob) shows.
/// The prior ppoll tests only cover the empty-set / null-fds error arms;
/// none exercised a real fd's readiness through the ppoll entry point.
fn smoke_ppoll_eventfd_ready_returns_pollin() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let _task = setup_poll_test();
    // Real eventfd2(initval=1, flags=0) → counter starts at 1 → POLL_IN ready.
    let er = call(
        Syscall::Eventfd,
        SyscallArgs {
            arg0: 1,
            arg1: 0,
            ..SyscallArgs::default()
        },
    );
    if er.status != SyscallReturn::OK || er.value == (-1i64 as u64) {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("eventfd2(1,0) returned -1");
    }
    let fd = er.value as u32;

    // pollfd { fd, events=POLLIN, revents=0 }.
    let mut pfd: [u8; 8] = [0; 8];
    pfd[..4].copy_from_slice(&(fd as i32).to_ne_bytes());
    pfd[4..6].copy_from_slice(&(narf_filesystem::POLL_IN as u16).to_ne_bytes());
    // timespec {0,0} = nonblocking (a NULL timeout would block forever).
    let ts: [u8; 16] = [0; 16];

    let r = call(
        Syscall::Ppoll,
        SyscallArgs {
            arg0: pfd.as_ptr() as u64,
            arg1: 1,
            arg2: ts.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK || r.value != 1 {
        return TestResult::Fail("ppoll should return 1 for a readable eventfd");
    }
    let revents = u16::from_ne_bytes([pfd[6], pfd[7]]);
    if revents & (narf_filesystem::POLL_IN as u16) == 0 {
        return TestResult::Fail("ppoll did not report POLLIN for the readable eventfd");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_ppoll_eventfd_ready_returns_pollin);

/// ppoll: an eventfd with counter 0 is NOT readable → nonblocking ppoll
/// returns 0. Pairs with the ready case so an eventfd `poll_readiness`
/// regression (readable-when-empty OR empty-when-readable) is caught from
/// both directions through the ppoll path specifically.
fn smoke_ppoll_eventfd_empty_returns_zero() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let _task = setup_poll_test();
    // Real eventfd2(initval=0, flags=0) → counter 0 → NOT POLL_IN readable.
    let er = call(
        Syscall::Eventfd,
        SyscallArgs {
            arg0: 0,
            arg1: 0,
            ..SyscallArgs::default()
        },
    );
    if er.status != SyscallReturn::OK || er.value == (-1i64 as u64) {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("eventfd2(0,0) returned -1");
    }
    let fd = er.value as u32;

    let mut pfd: [u8; 8] = [0; 8];
    pfd[..4].copy_from_slice(&(fd as i32).to_ne_bytes());
    pfd[4..6].copy_from_slice(&(narf_filesystem::POLL_IN as u16).to_ne_bytes());
    let ts: [u8; 16] = [0; 16];

    let r = call(
        Syscall::Ppoll,
        SyscallArgs {
            arg0: pfd.as_ptr() as u64,
            arg1: 1,
            arg2: ts.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK || r.value != 0 {
        return TestResult::Fail("ppoll should return 0 for an empty eventfd (nonblocking)");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_ppoll_eventfd_empty_returns_zero);

/// A positive `ppoll(2)` timespec must stay a positive deadline. In
/// particular, KWin commonly requests frame waits shorter than one
/// millisecond; flooring those to the millisecond `poll(2)` ABI turns the
/// request into an immediate poll and burns a CPU in the event loop.
fn smoke_ppoll_preserves_submillisecond_timeout() -> TestResult {
    if crate::poll::ppoll_timeout_ns(0, 1) != 1 {
        return TestResult::Fail("ppoll lost a one-nanosecond timeout");
    }
    if crate::poll::ppoll_timeout_ns(0, 999_999) != 999_999 {
        return TestResult::Fail("ppoll truncated a sub-millisecond timeout to zero");
    }
    if crate::poll::ppoll_timeout_ns(2, 345_678_901) != 2_345_678_901 {
        return TestResult::Fail("ppoll did not preserve mixed seconds and nanoseconds");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_ppoll_preserves_submillisecond_timeout);

/// poll: invalid fd gives POLLNVAL in revents, returns 1
fn smoke_poll_invalid_fd_returns_pollnval() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // hands it a kernel-stack `pollfd` array as a stand-in user buffer.
    // `poll_common` confines the array to the user half, so the scoped opt-in
    // is what keeps the fixture working without weakening the production
    // predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let _task = setup_poll_test();

    let mut pfd: [u8; 8] = [0; 8];
    let bad_fd: i32 = 9999;
    pfd[..4].copy_from_slice(&bad_fd.to_ne_bytes());
    pfd[4..6].copy_from_slice(&(narf_filesystem::POLL_IN as u16).to_ne_bytes());

    let r = call(
        Syscall::Poll,
        SyscallArgs {
            arg0: pfd.as_ptr() as u64,
            arg1: 1,
            arg2: 0,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK {
        return TestResult::Fail("poll returned non-OK");
    }
    if r.value != 1 {
        return TestResult::Fail("invalid fd: poll should count as one event (POLLNVAL)");
    }
    let revents = u16::from_ne_bytes([pfd[6], pfd[7]]);
    if (revents as u32 & narf_filesystem::POLL_NVAL) == 0 {
        return TestResult::Fail("POLLNVAL must be set for closed fd");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_poll_invalid_fd_returns_pollnval);

/// poll: POLLHUP signalled when closed-pipe end is ready
fn smoke_poll_pollhup_on_closed_read_end() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // hands it a kernel-stack `pollfd` array as a stand-in user buffer.
    // `poll_common` confines the array to the user half, so the scoped opt-in
    // is what keeps the fixture working without weakening the production
    // predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    // Simulate a half-closed pipe: the read end has POLL_HUP set.
    let fd = install_ready_file(task, narf_filesystem::POLL_HUP);

    let mut pfd: [u8; 8] = [0; 8];
    pfd[..4].copy_from_slice(&(fd as i32).to_ne_bytes());
    // We ask for POLL_IN but should get POLL_HUP even without asking.
    pfd[4..6].copy_from_slice(&(narf_filesystem::POLL_IN as u16).to_ne_bytes());

    let r = call(
        Syscall::Poll,
        SyscallArgs {
            arg0: pfd.as_ptr() as u64,
            arg1: 1,
            arg2: 0,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK || r.value == 0 {
        return TestResult::Fail("poll should notice POLL_HUP");
    }
    let revents = u16::from_ne_bytes([pfd[6], pfd[7]]);
    if (revents as u32 & narf_filesystem::POLL_HUP) == 0 {
        return TestResult::Fail("POLL_HUP must appear in revents");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_poll_pollhup_on_closed_read_end);

/// poll: nfds=0, timeout=0 → returns 0 immediately (no fds, no spin)
fn smoke_poll_zero_fds_returns_zero() -> TestResult {
    let _task = setup_poll_test();
    let r = call(
        Syscall::Poll,
        SyscallArgs {
            arg0: 1, // non-null but irrelevant
            arg1: 0, // nfds=0
            arg2: 0, // timeout=0
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK || r.value != 0 {
        return TestResult::Fail("poll with nfds=0 should return Ok(0)");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_poll_zero_fds_returns_zero);

/// poll: multiple fds, only some ready → correct count
fn smoke_poll_multiple_fds_partial_ready() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // hands it a kernel-stack `pollfd` array as a stand-in user buffer.
    // `poll_common` confines the array to the user half, so the scoped opt-in
    // is what keeps the fixture working without weakening the production
    // predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let fd_ready = install_ready_file(task, narf_filesystem::POLL_IN);
    let fd_notready = install_ready_file(task, 0);

    let mut pfds: [u8; 16] = [0; 16];
    pfds[..4].copy_from_slice(&(fd_ready as i32).to_ne_bytes());
    pfds[4..6].copy_from_slice(&(narf_filesystem::POLL_IN as u16).to_ne_bytes());
    pfds[8..12].copy_from_slice(&(fd_notready as i32).to_ne_bytes());
    pfds[12..14].copy_from_slice(&(narf_filesystem::POLL_IN as u16).to_ne_bytes());

    let r = call(
        Syscall::Poll,
        SyscallArgs {
            arg0: pfds.as_ptr() as u64,
            arg1: 2,
            arg2: 0,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK {
        return TestResult::Fail("poll returned non-OK");
    }
    if r.value != 1 {
        return TestResult::Fail("poll: only 1 of 2 fds is ready, should return 1");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_poll_multiple_fds_partial_ready);

// ── select tests (≥ 3) ───────────────────────────────────────────────

/// select: 3 fds in readfds, only 1 is ready → only that bit set in output
fn smoke_select_readfds_partial_ready() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let fd_ready = install_ready_file(task, narf_filesystem::POLL_IN);
    let fd_a = install_ready_file(task, 0);
    let fd_b = install_ready_file(task, 0);

    let nfds = (fd_ready.max(fd_a).max(fd_b) + 1) as usize;
    let mut rfds = [0u8; 128];
    // Set all three bits in readfds.
    rfds[fd_ready as usize / 8] |= 1 << (fd_ready % 8);
    rfds[fd_a as usize / 8] |= 1 << (fd_a % 8);
    rfds[fd_b as usize / 8] |= 1 << (fd_b % 8);
    // timeval = 0 → nonblock
    let tv: [i64; 2] = [0, 0];

    let r = call(
        Syscall::Select,
        SyscallArgs {
            arg0: nfds as u64,
            arg1: rfds.as_mut_ptr() as u64,
            arg2: 0,
            arg3: 0,
            arg4: tv.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK {
        return TestResult::Fail("select returned non-OK");
    }
    if r.value != 1 {
        return TestResult::Fail("select: only 1 of 3 fds is ready");
    }
    // Check the ready bit is set.
    let bit_ready = (rfds[fd_ready as usize / 8] >> (fd_ready % 8)) & 1;
    let bit_a = (rfds[fd_a as usize / 8] >> (fd_a % 8)) & 1;
    let bit_b = (rfds[fd_b as usize / 8] >> (fd_b % 8)) & 1;
    if bit_ready == 0 {
        return TestResult::Fail("select: ready fd bit not set in output readfds");
    }
    if bit_a != 0 || bit_b != 0 {
        return TestResult::Fail("select: non-ready fd bits should be clear");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/select", smoke_select_readfds_partial_ready);

/// pselect6 accepts a valid temporary signal mask and restores the old mask.
fn smoke_pselect6_sigmask_accepted() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let fd_ready = install_ready_file(task, narf_filesystem::POLL_IN);
    let nfds = (fd_ready + 1) as usize;
    let mut rfds = [0u8; 128];
    rfds[fd_ready as usize / 8] |= 1 << (fd_ready % 8);
    // ts = {0, 0} → nonblock
    let ts: [i64; 2] = [0, 0];
    let old_mask = crate::handlers::set_signal_mask_for_task(task, 1 << 9);
    let sigmask = 0u64;
    let sigmask_pair: [u64; 2] = [&sigmask as *const u64 as u64, 8];

    let r = call(
        Syscall::Pselect6,
        SyscallArgs {
            arg0: nfds as u64,
            arg1: rfds.as_mut_ptr() as u64,
            arg2: 0,
            arg3: 0,
            arg4: ts.as_ptr() as u64,
            arg5: sigmask_pair.as_ptr() as u64,
        },
    );
    crate::syscall::__test_clear_global();
    let restored = crate::handlers::signal_mask_of(task) == (1 << 9);
    let _ = crate::handlers::set_signal_mask_for_task(task, old_mask);
    if r.status != SyscallReturn::OK {
        return TestResult::Fail("pselect6 returned non-OK");
    }
    if r.value == (!0u64) || !restored {
        return TestResult::Fail("pselect6 failed or did not restore the prior signal mask");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/select", smoke_pselect6_sigmask_accepted);

/// select: no fds ready, timeout=0 → returns 0
fn smoke_select_no_ready_returns_zero() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let fd = install_ready_file(task, 0); // not ready
    let nfds = (fd + 1) as usize;
    let mut rfds = [0u8; 128];
    rfds[fd as usize / 8] |= 1 << (fd % 8);
    let tv: [i64; 2] = [0, 0]; // nonblock

    let r = call(
        Syscall::Select,
        SyscallArgs {
            arg0: nfds as u64,
            arg1: rfds.as_mut_ptr() as u64,
            arg2: 0,
            arg3: 0,
            arg4: tv.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK || r.value != 0 {
        return TestResult::Fail("select with no ready fds + timeout=0 should return 0");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/select", smoke_select_no_ready_returns_zero);

/// Linux select maps HUP into a requested read set, not exceptfds. This is
/// what lets a reader observe EOF after the final writer closes.
fn smoke_select_hup_is_read_not_except() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let fd = install_ready_file(task, narf_filesystem::POLL_HUP);
    let mut rfds = [0u8; 128];
    let mut efds = [0u8; 128];
    rfds[fd as usize / 8] |= 1 << (fd % 8);
    efds[fd as usize / 8] |= 1 << (fd % 8);
    let tv: [i64; 2] = [0, 0];

    let r = call(
        Syscall::Select,
        SyscallArgs {
            arg0: u64::from(fd + 1),
            arg1: rfds.as_mut_ptr() as u64,
            arg3: efds.as_mut_ptr() as u64,
            arg4: tv.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    let read = (rfds[fd as usize / 8] >> (fd % 8)) & 1;
    let except = (efds[fd as usize / 8] >> (fd % 8)) & 1;
    if r.status != SyscallReturn::OK || r.value != 1 || read != 1 || except != 0 {
        return TestResult::Fail("select must report HUP in readfds only");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/select", smoke_select_hup_is_read_not_except);

/// One fd ready in both readfds and writefds contributes two to select's
/// return value. ERR is not exceptional/OOB readiness.
fn smoke_select_err_is_read_and_write_counted_twice() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let fd = install_ready_file(task, narf_filesystem::POLL_ERR);
    let mut rfds = [0u8; 128];
    let mut wfds = [0u8; 128];
    let mut efds = [0u8; 128];
    for set in [&mut rfds, &mut wfds, &mut efds] {
        set[fd as usize / 8] |= 1 << (fd % 8);
    }
    let tv: [i64; 2] = [0, 0];

    let r = call(
        Syscall::Select,
        SyscallArgs {
            arg0: u64::from(fd + 1),
            arg1: rfds.as_mut_ptr() as u64,
            arg2: wfds.as_mut_ptr() as u64,
            arg3: efds.as_mut_ptr() as u64,
            arg4: tv.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    let bit = |set: &[u8; 128]| (set[fd as usize / 8] >> (fd % 8)) & 1;
    if r.status != SyscallReturn::OK
        || r.value != 2
        || bit(&rfds) != 1
        || bit(&wfds) != 1
        || bit(&efds) != 0
    {
        return TestResult::Fail("select must map ERR to read+write and count both sets");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/select",
    smoke_select_err_is_read_and_write_counted_twice
);

/// pselect6 shares select's core and maps POLLPRI to exceptfds.
fn smoke_pselect6_pri_is_except() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let fd = install_ready_file(task, narf_filesystem::POLL_PRI);
    let mut efds = [0u8; 128];
    efds[fd as usize / 8] |= 1 << (fd % 8);
    let ts: [i64; 2] = [0, 0];

    let r = call(
        Syscall::Pselect6,
        SyscallArgs {
            arg0: u64::from(fd + 1),
            arg3: efds.as_mut_ptr() as u64,
            arg4: ts.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    let except = (efds[fd as usize / 8] >> (fd % 8)) & 1;
    if r.status != SyscallReturn::OK || r.value != 1 || except != 1 {
        return TestResult::Fail("pselect6 must report POLLPRI in exceptfds");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/select", smoke_pselect6_pri_is_except);

/// Error classes retain Linux's exact errno values instead of collapsing to
/// bare -1 (which libc would misread as EPERM).
fn smoke_select_exact_errnos() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let tv: [i64; 2] = [0, 0];

    // A closed descriptor below Linux's initial max_fds=64 is EBADF.
    let fd = 10u32;
    let mut rfds = [0u8; 128];
    rfds[fd as usize / 8] |= 1 << (fd % 8);
    let bad_fd = call(
        Syscall::Select,
        SyscallArgs {
            arg0: u64::from(fd + 1),
            arg1: rfds.as_mut_ptr() as u64,
            arg4: tv.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    if bad_fd.value != (-9i64) as u64 {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("select invalid fd must return EBADF");
    }

    // Invalid fd_set and timeval pointers are EFAULT.
    let bad_set = call(
        Syscall::Select,
        SyscallArgs {
            arg0: 1,
            arg1: BAD_USER_PTR,
            arg4: tv.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    let bad_time = call(
        Syscall::Select,
        SyscallArgs {
            arg4: BAD_USER_PTR,
            ..SyscallArgs::default()
        },
    );
    if bad_set.value != (-14i64) as u64 || bad_time.value != (-14i64) as u64 {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("select bad pointers must return EFAULT");
    }

    // Negative descriptor counts and negative timeout fields are EINVAL.
    let negative_nfds = call(
        Syscall::Select,
        SyscallArgs {
            arg0: u64::from(u32::MAX),
            ..SyscallArgs::default()
        },
    );
    let clamped_nfds = call(
        Syscall::Select,
        SyscallArgs {
            arg0: 2000,
            arg4: tv.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    let bad_tv: [i64; 2] = [0, -1];
    let bad_timeout = call(
        Syscall::Select,
        SyscallArgs {
            arg4: bad_tv.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    // Linux normalizes tv_usec values at or above one second.
    let normalized_tv: [i64; 2] = [0, 1_000_000];
    let ready_fd = install_ready_file(task, narf_filesystem::POLL_IN);
    let mut normalized_rfds = [0u8; 128];
    normalized_rfds[ready_fd as usize / 8] |= 1 << (ready_fd % 8);
    let normalized_timeout = call(
        Syscall::Select,
        SyscallArgs {
            arg0: u64::from(ready_fd + 1),
            arg1: normalized_rfds.as_mut_ptr() as u64,
            arg4: normalized_tv.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    // A non-null pselect argpack with the wrong sigset size is EINVAL; a bad
    // argpack pointer itself is EFAULT.
    let mask = 0u64;
    let wrong_size: [u64; 2] = [&mask as *const u64 as u64, 7];
    let bad_mask_size = call(
        Syscall::Pselect6,
        SyscallArgs {
            arg5: wrong_size.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    let bad_argpack = call(
        Syscall::Pselect6,
        SyscallArgs {
            arg5: BAD_USER_PTR,
            ..SyscallArgs::default()
        },
    );
    // Linux copies outer arguments in this order: timeval before nfds for
    // select, and pselect's argpack before both timeout and nfds.
    let select_order = call(
        Syscall::Select,
        SyscallArgs {
            arg0: u64::from(u32::MAX),
            arg4: BAD_USER_PTR,
            ..SyscallArgs::default()
        },
    );
    let pselect_order = call(
        Syscall::Pselect6,
        SyscallArgs {
            arg0: u64::from(u32::MAX),
            arg5: BAD_USER_PTR,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if negative_nfds.value != (-22i64) as u64
        || bad_timeout.value != (-22i64) as u64
        || bad_mask_size.value != (-22i64) as u64
        || bad_argpack.value != (-14i64) as u64
        || normalized_timeout.value != 1
        || clamped_nfds.value != 0
        || select_order.value != (-14i64) as u64
        || pselect_order.value != (-14i64) as u64
    {
        return TestResult::Fail("select/pselect errno or timeval normalization mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/select", smoke_select_exact_errnos);

/// Raw select is not capped by libc FD_SETSIZE. It follows the fdtable's
/// power-of-two extent and copies only the native-word-rounded prefix.
fn smoke_select_dynamic_fdtable_and_prefix_copy() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let source = install_ready_file(task, narf_filesystem::POLL_IN);
    let high_fd = 1100u32;
    let installed = crate::fd::with_table(task, |table| {
        let entry = table.get(source).cloned();
        if let Some(entry) = entry {
            table.set(high_fd, entry);
            table.max_fds() >= 2048
        } else {
            false
        }
    })
    .unwrap_or(false);
    if !installed {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("failed to grow fdtable beyond FD_SETSIZE");
    }

    let mut rfds = [0xA5u8; 160];
    rfds[..144].fill(0);
    rfds[high_fd as usize / 8] |= 1 << (high_fd % 8);
    let tv = [0i64, 0];
    let result = call(
        Syscall::Select,
        SyscallArgs {
            arg0: u64::from(high_fd + 1),
            arg1: rfds.as_mut_ptr() as u64,
            arg4: tv.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    let ready = (rfds[high_fd as usize / 8] >> (high_fd % 8)) & 1;
    if result.value != 1 || ready != 1 || rfds[144..] != [0xA5; 16] {
        return TestResult::Fail("select did not honor dynamic max_fds/prefix copy");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/select",
    smoke_select_dynamic_fdtable_and_prefix_copy
);

/// Sparse sets cross the native-word boundary and contain ignored bits above
/// nfds inside the copied prefix. Each requested ready result bit counts once.
fn smoke_select_sparse_word_boundary_and_ignored_tail() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let source = install_ready_file(
        task,
        narf_filesystem::POLL_IN | narf_filesystem::POLL_OUT | narf_filesystem::POLL_PRI,
    );
    crate::fd::with_table(task, |table| {
        let entry = table.get(source).unwrap().clone();
        table.set(63, entry.clone());
        table.set(64, entry);
    });
    let mut read = [0xA5u8; 24];
    let mut write = read;
    let mut except = read;
    for set in [&mut read, &mut write, &mut except] {
        set[..8].fill(0);
        set[8..16].fill(0xFF); // fd 64 valid; fds 65..127 must be ignored
    }
    read[7] = 0x80; // fd 63
    write[7] = 0x80;
    let tv = [0i64, 0];
    let result = call(
        Syscall::Select,
        SyscallArgs {
            arg0: 65,
            arg1: read.as_mut_ptr() as u64,
            arg2: write.as_mut_ptr() as u64,
            arg3: except.as_mut_ptr() as u64,
            arg4: tv.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    let mut expected = [0u8; 16];
    expected[7] = 0x80;
    expected[8] = 1;
    let mut expected_except = [0u8; 16];
    expected_except[8] = 1;
    if result.value != 5
        || read[..16] != expected
        || write[..16] != expected
        || except[..16] != expected_except
        || [read, write, except]
            .iter()
            .any(|set| set[16..] != [0xA5; 8])
    {
        return TestResult::Fail(
            "sparse select lost a boundary bit, counted ignored tail, or overwrote prefix tail",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/select",
    smoke_select_sparse_word_boundary_and_ignored_tail
);

/// A fresh Linux fdtable has max_fds=64: bits beyond that snapshot are not
/// read or cleared, and nfds is a C int whose high 32 bits are discarded.
fn smoke_select_initial_clamp_and_int_truncation() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let _task = setup_poll_test();
    let mut rfds = [0u8; 128];
    rfds[127 / 8] = 1 << (127 % 8);
    let tv = [0i64, 0];
    let clamped = call(
        Syscall::Select,
        SyscallArgs {
            arg0: 128,
            arg1: rfds.as_mut_ptr() as u64,
            arg4: tv.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    let truncated = call(
        Syscall::Select,
        SyscallArgs {
            arg0: 1u64 << 32,
            arg1: 1,
            arg4: tv.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if clamped.value != 0 || rfds[127 / 8] == 0 || truncated.value != 0 {
        return TestResult::Fail("select max_fds clamp or int truncation mismatch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/select",
    smoke_select_initial_clamp_and_int_truncation
);

/// pselect's null inner mask ignores size, but non-null masks validate size
/// before dereferencing the pointed set.
fn smoke_pselect6_argpack_inner_validation() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    setup_poll_test();
    let ts = [0i64, 0];
    let null_mask_bad_size = [0u64, u64::MAX];
    let accepted = call(
        Syscall::Pselect6,
        SyscallArgs {
            arg4: ts.as_ptr() as u64,
            arg5: null_mask_bad_size.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    let bad_mask = [BAD_USER_PTR, 8];
    let fault = call(
        Syscall::Pselect6,
        SyscallArgs {
            arg4: ts.as_ptr() as u64,
            arg5: bad_mask.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if accepted.value != 0 || fault.value != (-14i64) as u64 {
        return TestResult::Fail("pselect6 inner argpack validation mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("userspace/select", smoke_pselect6_argpack_inner_validation);

// ── epoll tests (≥ 7) ───────────────────────────────────────────────

/// epoll_create1 returns a valid fd; close succeeds
fn smoke_epoll_create1_returns_valid_fd() -> TestResult {
    let task = setup_poll_test();

    let r = call(
        Syscall::EpollCreate,
        SyscallArgs {
            arg0: 0, // no flags
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK {
        return TestResult::Fail("epoll_create1 returned non-OK");
    }
    let epfd = r.value as u32;
    if epfd == (!0u32) {
        return TestResult::Fail("epoll_create1 returned -1");
    }
    // Verify the fd exists in the table by trying to close it.
    let closed = crate::fd::with_table(task, |t| t.close(epfd)).unwrap_or(false);
    if !closed {
        return TestResult::Fail("epoll_create1 fd not in fd table");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_epoll_create1_returns_valid_fd);

/// epoll_ctl ADD then DEL — item removed from interest set
fn smoke_epoll_ctl_add_then_del() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();

    // Create epoll fd.
    let r = call(
        Syscall::EpollCreate,
        SyscallArgs {
            arg0: 0,
            ..SyscallArgs::default()
        },
    );
    if r.status != SyscallReturn::OK {
        return TestResult::Fail("epoll_create1 failed");
    }
    let epfd = r.value as u32;

    // Install a watched fd.
    let watched = install_ready_file(task, narf_filesystem::POLL_IN);

    // epoll_event = { events: EPOLLIN, data: 0xABCD }
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&(crate::epoll::EPOLLIN).to_ne_bytes());
    ev[4..12].copy_from_slice(&0xABCD_u64.to_ne_bytes());

    // ADD
    let r = call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: watched as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    if r.status != SyscallReturn::OK || r.value != 0 {
        return TestResult::Fail("epoll_ctl ADD failed");
    }

    // DEL
    let r = call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_DEL as u64,
            arg2: watched as u64,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK || r.value != 0 {
        return TestResult::Fail("epoll_ctl DEL failed");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_epoll_ctl_add_then_del);

/// An epoll registration is tied to the watched open file, not whatever
/// object later reuses the same descriptor number.
fn smoke_epoll_fd_reuse_does_not_alias_stale_interest() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let epfd = call(Syscall::EpollCreate, SyscallArgs::default()).value as u32;
    let watched = install_ready_file(task, 0);
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&crate::epoll::EPOLLIN.to_ne_bytes());
    ev[4..12].copy_from_slice(&0xA11A5_u64.to_ne_bytes());
    let added = call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: watched as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    if added.value != 0 {
        return TestResult::Fail("initial epoll_ctl ADD failed");
    }
    crate::fd::with_table(task, |t| t.close(watched));
    let reused = install_ready_file(task, narf_filesystem::POLL_IN);
    if reused != watched {
        return TestResult::Fail("test did not reuse the closed fd slot");
    }

    let mut out = [0u8; 12];
    let stale = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    if stale.value != 0 {
        return TestResult::Fail("stale epoll item aliased a reused fd");
    }

    let readded = call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: reused as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    if readded.value != 0 {
        return TestResult::Fail("dead epoll item prevented ADD of reused fd");
    }
    let ready = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if ready.value != 1 {
        return TestResult::Fail("re-added reused fd was not reported ready");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_epoll_fd_reuse_does_not_alias_stale_interest
);

/// Closing the descriptor used for ADD does not kill the watch while a dup
/// still retains the same open file description.
fn smoke_epoll_watch_survives_original_close_with_dup() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let epfd = call(Syscall::EpollCreate, SyscallArgs::default()).value as u32;
    let watched = install_ready_file(task, narf_filesystem::POLL_IN);
    let dup = crate::fd::with_table(task, |t| {
        let entry = t.get(watched).cloned();
        entry.map(|entry| t.open(entry))
    })
    .flatten();
    if dup.is_none() {
        return TestResult::Fail("failed to duplicate watched fd");
    }
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&crate::epoll::EPOLLIN.to_ne_bytes());
    ev[4..12].copy_from_slice(&0xD09_u64.to_ne_bytes());
    if call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: watched as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("epoll_ctl ADD failed");
    }
    crate::fd::with_table(task, |t| t.close(watched));
    let mut out = [0u8; 12];
    let r = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.value != 1 {
        return TestResult::Fail("dup did not retain watched open file");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_epoll_watch_survives_original_close_with_dup
);

/// EPOLLERR and EPOLLHUP are returned regardless of the requested mask.
fn smoke_epoll_hup_is_reported_without_explicit_interest() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let epfd = call(Syscall::EpollCreate, SyscallArgs::default()).value as u32;
    let watched = install_ready_file(task, narf_filesystem::POLL_HUP);
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&crate::epoll::EPOLLIN.to_ne_bytes());
    call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: watched as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    let mut out = [0u8; 12];
    let r = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    let events = u32::from_ne_bytes(out[..4].try_into().unwrap_or([0; 4]));
    if r.value != 1 || events & crate::epoll::EPOLLHUP == 0 {
        return TestResult::Fail("implicit EPOLLHUP was not delivered");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_epoll_hup_is_reported_without_explicit_interest
);

/// A peer shutdown must wake epoll and report readable EOF plus implicit HUP,
/// even when the registration requested only EPOLLIN.
fn smoke_epoll_socket_shutdown_reports_in_and_hup() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    setup_poll_test();

    let mut sv = [0i32; 2];
    if call(
        Syscall::SocketPair,
        SyscallArgs {
            arg0: crate::socket::AF_UNIX as u64,
            arg1: crate::socket::SOCK_STREAM as u64,
            arg3: sv.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("socketpair failed");
    }
    let epfd = call(Syscall::EpollCreate, SyscallArgs::default()).value as u32;
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&crate::epoll::EPOLLIN.to_ne_bytes());
    if call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: sv[1] as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("epoll add failed");
    }

    let mut out = [0u8; 12];
    if call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("open empty peer unexpectedly readable");
    }
    if call(
        Syscall::SocketShutdown,
        SyscallArgs {
            arg0: sv[0] as u64,
            arg1: crate::socket::SHUT_RD as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("peer read-side shutdown failed");
    }
    if call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("peer SHUT_RD woke read-only epoll interest");
    }
    if call(
        Syscall::SocketShutdown,
        SyscallArgs {
            arg0: sv[0] as u64,
            arg1: crate::socket::SHUT_WR as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("peer shutdown failed");
    }
    if call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    )
    .value
        != 1
    {
        return TestResult::Fail("peer shutdown was not epoll-ready");
    }
    let events = u32::from_ne_bytes(out[..4].try_into().unwrap_or([0; 4]));
    if events & (crate::epoll::EPOLLIN | crate::epoll::EPOLLHUP)
        != crate::epoll::EPOLLIN | crate::epoll::EPOLLHUP
    {
        return TestResult::Fail("peer shutdown omitted EPOLLIN or implicit EPOLLHUP");
    }

    crate::syscall::__test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_epoll_socket_shutdown_reports_in_and_hup);

/// epoll_wait: 0 timeout, no ready items → returns 0
fn smoke_epoll_wait_no_ready_returns_zero() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel stack/heap pointers as stand-in user buffers.
    // `validate_user_range` confines a real syscall to the user half, so the
    // scoped opt-in is what keeps the fixture working without weakening the
    // production predicate. See `handlers::kernel_buffers_guard`.
    //
    // Required on aarch64 and merely invisible on x86_64: there, kernel data
    // sits in the low identity map (virt == phys, below `USER_VA_LIMIT`), so a
    // kernel pointer satisfies `in_user_half` by accident. aarch64 kernel
    // pointers are `0xFFFF_FF80_…` in the high half and are correctly
    // rejected, so the fixture only worked on one architecture.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();

    let epfd_r = call(
        Syscall::EpollCreate,
        SyscallArgs {
            arg0: 0,
            ..SyscallArgs::default()
        },
    );
    if epfd_r.status != SyscallReturn::OK {
        return TestResult::Fail("create failed");
    }
    let epfd = epfd_r.value as u32;

    let watched = install_ready_file(task, 0); // NOT ready
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&crate::epoll::EPOLLIN.to_ne_bytes());
    ev[4..12].copy_from_slice(&42u64.to_ne_bytes());

    call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: watched as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );

    let mut out_ev = [0u8; 12 * 16];
    let r = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 16,
            arg3: 0, // timeout=0 → nonblock
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK || r.value != 0 {
        return TestResult::Fail("epoll_wait should return 0 when no fd is ready");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_epoll_wait_no_ready_returns_zero);

/// epoll_wait: 0 timeout, 1 ready → returns 1 with correct .data
fn smoke_epoll_wait_one_ready_returns_one() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();

    let epfd_r = call(
        Syscall::EpollCreate,
        SyscallArgs {
            arg0: 0,
            ..SyscallArgs::default()
        },
    );
    if epfd_r.status != SyscallReturn::OK {
        return TestResult::Fail("create failed");
    }
    let epfd = epfd_r.value as u32;

    let watched = install_ready_file(task, narf_filesystem::POLL_IN);
    const USERDATA: u64 = 0xDEAD_BEEF_CAFE_BABE;
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&crate::epoll::EPOLLIN.to_ne_bytes());
    ev[4..12].copy_from_slice(&USERDATA.to_ne_bytes());

    call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: watched as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );

    let mut out_ev = [0u8; 12];
    let r = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0, // nonblock
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK || r.value != 1 {
        return TestResult::Fail("epoll_wait: ready fd should return 1 event");
    }
    let data = u64::from_ne_bytes(out_ev[4..12].try_into().unwrap_or([0; 8]));
    if data != USERDATA {
        return TestResult::Fail("epoll_wait: returned wrong .data value");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_epoll_wait_one_ready_returns_one);

/// EPOLLET edge-triggered: first wake delivered; same-state call returns 0
fn smoke_epoll_epollet_edge_triggered() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();

    let epfd_r = call(
        Syscall::EpollCreate,
        SyscallArgs {
            arg0: 0,
            ..SyscallArgs::default()
        },
    );
    if epfd_r.status != SyscallReturn::OK {
        return TestResult::Fail("create failed");
    }
    let epfd = epfd_r.value as u32;

    // Start as ready (POLL_IN) but add with EPOLLET + fresh last_mask=0.
    let watched = install_ready_file(task, narf_filesystem::POLL_IN);
    let mut ev = [0u8; 12];
    let flags = crate::epoll::EPOLLIN | crate::epoll::EPOLLET;
    ev[..4].copy_from_slice(&flags.to_ne_bytes());
    ev[4..12].copy_from_slice(&1u64.to_ne_bytes());

    call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: watched as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );

    let mut out_ev = [0u8; 12];
    // First wait: last_mask was 0, current is POLL_IN → transition → deliver.
    let r1 = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );

    // Second wait: last_mask now == POLL_IN → no transition → should return 0.
    let r2 = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();

    if r1.status != SyscallReturn::OK || r1.value != 1 {
        return TestResult::Fail("EPOLLET: first wake should be delivered");
    }
    if r2.status != SyscallReturn::OK || r2.value != 0 {
        return TestResult::Fail("EPOLLET: second same-state poll should return 0");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_epoll_epollet_edge_triggered);

/// `EPOLL_CTL_MOD` must RE-ARM edge-triggered readiness. Linux re-checks the fd
/// against its (possibly new) event mask on MOD and re-adds it to the ready
/// list if currently ready — so a MOD acts as a fresh edge. NARF's `ctl_mod`
/// updated `events`/`data` but left `last_mask`/`last_token` stale, so
/// re-arming `EPOLLOUT|EPOLLET` on a still-writable fd whose `last_mask` already
/// held POLLOUT gave `new_bits == 0` with no token change → the writable
/// readiness was SWALLOWED. dbus-broker re-arms EPOLLOUT exactly this way to
/// flush a queued reply; the swallowed edge stranded it, hanging the greeter's
/// D-Bus round-trip and wedging the whole CachyOS boot (socket-activation
/// cascade). `ReadyFile`'s edge token is a constant `(0,0)`, so ONLY a
/// `last_mask` reset can re-deliver — this isolates the MOD-rearm path.
fn smoke_epoll_ctl_mod_rearms_epollet_edge() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();

    let epfd_r = call(
        Syscall::EpollCreate,
        SyscallArgs {
            arg0: 0,
            ..SyscallArgs::default()
        },
    );
    if epfd_r.status != SyscallReturn::OK {
        return TestResult::Fail("create failed");
    }
    let epfd = epfd_r.value as u32;

    // Continuously-writable fd. EPOLLOUT == POLL_OUT == 0x4.
    let watched = install_ready_file(task, narf_filesystem::POLL_OUT);
    let mut ev = [0u8; 12];
    let flags = crate::epoll::EPOLLOUT | crate::epoll::EPOLLET;
    ev[..4].copy_from_slice(&flags.to_ne_bytes());
    ev[4..12].copy_from_slice(&7u64.to_ne_bytes());

    call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: watched as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );

    let mut out_ev = [0u8; 12];
    // First wait: last_mask 0 → POLLOUT rising edge → delivered.
    let r1 = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    // Second wait: same state, no new edge → 0. This sets up the stale
    // last_mask == POLLOUT that the MOD must clear.
    let r2 = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    // Re-arm via MOD (same mask; Linux re-checks readiness on any MOD).
    call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_MOD as u64,
            arg2: watched as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    // Third wait: MOD reset the edge state, so the still-writable fd is a fresh
    // edge again → delivered.
    let r3 = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();

    if r1.status != SyscallReturn::OK || r1.value != 1 {
        return TestResult::Fail("MOD-rearm: initial EPOLLOUT edge should deliver");
    }
    if r2.status != SyscallReturn::OK || r2.value != 0 {
        return TestResult::Fail("MOD-rearm: same-state poll should return 0");
    }
    if r3.status != SyscallReturn::OK || r3.value != 1 {
        return TestResult::Fail("MOD-rearm: EPOLL_CTL_MOD must re-report a ready fd");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_epoll_ctl_mod_rearms_epollet_edge);

/// Accepting the final AF_UNIX connection and receiving another connection
/// before the next scan is a real EPOLLET edge even though both epoll samples
/// see the listener as POLLIN. Event-driven accept loops may exercise this
/// sequence when another thread connects between their accept and rescan.
fn smoke_epoll_epollet_unix_listener_drain_refill_before_wait() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    setup_poll_test();

    let open_stream = || {
        call(
            Syscall::SocketOpen,
            SyscallArgs {
                arg0: crate::socket::AF_UNIX as u64,
                arg1: crate::socket::SOCK_STREAM as u64,
                ..SyscallArgs::default()
            },
        )
        .value
    };
    let server = open_stream();
    if server == u64::MAX {
        return TestResult::Fail("EPOLLET listener socket failed");
    }

    let mut addr = [0u8; 128];
    addr[..2].copy_from_slice(&crate::socket::AF_UNIX.to_le_bytes());
    let path = b"/epoll-listener-edge";
    addr[2..2 + path.len()].copy_from_slice(path);
    let addr_len = (2 + path.len()) as u64;
    if call(
        Syscall::SocketBind,
        SyscallArgs {
            arg0: server,
            arg1: addr.as_ptr() as u64,
            arg2: addr_len,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
        || call(
            Syscall::SocketListen,
            SyscallArgs {
                arg0: server,
                arg1: 16,
                ..SyscallArgs::default()
            },
        )
        .value
            != 0
    {
        return TestResult::Fail("EPOLLET listener bind/listen failed");
    }

    let epfd = call(Syscall::EpollCreate, SyscallArgs::default()).value;
    let mut event = [0u8; 12];
    event[..4].copy_from_slice(&(crate::epoll::EPOLLIN | crate::epoll::EPOLLET).to_ne_bytes());
    event[4..12].copy_from_slice(&0xA11CEu64.to_ne_bytes());
    if call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: server,
            arg3: event.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("EPOLLET listener add failed");
    }

    let mut out = [0u8; 12];
    for connection in 0..2 {
        let client = open_stream();
        if client == u64::MAX
            || call(
                Syscall::SocketConnect,
                SyscallArgs {
                    arg0: client,
                    arg1: addr.as_ptr() as u64,
                    arg2: addr_len,
                    ..SyscallArgs::default()
                },
            )
            .value
                != 0
        {
            return TestResult::Fail("EPOLLET listener connect failed");
        }
        let ready = call(
            Syscall::EpollWait,
            SyscallArgs {
                arg0: epfd as u64,
                arg1: out.as_mut_ptr() as u64,
                arg2: 1,
                arg3: 0,
                ..SyscallArgs::default()
            },
        );
        if ready.value != 1 {
            return TestResult::Fail(if connection == 0 {
                "EPOLLET listener initial edge missing"
            } else {
                "EPOLLET listener lost drain/refill edge"
            });
        }
        let accepted = call(
            Syscall::SocketAccept,
            SyscallArgs {
                arg0: server,
                ..SyscallArgs::default()
            },
        );
        if accepted.value == u64::MAX {
            return TestResult::Fail("EPOLLET listener accept failed");
        }
        // The next connect happens at the top of the loop before any empty
        // epoll scan can clear the listener's remembered POLLIN mask.
    }

    crate::syscall::__test_clear_global();
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_epoll_epollet_unix_listener_drain_refill_before_wait
);

/// The EXACT socket-activation-accept-strand shape (the CachyOS mode-1 desktop
/// gate: dbus-broker stops accepting on /run/dbus/system_bus_socket, so late
/// clients like systemd-user-runtime-dir hang and user@957 never gets a session
/// bus). An EPOLLET listener whose queue was drained to EMPTY by a prior accept
/// must, on the NEXT connect, deliver BOTH halves at once:
///   (a) a readiness-GENERATION bump — the wake channel that breaks a server
///       parked in epoll_wait(-1) out of its re-park (else it sleeps past the
///       connection until an unrelated wake), and
///   (b) the re-reported ACCEPT EDGE on the re-scan — the listener's POLLIN
///       mask never dropped across accept→reconnect, so only the
///       ready-list membership (fired by the `listener_readiness`
///       wait-queue) distinguishes the new edge.
/// The two existing tests cover these halves separately (edge via timeout=0,
/// wake via a level poll on the first connect); neither covers them TOGETHER
/// under EPOLLET after a drain-to-empty, which is precisely the strand.
fn smoke_epoll_epollet_listener_wake_and_edge_after_drain_to_empty() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    setup_poll_test();

    let open_stream = || {
        call(
            Syscall::SocketOpen,
            SyscallArgs {
                arg0: crate::socket::AF_UNIX as u64,
                arg1: crate::socket::SOCK_STREAM as u64,
                ..SyscallArgs::default()
            },
        )
        .value
    };
    let server = open_stream();
    if server == u64::MAX {
        return TestResult::Fail("listener socket failed");
    }

    let mut addr = [0u8; 128];
    addr[..2].copy_from_slice(&crate::socket::AF_UNIX.to_le_bytes());
    let path = b"/epoll-listener-drain-empty";
    addr[2..2 + path.len()].copy_from_slice(path);
    let addr_len = (2 + path.len()) as u64;
    if call(
        Syscall::SocketBind,
        SyscallArgs {
            arg0: server,
            arg1: addr.as_ptr() as u64,
            arg2: addr_len,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
        || call(
            Syscall::SocketListen,
            SyscallArgs {
                arg0: server,
                arg1: 16,
                ..SyscallArgs::default()
            },
        )
        .value
            != 0
    {
        return TestResult::Fail("listener bind/listen failed");
    }

    let epfd = call(Syscall::EpollCreate, SyscallArgs::default()).value;
    let mut event = [0u8; 12];
    event[..4].copy_from_slice(&(crate::epoll::EPOLLIN | crate::epoll::EPOLLET).to_ne_bytes());
    event[4..12].copy_from_slice(&0xDECAFu64.to_ne_bytes());
    if call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: server,
            arg3: event.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("listener epoll add failed");
    }

    let mut out = [0u8; 12];
    let connect = |client: u64| {
        call(
            Syscall::SocketConnect,
            SyscallArgs {
                arg0: client,
                arg1: addr.as_ptr() as u64,
                arg2: addr_len,
                ..SyscallArgs::default()
            },
        )
        .value
    };
    let wait0 = |buf: &mut [u8; 12]| {
        call(
            Syscall::EpollWait,
            SyscallArgs {
                arg0: epfd as u64,
                arg1: buf.as_mut_ptr() as u64,
                arg2: 1,
                arg3: 0,
                ..SyscallArgs::default()
            },
        )
        .value
    };

    // First connection: take its initial edge, then accept to drain EMPTY.
    let c1 = open_stream();
    if c1 == u64::MAX || connect(c1) != 0 {
        return TestResult::Fail("first connect failed");
    }
    if wait0(&mut out) != 1 {
        return TestResult::Fail("initial EPOLLET listener edge missing");
    }
    if call(
        Syscall::SocketAccept,
        SyscallArgs {
            arg0: server,
            ..SyscallArgs::default()
        },
    )
    .value
        == u64::MAX
    {
        return TestResult::Fail("first accept failed");
    }
    // Queue empty + edge already consumed: an EPOLLET re-scan sees no new edge.
    if wait0(&mut out) != 0 {
        return TestResult::Fail("drained EPOLLET listener still reported an edge");
    }

    // Second connection AFTER the drain-to-empty — the strand-critical enqueue.
    let gen_before = narf_net::readiness::generation();
    let c2 = open_stream();
    if c2 == u64::MAX || connect(c2) != 0 {
        return TestResult::Fail("post-drain connect failed");
    }
    // (a) wake channel: the generation MUST advance, or a server parked in
    // epoll_wait(-1) never re-scans and the connection is never accepted.
    if narf_net::readiness::generation() <= gen_before {
        return TestResult::Fail(
            "post-drain connect did not bump the readiness generation (parked epoll would sleep)",
        );
    }
    // (b) edge: the re-scan MUST re-report POLLIN even though the mask never
    // dropped — only ready-list membership (fired by the listener_readiness
    // wait-queue on the connect) distinguishes this accept edge.
    if wait0(&mut out) != 1 {
        return TestResult::Fail("post-drain connect did not re-report the EPOLLET accept edge");
    }
    if call(
        Syscall::SocketAccept,
        SyscallArgs {
            arg0: server,
            ..SyscallArgs::default()
        },
    )
    .value
        == u64::MAX
    {
        return TestResult::Fail("second accept (post-drain) failed");
    }

    crate::syscall::__test_clear_global();
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_epoll_epollet_listener_wake_and_edge_after_drain_to_empty
);

/// EPOLLET must re-fire POLLIN when more data is appended to a still-unread
/// stream ring. NARF keys the EPOLLET readable edge on ready-list membership,
/// which `RingBuf::write` fires on EVERY data-bearing write via `sync_readiness`'s
/// `notify` — not only the empty->non-empty transition — so a second write to a
/// non-empty ring still produces a fresh edge. Firing only on became-readable
/// would strand
/// dbus-broker on an accepted system-bus connection: the client's AUTH then its
/// Hello arrive back-to-back and the second lands on the unread ring, so the
/// broker never reads either and never replies (the mode-1 desktop gate). Linux
/// re-fires an edge-triggered fd on every data arrival.
fn smoke_epoll_epollet_refires_on_appended_stream_data() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    setup_poll_test();

    let mut sv = [0i32; 2];
    if call(
        Syscall::SocketPair,
        SyscallArgs {
            arg0: crate::socket::AF_UNIX as u64,
            arg1: crate::socket::SOCK_STREAM as u64,
            arg3: sv.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("socketpair failed");
    }
    let (wfd, rfd) = (sv[0] as u64, sv[1] as u64);

    let epfd = call(Syscall::EpollCreate, SyscallArgs::default()).value;
    let mut event = [0u8; 12];
    event[..4].copy_from_slice(&(crate::epoll::EPOLLIN | crate::epoll::EPOLLET).to_ne_bytes());
    event[4..12].copy_from_slice(&0xDA7Au64.to_ne_bytes());
    if call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: rfd,
            arg3: event.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("epoll add failed");
    }

    let mut out = [0u8; 12];
    let wait0 = |o: &mut [u8; 12]| {
        call(
            Syscall::EpollWait,
            SyscallArgs {
                arg0: epfd as u64,
                arg1: o.as_mut_ptr() as u64,
                arg2: 1,
                arg3: 0,
                ..SyscallArgs::default()
            },
        )
        .value
    };
    let send = |b: &[u8]| {
        call(
            Syscall::SocketSend,
            SyscallArgs {
                arg0: wfd,
                arg1: b.as_ptr() as u64,
                arg2: b.len() as u64,
                ..SyscallArgs::default()
            },
        )
        .value
    };

    // First write: empty -> non-empty. The EPOLLET edge fires.
    if send(b"A") != 1 {
        return TestResult::Fail("first send failed");
    }
    if wait0(&mut out) != 1 {
        return TestResult::Fail("initial EPOLLET POLLIN edge missing");
    }
    // Do NOT read: the reader's ring stays non-empty. Append a second byte.
    if send(b"B") != 1 {
        return TestResult::Fail("second send failed");
    }
    // The appended byte MUST produce a fresh EPOLLET edge (Linux re-fires on
    // every data arrival). The old empty->non-empty-only bump swallowed it.
    if wait0(&mut out) != 1 {
        return TestResult::Fail("EPOLLET did not re-fire on data appended to an unread ring");
    }
    // Both bytes are present when the reader finally drains.
    let mut buf = [0u8; 4];
    let n = call(
        Syscall::SocketRecv,
        SyscallArgs {
            arg0: rfd,
            arg1: buf.as_mut_ptr() as u64,
            arg2: buf.len() as u64,
            ..SyscallArgs::default()
        },
    )
    .value;
    if n != 2 || &buf[..2] != b"AB" {
        return TestResult::Fail("reader did not receive both appended bytes");
    }

    crate::syscall::__test_clear_global();
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_epoll_epollet_refires_on_appended_stream_data
);

/// EPOLLET must retain an enqueue edge that occurs after a drain but before
/// the next epoll_wait samples the socket.
fn smoke_epoll_epollet_dgram_drain_refill_before_wait() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    setup_poll_test();

    let mut sv = [0i32; 2];
    let pair = call(
        Syscall::SocketPair,
        SyscallArgs {
            arg0: crate::socket::AF_UNIX as u64,
            arg1: crate::socket::SOCK_DGRAM as u64,
            arg3: sv.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    if pair.value != 0 {
        return TestResult::Fail("EPOLLET dgram socketpair failed");
    }

    let epfd = call(
        Syscall::EpollCreate,
        SyscallArgs {
            arg0: 0,
            ..SyscallArgs::default()
        },
    )
    .value as u32;
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&(crate::epoll::EPOLLIN | crate::epoll::EPOLLET).to_ne_bytes());
    ev[4..12].copy_from_slice(&0xD6A6u64.to_ne_bytes());
    let add = call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: sv[1] as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    if add.value != 0 {
        return TestResult::Fail("EPOLLET dgram add failed");
    }

    let mut out_ev = [0u8; 12];
    for byte in [b'a', b'b'] {
        let sent = call(
            Syscall::SocketSend,
            SyscallArgs {
                arg0: sv[0] as u64,
                arg1: (&byte as *const u8) as u64,
                arg2: 1,
                ..SyscallArgs::default()
            },
        );
        if sent.value != 1 {
            return TestResult::Fail("EPOLLET dgram send failed");
        }
        let ready = call(
            Syscall::EpollWait,
            SyscallArgs {
                arg0: epfd as u64,
                arg1: out_ev.as_mut_ptr() as u64,
                arg2: 1,
                arg3: 0,
                ..SyscallArgs::default()
            },
        );
        if ready.value != 1 {
            return TestResult::Fail("EPOLLET lost drain/refill edge");
        }
        let mut received = 0u8;
        let recv = call(
            Syscall::SocketRecv,
            SyscallArgs {
                arg0: sv[1] as u64,
                arg1: (&mut received as *mut u8) as u64,
                arg2: 1,
                ..SyscallArgs::default()
            },
        );
        if recv.value != 1 || received != byte {
            return TestResult::Fail("EPOLLET dgram drain failed");
        }
        // The second send happens immediately on the next loop iteration,
        // before any empty-state epoll scan can clear last_mask.
    }
    crate::syscall::__test_clear_global();
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_epoll_epollet_dgram_drain_refill_before_wait
);

/// EPOLLET on an AF_UNIX datagram socket must report a rising edge when a second
/// datagram arrives, even if the inbox was already non-empty (not drained to empty).
fn smoke_epoll_epollet_dgram_consecutive_refill_without_empty_drain() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    setup_poll_test();

    let mut sv = [0i32; 2];
    let pair = call(
        Syscall::SocketPair,
        SyscallArgs {
            arg0: crate::socket::AF_UNIX as u64,
            arg1: crate::socket::SOCK_DGRAM as u64,
            arg3: sv.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    if pair.value != 0 {
        return TestResult::Fail("EPOLLET dgram socketpair failed");
    }

    let epfd = call(
        Syscall::EpollCreate,
        SyscallArgs {
            arg0: 0,
            ..SyscallArgs::default()
        },
    )
    .value as u32;
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&(crate::epoll::EPOLLIN | crate::epoll::EPOLLET).to_ne_bytes());
    ev[4..12].copy_from_slice(&0xD6A7u64.to_ne_bytes());
    let add = call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: sv[1] as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    if add.value != 0 {
        return TestResult::Fail("EPOLLET dgram add failed");
    }

    // Send packet 1.
    let byte1 = b'x';
    if call(
        Syscall::SocketSend,
        SyscallArgs {
            arg0: sv[0] as u64,
            arg1: (&byte1 as *const u8) as u64,
            arg2: 1,
            ..SyscallArgs::default()
        },
    )
    .value
        != 1
    {
        return TestResult::Fail("EPOLLET dgram send 1 failed");
    }

    // First epoll_wait: observes packet 1.
    let mut out_ev = [0u8; 12];
    let ready = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    if ready.value != 1 {
        return TestResult::Fail("EPOLLET initial dgram edge missing");
    }

    // Send packet 2 BEFORE reading packet 1 (inbox is non-empty throughout).
    let byte2 = b'y';
    if call(
        Syscall::SocketSend,
        SyscallArgs {
            arg0: sv[0] as u64,
            arg1: (&byte2 as *const u8) as u64,
            arg2: 1,
            ..SyscallArgs::default()
        },
    )
    .value
        != 1
    {
        return TestResult::Fail("EPOLLET dgram send 2 failed");
    }

    // Second epoll_wait: MUST report the second datagram edge via generation token change.
    let ready2 = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    if ready2.value != 1 {
        return TestResult::Fail(
            "EPOLLET failed to observe consecutive refill on non-empty dgram inbox",
        );
    }

    crate::syscall::__test_clear_global();
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_epoll_epollet_dgram_consecutive_refill_without_empty_drain
);

/// EPOLLET on an AF_NETLINK socket (NETLINK_KOBJECT_UEVENT) must report rising
/// edges when new uevents arrive, even if the queue was already non-empty.
fn smoke_epoll_epollet_netlink_uevent_token_advances_on_new_uevents() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    setup_poll_test();

    let sock_fd = call(
        Syscall::SocketOpen,
        SyscallArgs {
            arg0: crate::socket::AF_NETLINK as u64,
            arg1: crate::socket::SOCK_DGRAM as u64,
            arg2: crate::socket::NETLINK_KOBJECT_UEVENT as u64,
            ..SyscallArgs::default()
        },
    )
    .value as i32;
    if sock_fd < 0 {
        return TestResult::Fail("NETLINK_KOBJECT_UEVENT socket open failed");
    }

    // Join the kernel uevent multicast group (sockaddr_nl: family u16 @0,
    // pad u16 @2, pid u32 @4, groups u32 @8; group 1 = MONITOR_GROUP_KERNEL).
    // An UNBOUND netlink socket legitimately receives nothing, so without
    // this bind there is no edge to observe.
    let mut nl_addr = [0u8; 12];
    nl_addr[..2].copy_from_slice(&crate::socket::AF_NETLINK.to_le_bytes());
    nl_addr[8..12].copy_from_slice(&1u32.to_le_bytes());
    if call(
        Syscall::SocketBind,
        SyscallArgs {
            arg0: sock_fd as u64,
            arg1: nl_addr.as_ptr() as u64,
            arg2: nl_addr.len() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("NETLINK_KOBJECT_UEVENT bind(groups=1) failed");
    }

    let epfd = call(
        Syscall::EpollCreate,
        SyscallArgs {
            arg0: 0,
            ..SyscallArgs::default()
        },
    )
    .value as u32;

    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&(crate::epoll::EPOLLIN | crate::epoll::EPOLLET).to_ne_bytes());
    ev[4..12].copy_from_slice(&0x4E4C5545u64.to_ne_bytes());
    let add = call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: sock_fd as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    if add.value != 0 {
        return TestResult::Fail("EPOLLET netlink uevent add failed");
    }

    // Emit first uevent.
    narf_filesystem::emit_uevent(
        narf_filesystem::UeventAction::Add,
        alloc::string::ToString::to_string("/devices/virtual/test_dev0"),
        alloc::string::ToString::to_string("test"),
    );

    let mut out_ev = [0u8; 12];
    let ready1 = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    if ready1.value != 1 {
        return TestResult::Fail("EPOLLET netlink uevent first edge missing");
    }

    // Emit second uevent without reading first uevent (reader queue is non-empty).
    narf_filesystem::emit_uevent(
        narf_filesystem::UeventAction::Add,
        alloc::string::ToString::to_string("/devices/virtual/test_dev1"),
        alloc::string::ToString::to_string("test"),
    );

    let ready2 = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    if ready2.value != 1 {
        return TestResult::Fail("EPOLLET netlink uevent second edge missing on non-empty queue");
    }

    crate::syscall::__test_clear_global();
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_epoll_epollet_netlink_uevent_token_advances_on_new_uevents
);

/// Consuming readable data must not manufacture a new EPOLLOUT edge when
/// the stream was writable before and after the read.
fn smoke_epoll_epollet_read_does_not_retrigger_writable() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    setup_poll_test();

    let mut sv = [0i32; 2];
    if call(
        Syscall::SocketPair,
        SyscallArgs {
            arg0: crate::socket::AF_UNIX as u64,
            arg1: crate::socket::SOCK_STREAM as u64,
            arg3: sv.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("EPOLLET stream socketpair failed");
    }

    let epfd = call(Syscall::EpollCreate, SyscallArgs::default()).value as u32;
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(
        &(crate::epoll::EPOLLIN | crate::epoll::EPOLLOUT | crate::epoll::EPOLLET).to_ne_bytes(),
    );
    if call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: sv[1] as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("EPOLLET stream add failed");
    }

    let mut out_ev = [0u8; 12];
    let wait = |out: &mut [u8; 12]| {
        call(
            Syscall::EpollWait,
            SyscallArgs {
                arg0: epfd as u64,
                arg1: out.as_mut_ptr() as u64,
                arg2: 1,
                arg3: 0,
                ..SyscallArgs::default()
            },
        )
    };
    if wait(&mut out_ev).value != 1 {
        return TestResult::Fail("EPOLLET initial writable edge missing");
    }

    let byte = b'x';
    if call(
        Syscall::SocketSend,
        SyscallArgs {
            arg0: sv[0] as u64,
            arg1: (&byte as *const u8) as u64,
            arg2: 1,
            ..SyscallArgs::default()
        },
    )
    .value
        != 1
        || wait(&mut out_ev).value != 1
    {
        return TestResult::Fail("EPOLLET readable edge missing");
    }

    let mut received = 0u8;
    if call(
        Syscall::SocketRecv,
        SyscallArgs {
            arg0: sv[1] as u64,
            arg1: (&mut received as *mut u8) as u64,
            arg2: 1,
            ..SyscallArgs::default()
        },
    )
    .value
        != 1
        || received != byte
    {
        return TestResult::Fail("EPOLLET stream drain failed");
    }
    if wait(&mut out_ev).value != 0 {
        return TestResult::Fail("EPOLLET read retriggered unchanged writability");
    }

    crate::syscall::__test_clear_global();
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_epoll_epollet_read_does_not_retrigger_writable
);

/// Linux-parity coalescing: data that arrives and is drained BEFORE the epoll
/// scan that would have consumed its EPOLLIN edge leaves the fd on the ready
/// list (Linux `ep_poll_callback` added it; `recv` removes nothing). The next
/// `epoll_wait` therefore re-polls it via `ep_item_poll` and reports the fd's
/// CURRENT interested readiness — here EPOLLOUT, since the drained stream is
/// writable. NARF used to be stricter than Linux (a directional edge token
/// suppressed the EPOLLOUT); with the token retired it now matches Linux exactly
/// — a listed fd reports its live interested mask, never a phantom EPOLLIN for
/// the already-drained bytes. (Contrast `read_does_not_retrigger_writable`,
/// where an intervening wait first CONSUMES the EPOLLIN edge and unlists the fd,
/// so the post-drain scan correctly returns 0.)
fn smoke_epoll_epollet_hidden_read_edge_does_not_retrigger_out() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    setup_poll_test();

    let mut sv = [0i32; 2];
    if call(
        Syscall::SocketPair,
        SyscallArgs {
            arg0: crate::socket::AF_UNIX as u64,
            arg1: crate::socket::SOCK_STREAM as u64,
            arg3: sv.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("EPOLLET stream socketpair failed");
    }
    let epfd = call(Syscall::EpollCreate, SyscallArgs::default()).value as u32;
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(
        &(crate::epoll::EPOLLIN | crate::epoll::EPOLLOUT | crate::epoll::EPOLLET).to_ne_bytes(),
    );
    if call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: sv[1] as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("EPOLLET stream add failed");
    }

    let mut out = [0u8; 12];
    let wait = |out: &mut [u8; 12]| {
        call(
            Syscall::EpollWait,
            SyscallArgs {
                arg0: epfd as u64,
                arg1: out.as_mut_ptr() as u64,
                arg2: 1,
                arg3: 0,
                ..SyscallArgs::default()
            },
        )
    };
    if wait(&mut out).value != 1 {
        return TestResult::Fail("initial writable edge missing");
    }

    let byte = b'x';
    if call(
        Syscall::SocketSend,
        SyscallArgs {
            arg0: sv[0] as u64,
            arg1: (&byte as *const u8) as u64,
            arg2: 1,
            ..SyscallArgs::default()
        },
    )
    .value
        != 1
    {
        return TestResult::Fail("send failed");
    }
    let mut received = 0u8;
    if call(
        Syscall::SocketRecv,
        SyscallArgs {
            arg0: sv[1] as u64,
            arg1: (&mut received as *mut u8) as u64,
            arg2: 1,
            ..SyscallArgs::default()
        },
    )
    .value
        != 1
    {
        return TestResult::Fail("drain failed");
    }
    // Linux parity: the still-listed fd is re-polled and reports its current
    // interested readiness — EPOLLOUT (writable), NOT a phantom EPOLLIN for the
    // bytes already drained.
    if wait(&mut out).value != 1 {
        return TestResult::Fail("listed writable fd not re-reported (ep_item_poll coalescing)");
    }
    let revents = u32::from_ne_bytes(out[..4].try_into().unwrap());
    if revents & crate::epoll::EPOLLOUT == 0 {
        return TestResult::Fail("re-polled edge missing EPOLLOUT on a writable stream");
    }
    if revents & crate::epoll::EPOLLIN != 0 {
        return TestResult::Fail("phantom EPOLLIN reported for already-drained bytes");
    }

    crate::syscall::__test_clear_global();
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_epoll_epollet_hidden_read_edge_does_not_retrigger_out
);

/// Adding more bytes to an already-readable stream MUST re-fire the EPOLLIN
/// edge. Linux calls `sk_data_ready()` on every sendmsg chunk UNCONDITIONALLY
/// (net/unix/af_unix.c `unix_stream_sendmsg`: `__skb_queue_tail` then
/// `sk_data_ready` inside the per-chunk send loop), so an edge-triggered reader
/// is re-notified of newly-appended bytes even before it drains. NARF's old
/// empty->non-empty-only readable edge dropped this, stranding dbus-broker on
/// an accepted system-bus connection whose client sent AUTH then Hello (the
/// mode-1 desktop gate). "Drain to EAGAIN" avoids MISSING already-arrived
/// bytes; it does NOT suppress notification of NEW ones. (Renamed + inverted
/// from the old `..._write_does_not_retrigger_readable`, which pinned the bug.)
fn smoke_epoll_epollet_write_retriggers_readable() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    setup_poll_test();

    let mut sv = [0i32; 2];
    if call(
        Syscall::SocketPair,
        SyscallArgs {
            arg0: crate::socket::AF_UNIX as u64,
            arg1: crate::socket::SOCK_STREAM as u64,
            arg3: sv.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("EPOLLET stream socketpair failed");
    }

    let epfd = call(Syscall::EpollCreate, SyscallArgs::default()).value as u32;
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&(crate::epoll::EPOLLIN | crate::epoll::EPOLLET).to_ne_bytes());
    if call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: sv[1] as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("EPOLLET stream add failed");
    }

    let mut out_ev = [0u8; 12];
    let wait = |out: &mut [u8; 12]| {
        call(
            Syscall::EpollWait,
            SyscallArgs {
                arg0: epfd as u64,
                arg1: out.as_mut_ptr() as u64,
                arg2: 1,
                arg3: 0,
                ..SyscallArgs::default()
            },
        )
    };
    for (index, byte) in [b'a', b'b'].into_iter().enumerate() {
        if call(
            Syscall::SocketSend,
            SyscallArgs {
                arg0: sv[0] as u64,
                arg1: (&byte as *const u8) as u64,
                arg2: 1,
                ..SyscallArgs::default()
            },
        )
        .value
            != 1
        {
            return TestResult::Fail("EPOLLET stream send failed");
        }
        let ready = wait(&mut out_ev).value;
        // Both writes re-fire the edge: index 0 is empty->non-empty; index 1
        // appends to a still-unread ring (Linux re-fires per data arrival).
        let _ = index;
        if ready != 1 {
            return TestResult::Fail("EPOLLET did not re-fire on appended stream data");
        }
    }

    crate::syscall::__test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_epoll_epollet_write_retriggers_readable);

/// A full stream is not writable; consuming the first skb must publish
/// exactly one EPOLLOUT edge for the full-to-space transition. As on Linux
/// (`unix_writable`: `sk_wmem_alloc << 2 <= sk_sndbuf`), the 64 KiB send
/// queues a 36544-byte skb and a 28992-byte one; reading part of an skb
/// frees nothing, reading the whole first skb drops the sender back under
/// a quarter of its sndbuf.
fn smoke_epoll_epollet_full_to_space_writable_edge() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    setup_poll_test();

    let mut sv = [0i32; 2];
    if call(
        Syscall::SocketPair,
        SyscallArgs {
            arg0: crate::socket::AF_UNIX as u64,
            arg1: crate::socket::SOCK_STREAM as u64,
            arg3: sv.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("EPOLLET stream socketpair failed");
    }

    let payload = alloc::vec![0x5au8; 64 * 1024];
    if call(
        Syscall::SocketSend,
        SyscallArgs {
            arg0: sv[0] as u64,
            arg1: payload.as_ptr() as u64,
            arg2: payload.len() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != payload.len() as u64
    {
        return TestResult::Fail("failed to fill stream ring");
    }

    let epfd = call(Syscall::EpollCreate, SyscallArgs::default()).value as u32;
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&(crate::epoll::EPOLLOUT | crate::epoll::EPOLLET).to_ne_bytes());
    if call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: sv[0] as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("EPOLLET stream add failed");
    }

    let mut out_ev = [0u8; 12];
    let wait = |out: &mut [u8; 12]| {
        call(
            Syscall::EpollWait,
            SyscallArgs {
                arg0: epfd as u64,
                arg1: out.as_mut_ptr() as u64,
                arg2: 1,
                arg3: 0,
                ..SyscallArgs::default()
            },
        )
    };
    if wait(&mut out_ev).value != 0 {
        return TestResult::Fail("full stream was reported writable");
    }

    let mut first_skb = alloc::vec![0u8; 36544];
    let recv_into = |buf: &mut [u8]| {
        call(
            Syscall::SocketRecv,
            SyscallArgs {
                arg0: sv[1] as u64,
                arg1: buf.as_mut_ptr() as u64,
                arg2: buf.len() as u64,
                ..SyscallArgs::default()
            },
        )
        .value
    };
    if recv_into(&mut first_skb[..1]) != 1 {
        return TestResult::Fail("failed to read the first byte");
    }
    if wait(&mut out_ev).value != 0 {
        return TestResult::Fail("reading part of an skb made the sender writable");
    }
    if recv_into(&mut first_skb[1..]) != 36543 {
        return TestResult::Fail("failed to consume the rest of the first skb");
    }
    if wait(&mut out_ev).value != 1 || wait(&mut out_ev).value != 0 {
        return TestResult::Fail("full-to-space transition did not publish one edge");
    }

    crate::syscall::__test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_epoll_epollet_full_to_space_writable_edge);

/// EPOLLONESHOT: fires once; re-arm via MOD; fires again
fn smoke_epoll_oneshot_fires_once_rearm_fires_again() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();

    let epfd_r = call(
        Syscall::EpollCreate,
        SyscallArgs {
            arg0: 0,
            ..SyscallArgs::default()
        },
    );
    if epfd_r.status != SyscallReturn::OK {
        return TestResult::Fail("create failed");
    }
    let epfd = epfd_r.value as u32;

    let watched = install_ready_file(task, narf_filesystem::POLL_IN);
    let mut ev = [0u8; 12];
    let flags = crate::epoll::EPOLLIN | crate::epoll::EPOLLONESHOT;
    ev[..4].copy_from_slice(&flags.to_ne_bytes());
    ev[4..12].copy_from_slice(&77u64.to_ne_bytes());

    call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: watched as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );

    let mut out_ev = [0u8; 12];
    // First wait: oneshot fires.
    let r1 = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    // Second wait: should return 0 (disarmed).
    let r2 = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );

    // Re-arm via MOD.
    let flags2 = crate::epoll::EPOLLIN | crate::epoll::EPOLLONESHOT;
    let mut ev2 = [0u8; 12];
    ev2[..4].copy_from_slice(&flags2.to_ne_bytes());
    ev2[4..12].copy_from_slice(&77u64.to_ne_bytes());
    call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_MOD as u64,
            arg2: watched as u64,
            arg3: ev2.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );

    // Third wait: fires again after re-arm.
    let r3 = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();

    if r1.status != SyscallReturn::OK || r1.value != 1 {
        return TestResult::Fail("EPOLLONESHOT: first fire failed");
    }
    if r2.value != 0 {
        return TestResult::Fail("EPOLLONESHOT: should be disarmed after first fire");
    }
    if r3.value != 1 {
        return TestResult::Fail("EPOLLONESHOT: should fire again after MOD re-arm");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_epoll_oneshot_fires_once_rearm_fires_again
);

/// 1000 fds in one epoll set, 1 becomes ready → wait returns exactly 1
fn smoke_epoll_1000_fds_one_ready() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();

    let epfd_r = call(
        Syscall::EpollCreate,
        SyscallArgs {
            arg0: 0,
            ..SyscallArgs::default()
        },
    );
    if epfd_r.status != SyscallReturn::OK {
        return TestResult::Fail("create failed");
    }
    let epfd = epfd_r.value as u32;

    // Install 999 not-ready fds + 1 ready one.
    let mut ev = [0u8; 12];
    let mut ready_fd = 0i32;
    const TOTAL: usize = 1000;
    const READY_IDX: usize = 500;
    for i in 0..TOTAL {
        let mask = if i == READY_IDX {
            narf_filesystem::POLL_IN
        } else {
            0
        };
        let fd = install_ready_file(task, mask);
        if i == READY_IDX {
            ready_fd = fd as i32;
        }
        ev.fill(0);
        ev[..4].copy_from_slice(&crate::epoll::EPOLLIN.to_ne_bytes());
        ev[4..12].copy_from_slice(&(fd as u64).to_ne_bytes());
        call(
            Syscall::EpollCtl,
            SyscallArgs {
                arg0: epfd as u64,
                arg1: crate::epoll::EPOLL_CTL_ADD as u64,
                arg2: fd as u64,
                arg3: ev.as_ptr() as u64,
                ..SyscallArgs::default()
            },
        );
    }

    let mut out_ev = [0u8; 12 * 16]; // room for 16 results
    let r = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 16,
            arg3: 0, // nonblock
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();

    if r.status != SyscallReturn::OK {
        return TestResult::Fail("epoll_wait failed");
    }
    if r.value != 1 {
        return TestResult::Fail("1000 fds: only 1 should be returned as ready");
    }
    // Verify the returned data matches the ready fd.
    let data = u64::from_ne_bytes(out_ev[4..12].try_into().unwrap_or([0; 8]));
    if data != ready_fd as u64 {
        return TestResult::Fail("1000 fds: returned wrong fd data");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_epoll_1000_fds_one_ready);

// ── Epoll instance identity + nested-epoll agreement smokes ──────────
//
// Regression tests for the PSTEP-WAYLAND livelock: the epoll instance
// used to live in a registry keyed by (creating task id, epfd), so a
// CLONE_FILES sibling thread's epoll_wait missed it and failed -1 while
// poll() on the same fd (resolved via the SHARED fd table) reported it
// readable — kwin_wayland span ppoll↔epoll_pwait at 100% CPU forever.
// Instances now resolve through the fd table (`as_any` downcast).

/// Same-process sibling (CLONE_FILES fd-table share): epoll created
/// under one task id must be waitable/ctl-able under the sibling's.
fn smoke_epoll_shared_fd_table_cross_thread_wait() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    // Own the current-task switch: setup_poll_test pins a fixed id.
    crate::syscall::__test_clear_global();
    crate::fd::__test_reset();
    crate::handlers::init_per_task_state();
    crate::epoll::__test_reset();

    const CREATOR: u64 = 0xEF01;
    const SIBLING: u64 = 0xEF02;
    static CUR_TASK: AtomicU64 = AtomicU64::new(CREATOR);
    fn task_lu() -> u64 {
        CUR_TASK.load(AtomicOrd::Relaxed)
    }
    crate::install_task_id_lookup(task_lu);
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    // CREATOR builds the epoll + adds a ready fd.
    let r = call(Syscall::EpollCreate, SyscallArgs::default());
    if r.status != SyscallReturn::OK || r.value == (-1i64) as u64 {
        return TestResult::Fail("epoll_create1 failed");
    }
    let epfd = r.value as u32;
    let watched = install_ready_file(CREATOR, narf_filesystem::POLL_IN);
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&crate::epoll::EPOLLIN.to_ne_bytes());
    ev[4..12].copy_from_slice(&0xD00D_u64.to_ne_bytes());
    let r = call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: watched as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    if r.value != 0 {
        return TestResult::Fail("creator's epoll_ctl ADD failed");
    }

    // SIBLING shares the fd table (CLONE_FILES) and waits on the epfd.
    crate::fd::share(CREATOR, SIBLING);
    CUR_TASK.store(SIBLING, AtomicOrd::Relaxed);
    let mut out_ev = [0u8; 12 * 4];
    let r = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 4,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    // Park the lookup back on the creator id — a later test that installs
    // no lookup of its own shouldn't inherit the sibling id.
    CUR_TASK.store(CREATOR, AtomicOrd::Relaxed);
    if r.status != SyscallReturn::OK || r.value != 1 {
        return TestResult::Fail(
            "sibling thread's epoll_wait must see the shared instance (was: registry miss → -1)",
        );
    }
    let data = u64::from_ne_bytes(out_ev[4..12].try_into().unwrap_or([0; 8]));
    if data != 0xD00D {
        return TestResult::Fail("sibling's epoll_wait returned wrong .data");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_epoll_shared_fd_table_cross_thread_wait);

/// The post-waiter-registration epoll probe closes the scan→register race,
/// but it must be passive: probing an EPOLLET|EPOLLONESHOT item cannot consume
/// its token or disarm it before the re-executed epoll_wait delivers it.
fn smoke_epoll_post_registration_probe_is_passive() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();

    let r = call(Syscall::EpollCreate, SyscallArgs::default());
    if r.status != SyscallReturn::OK {
        return TestResult::Fail("epoll_create1 failed");
    }
    let epfd = r.value as u32;
    let watched = install_ready_file(task, narf_filesystem::POLL_IN);
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(
        &(crate::epoll::EPOLLIN | crate::epoll::EPOLLET | crate::epoll::EPOLLONESHOT).to_ne_bytes(),
    );
    ev[4..12].copy_from_slice(&0x51A1_u64.to_ne_bytes());
    let r = call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: watched as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    if r.value != 0 {
        return TestResult::Fail("epoll_ctl ADD failed");
    }

    if !crate::epoll::epoll_fd_has_ready(task, epfd)
        || !crate::epoll::epoll_fd_has_ready(task, epfd)
    {
        return TestResult::Fail("passive post-registration probe missed ready epoll fd");
    }

    let mut out_ev = [0u8; 12];
    let r = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK || r.value != 1 {
        return TestResult::Fail("probe consumed the event before epoll_wait");
    }
    if crate::epoll::epoll_fd_has_ready(task, epfd) {
        return TestResult::Fail("probe reported a disarmed oneshot as ready");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_epoll_post_registration_probe_is_passive);

/// dup'd epfd aliases the same instance: ctl through the dup, wait
/// through the original.
fn smoke_epoll_dup_fd_aliases_same_instance() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();

    let r = call(Syscall::EpollCreate, SyscallArgs::default());
    if r.status != SyscallReturn::OK {
        return TestResult::Fail("epoll_create1 failed");
    }
    let epfd = r.value as u32;
    // dup the epfd by cloning its fd entry (same Arc, new slot).
    let dup = crate::fd::with_table(task, |t| {
        let entry = t.get(epfd).cloned();
        entry.map(|e| t.open(e))
    })
    .flatten();
    let Some(dupfd) = dup else {
        return TestResult::Fail("dup of epfd failed");
    };

    let watched = install_ready_file(task, narf_filesystem::POLL_IN);
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&crate::epoll::EPOLLIN.to_ne_bytes());
    ev[4..12].copy_from_slice(&7u64.to_ne_bytes());
    let r = call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: dupfd.expect("fixture fd") as u64, // ctl via the DUP
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: watched as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    if r.value != 0 {
        return TestResult::Fail("epoll_ctl via dup'd epfd failed");
    }
    let mut out_ev = [0u8; 12 * 4];
    let r = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64, // wait via the ORIGINAL
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 4,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK || r.value != 1 {
        return TestResult::Fail("epoll_wait via original epfd missed the dup-added item");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_epoll_dup_fd_aliases_same_instance);

/// poll(2) readability of an epoll fd must AGREE with epoll_wait: an
/// EPOLLET edge already consumed by epoll_wait is NOT readable (Linux
/// ep_eventpoll_poll reflects the ready list). Divergence here makes a
/// poll-over-epoll event loop spin: poll says ready, wait delivers 0.
fn smoke_epoll_fd_poll_readiness_matches_epoll_wait_et() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();

    let r = call(Syscall::EpollCreate, SyscallArgs::default());
    if r.status != SyscallReturn::OK {
        return TestResult::Fail("epoll_create1 failed");
    }
    let epfd = r.value as u32;
    let watched = install_ready_file(task, narf_filesystem::POLL_IN);
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&(crate::epoll::EPOLLIN | crate::epoll::EPOLLET).to_ne_bytes());
    ev[4..12].copy_from_slice(&1u64.to_ne_bytes());
    call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: watched as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );

    let epoll_ops = crate::fd::with_table(task, |t| t.get(epfd).map(|e| e.ops.clone())).flatten();
    let Some(epoll_ops) = epoll_ops else {
        return TestResult::Fail("epfd not in fd table");
    };

    // Fresh edge: both epoll_wait and the epoll fd's own readiness agree.
    if epoll_ops.poll_readiness() & narf_filesystem::POLL_IN == 0 {
        return TestResult::Fail("fresh ET edge: epoll fd must poll readable");
    }
    let mut out_ev = [0u8; 12 * 4];
    let r = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 4,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    if r.value != 1 {
        return TestResult::Fail("fresh ET edge: epoll_wait must deliver it");
    }

    // Edge consumed, level still high: epoll_wait delivers nothing more,
    // so the epoll fd must NOT poll readable either.
    let r = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out_ev.as_mut_ptr() as u64,
            arg2: 4,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.value != 0 {
        return TestResult::Fail("consumed ET edge: epoll_wait must return 0");
    }
    if epoll_ops.poll_readiness() & narf_filesystem::POLL_IN != 0 {
        return TestResult::Fail(
            "consumed ET edge: epoll fd must NOT poll readable (poll↔epoll_wait spin)",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_epoll_fd_poll_readiness_matches_epoll_wait_et
);

/// epoll_ctl must refuse self-add and 2-cycles (Linux: ELOOP) while
/// still allowing legitimate finite nesting (libwayland nests 2-3).
fn smoke_epoll_ctl_rejects_cycles_allows_finite_nesting() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let _ = task;

    let mk = || {
        let r = call(Syscall::EpollCreate, SyscallArgs::default());
        r.value as u32
    };
    let (ep_a, ep_b, ep_c) = (mk(), mk(), mk());
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&crate::epoll::EPOLLIN.to_ne_bytes());
    let add = |epfd: u32, tfd: u32, ev_ptr: u64| {
        call(
            Syscall::EpollCtl,
            SyscallArgs {
                arg0: epfd as u64,
                arg1: crate::epoll::EPOLL_CTL_ADD as u64,
                arg2: tfd as u64,
                arg3: ev_ptr,
                ..SyscallArgs::default()
            },
        )
        .value
    };

    // Self-add refused.
    if add(ep_a, ep_a, ev.as_ptr() as u64) == 0 {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("epoll_ctl must refuse adding an epoll to itself");
    }
    // Finite chain A ⊇ B ⊇ C allowed.
    if add(ep_a, ep_b, ev.as_ptr() as u64) != 0 {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("legitimate 2-level epoll nesting must work");
    }
    if add(ep_b, ep_c, ev.as_ptr() as u64) != 0 {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("legitimate 3-level epoll nesting must work");
    }
    // Closing the loop C ⊇ A refused.
    let r = add(ep_c, ep_a, ev.as_ptr() as u64);
    crate::syscall::__test_clear_global();
    if r == 0 {
        return TestResult::Fail("epoll_ctl must refuse an A→B→C→A cycle");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_epoll_ctl_rejects_cycles_allows_finite_nesting
);

/// A waker that sets a flag: stands in for a parked `ppoll`/`epoll_wait`.
struct FlagWake(core::sync::atomic::AtomicBool);

impl alloc::task::Wake for FlagWake {
    fn wake(self: Arc<Self>) {
        self.0.store(true, core::sync::atomic::Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, core::sync::atomic::Ordering::SeqCst);
    }
}

/// The Wayland / libinput pattern: a timerfd inside epoll A, A inside epoll
/// B, and waiters parked on A (a `ppoll(-1)` over the epoll fd) and on B.
/// The timer is armed — so its hrtimer is queued and expires — on a CPU
/// other than the waiters'. Its expiry must reach both waiters through the
/// chain Linux runs: `timerfd_tmrproc` → `wake_up_locked_poll` →
/// `ep_poll_callback` on A → A's own wait queue → B (fs/timerfd.c,
/// fs/eventpoll.c). No deadline forwarding is involved: the expiry itself
/// wakes.
fn smoke_epoll_nested_timerfd_expiry_wakes_outer_waiters() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_filesystem::POLL_IN;
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let me = narf_lib::percpu::current_cpu();
    let Some(other) =
        (0..narf_lib::percpu::MAX_CPUS).find(|&c| c != me && narf_lib::smp::is_online(c as u32))
    else {
        return TestResult::Skip("no second online CPU");
    };

    let mut epfds = [0u32; 2];
    for slot in epfds.iter_mut() {
        let r = call(Syscall::EpollCreate, SyscallArgs::default());
        if r.status != SyscallReturn::OK {
            return TestResult::Fail("epoll_create1 failed");
        }
        *slot = r.value as u32;
    }
    let [epa, epb] = epfds;
    let tfd_ops =
        crate::io_mux::TimerFd::new(narf_scheduler::narf_time::hrtimer::ClockId::Monotonic);
    let tfd = crate::fd::install(
        task,
        crate::fd::FdEntry {
            ops: tfd_ops.clone(),
            offset: 0,
            flags: 0,
            status_flags: 0,
        },
    )
    .unwrap();
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&crate::epoll::EPOLLIN.to_ne_bytes());
    for (ep, fd) in [(epa, tfd), (epb, epa)] {
        let r = call(
            Syscall::EpollCtl,
            SyscallArgs {
                arg0: ep as u64,
                arg1: crate::epoll::EPOLL_CTL_ADD as u64,
                arg2: fd as u64,
                arg3: ev.as_ptr() as u64,
                ..SyscallArgs::default()
            },
        );
        if r.status != SyscallReturn::OK {
            return TestResult::Fail("epoll_ctl ADD failed");
        }
    }
    crate::syscall::__test_clear_global();
    let ops = |fd: u32| crate::fd::with_table(task, |t| t.get(fd).map(|e| e.ops.clone())).flatten();
    let (Some(a_ops), Some(b_ops)) = (ops(epa), ops(epb)) else {
        return TestResult::Fail("epoll fds not in the fd table");
    };

    let flag_a = Arc::new(FlagWake(core::sync::atomic::AtomicBool::new(false)));
    let flag_b = Arc::new(FlagWake(core::sync::atomic::AtomicBool::new(false)));
    let waker_a = core::task::Waker::from(flag_a.clone());
    let waker_b = core::task::Waker::from(flag_b.clone());
    const ID_A: u64 = 0x7f00_0001;
    const ID_B: u64 = 0x7f00_0002;
    let pending = |r: Option<core::task::Poll<u32>>| matches!(r, Some(core::task::Poll::Pending));
    if !pending(a_ops.arm_readiness(ID_A, POLL_IN, &waker_a))
        || !pending(b_ops.arm_readiness(ID_B, POLL_IN, &waker_b))
    {
        return TestResult::Fail("an unarmed timerfd made its epoll readable");
    }

    let irqs_were_on = narf_arch::interrupts_enabled();
    // SAFETY: the wait below needs interrupts; restored before returning.
    unsafe { narf_arch::enable_interrupts() };
    let armed_on = Arc::new(core::sync::atomic::AtomicU64::new(u64::MAX));
    {
        let tfd_ops = tfd_ops.clone();
        let armed_on = armed_on.clone();
        narf_scheduler::spawn_stackful_pinned(
            async move {
                let now = narf_scheduler::narf_time::monotonic_ns();
                tfd_ops.arm(now.saturating_add(20_000_000), 0);
                armed_on.store(narf_lib::percpu::current_cpu() as u64, Ordering::SeqCst);
            },
            other as u32,
        );
    }
    let give_up = narf_scheduler::narf_time::Deadline::after_ms(3_000);
    while !(flag_a.0.load(Ordering::SeqCst) && flag_b.0.load(Ordering::SeqCst) || give_up.expired())
    {
        // The pinned task and the other CPU's timer interrupt run meanwhile.
        core::hint::spin_loop();
    }
    if !irqs_were_on {
        // SAFETY: counterpart to the enable above.
        unsafe { narf_arch::disable_interrupts() };
    }
    let expirations = tfd_ops.__test_expirations();
    a_ops.disarm_readiness(ID_A);
    b_ops.disarm_readiness(ID_B);
    tfd_ops.arm(0, 0);

    if armed_on.load(Ordering::SeqCst) != other as u64 {
        return TestResult::Fail("the timerfd was not armed on the other CPU");
    }
    if expirations != 1 {
        return TestResult::Fail("the timerfd did not expire within 3 s");
    }
    if !flag_a.0.load(Ordering::SeqCst) {
        return TestResult::Fail("a ppoll(-1) on the epoll fd was not woken by the timerfd expiry");
    }
    if !flag_b.0.load(Ordering::SeqCst) {
        return TestResult::Fail("an outer epoll was not woken through the nested epoll");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/timerfd",
    smoke_epoll_nested_timerfd_expiry_wakes_outer_waiters
);

/// The hrtimer core runs a due timer against the base time it sampled once;
/// the timerfd callback's own clock read can come out earlier (a CLOCK_REALTIME
/// slew chunk or step landed in between). Linux counts the expiry anyway
/// (`timerfd_triggered`) and wakes on every expiry. The callback used to
/// re-arm at the same, still-"future" deadline instead, which the expiry
/// loop's stale base time then found due again — for ever, in hard IRQ.
fn smoke_timerfd_expiry_counts_when_its_clock_reads_early() -> TestResult {
    use narf_filesystem::POLL_IN;
    use narf_scheduler::narf_time::hrtimer::ClockId;
    let tfd = crate::io_mux::TimerFd::new(ClockId::Realtime);
    // One-shot, a whole second ahead of the clock the callback will read.
    tfd.arm(tfd.now().saturating_add(1_000_000_000), 0);
    tfd.__test_run_expiry();
    let one_shot = tfd.__test_expirations();
    let ready = narf_filesystem::FileOps::poll_readiness(&*tfd);
    let (left, _) = tfd.current();
    tfd.arm(0, 0);
    if one_shot != 1 || ready & POLL_IN == 0 {
        return TestResult::Fail("an expiry the hrtimer core ran was not counted");
    }
    if left != 0 {
        return TestResult::Fail("an expired one-shot timerfd was re-armed at its own deadline");
    }

    // Periodic and unread: every expiry is an event, as Linux wakes the wait
    // queue on each one even while POLL_IN is already set. `current()`
    // (`timerfd_gettime`) is what restarts the timer in between.
    tfd.arm(tfd.now().saturating_add(1_000_000_000), 1_000_000_000);
    tfd.__test_run_expiry();
    let Some(seq) = narf_filesystem::FileOps::readiness_seq(&*tfd) else {
        tfd.arm(0, 0);
        return TestResult::Fail("timerfd has no readiness cell");
    };
    let first_deadline = tfd.current().0;
    tfd.__test_run_expiry();
    let second = (
        narf_filesystem::FileOps::readiness_seq(&*tfd),
        tfd.__test_expirations(),
    );
    tfd.arm(0, 0);
    if first_deadline == 0 {
        return TestResult::Fail("timerfd_gettime did not restart an expired periodic timerfd");
    }
    if second.0 == Some(seq) || second.1 != 2 {
        return TestResult::Fail("a further expiry of an unread periodic timerfd raised no event");
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace/timerfd",
    smoke_timerfd_expiry_counts_when_its_clock_reads_early
);

// ── Wave-64 eventfd / timerfd / event-loop integration smokes ────────
//
// These exercise the syscall surface for `eventfd2(2)`, `timerfd_create
// /settime/gettime(2)`, and an end-to-end epoll-watching-eventfd loop.
// The handlers themselves were wired earlier — these prove that
// userspace can build a Linux-shaped event loop on top.

/// Wave-64: eventfd2(0, 0) → fd. Write 8 bytes counter delta, read
/// 8 bytes back; counter resets to 0 after a non-semaphore read.
fn smoke_wave64_eventfd_write_read_roundtrip() -> TestResult {
    let task = setup_poll_test();
    let r = call(
        Syscall::Eventfd,
        SyscallArgs {
            arg0: 0,
            arg1: 0,
            ..SyscallArgs::default()
        },
    );
    if r.status != SyscallReturn::OK || r.value == (-1i64 as u64) {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("eventfd2 syscall returned -1");
    }
    let efd = r.value as u32;
    // Write 0x42 to the fd: get the EventFd Arc out of the fd table.
    let ops = crate::fd::with_table(task, |t| t.get(efd).map(|e| e.ops.clone()))
        .flatten()
        .expect("eventfd fd not in table");
    let write_buf = 0x42u64.to_le_bytes();
    let read_buf_res = {
        // Use the FileOps directly — we already proved sys_write
        // routes through it via the OpenFile/Read tests upstream.
        // Driving the future to completion under no_std requires
        // the test poll_once helper which is present in this crate.
        use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        const NOOP: RawWaker = RawWaker::new(core::ptr::null(), &VT);
        unsafe fn no_op(_: *const ()) {}
        unsafe fn clone(_: *const ()) -> RawWaker {
            NOOP
        }
        static VT: RawWakerVTable = RawWakerVTable::new(clone, no_op, no_op, no_op);
        let raw = NOOP;
        // SAFETY: `raw` pairs a null data pointer with the static `VT` vtable whose
        // clone returns the same null waker and wake/drop are no-ops that never
        // dereference the data pointer, so it upholds the `Waker` contract.
        // SAFETY: Valid memory or trusted environment
        let waker = unsafe { Waker::from_raw(raw) };
        let mut cx = Context::from_waker(&waker);

        let mut wfut = ops.write(0, &write_buf);
        let _ = match wfut.as_mut().poll(&mut cx) {
            Poll::Ready(r) => r,
            Poll::Pending => {
                crate::syscall::__test_clear_global();
                return TestResult::Fail("eventfd write pending");
            }
        };
        drop(wfut);

        let mut rbuf = [0u8; 8];
        {
            let mut rfut = ops.read(0, &mut rbuf);
            let _ = match rfut.as_mut().poll(&mut cx) {
                Poll::Ready(r) => r,
                Poll::Pending => {
                    crate::syscall::__test_clear_global();
                    return TestResult::Fail("eventfd read pending");
                }
            };
        }
        rbuf
    };
    crate::syscall::__test_clear_global();
    let got = u64::from_le_bytes(read_buf_res);
    if got != 0x42 {
        return TestResult::Fail("eventfd round-trip value mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_wave64_eventfd_write_read_roundtrip);

/// Wave-64: timerfd_create → settime (1 ms relative) → after the
/// deadline passes, poll_readiness reports POLL_IN.
fn smoke_wave64_timerfd_create_settime_fires() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let _task = setup_poll_test();
    let r = call(
        Syscall::TimerfdCreate,
        SyscallArgs {
            arg0: 1, // CLOCK_MONOTONIC (ignored)
            arg1: 0,
            ..SyscallArgs::default()
        },
    );
    if r.status != SyscallReturn::OK || r.value == (-1i64 as u64) {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("timerfd_create returned -1");
    }
    let tfd = r.value as u32;
    // itimerspec: interval=0 (one-shot); value=1us (so we don't
    // have to wait long in a kernel-test fixture).
    let mut buf = [0u8; 32];
    // interval = 0 — bytes 0..16 stay zero.
    let value_sec: i64 = 0;
    let value_nsec: i64 = 1_000; // 1 μs
    buf[16..24].copy_from_slice(&value_sec.to_le_bytes());
    buf[24..32].copy_from_slice(&value_nsec.to_le_bytes());
    let r = call(
        Syscall::TimerfdSettime,
        SyscallArgs {
            arg0: tfd as u64,
            arg1: 0,
            arg2: buf.as_ptr() as u64,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    if r.status != SyscallReturn::OK || r.value != 0 {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("timerfd_settime returned !=0");
    }
    // Spin until monotonic_ns has moved past the deadline.
    let deadline = narf_scheduler::narf_time::monotonic_ns().saturating_add(1_000_000);
    while narf_scheduler::narf_time::monotonic_ns() < deadline {
        core::hint::spin_loop();
    }
    // poll_readiness should now report POLL_IN — fetch the
    // TimerFd via the kernel-side arc map and call directly.
    let ready = crate::fd::with_table(_task, |t| t.get(tfd).map(|e| e.ops.poll_readiness()))
        .flatten()
        .unwrap_or(0);
    crate::syscall::__test_clear_global();
    if (ready & narf_filesystem::POLL_IN) == 0 {
        return TestResult::Fail("timerfd fd never became readable");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_wave64_timerfd_create_settime_fires);

/// Wave-64: timerfd_gettime returns the configured interval and a
/// value-remaining that drops toward zero. We arm with a 1 s
/// one-shot, then gettime and check the remaining is ≤ 1 s.
fn smoke_wave64_timerfd_gettime_reports_remaining() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let _task = setup_poll_test();
    let r = call(Syscall::TimerfdCreate, SyscallArgs::default());
    if r.status != SyscallReturn::OK || r.value == (-1i64 as u64) {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("timerfd_create -1");
    }
    let tfd = r.value as u32;
    let mut new_value = [0u8; 32];
    // interval = 500ms periodic
    let interval_sec: i64 = 0;
    let interval_nsec: i64 = 500_000_000;
    let value_sec: i64 = 1;
    let value_nsec: i64 = 0;
    new_value[0..8].copy_from_slice(&interval_sec.to_le_bytes());
    new_value[8..16].copy_from_slice(&interval_nsec.to_le_bytes());
    new_value[16..24].copy_from_slice(&value_sec.to_le_bytes());
    new_value[24..32].copy_from_slice(&value_nsec.to_le_bytes());
    let r = call(
        Syscall::TimerfdSettime,
        SyscallArgs {
            arg0: tfd as u64,
            arg1: 0,
            arg2: new_value.as_ptr() as u64,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    if r.status != SyscallReturn::OK || r.value != 0 {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("settime !=0");
    }
    let mut got = [0u8; 32];
    let r = call(
        Syscall::TimerfdGettime,
        SyscallArgs {
            arg0: tfd as u64,
            arg1: got.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK || r.value != 0 {
        return TestResult::Fail("gettime returned non-zero");
    }
    let interval_sec_r = i64::from_le_bytes(got[0..8].try_into().unwrap());
    let interval_nsec_r = i64::from_le_bytes(got[8..16].try_into().unwrap());
    let value_sec_r = i64::from_le_bytes(got[16..24].try_into().unwrap());
    let value_nsec_r = i64::from_le_bytes(got[24..32].try_into().unwrap());
    if interval_sec_r != 0 || interval_nsec_r != 500_000_000 {
        return TestResult::Fail("gettime reported wrong interval");
    }
    // Remaining should be > 0 and ≤ 1 s.
    let total_ns = (value_sec_r as u64).saturating_mul(1_000_000_000) + value_nsec_r as u64;
    if total_ns == 0 || total_ns > 1_000_000_000 {
        return TestResult::Fail("gettime remaining out of range");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_wave64_timerfd_gettime_reports_remaining);

/// Wave-64: end-to-end — register an eventfd in an epoll instance,
/// write to it, and confirm epoll_wait returns the event with the
/// userdata round-tripped intact. Level-triggered (the io_mux
/// epoll variant).
fn smoke_wave64_epoll_watches_eventfd() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    // 1. epoll_create1
    let r = call(Syscall::EpollCreate, SyscallArgs::default());
    if r.status != SyscallReturn::OK || r.value == (-1i64 as u64) {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("epoll_create -1");
    }
    let epfd = r.value as u32;
    // 2. eventfd2 with initval = 0 — starts not-ready.
    let r = call(
        Syscall::Eventfd,
        SyscallArgs {
            arg0: 0,
            arg1: 0,
            ..SyscallArgs::default()
        },
    );
    if r.status != SyscallReturn::OK || r.value == (-1i64 as u64) {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("eventfd -1");
    }
    let efd = r.value as u32;
    // 3. epoll_ctl ADD efd with EPOLLIN + custom userdata.
    const USERDATA: u64 = 0x1234_5678_ABCD_EF01;
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&crate::epoll::EPOLLIN.to_le_bytes());
    ev[4..12].copy_from_slice(&USERDATA.to_le_bytes());
    let r = call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: efd as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    if r.status != SyscallReturn::OK || r.value != 0 {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("epoll_ctl ADD");
    }
    // 4. epoll_wait(timeout=0) — should return 0 (eventfd counter = 0).
    let mut out = [0u8; 12];
    let r = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    if r.status != SyscallReturn::OK || r.value != 0 {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("epoll_wait expected 0 events");
    }
    // 5. Poke the eventfd directly via its FileOps to bump the counter.
    {
        use core::task::{Context, RawWaker, RawWakerVTable, Waker};
        unsafe fn no_op(_: *const ()) {}
        unsafe fn clone(_: *const ()) -> RawWaker {
            RawWaker::new(core::ptr::null(), &VT)
        }
        static VT: RawWakerVTable = RawWakerVTable::new(clone, no_op, no_op, no_op);
        // SAFETY: the `RawWaker` pairs a null data pointer with the static `VT`
        // vtable whose clone returns the same null waker and wake/drop are no-ops
        // that never dereference the data pointer, so it upholds the `Waker` contract.
        // SAFETY: Valid memory or trusted environment
        let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) };
        let mut cx = Context::from_waker(&waker);
        let ops = crate::fd::with_table(task, |t| t.get(efd).map(|e| e.ops.clone()))
            .flatten()
            .expect("efd in table");
        let buf = 7u64.to_le_bytes();
        let mut fut = ops.write(0, &buf);
        let _ = fut.as_mut().poll(&mut cx);
    }
    // 6. epoll_wait — now the eventfd reports POLLIN and userdata
    //    round-trips.
    let mut out = [0u8; 12];
    let r = call(
        Syscall::EpollWait,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: out.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            ..SyscallArgs::default()
        },
    );
    crate::syscall::__test_clear_global();
    if r.status != SyscallReturn::OK || r.value != 1 {
        return TestResult::Fail("epoll_wait expected 1 event after eventfd bump");
    }
    let got_events = u32::from_le_bytes(out[..4].try_into().unwrap());
    let got_data = u64::from_le_bytes(out[4..12].try_into().unwrap());
    if got_events & crate::epoll::EPOLLIN == 0 {
        return TestResult::Fail("epoll_wait revents missing EPOLLIN");
    }
    if got_data != USERDATA {
        return TestResult::Fail("epoll_wait userdata mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_wave64_epoll_watches_eventfd);

/// Run one two-source epoll batch with `maxevents=1` and return the userdata
/// from two successive waits. Both eventfds start readable before the first
/// wait, so the second result proves that the undisclosed entry was preserved.
fn epoll_maxevents_two_ready(flags: u32) -> Result<[u64; 2], &'static str> {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    setup_poll_test();
    let result = (|| {
        let epfd = call(Syscall::EpollCreate, SyscallArgs::default());
        if epfd.status != SyscallReturn::OK || epfd.value == (-1i64 as u64) {
            return Err("epoll_create failed");
        }

        for userdata in [0x11u64, 0x22u64] {
            let efd = call(
                Syscall::Eventfd,
                SyscallArgs {
                    arg0: 1,
                    arg1: 0,
                    ..SyscallArgs::default()
                },
            );
            if efd.status != SyscallReturn::OK || efd.value == (-1i64 as u64) {
                return Err("ready eventfd creation failed");
            }
            let mut event = [0u8; 12];
            event[..4].copy_from_slice(&(crate::epoll::EPOLLIN | flags).to_ne_bytes());
            event[4..12].copy_from_slice(&userdata.to_ne_bytes());
            let ctl = call(
                Syscall::EpollCtl,
                SyscallArgs {
                    arg0: epfd.value,
                    arg1: crate::epoll::EPOLL_CTL_ADD as u64,
                    arg2: efd.value,
                    arg3: event.as_ptr() as u64,
                    ..SyscallArgs::default()
                },
            );
            if ctl.status != SyscallReturn::OK || ctl.value != 0 {
                return Err("epoll_ctl add failed");
            }
        }

        let mut seen = [0u64; 2];
        for userdata in &mut seen {
            let mut out = [0u8; 12];
            let wait = call(
                Syscall::EpollWait,
                SyscallArgs {
                    arg0: epfd.value,
                    arg1: out.as_mut_ptr() as u64,
                    arg2: 1,
                    arg3: 0,
                    ..SyscallArgs::default()
                },
            );
            if wait.status != SyscallReturn::OK || wait.value != 1 {
                return Err("successive maxevents=1 wait lost a ready entry");
            }
            *userdata = u64::from_ne_bytes(out[4..12].try_into().unwrap());
        }
        Ok(seen)
    })();
    crate::syscall::__test_clear_global();
    result
}

/// Linux stops processing its ready list as soon as `maxevents` entries have
/// been copied. An undisclosed entry therefore remains queued: its edge is not
/// consumed and an EPOLLONESHOT registration is not disarmed. Level-triggered
/// entries are requeued at the ready-list tail, giving successive short waits
/// round-robin behavior.
fn smoke_epoll_maxevents_preserves_undisclosed_ready_entries() -> TestResult {
    for flags in [0, crate::epoll::EPOLLET, crate::epoll::EPOLLONESHOT] {
        let seen = match epoll_maxevents_two_ready(flags) {
            Ok(seen) => seen,
            Err(msg) => return TestResult::Fail(msg),
        };
        if seen[0] == seen[1] || !seen.iter().all(|data| matches!(*data, 0x11 | 0x22)) {
            return TestResult::Fail("maxevents batching did not visit both ready entries");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_epoll_maxevents_preserves_undisclosed_ready_entries
);

#[derive(Debug)]
struct AckClearsReadyFile(AtomicU32);

impl narf_filesystem::FileOps for AckClearsReadyFile {
    fn read<'a>(&'a self, _off: u64, _buf: &'a mut [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async move { Ok(0) })
    }

    fn write<'a>(&'a self, _off: u64, buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        let len = buf.len();
        alloc::boxed::Box::pin(async move { Ok(len) })
    }

    fn stat(&self) -> narf_filesystem::Stat {
        narf_filesystem::Stat {
            size: 0,
            blocks: 0,
            mode: narf_filesystem::Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }

    fn poll_readiness(&self) -> u32 {
        self.0.load(AtomicOrd::Relaxed)
    }

    fn acknowledge_poll_readiness(&self, readiness: u32) -> u32 {
        self.0.fetch_and(!readiness, AtomicOrd::Relaxed) & readiness
    }
}

/// A provider-local readiness acknowledgement belongs only to an event copied
/// into the current result batch. This models one-shot change sources whose
/// acknowledgement itself clears readiness; acknowledging past `maxevents`
/// would make the second source permanently disappear.
fn smoke_epoll_maxevents_does_not_ack_undisclosed_source() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let result = (|| {
        let epfd = call(Syscall::EpollCreate, SyscallArgs::default()).value as u32;
        let mut sources = alloc::vec::Vec::new();
        for userdata in [0x31u64, 0x32u64] {
            let source = TcbArc::new(AckClearsReadyFile(AtomicU32::new(narf_filesystem::POLL_IN)));
            let fd = crate::fd::install(
                task,
                crate::fd::FdEntry {
                    ops: source.clone(),
                    offset: 0,
                    flags: 0,
                    status_flags: 0,
                },
            )
            .ok_or("fd table unavailable")?;
            sources.push(source);

            let mut event = [0u8; 12];
            event[..4].copy_from_slice(&crate::epoll::EPOLLIN.to_ne_bytes());
            event[4..12].copy_from_slice(&userdata.to_ne_bytes());
            if call(
                Syscall::EpollCtl,
                SyscallArgs {
                    arg0: epfd as u64,
                    arg1: crate::epoll::EPOLL_CTL_ADD as u64,
                    arg2: fd as u64,
                    arg3: event.as_ptr() as u64,
                    ..SyscallArgs::default()
                },
            )
            .value
                != 0
            {
                return Err("epoll_ctl add of acknowledging source failed");
            }
        }

        let mut seen = [0u64; 2];
        for (index, userdata) in seen.iter_mut().enumerate() {
            let mut out = [0u8; 12];
            if call(
                Syscall::EpollWait,
                SyscallArgs {
                    arg0: epfd as u64,
                    arg1: out.as_mut_ptr() as u64,
                    arg2: 1,
                    arg3: 0,
                    ..SyscallArgs::default()
                },
            )
            .value
                != 1
            {
                return Err("undisclosed acknowledging source was lost");
            }
            *userdata = u64::from_ne_bytes(out[4..12].try_into().unwrap());
            let still_ready = sources
                .iter()
                .filter(|source| source.0.load(AtomicOrd::Relaxed) != 0)
                .count();
            if still_ready != 1usize.saturating_sub(index) {
                return Err("epoll acknowledged a source outside its result batch");
            }
        }
        if seen[0] == seen[1] {
            return Err("acknowledging source was delivered twice");
        }
        Ok(())
    })();
    crate::syscall::__test_clear_global();
    match result {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
kernel_test_in!(
    "userspace",
    smoke_epoll_maxevents_does_not_ack_undisclosed_source
);

/// A `/proc/self/mountinfo`-style source: always readable, plus a
/// PRI|ERR change edge per generation bump that delivery consumes.
#[derive(Debug)]
struct ChangeEdgeFile {
    generation: AtomicU32,
    seen: AtomicU32,
}

impl narf_filesystem::FileOps for ChangeEdgeFile {
    fn read<'a>(&'a self, _off: u64, _buf: &'a mut [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async move { Ok(0) })
    }

    fn write<'a>(&'a self, _off: u64, buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        let len = buf.len();
        alloc::boxed::Box::pin(async move { Ok(len) })
    }

    fn stat(&self) -> narf_filesystem::Stat {
        narf_filesystem::Stat {
            size: 0,
            blocks: 0,
            mode: narf_filesystem::Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }

    fn poll_readiness(&self) -> u32 {
        let edge = self.generation.load(AtomicOrd::Acquire) != self.seen.load(AtomicOrd::Acquire);
        narf_filesystem::POLL_IN
            | if edge {
                narf_filesystem::POLL_PRI | narf_filesystem::POLL_ERR
            } else {
                0
            }
    }

    fn acknowledge_poll_readiness(&self, readiness: u32) -> u32 {
        let edge = narf_filesystem::POLL_PRI | narf_filesystem::POLL_ERR;
        if readiness & edge == 0 {
            return 0;
        }
        self.seen
            .store(self.generation.load(AtomicOrd::Acquire), AtomicOrd::Release);
        edge
    }
}

/// libmount watches `/proc/self/mountinfo` with `EPOLLIN | EPOLLET` and
/// drains it with zero-timeout `epoll_wait`s. Two mount changes in a row
/// (concurrent mount units) can land with no undelivered scan between them:
/// the second change must still be a fresh edge. Recording the pre-delivery
/// mask (PRI|ERR included) made the rising-bit test fail forever after, so
/// systemd stopped seeing mounts and failed each later mount unit with
/// "Mount process finished, but there is no mount."
fn smoke_epoll_epollet_change_edge_survives_back_to_back_changes() -> TestResult {
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let result = (|| {
        let epfd = call(Syscall::EpollCreate, SyscallArgs::default()).value as u32;
        let source = TcbArc::new(ChangeEdgeFile {
            generation: AtomicU32::new(0),
            seen: AtomicU32::new(0),
        });
        let fd = crate::fd::install(
            task,
            crate::fd::FdEntry {
                ops: source.clone(),
                offset: 0,
                flags: 0,
                status_flags: 0,
            },
        )
        .ok_or("fd table unavailable")?;
        let mut event = [0u8; 12];
        let events = crate::epoll::EPOLLIN | crate::epoll::EPOLLET;
        event[..4].copy_from_slice(&events.to_ne_bytes());
        event[4..12].copy_from_slice(&0x77u64.to_ne_bytes());
        if call(
            Syscall::EpollCtl,
            SyscallArgs {
                arg0: epfd as u64,
                arg1: crate::epoll::EPOLL_CTL_ADD as u64,
                arg2: fd as u64,
                arg3: event.as_ptr() as u64,
                ..SyscallArgs::default()
            },
        )
        .value
            != 0
        {
            return Err("epoll_ctl add of the change-edge source failed");
        }
        let wait = || {
            let mut out = [0u8; 12];
            call(
                Syscall::EpollWait,
                SyscallArgs {
                    arg0: epfd as u64,
                    arg1: out.as_mut_ptr() as u64,
                    arg2: 1,
                    arg3: 0,
                    ..SyscallArgs::default()
                },
            )
            .value
        };
        // libmount drains the initial EPOLLIN edge after EPOLL_CTL_ADD.
        while wait() > 0 {}
        // First change: delivered once.
        source.generation.fetch_add(1, AtomicOrd::AcqRel);
        if wait() != 1 {
            return Err("first mount change was not delivered");
        }
        // Second change before any undelivered rescan: a fresh edge.
        source.generation.fetch_add(1, AtomicOrd::AcqRel);
        if wait() != 1 {
            return Err("a back-to-back mount change was lost under EPOLLET");
        }
        if wait() != 0 {
            return Err("a consumed change edge was re-reported");
        }
        // And the monitor keeps working afterwards.
        source.generation.fetch_add(1, AtomicOrd::AcqRel);
        if wait() != 1 {
            return Err("a later mount change was lost under EPOLLET");
        }
        Ok(())
    })();
    crate::syscall::__test_clear_global();
    match result {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}
kernel_test_in!(
    "userspace",
    smoke_epoll_epollet_change_edge_survives_back_to_back_changes
);

/// EPOLLET must observe an eventfd drain/refill transition even when no epoll
/// scan occurs while the counter is zero. Both scans then see POLLIN, so the
/// provider's readable transition token is the only evidence of the new edge.
fn smoke_epoll_epollet_eventfd_hidden_refill_edge() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    setup_poll_test();
    let epfd = call(Syscall::EpollCreate, SyscallArgs::default()).value as u32;
    let efd = call(
        Syscall::Eventfd,
        SyscallArgs {
            arg0: 0,
            arg1: 0,
            ..SyscallArgs::default()
        },
    )
    .value as u32;
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&(crate::epoll::EPOLLIN | crate::epoll::EPOLLET).to_ne_bytes());
    if call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epfd as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: efd as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    )
    .value
        != 0
    {
        return TestResult::Fail("EPOLLET eventfd add failed");
    }

    let wait = |out: &mut [u8; 12]| {
        call(
            Syscall::EpollWait,
            SyscallArgs {
                arg0: epfd as u64,
                arg1: out.as_mut_ptr() as u64,
                arg2: 1,
                arg3: 0,
                ..SyscallArgs::default()
            },
        )
    };
    let one = 1u64.to_ne_bytes();
    let mut out = [0u8; 12];
    if call(
        Syscall::Write,
        SyscallArgs {
            arg0: efd as u64,
            arg1: one.as_ptr() as u64,
            arg2: 8,
            ..SyscallArgs::default()
        },
    )
    .value
        != 8
        || wait(&mut out).value != 1
    {
        return TestResult::Fail("initial eventfd edge was not delivered");
    }

    let mut drained = [0u8; 8];
    if call(
        Syscall::Read,
        SyscallArgs {
            arg0: efd as u64,
            arg1: drained.as_mut_ptr() as u64,
            arg2: 8,
            ..SyscallArgs::default()
        },
    )
    .value
        != 8
    {
        return TestResult::Fail("eventfd drain failed");
    }
    // Refill before another epoll scan observes the zero-counter state.
    if call(
        Syscall::Write,
        SyscallArgs {
            arg0: efd as u64,
            arg1: one.as_ptr() as u64,
            arg2: 8,
            ..SyscallArgs::default()
        },
    )
    .value
        != 8
        || wait(&mut out).value != 1
    {
        return TestResult::Fail("EPOLLET lost hidden eventfd refill edge");
    }
    if wait(&mut out).value != 0 {
        return TestResult::Fail("eventfd refill edge was delivered more than once");
    }

    crate::syscall::__test_clear_global();
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_epoll_epollet_eventfd_hidden_refill_edge);

fn smoke_userspace_signalfd_epoll_wakes_on_signal() -> TestResult {
    // Kernel-test fixture: this smoke calls the syscall entry point directly and
    // passes it kernel `.rodata` / stack / heap pointers as stand-in user
    // buffers. `validate_user_range` confines a real syscall to the user half,
    // so the scoped opt-in is what keeps the fixture working without weakening
    // the production predicate. See `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    use crate::handlers::__test_signal_reset;
    use crate::{
        install_core_syscalls, install_global, kernel_syscall_entry, syscall::__test_clear_global,
        Syscall, SyscallArgs, SyscallReturn, SyscallTable, TrapContext,
    };
    struct FakeCtx {
        args: SyscallArgs,
        ret: Option<SyscallReturn>,
    }
    impl TrapContext for FakeCtx {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, r: SyscallReturn) {
            self.ret = Some(r);
        }
        fn user_rsp(&self) -> u64 {
            0
        }
        fn redirect_to_kernel(&mut self, _r: u64, _s: u64) -> bool {
            false
        }

        fn rip(&self) -> u64 {
            0
        }
        fn set_rip(&mut self, _rip: u64) {}
    }

    __test_clear_global();
    crate::fd::__test_reset();
    __test_signal_reset();
    crate::handlers::signal_init();
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);

    // current_task_id() must be 0 here so signalfd's owner_task matches
    // the kill(pid=0) target; drop any lookup an earlier test leaked.
    crate::handlers::__test_reset_task_id_lookup();

    // Create signalfd watching SIGUSR2 (signum 12). NARF's internal
    // pending layout now matches the userspace sigset_t (signal N at bit
    // N-1), so SIGUSR2 is bit 11 both in the user mask and internally.
    let mask: u64 = 1u64 << 11;
    let mask_bytes = mask.to_le_bytes();
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: (-1i64) as u64,
            arg1: mask_bytes.as_ptr() as u64,
            arg2: 8,
            arg3: 0,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Signalfd.raw(), &mut ctx);
    let sfd = match ctx.ret {
        Some(r) if r.status == SyscallReturn::OK && r.value != (-1i64) as u64 => r.value as u32,
        _ => {
            __test_signal_reset();
            __test_clear_global();
            return TestResult::Fail("signalfd did not return a fd");
        }
    };

    crate::handlers::register_pid_task_mapping(0, 0);

    // Create epoll instance.
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::EpollCreate.raw(), &mut ctx);
    let epfd = match ctx.ret {
        Some(r) if r.status == SyscallReturn::OK && r.value != (-1i64) as u64 => r.value as u32,
        _ => {
            __test_signal_reset();
            __test_clear_global();
            return TestResult::Fail("epoll_create failed");
        }
    };

    // ADD signalfd with EPOLLIN|EPOLLET.
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&(1u32 | (1u32 << 31)).to_le_bytes());
    ev[4..].copy_from_slice(&0xC0FFEEu64.to_le_bytes());
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: epfd as u64,
            arg1: 1, // EPOLL_CTL_ADD
            arg2: sfd as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::EpollCtl.raw(), &mut ctx);

    // Raise SIGUSR2 for the signalfd's owner (task 0). This test
    // exercises signalfd + epoll wakeup, not kill(2) routing — and
    // kill(0) now means "the caller's process group" (Linux parity),
    // which for the artificial task-0 owner has no pgrp. Set the
    // pending bit directly, which is exactly what the old kill(pid=0)
    // literal-target path did.
    crate::handlers::raise_signal_pending(0, 12);

    // epoll_wait timeout=0 → should immediately see 1 ready event.
    let mut events = [0u8; 12 * 4];
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: epfd as u64,
            arg1: events.as_mut_ptr() as u64,
            arg2: 4,
            arg3: 0,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::EpollWait.raw(), &mut ctx);
    let nready = match ctx.ret {
        Some(r) if r.status == SyscallReturn::OK => r.value,
        _ => 0,
    };

    let user_data = u64::from_le_bytes(events[4..12].try_into().unwrap());

    // Drain the signal and raise the same signal again before another epoll
    // scan observes the empty pending set. The per-task signal generation
    // must preserve this hidden refill edge.
    let mut siginfo = [0u8; 128];
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: sfd as u64,
            arg1: siginfo.as_mut_ptr() as u64,
            arg2: siginfo.len() as u64,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::Read.raw(), &mut ctx);
    if !matches!(ctx.ret, Some(r) if r.status == SyscallReturn::OK && r.value == 128) {
        return TestResult::Fail("failed to drain signalfd before hidden refill");
    }
    crate::handlers::raise_signal_pending(0, 12);
    let mut ctx = FakeCtx {
        args: SyscallArgs {
            arg0: epfd as u64,
            arg1: events.as_mut_ptr() as u64,
            arg2: 4,
            arg3: 0,
            ..SyscallArgs::default()
        },
        ret: None,
    };
    kernel_syscall_entry(Syscall::EpollWait.raw(), &mut ctx);
    let refill_ready = matches!(
        ctx.ret,
        Some(r) if r.status == SyscallReturn::OK && r.value == 1
    );

    __test_signal_reset();
    crate::fd::__test_reset();
    __test_clear_global();

    if nready != 1 {
        return TestResult::Fail("epoll_wait did not return 1 ready");
    }
    if user_data != 0xC0FFEE {
        return TestResult::Fail("epoll_wait user_data not echoed");
    }
    if !refill_ready {
        return TestResult::Fail("EPOLLET lost hidden signalfd refill edge");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_userspace_signalfd_epoll_wakes_on_signal);

/// The stall watchdog's stranded-poller probe (`dbg_stranded_poll_waiters`)
/// runs from the timer interrupt, where a file's own `poll` may neither sleep
/// nor consume what it reports. It reads the level that the file's wait queue
/// publishes and calls no poll method.
///
/// Negative arm: a level without the wanted bit is not reported, nor is a file
/// that publishes no level.
/// Positive arm: a published level with the wanted bit is reported.
/// Closed arm: a recorded-but-closed fd is POLLNVAL to `poll_scan` (immediate
/// return), so a task still parked on one is stranded and MUST be reported.
fn smoke_poll_watchdog_reads_the_published_level() -> TestResult {
    use core::sync::atomic::{AtomicU32, Ordering};

    static POLLED: AtomicU32 = AtomicU32::new(0);

    /// Counts its poll calls, which always answer "readable".
    #[derive(Debug)]
    struct Published {
        level: Option<narf_lib::readiness::Readiness>,
    }
    impl Published {
        fn new(level: Option<u32>) -> TcbArc<Self> {
            TcbArc::new(Self {
                level: level.map(narf_lib::readiness::Readiness::new),
            })
        }
    }
    impl narf_filesystem::FileOps for Published {
        fn read<'a>(
            &'a self,
            _off: u64,
            _buf: &'a mut [u8],
        ) -> narf_filesystem::FsFuture<'a, usize> {
            alloc::boxed::Box::pin(async move { Ok(0) })
        }
        fn write<'a>(&'a self, _off: u64, buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
            let n = buf.len();
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn stat(&self) -> narf_filesystem::Stat {
            narf_filesystem::Stat {
                size: 0,
                blocks: 0,
                mode: narf_filesystem::Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
        fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
            match self.level.as_ref() {
                Some(cell) => {
                    f(cell);
                    true
                }
                None => false,
            }
        }
        fn poll_readiness(&self) -> u32 {
            POLLED.fetch_add(1, Ordering::Relaxed);
            narf_filesystem::POLL_IN
        }
        fn poll_readiness_at(&self, _offset: u64) -> u32 {
            self.poll_readiness()
        }
    }

    POLLED.store(0, Ordering::Relaxed);
    crate::fd::__test_reset();
    // Fabricated tid far above anything a kernel-test boot allocates, so the
    // registry entry and fd table are exclusively this test's.
    const TID: u64 = 0xFACE_D0D0;
    let task = crate::task::Task::new_registered(TID, TID);

    // fd_a: a published level without POLLIN. fd_b: one with it. fd_d: none.
    let (fd_a, fd_b, fd_d) = crate::fd::with_table(TID, |t| {
        let mut open = |level| {
            t.open(crate::fd::FdEntry {
                ops: Published::new(level),
                offset: 0,
                flags: 0,
                status_flags: 0,
            })
            .expect("fixture fd")
        };
        (
            open(Some(narf_filesystem::POLL_OUT)),
            open(Some(narf_filesystem::POLL_IN)),
            open(None),
        )
    })
    .unwrap();

    // fd_c: recorded in the park set but closed since — `poll_scan` returns
    // POLLNVAL on it immediately, so a task still parked on it is stranded.
    let fd_c: u32 = 99;

    // Fabricate the park record `record_poll_wait` would have written for a
    // parked `ppoll([{fd_a, POLLIN}, {fd_b, ..}, {fd_c, ..}, {fd_d, ..}], 4, NULL)`.
    let want = narf_filesystem::POLL_IN as u64;
    task.uctx.poll_wait_fds[0].store((want << 32) | (fd_a as u64 + 1), Ordering::Relaxed);
    task.uctx.poll_wait_fds[1].store((want << 32) | (fd_b as u64 + 1), Ordering::Relaxed);
    task.uctx.poll_wait_fds[2].store((want << 32) | (fd_c as u64 + 1), Ordering::Relaxed);
    task.uctx.poll_wait_fds[3].store((want << 32) | (fd_d as u64 + 1), Ordering::Relaxed);
    task.uctx.poll_wait_nfds.store(4, Ordering::Release);
    task.uctx.parked_in_syscall.store(true, Ordering::Release);

    // The probe is a TWO-SAMPLE latch: the first sighting only arms it, so a
    // healthy poller (one that re-scans between watchdog ticks) is never
    // reported. Sample once to arm...
    let armed = crate::task::dbg_stranded_poll_waiters();
    let armed_hit = armed.iter().any(|r| r.0 == TID);
    // ...then again with the scan counter UNCHANGED: the task has not re-asked
    // its own readiness question since, which is the actual strand condition.
    let reported = crate::task::dbg_stranded_poll_waiters();
    let hit_a = reported.iter().any(|r| r.0 == TID && r.2 == fd_a as i32);
    let hit_b = reported.iter().any(|r| r.0 == TID && r.2 == fd_b as i32);
    let hit_c = reported
        .iter()
        .any(|r| r.0 == TID && r.2 == fd_c as i32 && r.3 & narf_filesystem::POLL_NVAL != 0);

    let hit_d = reported.iter().any(|r| r.0 == TID && r.2 == fd_d as i32);

    // Progress arm: a poller whose `poll_common` scan ran between two
    // sightings is re-executing its syscall and re-scanning — a working
    // poller, not a strand — so it must go unreported no matter how ready
    // its fds are. This is the discriminator `dbg_park_checks` cannot give:
    // that counter climbs for wedged and healthy pollers alike, because
    // `parked_in_syscall` stays true across a healthy poll's whole
    // park → wake → re-execute → scan cycle.
    task.uctx.dbg_poll_scans.fetch_add(1, Ordering::Relaxed);
    let progressed = crate::task::dbg_stranded_poll_waiters();
    let hit_progressed = progressed.iter().any(|r| r.0 == TID);

    // Cleanup BEFORE asserting so a failure doesn't leak a fake parked task
    // into every later watchdog tick of the boot.
    task.uctx.parked_in_syscall.store(false, Ordering::Release);
    task.uctx.poll_wait_nfds.store(0, Ordering::Release);
    crate::task::release_task(TID);
    crate::fd::__test_reset();

    if armed_hit {
        return TestResult::Fail(
            "watchdog reported a poller on its FIRST sighting (latch not armed)",
        );
    }
    if hit_a {
        return TestResult::Fail("watchdog reported a fd whose published level is not ready");
    }
    if !hit_b {
        return TestResult::Fail("watchdog missed a genuinely POLLIN-ready parked fd");
    }
    if !hit_c {
        return TestResult::Fail("watchdog missed a parked-on-closed-fd (POLLNVAL) strand");
    }
    if hit_d {
        return TestResult::Fail("watchdog judged a file that publishes no level");
    }
    if POLLED.load(Ordering::Relaxed) != 0 {
        return TestResult::Fail("watchdog called a file's poll method");
    }
    if hit_progressed {
        return TestResult::Fail("watchdog reported a poller that re-scanned between sightings");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_poll_watchdog_reads_the_published_level);

/// A blocking `poll` must keep polling the files it resolved at ENTRY, so a
/// `close()` from a sibling thread cannot turn an in-flight poll into an
/// instant `POLLNVAL` return.
///
/// Linux ref: `fs/select.c::do_sys_poll` resolves every fd once (`fdget`) and
/// holds those `struct file` references for the whole call — a concurrent
/// close in another thread of the same process is invisible to a poll already
/// in progress. NARF's park re-executes the syscall on every wake, which used
/// to re-read the fd table each time; a sibling close then produced POLLNVAL,
/// and an event loop that treats that as a spurious wake re-polls at once and
/// spins on a dead descriptor (observed as two threads burning a core through
/// the Fedora Plasma session startup).
///
/// Arms:
///   * closed AFTER entry → NOT POLLNVAL; the held file's real readiness.
///   * closed BEFORE entry → POLLNVAL, which is correct Linux behaviour
///     (`fdget` fails at entry), so the fix must not swallow it.
///   * the held references are released on the poll's return path.
fn smoke_poll_holds_files_across_sibling_close() -> TestResult {
    use core::sync::atomic::Ordering;

    /// Never readable, always writable — a real poll over POLLIN parks on it.
    #[derive(Debug)]
    struct NeverReadable;
    impl narf_filesystem::FileOps for NeverReadable {
        fn read<'a>(
            &'a self,
            _off: u64,
            _buf: &'a mut [u8],
        ) -> narf_filesystem::FsFuture<'a, usize> {
            alloc::boxed::Box::pin(async move { Ok(0) })
        }
        fn write<'a>(&'a self, _off: u64, buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
            let n = buf.len();
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn stat(&self) -> narf_filesystem::Stat {
            narf_filesystem::Stat {
                size: 0,
                blocks: 0,
                mode: narf_filesystem::Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
        fn poll_readiness(&self) -> u32 {
            narf_filesystem::POLL_OUT
        }
    }

    crate::fd::__test_reset();
    const TID: u64 = 0xFACE_D0D2;
    let task = crate::task::Task::new_registered(TID, TID);

    let fd = match crate::fd::install(
        TID,
        crate::fd::FdEntry {
            ops: TcbArc::new(NeverReadable),
            offset: 0,
            flags: 0,
            status_flags: 0,
        },
    ) {
        Some(fd) => fd,
        None => {
            crate::task::release_task(TID);
            return TestResult::Fail("could not open the poll subject fd");
        }
    };

    let mut fds = [crate::poll::PollFd {
        fd: fd as i32,
        events: narf_filesystem::POLL_IN as u16,
        revents: 0,
    }];

    // Entry-time resolution, exactly as the blocking path performs it.
    if crate::poll::install_poll_files(TID, &fds).is_err() {
        return TestResult::Fail("no memory for the files of a poll");
    }
    // A sibling thread closes the fd while this poll is parked.
    crate::fd::with_table(TID, |t| t.close(fd));

    let n_after_close = crate::poll::poll_scan(TID, &mut fds);
    let revents_after_close = fds[0].revents;

    // Release, as every poll return path does, then confirm nothing is held.
    crate::poll::clear_poll_wait_record(TID, &task.uctx);
    let released = task.poll_files.lock().is_empty();

    // Entry-time-closed arm: with no held resolution, a closed fd is
    // POLLNVAL — Linux returns that too, and the fix must not mask it.
    let mut fresh = [crate::poll::PollFd {
        fd: fd as i32,
        events: narf_filesystem::POLL_IN as u16,
        revents: 0,
    }];
    let n_fresh = crate::poll::poll_scan(TID, &mut fresh);
    let revents_fresh = fresh[0].revents;

    task.uctx.poll_wait_nfds.store(0, Ordering::Release);
    crate::task::release_task(TID);
    crate::fd::__test_reset();

    if revents_after_close & (narf_filesystem::POLL_NVAL as u16) != 0 {
        return TestResult::Fail(
            "a sibling close turned an in-flight poll into POLLNVAL — entry-time files not held",
        );
    }
    if n_after_close != 0 || revents_after_close != 0 {
        return TestResult::Fail("held file reported ready though it is never readable");
    }
    if !released {
        return TestResult::Fail("poll return path leaked its entry-time file references");
    }
    if n_fresh != 1 || revents_fresh & (narf_filesystem::POLL_NVAL as u16) == 0 {
        return TestResult::Fail("an fd closed BEFORE entry must still report POLLNVAL");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_poll_holds_files_across_sibling_close);

/// Linux `do_exit` runs `exit_files` before `exit_notify`: when a task dies in
/// the middle of a `poll`, the files that the call held are closed with the
/// table, not when the parent collects the task.
fn smoke_poll_death_releases_the_polled_files() -> TestResult {
    use core::sync::atomic::{AtomicBool, Ordering};

    static CLOSED: AtomicBool = AtomicBool::new(false);

    #[derive(Debug)]
    struct SaysClosed;
    impl Drop for SaysClosed {
        fn drop(&mut self) {
            CLOSED.store(true, Ordering::Release);
        }
    }
    impl narf_filesystem::FileOps for SaysClosed {
        fn read<'a>(
            &'a self,
            _off: u64,
            _buf: &'a mut [u8],
        ) -> narf_filesystem::FsFuture<'a, usize> {
            alloc::boxed::Box::pin(async move { Ok(0) })
        }
        fn write<'a>(&'a self, _off: u64, buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
            let n = buf.len();
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn stat(&self) -> narf_filesystem::Stat {
            narf_filesystem::Stat {
                size: 0,
                blocks: 0,
                mode: narf_filesystem::Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
    }

    crate::fd::__test_reset();
    CLOSED.store(false, Ordering::Release);
    const TID: u64 = 0xFACE_D0D4;
    let task = crate::task::Task::new_registered(TID, TID);
    let Some(fd) = crate::fd::install(
        TID,
        crate::fd::FdEntry {
            ops: TcbArc::new(SaysClosed),
            offset: 0,
            flags: 0,
            status_flags: 0,
        },
    ) else {
        crate::task::release_task(TID);
        return TestResult::Fail("could not open the poll subject fd");
    };
    let fds = [crate::poll::PollFd {
        fd: fd as i32,
        events: narf_filesystem::POLL_IN as u16,
        revents: 0,
    }];
    let held =
        crate::poll::install_poll_files(TID, &fds).is_ok() && !task.poll_files.lock().is_empty();
    let early = CLOSED.load(Ordering::Acquire);

    // What `finish_exit` does before the task becomes a zombie. The `Task`
    // itself stays, as it does until the parent waits for it.
    crate::fd::detach(TID);
    let closed = CLOSED.load(Ordering::Acquire);
    let released = task.poll_files.lock().is_empty();

    crate::task::release_task(TID);
    crate::fd::__test_reset();

    if !held || early {
        return TestResult::Fail("the poll did not hold its file");
    }
    if !released || !closed {
        return TestResult::Fail("an exited task still holds the file it polled");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_poll_death_releases_the_polled_files);

/// A fully cell-backed poll set must be identifiable as durable so the park
/// path can avoid joining the global I/O-waker herd. A mixed set must not take
/// that fast path: its legacy descriptor still needs the generic wake channel.
///
/// Regression for the CachyOS KWin loop, where cell arms were installed but
/// their coverage was discarded. The resulting poll registered both the cells
/// and the broadcast I/O waiter, so unrelated readiness activity re-executed a
/// zero-ready poll millions of times per second.
fn smoke_poll_readiness_arm_coverage_preserves_legacy_wakes() -> TestResult {
    use alloc::sync::Arc;
    use core::task::{RawWaker, RawWakerVTable, Waker};

    #[derive(Debug)]
    struct LegacyFile;
    impl narf_filesystem::FileOps for LegacyFile {
        fn read<'a>(
            &'a self,
            _off: u64,
            _buf: &'a mut [u8],
        ) -> narf_filesystem::FsFuture<'a, usize> {
            alloc::boxed::Box::pin(async move { Ok(0) })
        }
        fn write<'a>(&'a self, _off: u64, buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
            let n = buf.len();
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn stat(&self) -> narf_filesystem::Stat {
            narf_filesystem::Stat {
                size: 0,
                blocks: 0,
                mode: narf_filesystem::Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
    }

    struct CellBackedFile {
        readiness: narf_lib::readiness::Readiness,
    }
    impl core::fmt::Debug for CellBackedFile {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("CellBackedFile")
        }
    }
    impl narf_filesystem::FileOps for CellBackedFile {
        fn read<'a>(
            &'a self,
            _off: u64,
            _buf: &'a mut [u8],
        ) -> narf_filesystem::FsFuture<'a, usize> {
            alloc::boxed::Box::pin(async move { Ok(0) })
        }
        fn write<'a>(&'a self, _off: u64, buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
            let n = buf.len();
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn stat(&self) -> narf_filesystem::Stat {
            narf_filesystem::Stat {
                size: 0,
                blocks: 0,
                mode: narf_filesystem::Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
        fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
            f(&self.readiness);
            true
        }
    }

    unsafe fn clone_noop(_: *const ()) -> RawWaker {
        RawWaker::new(core::ptr::null(), &NOOP_WAKER_VTABLE)
    }
    unsafe fn noop(_: *const ()) {}
    static NOOP_WAKER_VTABLE: RawWakerVTable = RawWakerVTable::new(clone_noop, noop, noop, noop);
    // SAFETY: NOOP_WAKER_VTABLE's clone/drop callbacks never dereference its
    // null data pointer, and the owned Waker is dropped before this test exits.
    let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &NOOP_WAKER_VTABLE)) };

    crate::fd::__test_reset();
    const TID: u64 = 0xFACE_A004;
    let _task = crate::task::Task::new_registered(TID, TID);
    let Some(cell_fd) = crate::fd::install(
        TID,
        crate::fd::FdEntry {
            ops: TcbArc::new(CellBackedFile {
                readiness: narf_lib::readiness::Readiness::new(0),
            }),
            offset: 0,
            flags: 0,
            status_flags: 0,
        },
    ) else {
        crate::task::release_task(TID);
        crate::fd::__test_reset();
        return TestResult::Fail("could not install the cell-backed poll fd");
    };
    let Some(legacy_fd) = crate::fd::install(
        TID,
        crate::fd::FdEntry {
            ops: TcbArc::new(LegacyFile),
            offset: 0,
            flags: 0,
            status_flags: 0,
        },
    ) else {
        crate::task::release_task(TID);
        crate::fd::__test_reset();
        return TestResult::Fail("could not install the legacy poll fd");
    };

    let durable = [crate::poll::PollFd {
        fd: cell_fd as i32,
        events: narf_filesystem::POLL_IN as u16,
        revents: 0,
    }];
    let durable_arms = crate::poll::arm_readiness_cells(TID, &durable, &waker);

    let mixed = [
        durable[0],
        crate::poll::PollFd {
            fd: legacy_fd as i32,
            events: narf_filesystem::POLL_IN as u16,
            revents: 0,
        },
    ];
    let mixed_arms = crate::poll::arm_readiness_cells(TID, &mixed, &waker);

    crate::task::release_task(TID);
    crate::fd::__test_reset();
    if durable_arms.any_ready || !durable_arms.all_armed {
        return TestResult::Fail("a pending cell-backed poll set was not recognized as durable");
    }
    if mixed_arms.any_ready || mixed_arms.all_armed {
        return TestResult::Fail(
            "a poll set with a legacy fd incorrectly skipped the generic wake path",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_poll_readiness_arm_coverage_preserves_legacy_wakes
);

/// `poll::installed_poll_files_ready` is the authoritative park re-check that
/// REPLACED the coarse global readiness-generation compare for a non-epoll
/// `poll(2)`/`select` waiter. It must be EXACT per-fd: report ready iff one of
/// THIS waiter's installed poll files is ready for ITS recorded interest — never
/// spin on unrelated activity (the old generation compare's failure mode) and
/// never drop a wake. Three arms, mirroring the replaced coverage:
///   * a file ready for its POLL_IN interest → ready;
///   * a file whose only readiness is OUTSIDE its interest (POLL_OUT, interest
///     POLL_IN) → NOT ready — the exactness the generation compare lacked;
///   * no installed poll files (a blocking recv) → NOT ready, so it parks on its
///     socket's targeted io-owner wake rather than on the poll-file set.
fn smoke_installed_poll_files_ready_is_exact_per_fd() -> TestResult {
    use alloc::sync::Arc;

    /// A mock file whose readiness mask is fixed at construction.
    #[derive(Debug)]
    struct FixedReadiness(u32);
    impl narf_filesystem::FileOps for FixedReadiness {
        fn read<'a>(
            &'a self,
            _off: u64,
            _buf: &'a mut [u8],
        ) -> narf_filesystem::FsFuture<'a, usize> {
            alloc::boxed::Box::pin(async move { Ok(0) })
        }
        fn write<'a>(&'a self, _off: u64, buf: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
            let n = buf.len();
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn stat(&self) -> narf_filesystem::Stat {
            narf_filesystem::Stat {
                size: 0,
                blocks: 0,
                mode: narf_filesystem::Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
        fn poll_readiness(&self) -> u32 {
            self.0
        }
    }

    // Install one POLL_IN-interest poll file resolving to a `FixedReadiness`.
    fn install_one(tid: u64, ready_mask: u32) -> Option<()> {
        let fd = crate::fd::install(
            tid,
            crate::fd::FdEntry {
                ops: TcbArc::new(FixedReadiness(ready_mask)),
                offset: 0,
                flags: 0,
                status_flags: 0,
            },
        )?;
        let fds = [crate::poll::PollFd {
            fd: fd as i32,
            events: narf_filesystem::POLL_IN as u16,
            revents: 0,
        }];
        crate::poll::install_poll_files(tid, &fds).ok()
    }

    // (c) No poll files installed → not ready (a blocking recv parks elsewhere).
    crate::fd::__test_reset();
    const TID_EMPTY: u64 = 0xFACE_A001;
    let t_empty = crate::task::Task::new_registered(TID_EMPTY, TID_EMPTY);
    let empty_ready = crate::poll::installed_poll_files_ready(TID_EMPTY);
    crate::poll::clear_poll_wait_record(TID_EMPTY, &t_empty.uctx);
    crate::task::release_task(TID_EMPTY);
    crate::fd::__test_reset();
    if empty_ready {
        return TestResult::Fail("no installed poll files must NOT report ready");
    }

    // (a) A file ready for its POLL_IN interest → ready.
    crate::fd::__test_reset();
    const TID_READY: u64 = 0xFACE_A002;
    let t_ready = crate::task::Task::new_registered(TID_READY, TID_READY);
    if install_one(TID_READY, narf_filesystem::POLL_IN).is_none() {
        crate::task::release_task(TID_READY);
        return TestResult::Fail("could not install the ready poll fd");
    }
    let is_ready = crate::poll::installed_poll_files_ready(TID_READY);
    crate::poll::clear_poll_wait_record(TID_READY, &t_ready.uctx);
    crate::task::release_task(TID_READY);
    crate::fd::__test_reset();
    if !is_ready {
        return TestResult::Fail("a poll file ready for its interest must report ready");
    }

    // (b) Readiness OUTSIDE the interest mask (POLL_OUT, interest POLL_IN) → NOT
    //     ready. The coarse generation compare would have re-fired here.
    crate::fd::__test_reset();
    const TID_MISMATCH: u64 = 0xFACE_A003;
    let t_mis = crate::task::Task::new_registered(TID_MISMATCH, TID_MISMATCH);
    if install_one(TID_MISMATCH, narf_filesystem::POLL_OUT).is_none() {
        crate::task::release_task(TID_MISMATCH);
        return TestResult::Fail("could not install the mismatch poll fd");
    }
    let mismatch_ready = crate::poll::installed_poll_files_ready(TID_MISMATCH);
    crate::poll::clear_poll_wait_record(TID_MISMATCH, &t_mis.uctx);
    crate::task::release_task(TID_MISMATCH);
    crate::fd::__test_reset();
    if mismatch_ready {
        return TestResult::Fail("readiness outside the interest mask must NOT report ready");
    }

    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_installed_poll_files_ready_is_exact_per_fd
);

/// Nested epoll: a child epoll fd is itself pollable, so a PARENT epoll (or
/// `poll(2)`) that watches it arms a persistent per-fd waker on the child's OWN
/// readiness cell. When a fd inside the child becomes ready, the child must
/// chain a TARGETED wake up to that waker (Linux `ep_poll_safewake`) — not leave
/// the parent to re-discover it on a full re-scan driven by the lost-wake
/// backstop. Regression for the CachyOS dbus-broker accept strand: the broker
/// waits on an epoll that nests another epoll that nests the bus listener, so a
/// new connection reached it only via the global `notify(0)` herd or the
/// ~900 ms (NO_HZ-idle-stalled) backstop. Before the fix a nested epoll was
/// non-cell-backed and `readiness()` returned `None`, so no parent waker could
/// be armed at all.
fn smoke_epoll_nested_child_ready_wakes_parent_cell() -> TestResult {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};
    use core::task::{RawWaker, RawWakerVTable, Waker};

    fn counting_waker(counter: Arc<AtomicU32>) -> Waker {
        unsafe fn clone_raw(d: *const ()) -> RawWaker {
            // SAFETY: `d` came from Arc::into_raw below; balanced by re-into_raw.
            let arc = unsafe { Arc::<AtomicU32>::from_raw(d as *const AtomicU32) };
            let cloned = arc.clone();
            let _ = Arc::into_raw(arc);
            RawWaker::new(Arc::into_raw(cloned) as *const (), &VTAB)
        }
        unsafe fn wake_raw(d: *const ()) {
            // SAFETY: consumes the strong reference owned by this waker.
            let arc = unsafe { Arc::<AtomicU32>::from_raw(d as *const AtomicU32) };
            arc.fetch_add(1, Ordering::AcqRel);
        }
        unsafe fn wake_ref_raw(d: *const ()) {
            // SAFETY: the waker retains its strong reference across this call.
            unsafe { (*(d as *const AtomicU32)).fetch_add(1, Ordering::AcqRel) };
        }
        unsafe fn drop_raw(d: *const ()) {
            // SAFETY: releases the strong reference owned by this waker.
            unsafe { drop(Arc::<AtomicU32>::from_raw(d as *const AtomicU32)) };
        }
        static VTAB: RawWakerVTable =
            RawWakerVTable::new(clone_raw, wake_raw, wake_ref_raw, drop_raw);
        // SAFETY: vtable matches the Arc<AtomicU32> representation.
        unsafe { Waker::from_raw(RawWaker::new(Arc::into_raw(counter) as *const (), &VTAB)) }
    }

    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();

    // A pipe: the read end is cell-backed, so writing the write end fires its
    // readiness cell — the child event that must chain up to the parent.
    let mut fds: [i32; 2] = [-1, -1];
    let r = call(
        Syscall::Pipe,
        SyscallArgs {
            arg0: fds.as_mut_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    if r.status != SyscallReturn::OK || r.value != 0 {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("pipe() failed");
    }
    let (read_fd, write_fd) = (fds[0] as u32, fds[1] as u32);

    // Child epoll watching the pipe read end (EPOLLIN).
    let epc = call(Syscall::EpollCreate, SyscallArgs::default()).value as u32;
    let mut ev = [0u8; 12];
    ev[..4].copy_from_slice(&crate::epoll::EPOLLIN.to_ne_bytes());
    let added = call(
        Syscall::EpollCtl,
        SyscallArgs {
            arg0: epc as u64,
            arg1: crate::epoll::EPOLL_CTL_ADD as u64,
            arg2: read_fd as u64,
            arg3: ev.as_ptr() as u64,
            ..SyscallArgs::default()
        },
    );
    if added.value != 0 {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("CTL_ADD pipe into child epoll failed");
    }

    // The child epoll fd must itself expose a readiness cell (the fix). A parent
    // epoll arms its eppoll_entry here; without a cell there is nowhere to arm.
    let epc_ops = crate::fd::with_table(task, |t| t.get(epc).map(|e| e.ops.clone())).flatten();
    let Some(epc_ops) = epc_ops else {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("child epfd not in fd table");
    };
    if epc_ops.readiness_mask().is_none() {
        crate::syscall::__test_clear_global();
        return TestResult::Fail(
            "nested epoll exposes no readiness cell — a parent cannot get a targeted wake",
        );
    }

    // Simulate the parent's eppoll_entry via the FileOps arm path (what
    // EpollInstance::arm_item_persistent calls) so the nested-parent latch is
    // set. Pipe is empty, so it registers and reports not-ready (0).
    let woken = Arc::new(AtomicU32::new(0));
    let waker = counting_waker(woken.clone());
    const PARENT_SUB: u64 = 1u64 << 63;
    match epc_ops.arm_readiness_persistent(PARENT_SUB, narf_filesystem::POLL_IN, &waker) {
        Some(0) => {}
        Some(_) => {
            crate::syscall::__test_clear_global();
            return TestResult::Fail("child epoll reported ready before any data");
        }
        None => {
            crate::syscall::__test_clear_global();
            return TestResult::Fail("nested epoll did not accept a persistent parent waiter");
        }
    }
    if woken.load(Ordering::Acquire) != 0 {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("parent waker fired before any child event");
    }

    // A child event: write one byte to the pipe. read_fd's cell fires → child
    // epoll's per-fd waker → push_ready → child's OWN cell notify → parent waker.
    let payload = b"x";
    let w = call(
        Syscall::Write,
        SyscallArgs {
            arg0: write_fd as u64,
            arg1: payload.as_ptr() as u64,
            arg2: 1,
            ..SyscallArgs::default()
        },
    );
    if (w.value as i64) != 1 {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("pipe write failed");
    }

    if woken.load(Ordering::Acquire) == 0 {
        crate::syscall::__test_clear_global();
        return TestResult::Fail(
            "child became ready but the parent's cell waker was NOT woken (nested lost wake)",
        );
    }
    // And the child epoll fd now polls readable — what the woken parent re-scan
    // will confirm (the poll_readiness / wake agreement nested loops rely on).
    if epc_ops.poll_readiness() & narf_filesystem::POLL_IN == 0 {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("child epoll fd does not poll readable after child became ready");
    }
    epc_ops.disarm_readiness(PARENT_SUB);
    crate::syscall::__test_clear_global();
    TestResult::Pass
}
kernel_test_in!(
    "userspace",
    smoke_epoll_nested_child_ready_wakes_parent_cell
);

/// An EPOLLET event that arrives while `epoll_wait` is scanning is not lost.
///
/// Xwayland waits in an edge-triggered epoll on its client sockets. A client
/// request that landed while a wait was mid-scan re-listed the socket on the
/// ready list, and the scan's write-back then removed that listing because
/// its snapshot (taken before the event) had the socket unlisted and the
/// socket's recorded mask was already readable. Nothing re-reported it:
/// `xprop` waited forever for a reply to a request Xwayland never saw, and
/// fish (whose `done` plugin runs xprop around every command) hung until
/// Ctrl-C. Linux's ep_send_events keeps events that arrive during the scan
/// (the ovflist) and delivers them.
///
/// `A` (no readiness cell, so every pass polls it, and with a lower fd than
/// `B`) fires a fresh event on the cell-backed `B` from inside the second scan
/// of a wait — after that scan's snapshot, before `B` is polled.
fn smoke_epoll_et_event_during_scan_is_not_lost() -> TestResult {
    use core::sync::atomic::AtomicBool;
    use narf_filesystem::{FileOps, FsFuture, Mode, Stat, POLL_IN};
    use narf_lib::readiness::Readiness;

    struct CellFile(Readiness);
    impl core::fmt::Debug for CellFile {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("CellFile")
        }
    }
    impl FileOps for CellFile {
        fn read<'a>(&'a self, _off: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            alloc::boxed::Box::pin(async move { Ok(0) })
        }
        fn write<'a>(&'a self, _off: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
            let n = buf.len();
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
        fn poll_readiness(&self) -> u32 {
            self.0.mask()
        }
        fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
            f(&self.0);
            true
        }
    }

    struct TriggerFile {
        target: TcbArc<CellFile>,
        armed: AtomicBool,
        polls: AtomicU32,
    }
    impl core::fmt::Debug for TriggerFile {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("TriggerFile")
        }
    }
    impl FileOps for TriggerFile {
        fn read<'a>(&'a self, _off: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            alloc::boxed::Box::pin(async move { Ok(0) })
        }
        fn write<'a>(&'a self, _off: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
            let n = buf.len();
            alloc::boxed::Box::pin(async move { Ok(n) })
        }
        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
        fn poll_readiness(&self) -> u32 {
            // The second poll after arming is the fallback full scan of the
            // armed wait (the first is its fast pass): new data on `B` now.
            if self.armed.load(AtomicOrd::Acquire)
                && self.polls.fetch_add(1, AtomicOrd::AcqRel) == 1
            {
                self.target.0.set(POLL_IN, 0);
                self.target.0.notify(POLL_IN);
            }
            0
        }
    }

    // Kernel-test fixture: see `handlers::kernel_buffers_guard`.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    let task = setup_poll_test();
    let epfd_r = call(
        Syscall::EpollCreate,
        SyscallArgs {
            arg0: 0,
            ..SyscallArgs::default()
        },
    );
    if epfd_r.status != SyscallReturn::OK {
        return TestResult::Fail("create failed");
    }
    let epfd = epfd_r.value as u32;

    let b = TcbArc::new(CellFile(Readiness::new(0)));
    let a = TcbArc::new(TriggerFile {
        target: TcbArc::clone(&b),
        armed: AtomicBool::new(false),
        polls: AtomicU32::new(0),
    });
    let install = |ops: TcbArc<dyn FileOps>| {
        crate::fd::install(
            task,
            crate::fd::FdEntry {
                ops,
                offset: 0,
                flags: 0,
                status_flags: 0,
            },
        )
        .unwrap()
    };
    let fd_a = install(a.clone());
    let fd_b = install(b.clone());
    let add = |fd: u32, flags: u32, data: u64| {
        let mut ev = [0u8; 12];
        ev[..4].copy_from_slice(&flags.to_ne_bytes());
        ev[4..12].copy_from_slice(&data.to_ne_bytes());
        call(
            Syscall::EpollCtl,
            SyscallArgs {
                arg0: epfd as u64,
                arg1: crate::epoll::EPOLL_CTL_ADD as u64,
                arg2: fd as u64,
                arg3: ev.as_ptr() as u64,
                ..SyscallArgs::default()
            },
        )
        .status
            == SyscallReturn::OK
    };
    if !add(fd_a, crate::epoll::EPOLLIN, 0xa)
        || !add(fd_b, crate::epoll::EPOLLIN | crate::epoll::EPOLLET, 0xb)
    {
        return TestResult::Fail("epoll_ctl add failed");
    }
    let wait = |out: &mut [u8; 12]| {
        call(
            Syscall::EpollWait,
            SyscallArgs {
                arg0: epfd as u64,
                arg1: out.as_mut_ptr() as u64,
                arg2: 1,
                arg3: 0,
                ..SyscallArgs::default()
            },
        )
    };
    let data_of = |out: &[u8; 12]| u64::from_ne_bytes(out[4..12].try_into().unwrap());

    // B becomes readable and is delivered once; then the reader drains it
    // without epoll looking (B's recorded mask stays readable).
    b.0.set(POLL_IN, 0);
    let mut out = [0u8; 12];
    let r1 = wait(&mut out);
    if r1.status != SyscallReturn::OK || r1.value != 1 || data_of(&out) != 0xb {
        crate::syscall::__test_clear_global();
        return TestResult::Fail("B's first edge was not delivered");
    }
    b.0.set(0, POLL_IN);

    // New data on B lands in the middle of the next wait's scan.
    a.armed.store(true, AtomicOrd::Release);
    let mut out2 = [0u8; 12];
    let r2 = wait(&mut out2);
    let mut out3 = [0u8; 12];
    let r3 = wait(&mut out3);
    crate::syscall::__test_clear_global();

    let delivered = (r2.status == SyscallReturn::OK && r2.value == 1 && data_of(&out2) == 0xb)
        || (r3.status == SyscallReturn::OK && r3.value == 1 && data_of(&out3) == 0xb);
    if !delivered {
        return TestResult::Fail("an EPOLLET event that arrived during a scan was lost");
    }
    TestResult::Pass
}
kernel_test_in!("userspace", smoke_epoll_et_event_during_scan_is_not_lost);
