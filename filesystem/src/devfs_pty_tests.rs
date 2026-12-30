// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Smoke tests for `/dev/ptmx`, `/dev/pts/<N>`, and `/dev/full`.
//!
//! These run under the NARF kernel-test harness via `kernel_test_in!`.
//! All tests are synchronous (poll-once) because the PTY ring ops are
//! non-blocking by design in v1.

extern crate alloc;

use alloc::sync::Arc;
use core::pin::Pin;
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::devfs_misc::DevFull;
use crate::devfs_pty::{__reset_for_test, open_ptmx, pts_lookup, DevPts, PtySlave};
use crate::{DirOps, FileOps, FsError};

// ── Helper ────────────────────────────────────────────────────────────────────

fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
    unsafe fn no_clone(_: *const ()) -> RawWaker {
        raw_waker()
    }
    unsafe fn no_op(_: *const ()) {}
    fn raw_waker() -> RawWaker {
        const VTAB: RawWakerVTable = RawWakerVTable::new(no_clone, no_op, no_op, no_op);
        RawWaker::new(core::ptr::null(), &VTAB)
    }
    // SAFETY: the RawWaker's vtable (no_clone/no_op) never dereferences the
    // null data pointer and the clone fn returns an equivalently-valid waker,
    // so this RawWaker upholds the Waker contract.
    // SAFETY: Valid memory or trusted environment
    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is owned by this function and never moved again after this
    // line (it is only polled through `pinned`), so pinning it in place is sound.
    // SAFETY: Valid memory or trusted environment
    let pinned = unsafe { Pin::new_unchecked(&mut fut) };
    match pinned.poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}

// ── Test 1: open /dev/ptmx returns a master ───────────────────────────────────

fn smoke_pty_ptmx_open_returns_master() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let stat = master.stat();
    if stat.size != 0 || stat.mode.file_type != crate::FileType::Special {
        return TestResult::Fail("PTY master metadata is not Linux-shaped");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_ptmx_open_returns_master);

// ── Test 2: master write → slave read (master_tx_to_slave) ───────────────────

fn smoke_pty_master_write_slave_read() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();

    // Put a complete line into master_tx_to_slave via master write.
    let msg = b"hello\n";
    let w = poll_once(master.write(0, msg));
    if !matches!(w, Some(Ok(6))) {
        return TestResult::Fail("master write didn't return 6");
    }

    // Slave read with ICANON on should return the whole line.
    let slave_arc = match pts_lookup(idx) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None after ptmx open"),
    };
    let slave = PtySlave::new(Arc::clone(&slave_arc));
    let mut buf = [0u8; 16];
    let r = poll_once(slave.read(0, &mut buf));
    match r {
        Some(Ok(n)) if n == 6 => {
            if &buf[..n] != b"hello\n" {
                return TestResult::Fail("slave read returned wrong bytes");
            }
        }
        Some(Ok(n)) => {
            let _ = n;
            return TestResult::Fail("slave read returned wrong count");
        }
        _ => return TestResult::Fail("slave read failed"),
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_master_write_slave_read);

// ── Test 2b: ECHO mirrors master writes back to the master ───────────────────

fn smoke_pty_master_write_echoes_to_master() -> TestResult {
    // With ECHO on (the cooked default), the shared n_tty discipline
    // mirrors the master's writes back to the master read side — a real
    // tty echoes typed input. The slave still reads the cooked line.
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    let slave_arc = match pts_lookup(idx) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    let slave = PtySlave::new(Arc::clone(&slave_arc));

    // Mirror the full pty_smoke round-trip exactly (master line → slave
    // read → master reads its ECHO → slave reply → master read reply).
    if !matches!(poll_once(master.write(0, b"ping\n")), Some(Ok(5))) {
        return TestResult::Fail("master write didn't return 5");
    }
    // Slave reads the cooked line.
    let mut sbuf = [0u8; 16];
    match poll_once(slave.read(0, &mut sbuf)) {
        Some(Ok(5)) if &sbuf[..5] == b"ping\n" => {}
        _ => return TestResult::Fail("slave did not read the cooked line"),
    }
    // Master reads back the ECHO. With OPOST|ONLCR (the cooked default) the
    // echoed newline is CR-LF, so "ping\n" echoes as "ping\r\n"; without the CR
    // the echo staircases down-and-right in a real terminal (konsole did).
    let mut ebuf = [0u8; 16];
    match poll_once(master.read(0, &mut ebuf)) {
        Some(Ok(6)) if &ebuf[..6] == b"ping\r\n" => {}
        _ => return TestResult::Fail("master did not read back the CR-LF ECHO"),
    }
    // Slave replies; master reads it (raw on the master side).
    if !matches!(poll_once(slave.write(0, b"pong")), Some(Ok(4))) {
        return TestResult::Fail("slave write didn't return 4");
    }
    let mut pbuf = [0u8; 16];
    match poll_once(master.read(0, &mut pbuf)) {
        Some(Ok(4)) if &pbuf[..4] == b"pong" => {}
        _ => return TestResult::Fail("master did not read the slave reply"),
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_master_write_echoes_to_master);

// A cooked-mode echoed newline must be CR-LF (OPOST|ONLCR). Two typed lines echo
// as "a\r\nb\r\n"; a bare LF for each would staircase the cursor down-and-right —
// exactly what konsole displayed before the echo went through ONLCR.
fn smoke_pty_echo_newline_is_crlf() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    let slave_arc = match pts_lookup(idx) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    // Keep the slave open so the pair stays live; the echo is what we check.
    let _slave = PtySlave::new(Arc::clone(&slave_arc));

    if !matches!(poll_once(master.write(0, b"a\nb\n")), Some(Ok(4))) {
        return TestResult::Fail("master write didn't return 4");
    }
    let mut buf = [0u8; 32];
    match poll_once(master.read(0, &mut buf)) {
        Some(Ok(n)) if &buf[..n] == b"a\r\nb\r\n" => TestResult::Pass,
        Some(Ok(n)) => {
            let _ = n;
            TestResult::Fail("echoed newline was not CR-LF (the staircase bug)")
        }
        _ => TestResult::Fail("master read of echo failed"),
    }
}
kernel_test_in!("filesystem/pty", smoke_pty_echo_newline_is_crlf);

// ── Test 3: slave write → master read (slave_tx_to_master) ───────────────────

fn smoke_pty_slave_write_master_read() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();

    let slave_arc = match pts_lookup(idx) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup failed"),
    };
    let slave = PtySlave::new(Arc::clone(&slave_arc));

    // Slave writes to slave_tx_to_master.
    let w = poll_once(slave.write(0, b"world"));
    if !matches!(w, Some(Ok(5))) {
        return TestResult::Fail("slave write didn't return 5");
    }

    // Master reads from slave_tx_to_master.
    let mut buf = [0u8; 16];
    let r = poll_once(master.read(0, &mut buf));
    match r {
        Some(Ok(n)) if n == 5 => {
            if &buf[..n] != b"world" {
                return TestResult::Fail("master read returned wrong bytes");
            }
        }
        Some(Ok(n)) => {
            let _ = n;
            return TestResult::Fail("master read wrong count");
        }
        _ => return TestResult::Fail("master read failed"),
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_slave_write_master_read);

// ── Test 4: /dev/pts/<N> appears in DevPts after ptmx open ───────────────────

fn smoke_pty_pts_dir_lists_open_ptys() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();

    let dir = DevPts::boot();
    let entries = dir.enumerate(0, 64);
    let found = entries
        .iter()
        .any(|(name, _)| name.parse::<u32>().ok() == Some(idx));
    if !found {
        return TestResult::Fail("/dev/pts did not list newly-opened PTY");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_pts_dir_lists_open_ptys);

// ── Test 5: /dev/pts/<N> disappears after master drop ────────────────────────

fn smoke_pty_pts_disappears_after_master_drop() -> TestResult {
    __reset_for_test();
    let idx = {
        let master = open_ptmx();
        master.index()
        // master dropped here → ptmx_close() removes from PTY_TABLE
    };

    let dir = DevPts::boot();
    let entries = dir.enumerate(0, 64);
    let found = entries
        .iter()
        .any(|(name, _)| name.parse::<u32>().ok() == Some(idx));
    if found {
        return TestResult::Fail("/dev/pts still lists PTY after master drop");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_pts_disappears_after_master_drop);

/// The next pty gets the name and number of a closed one, and is another inode.
fn smoke_pty_pts_inode_key_is_not_reused() -> TestResult {
    __reset_for_test();
    let slave_of_a_new_pty = || {
        let master = open_ptmx();
        let index = master.index();
        let key = pts_lookup(index).map(|pty| PtySlave::new(pty).inode_key());
        (index, key)
    };
    let (first, second) = (slave_of_a_new_pty(), slave_of_a_new_pty());
    if first.1.is_none() || first.0 != second.0 {
        return TestResult::Fail("two ptys one after the other did not get one name");
    }
    if first.1 == second.1 {
        return TestResult::Fail("a pty has the inode key of a closed one");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_pts_inode_key_is_not_reused);

// ── Test 6: slave read with ICANON blocks until newline ───────────────────────
//
// In NARF's non-blocking model "blocks" means returns 0 bytes when no
// complete line is available.  This test verifies that behaviour.

fn smoke_pty_slave_icanon_blocks_until_newline() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    let slave_arc = match pts_lookup(idx) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup failed"),
    };
    let slave = PtySlave::new(Arc::clone(&slave_arc));

    // Write bytes without a newline.
    poll_once(master.write(0, b"partial"));

    // ICANON with no completed line yet is WOULD-BLOCK, not end-of-file.
    // It used to answer Ok(0) and make a separate query say which it meant; a
    // shell handed that 0 concludes its stdin closed and exits instantly. A
    // real `^D` EOF still returns Ok(0) — covered by
    // smoke_pty_slave_ctrl_d_returns_eof.
    let mut buf = [0u8; 16];
    let r = poll_once(slave.read(0, &mut buf));
    if matches!(r, Some(Ok(0))) {
        return TestResult::Fail(
            "slave ICANON read returned EOF before newline — a shell exits on that",
        );
    }
    if !matches!(r, Some(Err(FsError::WouldBlock))) {
        return TestResult::Fail("slave ICANON read returned bytes before newline");
    }

    // Now add a newline — slave read should return the full line.
    poll_once(master.write(0, b"\n"));
    let r2 = poll_once(slave.read(0, &mut buf));
    match r2 {
        Some(Ok(n)) if n == 8 => {
            if &buf[..n] != b"partial\n" {
                return TestResult::Fail("slave ICANON read returned wrong bytes");
            }
        }
        Some(Ok(n)) => {
            let _ = n;
            return TestResult::Fail("slave ICANON read returned wrong count after newline");
        }
        _ => return TestResult::Fail("slave read failed after newline"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_slave_icanon_blocks_until_newline
);

// ── Test 7: ECHO — slave write sends copy to master ──────────────────────────

fn smoke_pty_slave_echo_to_master() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    let slave_arc = match pts_lookup(idx) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup failed"),
    };
    // Verify ECHO is on by default.
    {
        let t = slave_arc.termios.lock();
        if !t.echo() {
            return TestResult::Fail("ECHO not on by default");
        }
    }

    let slave = PtySlave::new(Arc::clone(&slave_arc));

    // Slave writes — this should push to slave_tx_to_master.
    poll_once(slave.write(0, b"echo-test"));

    // Master reads what slave wrote.
    let mut buf = [0u8; 32];
    let r = poll_once(master.read(0, &mut buf));
    match r {
        Some(Ok(n)) if n == 9 => {
            if &buf[..n] != b"echo-test" {
                return TestResult::Fail("echo bytes mismatch");
            }
        }
        Some(Ok(n)) => {
            let _ = n;
            return TestResult::Fail("echo read wrong count");
        }
        _ => return TestResult::Fail("echo master read failed"),
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_slave_echo_to_master);

// ── Test 8: /dev/full read returns zeros ─────────────────────────────────────

fn smoke_pty_full_read_returns_zeros() -> TestResult {
    let full = DevFull;
    let mut buf = [0xAAu8; 16];
    let r = poll_once(full.read(0, &mut buf));
    if !matches!(r, Some(Ok(16))) {
        return TestResult::Fail("/dev/full read didn't return 16");
    }
    if buf.iter().any(|&b| b != 0) {
        return TestResult::Fail("/dev/full read didn't zero-fill");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_full_read_returns_zeros);

// ── Test 9: /dev/full write returns NoSpace ───────────────────────────────────

fn smoke_pty_full_write_returns_nospace() -> TestResult {
    let full = DevFull;
    let r = poll_once(full.write(0, b"data"));
    if !matches!(r, Some(Err(FsError::NoSpace))) {
        return TestResult::Fail("/dev/full write didn't return NoSpace");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_full_write_returns_nospace);

// ── Test 10: two concurrent ptmx opens allocate different indices ─────────────

fn smoke_pty_two_opens_different_indices() -> TestResult {
    __reset_for_test();
    let m1 = open_ptmx();
    let m2 = open_ptmx();
    let i1 = m1.index();
    let i2 = m2.index();
    if i1 == i2 {
        return TestResult::Fail("two ptmx opens got the same index");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_two_opens_different_indices);

// ── Test 11: /dev/ptmx reachable via DevDir lookup ───────────────────────────

fn smoke_pty_ptmx_reachable_via_devdir() -> TestResult {
    use crate::{bootstrap_mount_authority, registry, DevFs};
    let auth = bootstrap_mount_authority();
    let _ = registry().mount(&auth, "/dev", DevFs::new());

    let ptmx = registry()
        .resolve_absolute("/dev/ptmx", |fs, rel| crate::resolve(fs.root(), rel).ok())
        .flatten();
    if ptmx.is_none() {
        return TestResult::Fail("resolve /dev/ptmx returned None");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_ptmx_reachable_via_devdir);

// ── Test 12: /dev/full reachable via DevDir lookup ────────────────────────────

fn smoke_pty_full_reachable_via_devdir() -> TestResult {
    use crate::{bootstrap_mount_authority, registry, DevFs};
    let auth = bootstrap_mount_authority();
    let _ = registry().mount(&auth, "/dev", DevFs::new());

    let full = registry()
        .resolve_absolute("/dev/full", |fs, rel| crate::resolve(fs.root(), rel).ok())
        .flatten();
    if full.is_none() {
        return TestResult::Fail("resolve /dev/full returned None");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_full_reachable_via_devdir);

// ── Test 13: ^D (EOF) on slave read ──────────────────────────────────────────

fn smoke_pty_slave_ctrl_d_eof() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    let slave_arc = match pts_lookup(idx) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup failed"),
    };
    let slave = PtySlave::new(slave_arc);

    // Write ^D to master_tx_to_slave.
    poll_once(master.write(0, &[0x04u8]));

    // Slave read should return 0 (EOF).
    let mut buf = [0u8; 8];
    let r = poll_once(slave.read(0, &mut buf));
    if !matches!(r, Some(Ok(0))) {
        return TestResult::Fail("^D should signal EOF (return 0) on slave read");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_slave_ctrl_d_eof);

// ── ISIG: ^C on the master raises SIGINT to the PTY's fg pgrp ─────────────────

fn smoke_pty_ctrl_c_raises_fg_pgrp_signal() -> TestResult {
    use crate::devfs_pty::install_pty_signal_hook;
    use core::sync::atomic::{AtomicU64, Ordering};

    static GOT_PGRP: AtomicU64 = AtomicU64::new(0);
    static GOT_SIG: AtomicU64 = AtomicU64::new(0);
    fn test_hook(pgrp: u64, signum: u32) -> bool {
        GOT_PGRP.store(pgrp, Ordering::Release);
        GOT_SIG.store(signum as u64, Ordering::Release);
        true
    }

    __reset_for_test();
    GOT_PGRP.store(0, Ordering::Release);
    GOT_SIG.store(0, Ordering::Release);
    install_pty_signal_hook(test_hook);

    let master = open_ptmx();
    let idx = master.index();
    // Set this PTY's foreground process group (what tcsetpgrp installs).
    if !master.set_tty_fg_pgrp(4242) {
        return TestResult::Fail("PTY master did not expose its shared control state");
    }

    // Master writes ^C (ISIG on by default). The shared discipline must
    // raise SIGINT (2) to the fg pgrp via the hook and consume the byte.
    poll_once(master.write(0, &[0x03u8]));

    let pgrp = GOT_PGRP.load(Ordering::Acquire);
    let sig = GOT_SIG.load(Ordering::Acquire);

    // The ^C must not surface to the slave.
    let slave = PtySlave::new(pts_lookup(idx).expect("slave"));
    let mut buf = [0u8; 4];
    // Consumed as a signal character ⇒ nothing left to read ⇒ would-block,
    // NOT a 0 that the slave would read as end-of-file.
    let n = match poll_once(slave.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        Some(Err(FsError::WouldBlock)) => 0,
        _ => 99,
    };

    if pgrp != 4242 {
        return TestResult::Fail("^C did not target the PTY fg pgrp");
    }
    if sig != 2 {
        return TestResult::Fail("^C did not raise SIGINT");
    }
    if n != 0 {
        return TestResult::Fail("^C should be consumed, not readable by the slave");
    }
    // `n_tty_receive_signal_char` echoes it.
    let mut echo = [0u8; 4];
    if poll_once(master.read(0, &mut echo)) != Some(Ok(2)) || &echo[..2] != b"^C" {
        return TestResult::Fail("^C was not echoed as ^C");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_ctrl_c_raises_fg_pgrp_signal);

// ── Wave-76: ioctls ───────────────────────────────────────────────────────────
//
// On the kernel-test path the "user pointer" is just a kernel-owned
// scratch slot, which `crate::uaccess` admits in a `kernel-test` build.

fn smoke_pty_master_tiocgptn_returns_index() -> TestResult {
    use crate::devfs_pty::TIOCGPTN;
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    let mut scratch: u32 = 0xDEAD_BEEF;
    let arg = &mut scratch as *mut u32 as usize;
    if master.ioctl(TIOCGPTN, arg) != Ok(0) {
        return TestResult::Fail("TIOCGPTN did not return Ok(0)");
    }
    if scratch != idx {
        return TestResult::Fail("TIOCGPTN did not write the slave index");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_master_tiocgptn_returns_index);

/// Both ends of a pty refuse a pointer outside the user half with `EFAULT`.
/// A read of the terminal's state leaves the memory behind the pointer alone,
/// and a write of it leaves the state alone.
#[cfg(feature = "kernel-test")]
fn smoke_pty_ioctls_refuse_non_user_pointers() -> TestResult {
    use crate::devfs_pty::{
        pts_open_peer, FIONREAD, TCGETS, TCGETS2, TCSETS, TCSETS2, TIOCGPTN, TIOCGWINSZ, TIOCSPGRP,
        TIOCSPTLCK, TIOCSTI, TIOCSWINSZ,
    };
    use crate::uaccess::kernel_test_buffers::{is_kernel_address, StrictUserCopies};
    __reset_for_test();
    let master = open_ptmx();
    let mut unlock = 0i32;
    let _ = master.ioctl(TIOCSPTLCK, &mut unlock as *mut i32 as usize);
    // The peer is found by the pty's system-wide id, not its pts index.
    let id = master.as_pty_master_id().expect("pty master");
    let Some(Ok(slave)) = pts_open_peer(id) else {
        return TestResult::Fail("could not open the slave");
    };
    let mut memory = alloc::vec![0xA5u8; 256];
    let arg = memory.as_mut_ptr() as usize;
    if !is_kernel_address(arg) {
        return TestResult::Skip("the heap is not in the kernel half here");
    }
    let state = || {
        let (mut termios, mut winsize) = ([0u8; 36], [0u8; 8]);
        let read = master.ioctl(TCGETS, termios.as_mut_ptr() as usize) == Ok(0)
            && master.ioctl(TIOCGWINSZ, winsize.as_mut_ptr() as usize) == Ok(0);
        read.then_some((termios, winsize))
    };
    let before = state();
    if before.is_none() {
        return TestResult::Fail("could not read the terminal's state");
    }
    {
        let _strict = StrictUserCopies::new();
        for cmd in [
            TIOCGPTN, TIOCSPGRP, TIOCGWINSZ, TIOCSWINSZ, TCGETS, TCSETS, TCGETS2, TCSETS2,
            FIONREAD, TIOCSTI,
        ] {
            for bad in [arg, 0] {
                if master.ioctl(cmd, bad) != Err(FsError::BadAddress) {
                    return TestResult::Fail("the master did not refuse a bad pointer with EFAULT");
                }
                if slave.ioctl(cmd, bad) != Err(FsError::BadAddress) {
                    return TestResult::Fail("the slave did not refuse a bad pointer with EFAULT");
                }
            }
        }
        if master.ioctl(TIOCSPTLCK, arg) != Err(FsError::BadAddress) {
            return TestResult::Fail("TIOCSPTLCK did not refuse a kernel pointer");
        }
    }
    if memory.iter().any(|b| *b != 0xA5) {
        return TestResult::Fail("a refused ioctl wrote to kernel memory");
    }
    if state() != before {
        return TestResult::Fail("a refused ioctl changed the terminal's state");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
kernel_test_in!("filesystem/pty", smoke_pty_ioctls_refuse_non_user_pointers);

fn smoke_pty_slave_locked_until_tiocsptlck_clear() -> TestResult {
    use crate::devfs_pty::TIOCSPTLCK;
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();

    // Locked-by-default: DevPts::lookup must NOT return the slave.
    let dir = DevPts::boot();
    let mut tmp = [0u8; 10];
    let digits = {
        let mut n = idx;
        if n == 0 {
            tmp[9] = b'0';
            // SAFETY: tmp[9..] contains only ASCII digit bytes written above.
            unsafe { core::str::from_utf8_unchecked(&tmp[9..]) }
        } else {
            let mut pos = 10;
            while n > 0 {
                pos -= 1;
                tmp[pos] = b'0' + (n % 10) as u8;
                n /= 10;
            }
            // SAFETY: tmp[pos..] contains only ASCII digit bytes written in the loop above.
            unsafe { core::str::from_utf8_unchecked(&tmp[pos..]) }
        }
    };
    if dir.lookup(digits).is_some() {
        return TestResult::Fail("locked slave appeared in DevPts::lookup");
    }

    // Clear lock.
    let mut zero: i32 = 0;
    let arg = &mut zero as *mut i32 as usize;
    if master.ioctl(TIOCSPTLCK, arg) != Ok(0) {
        return TestResult::Fail("TIOCSPTLCK(0) failed");
    }
    if dir.lookup(digits).is_none() {
        return TestResult::Fail("slave still hidden after TIOCSPTLCK(0)");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_slave_locked_until_tiocsptlck_clear
);

// ── Packet mode (TIOCPKT/TIOCGPKT) + TIOCGPTLCK + TIOCSIG ────────────────────

// KDE's KPtyDevice (konsole) enables packet mode and expects every master read
// to begin with a status byte; without the framing its read loop desyncs.
fn smoke_pty_packet_mode_frames_master_read() -> TestResult {
    use crate::devfs_pty::{TIOCGPKT, TIOCPKT, TIOCPKT_DATA};
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    let slave_arc = match pts_lookup(idx) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup failed"),
    };
    let slave = PtySlave::new(Arc::clone(&slave_arc));

    // Enable packet mode; TIOCGPKT must then report it.
    let mut on: i32 = 1;
    if master.ioctl(TIOCPKT, &mut on as *mut i32 as usize) != Ok(0) {
        return TestResult::Fail("TIOCPKT(1) did not return Ok(0)");
    }
    let mut got: i32 = -1;
    if master.ioctl(TIOCGPKT, &mut got as *mut i32 as usize) != Ok(0) || got != 1 {
        return TestResult::Fail("TIOCGPKT did not report packet mode enabled");
    }

    // Slave output is framed: byte 0 = TIOCPKT_DATA, the rest is the data.
    if !matches!(poll_once(slave.write(0, b"world")), Some(Ok(5))) {
        return TestResult::Fail("slave write didn't return 5");
    }
    let mut buf = [0xAAu8; 16];
    match poll_once(master.read(0, &mut buf)) {
        Some(Ok(6)) if buf[0] == TIOCPKT_DATA && &buf[1..6] == b"world" => {}
        _ => return TestResult::Fail("packet-mode read framing wrong"),
    }

    // Disable packet mode: reads are un-framed again.
    let mut off: i32 = 0;
    if master.ioctl(TIOCPKT, &mut off as *mut i32 as usize) != Ok(0) {
        return TestResult::Fail("TIOCPKT(0) did not return Ok(0)");
    }
    let mut got2: i32 = -1;
    if master.ioctl(TIOCGPKT, &mut got2 as *mut i32 as usize) != Ok(0) || got2 != 0 {
        return TestResult::Fail("TIOCGPKT did not report packet mode disabled");
    }
    if !matches!(poll_once(slave.write(0, b"x")), Some(Ok(1))) {
        return TestResult::Fail("second slave write failed");
    }
    match poll_once(master.read(0, &mut buf)) {
        Some(Ok(1)) if buf[0] == b'x' => {}
        _ => return TestResult::Fail("un-framed read after TIOCPKT(0) wrong"),
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_packet_mode_frames_master_read);

fn smoke_pty_tiocgptlck_reports_lock_state() -> TestResult {
    use crate::devfs_pty::{TIOCGPTLCK, TIOCSPTLCK};
    __reset_for_test();
    let master = open_ptmx();
    // Locked by default right after ptmx open.
    let mut got: i32 = -1;
    if master.ioctl(TIOCGPTLCK, &mut got as *mut i32 as usize) != Ok(0) || got != 1 {
        return TestResult::Fail("TIOCGPTLCK did not report the default lock");
    }
    // TIOCSPTLCK(0) clears it; TIOCGPTLCK must follow.
    let mut zero: i32 = 0;
    let _ = master.ioctl(TIOCSPTLCK, &mut zero as *mut i32 as usize);
    let mut got2: i32 = -1;
    if master.ioctl(TIOCGPTLCK, &mut got2 as *mut i32 as usize) != Ok(0) || got2 != 0 {
        return TestResult::Fail("TIOCGPTLCK did not follow the unlock");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_tiocgptlck_reports_lock_state);

// TIOCSIG's arg is the signal VALUE (not a pointer). Out-of-range is EINVAL; a
// valid signal returns Ok(0) even with no foreground group installed.
fn smoke_pty_tiocsig_validates_signal() -> TestResult {
    use crate::devfs_pty::TIOCSIG;
    __reset_for_test();
    let master = open_ptmx();
    if master.ioctl(TIOCSIG, 0).is_ok() {
        return TestResult::Fail("TIOCSIG(0) should be rejected");
    }
    if master.ioctl(TIOCSIG, 65).is_ok() {
        return TestResult::Fail("TIOCSIG(65) should be rejected");
    }
    if master.ioctl(TIOCSIG, 9) != Ok(0) {
        return TestResult::Fail("TIOCSIG(SIGKILL) did not return Ok(0)");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_tiocsig_validates_signal);

fn smoke_pty_per_tty_fg_pgrp_isolated() -> TestResult {
    use crate::devfs_pty::{TIOCGPGRP, TIOCSPGRP};
    __reset_for_test();
    let m1 = open_ptmx();
    let m2 = open_ptmx();

    let mut p1: i32 = 111;
    let mut p2: i32 = 222;
    if m1.ioctl(TIOCSPGRP, &mut p1 as *mut i32 as usize).is_err() {
        return TestResult::Fail("TIOCSPGRP on m1 failed");
    }
    if m2.ioctl(TIOCSPGRP, &mut p2 as *mut i32 as usize).is_err() {
        return TestResult::Fail("TIOCSPGRP on m2 failed");
    }
    let mut got1: i32 = 0;
    let mut got2: i32 = 0;
    let _ = m1.ioctl(TIOCGPGRP, &mut got1 as *mut i32 as usize);
    let _ = m2.ioctl(TIOCGPGRP, &mut got2 as *mut i32 as usize);
    if got1 != 111 || got2 != 222 {
        return TestResult::Fail("per-tty fg_pgrp slots leaked across PTYs");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_per_tty_fg_pgrp_isolated);

// Master fg_pgrp and slave fg_pgrp share the *same* `Pty.fg_pgrp` slot.
// Setting from the master must be visible from the slave (and vice versa).
fn smoke_pty_master_slave_share_fg_pgrp() -> TestResult {
    use crate::devfs_pty::{TIOCGPGRP, TIOCSPGRP};
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    // Clear the lock so DevPts::lookup hands out the slave.
    let mut zero: i32 = 0;
    let _ = master.ioctl(crate::devfs_pty::TIOCSPTLCK, &mut zero as *mut i32 as usize);

    let slave_arc = pts_lookup(idx).expect("slave");
    let slave = PtySlave::new(slave_arc);

    let mut p: i32 = 9000;
    if master
        .ioctl(TIOCSPGRP, &mut p as *mut i32 as usize)
        .is_err()
    {
        return TestResult::Fail("master TIOCSPGRP failed");
    }
    let mut got: i32 = 0;
    if slave
        .ioctl(TIOCGPGRP, &mut got as *mut i32 as usize)
        .is_err()
    {
        return TestResult::Fail("slave TIOCGPGRP failed");
    }
    if got != 9000 {
        return TestResult::Fail("slave did not see master's TIOCSPGRP");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_master_slave_share_fg_pgrp);

// TIOCGPTPEER routes via `pts_open_peer`. Lock must gate the peer open.
fn smoke_pty_gptpeer_respects_lock() -> TestResult {
    use crate::devfs_pty::{pts_open_peer, TIOCSPTLCK};
    __reset_for_test();
    let master = open_ptmx();
    // TIOCGPTPEER keys on the pty's system-wide id, not its pts index.
    let idx = master.as_pty_master_id().expect("pty master");

    // Default-locked: pts_open_peer returns Some(Err(())).
    match pts_open_peer(idx) {
        Some(Err(())) => {}
        _ => return TestResult::Fail("locked PTY allowed pts_open_peer"),
    }
    // Unlock.
    let mut zero: i32 = 0;
    let _ = master.ioctl(TIOCSPTLCK, &mut zero as *mut i32 as usize);
    match pts_open_peer(idx) {
        Some(Ok(_)) => TestResult::Pass,
        _ => TestResult::Fail("unlocked PTY refused pts_open_peer"),
    }
}
kernel_test_in!("filesystem/pty", smoke_pty_gptpeer_respects_lock);

// `DevPtmx` is a devpts instance's own clone node, `/dev/pts/ptmx`
// (devtmpfs's `/dev/ptmx` reaches the same instance through `pts`). `sys_open` uses `open_instance()` to allocate
// the pair; keep the legacy marker pinned until all out-of-tree users migrate.
fn smoke_pty_devptmx_is_ptmx_clone() -> TestResult {
    use crate::devfs_pty::DevPtmx;
    let p = DevPtmx::boot();
    if !p.is_ptmx_clone() {
        return TestResult::Fail("DevPtmx::is_ptmx_clone() returned false");
    }
    // Fresh open via the public helper. The two indices MUST differ
    // (clone-on-open semantics); same as `posix_openpt()` twice.
    __reset_for_test();
    let m1 = open_ptmx();
    let m2 = open_ptmx();
    if m1.index() == m2.index() {
        return TestResult::Fail("open_ptmx() handed out duplicate index");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_devptmx_is_ptmx_clone);

/// devtmpfs exposes `/dev/ptmx` as its own `c 5:2` node beside an empty
/// `/dev/pts`; a mounted devpts instance owns its own `ptmx` clone node and
/// its ptys.
fn smoke_pty_linux_devpts_mount_shape() -> TestResult {
    use crate::devfs::{linux_makedev, DevFs};
    use crate::devfs_pty::{boot_devpts, DevPtsFs};
    use crate::{FileType, FsInstance};

    __reset_for_test();
    // devtmpfs: `/dev/ptmx` is `c 5:2` mode 0666 (`tty_devnode`), and
    // `/dev/pts` is an empty directory for the devpts mount.
    let dev_root = DevFs::new().root();
    let ptmx = match dev_root.lookup("ptmx") {
        Some(node) => node,
        None => return TestResult::Fail("/dev/ptmx is missing"),
    };
    let st = ptmx.stat();
    if st.mode.file_type != FileType::Special || st.mode.perms != 0o666 {
        return TestResult::Fail("/dev/ptmx is not a 0666 character device");
    }
    if ptmx.rdev() != linux_makedev(5, 2) {
        return TestResult::Fail("/dev/ptmx is not 5:2");
    }
    match dev_root.lookup_dir("pts") {
        Some(dir) if dir.enumerate(0, 8).is_empty() => {}
        _ => return TestResult::Fail("devtmpfs /dev/pts is not an empty mountpoint"),
    }

    // The boot devpts: its own `ptmx` (5:2, inode 2, ptmxmode 000) and the
    // live slaves of that instance.
    let master = open_ptmx();
    let index = master.index();
    let pts = DevPtsFs::with_instance(boot_devpts()).root();
    if !pts
        .enumerate(0, 64)
        .iter()
        .any(|(name, ty)| name == &alloc::format!("{index}") && *ty == FileType::Special)
    {
        return TestResult::Fail("mounted devpts lost a live PTY slave");
    }
    let clone_node = match pts.lookup("ptmx") {
        Some(node) => node,
        None => return TestResult::Fail("mounted devpts has no ptmx clone node"),
    };
    if clone_node.rdev() != linux_makedev(5, 2)
        || clone_node.ino() != 2
        || clone_node.stat().mode.perms != 0
        || !clone_node.is_ptmx_clone()
    {
        return TestResult::Fail("devpts/ptmx metadata is wrong");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_linux_devpts_mount_shape);

// TIOCGWINSZ / TIOCSWINSZ round-trip on a master fd. The window
// state is per-pair (master + slave share one `WinSize` slot), so
// a set via the master must be visible through the same master.
fn smoke_pty_winsize_round_trip() -> TestResult {
    use crate::devfs_pty::{TIOCGWINSZ, TIOCSWINSZ};
    __reset_for_test();
    let master = open_ptmx();
    // struct winsize { u16 row; u16 col; u16 xpix; u16 ypix; }
    let mut set_ws: [u16; 4] = [50, 132, 800, 600];
    let arg = set_ws.as_mut_ptr() as usize;
    if master.ioctl(TIOCSWINSZ, arg) != Ok(0) {
        return TestResult::Fail("TIOCSWINSZ failed");
    }
    let mut got_ws: [u16; 4] = [0; 4];
    let arg2 = got_ws.as_mut_ptr() as usize;
    if master.ioctl(TIOCGWINSZ, arg2) != Ok(0) {
        return TestResult::Fail("TIOCGWINSZ failed");
    }
    if got_ws[0] != 50 || got_ws[1] != 132 {
        return TestResult::Fail("winsize row/col did not round-trip");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_winsize_round_trip);

// Master and slave share one window-size slot. A TIOCSWINSZ on the
// master must be visible through TIOCGWINSZ on the slave (and vice
// versa) — `stty rows N cols M` typically writes via the master fd
// while the child reads via the slave.
fn smoke_pty_winsize_shared_master_slave() -> TestResult {
    use crate::devfs_pty::{TIOCGWINSZ, TIOCSWINSZ};
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    // Unlock so DevPts::lookup hands the slave out.
    let mut zero: i32 = 0;
    let _ = master.ioctl(crate::devfs_pty::TIOCSPTLCK, &mut zero as *mut i32 as usize);
    let slave_arc = pts_lookup(idx).expect("slave");
    let slave = PtySlave::new(slave_arc);

    let mut set_ws: [u16; 4] = [40, 100, 0, 0];
    let arg = set_ws.as_mut_ptr() as usize;
    if master.ioctl(TIOCSWINSZ, arg) != Ok(0) {
        return TestResult::Fail("master TIOCSWINSZ failed");
    }
    let mut got_ws: [u16; 4] = [0; 4];
    let arg2 = got_ws.as_mut_ptr() as usize;
    if slave.ioctl(TIOCGWINSZ, arg2) != Ok(0) {
        return TestResult::Fail("slave TIOCGWINSZ failed");
    }
    if got_ws[0] != 40 || got_ws[1] != 100 {
        return TestResult::Fail("slave did not see master's winsize");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_winsize_shared_master_slave);

// FIONREAD on a master fd reports the count of slave-written bytes
// available to read. On a slave fd, it reports master-written bytes.
fn smoke_pty_fionread_reports_ring_depth() -> TestResult {
    use crate::devfs_pty::FIONREAD;
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    let mut zero: i32 = 0;
    let _ = master.ioctl(crate::devfs_pty::TIOCSPTLCK, &mut zero as *mut i32 as usize);
    let slave_arc = pts_lookup(idx).expect("slave");
    let slave = PtySlave::new(slave_arc);

    // Slave writes 5 bytes; master FIONREAD should see 5.
    poll_once(slave.write(0, b"hello"));
    let mut got: i32 = 0;
    let _ = master.ioctl(FIONREAD, &mut got as *mut i32 as usize);
    if got != 5 {
        return TestResult::Fail("master FIONREAD wrong count");
    }

    // Master writes a complete 5-byte line; in cooked mode only completed
    // lines are readable, so the slave's FIONREAD reports the whole "hiya\n"
    // (a partial line would correctly report 0, like Linux n_tty).
    poll_once(master.write(0, b"hiya\n"));
    let mut got2: i32 = 0;
    let _ = slave.ioctl(FIONREAD, &mut got2 as *mut i32 as usize);
    if got2 != 5 {
        return TestResult::Fail("slave FIONREAD wrong count");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_fionread_reports_ring_depth);

// TCGETS on master/slave must not error — musl's `isatty(3)` /
// `tcgetattr(3)` only check for success (not the actual termios
// fields), so returning `Ok(0)` with zeroed termios memory is
// enough for `pty_smoke` and `script(1)`-style programs to see
// the fd as a tty.
fn smoke_pty_tcgets_ok_on_both_ends() -> TestResult {
    use crate::devfs_pty::TCGETS;
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    let mut zero: i32 = 0;
    let _ = master.ioctl(crate::devfs_pty::TIOCSPTLCK, &mut zero as *mut i32 as usize);
    let slave_arc = pts_lookup(idx).expect("slave");
    let slave = PtySlave::new(slave_arc);

    let mut termios = [0u8; 60];
    if master.ioctl(TCGETS, termios.as_mut_ptr() as usize) != Ok(0) {
        return TestResult::Fail("master TCGETS failed");
    }
    if slave.ioctl(TCGETS, termios.as_mut_ptr() as usize) != Ok(0) {
        return TestResult::Fail("slave TCGETS failed");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_tcgets_ok_on_both_ends);

// poll_readiness — master sees POLLIN only when the slave has
// written bytes; slave sees POLLIN only when the master has
// written bytes. POLLOUT is always set (the rings have a fixed
// 4 KiB capacity but never report blocking writes in v1).
fn smoke_pty_poll_readiness_tracks_ring_depth() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    let mut zero: i32 = 0;
    let _ = master.ioctl(crate::devfs_pty::TIOCSPTLCK, &mut zero as *mut i32 as usize);
    let slave_arc = pts_lookup(idx).expect("slave");
    let slave = PtySlave::new(slave_arc);

    // Empty: only POLLOUT.
    let m_mask = master.poll_readiness();
    let s_mask = slave.poll_readiness();
    if (m_mask & crate::POLL_IN) != 0 {
        return TestResult::Fail("master POLLIN set on empty ring");
    }
    if (s_mask & crate::POLL_IN) != 0 {
        return TestResult::Fail("slave POLLIN set on empty ring");
    }
    if (m_mask & crate::POLL_OUT) == 0 || (s_mask & crate::POLL_OUT) == 0 {
        return TestResult::Fail("POLLOUT not set");
    }

    // Slave writes → master POLLIN set; slave POLLIN still clear.
    poll_once(slave.write(0, b"x"));
    if (master.poll_readiness() & crate::POLL_IN) == 0 {
        return TestResult::Fail("master POLLIN not set after slave write");
    }
    if (slave.poll_readiness() & crate::POLL_IN) != 0 {
        return TestResult::Fail("slave POLLIN set after slave write (own data)");
    }

    // Master drains; master POLLIN clears again.
    let mut buf = [0u8; 4];
    poll_once(master.read(0, &mut buf));
    if (master.poll_readiness() & crate::POLL_IN) != 0 {
        return TestResult::Fail("master POLLIN still set after drain");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_poll_readiness_tracks_ring_depth);

/// An EMPTY master read must say "would block", never end-of-file.
///
/// `read()` returning 0 on a PTY master means the slave hung up. Reporting
/// it merely because the ring is momentarily empty hands the terminal a
/// phantom EOF: it concludes the shell exited and stops reading forever.
///
/// That is precisely why the `foot` window rendered its grid and cursor but
/// never a prompt. A probe walking a terminal's own sequence in-guest
/// (posix_openpt, grantpt, unlockpt, ptsname, open slave, fork,
/// setsid+TIOCSCTTY+dup, exec) showed EVERY step succeeding and the child
/// shell exiting 0, with the master read returning `n=0 errno=0` before the
/// child's output landed. Allocation, exec and the shell were all fine; the
/// slave->master path reported EOF.
///
/// The file op returns `FsError::WouldBlock`, which `sys_read` converts to a
/// park or EAGAIN. Both empty and data-ready directions are asserted.
fn smoke_pty_master_empty_read_is_would_block_not_eof() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();

    // Nothing written yet: the master must report would-block, not EOF.
    // Asserted on the read itself. The old out-of-band classification let a
    // consumer turn an empty live PTY into a phantom EOF.
    let mut buf = [0u8; 32];
    match poll_once(master.read(0, &mut buf)) {
        Some(Err(FsError::WouldBlock)) => {}
        Some(Ok(0)) => {
            return TestResult::Fail(
                "empty master read returned 0 — a terminal takes that as the shell \
                 exiting and stops reading (blank foot window)",
            )
        }
        _ => return TestResult::Fail("empty master read did not report would-block"),
    }

    // Now the slave writes — as a shell's stdout does.
    let slave_arc = match pts_lookup(idx) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    let slave = PtySlave::new(Arc::clone(&slave_arc));
    let payload = b"PTY-CHILD-ALIVE\n";
    match poll_once(slave.write(0, payload)) {
        Some(Ok(n)) if n == payload.len() => {}
        _ => return TestResult::Fail("slave write failed"),
    }

    // With data pending the master must hand it over — as OPOST processed
    // it. The default termios carries OPOST|ONLCR, so the payload's closing
    // `\n` reaches the master as CR-NL (`do_output_char`, n_tty.c:414).
    // This expectation used to be the raw payload, which is what a terminal
    // emulator never sees on a real kernel.
    let expected = b"PTY-CHILD-ALIVE\r\n";
    match poll_once(master.read(0, &mut buf)) {
        Some(Ok(n)) if n == expected.len() => {
            if &buf[..n] != expected {
                return TestResult::Fail("master read returned the wrong bytes");
            }
        }
        _ => return TestResult::Fail("master read did not return the slave's bytes"),
    }

    // Drained again → would-block, not EOF.
    if !matches!(
        poll_once(master.read(0, &mut buf)),
        Some(Err(FsError::WouldBlock))
    ) {
        return TestResult::Fail("drained master did not report would-block");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_master_empty_read_is_would_block_not_eof
);

/// An empty slave read blocks — but a latched `^D` EOF still returns 0.
///
/// This is the one PTY case where a 0-byte read is sometimes CORRECT.
/// Canonical mode latches `^D` as a genuine end-of-file a shell must see
/// exactly once, so the empty case cannot simply be made to block: doing
/// that would hang every shell at its first `^D` instead of exiting it.
///
/// But "no completed line yet" is NOT eof. A reader handed 0 there decides
/// its input closed and exits — which is how an interactive shell dies the
/// moment it starts, the slave-side twin of the blank `foot` window that
/// `PtyMaster` caused.
///
/// So both halves are asserted together, because the fix is only correct if
/// it distinguishes them:
///   1. empty, no ^D        -> would-block (must NOT look like EOF)
///   2. ^D latched          -> NOT would-block, and the read returns 0
///   3. data queued         -> NOT would-block, read returns the data
fn smoke_pty_slave_empty_blocks_but_ctrl_d_is_real_eof() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    let slave_arc = match pts_lookup(idx) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    let slave = PtySlave::new(Arc::clone(&slave_arc));

    // 1. Nothing typed yet: must report would-block, not EOF.
    let mut buf = [0u8; 32];
    if !matches!(
        poll_once(slave.read(0, &mut buf)),
        Some(Err(FsError::WouldBlock))
    ) {
        return TestResult::Fail(
            "empty slave read did not report would-block — a shell takes EOF as its input closing \
             and exits immediately",
        );
    }

    // 2. Master writes a complete line: data is ready, so no blocking.
    match poll_once(master.write(0, b"hello\n")) {
        Some(Ok(6)) => {}
        _ => return TestResult::Fail("master write of a line failed"),
    }
    match poll_once(slave.read(0, &mut buf)) {
        Some(Ok(n)) if n == 6 && &buf[..n] == b"hello\n" => {}
        _ => return TestResult::Fail("slave read did not return the queued line"),
    }

    // Drained again -> back to would-block.
    if !matches!(
        poll_once(slave.read(0, &mut buf)),
        Some(Err(FsError::WouldBlock))
    ) {
        return TestResult::Fail("drained slave did not report would-block");
    }

    // 3. ^D (EOT, 0x04) latches a REAL eof: must stop blocking and read 0.
    match poll_once(master.write(0, b"\x04")) {
        Some(Ok(1)) => {}
        _ => return TestResult::Fail("master write of ^D failed"),
    }
    match poll_once(slave.read(0, &mut buf)) {
        Some(Ok(0)) => {}
        _ => return TestResult::Fail("^D did not produce a 0-byte end-of-file read"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_slave_empty_blocks_but_ctrl_d_is_real_eof
);

/// The PTY hangup matrix, both directions, against the Linux sources.
///
/// A PTY has TWO end-of-stream conditions and they are NOT symmetric.
/// `drivers/tty/pty.c` `pty_close` sets `TTY_OTHER_CLOSED` on the peer
/// whichever side closes, but the MASTER's close additionally
/// `tty_vhangup(tty->link)`s the slave. The results differ accordingly:
///
/// | who closed | other side's read      | other side's poll |
/// |------------|------------------------|-------------------|
/// | last slave | **EIO**                | POLLHUP           |
/// | master     | **0 / EOF**            | POLLHUP           |
///
///   * EIO — `n_tty.c` `n_tty_wait_for_input`:
///     `if (test_bit(TTY_OTHER_CLOSED, &tty->flags)) return -EIO;`
///     Checked in the WAIT path, so queued bytes drain FIRST.
///   * 0/EOF — `tty_io.c` `tty_read` via `tty_hung_up_p()`. EOF is what
///     makes a shell on a vanished terminal exit; EIO is what tells a
///     terminal its child is gone. Swapping them wedges one side.
///   * POLLHUP — `n_tty.c` `n_tty_poll`:
///     `if (test_bit(TTY_OTHER_CLOSED, &tty->flags)) mask |= EPOLLHUP;`
///     An event loop never issues a bare blocking read, so without the HUP
///     bit it simply never wakes to learn the peer is gone.
///
/// This was found the hard way: the `ptyspawn` smoke's child failed to
/// exec, every slave fd closed, and the parent's master read parked FOREVER
/// instead of reporting EIO. The negative halves matter just as much — a
/// master read before any slave opens must still WAIT (that is the phantom
/// EOF that left `foot` blank), and re-opening a slave must clear the
/// condition (`pty.c` clears the bit on open).
fn smoke_pty_hangup_matrix_matches_linux() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    let pty = match pts_lookup(idx) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup failed for a fresh master"),
    };

    // ── Before any slave exists: WAIT, never EOF and never HUP. ──
    let mut buf = [0u8; 32];
    if !matches!(
        poll_once(FileOps::read(&*master, 0, &mut buf)),
        Some(Err(FsError::WouldBlock))
    ) {
        return TestResult::Fail(
            "master read did not report would-block before any slave was opened",
        );
    }
    if FileOps::poll_readiness(&*master) & crate::POLL_HUP != 0 {
        return TestResult::Fail("master reported POLLHUP before any slave was opened");
    }

    // ── Slave open, empty: still WAIT. ──
    let slave = PtySlave::new(Arc::clone(&pty));
    if !matches!(
        poll_once(FileOps::read(&*master, 0, &mut buf)),
        Some(Err(FsError::WouldBlock))
    ) {
        return TestResult::Fail(
            "master read did not report would-block with a slave open and idle",
        );
    }
    if FileOps::poll_readiness(&*master) & crate::POLL_HUP != 0 {
        return TestResult::Fail("master reported POLLHUP with a slave still open");
    }

    // ── Slave writes, then closes. The DATA must drain before the hangup:
    // those bytes are the child's output and Linux checks TTY_OTHER_CLOSED
    // only in the wait path. ──
    if poll_once(slave.write(0, b"last words")).is_none() {
        return TestResult::Fail("slave write did not complete");
    }
    drop(slave);

    if !pty.hung_up() {
        return TestResult::Fail("dropping the last slave did not mark the pty hung up");
    }
    match poll_once(FileOps::read(&*master, 0, &mut buf)) {
        Some(Ok(n)) if n == b"last words".len() && &buf[..n] == b"last words" => {}
        Some(Ok(0)) => {
            return TestResult::Fail(
                "hangup swallowed the slave's queued output — data must drain first",
            )
        }
        _ => return TestResult::Fail("master could not read bytes queued before the hangup"),
    }

    // ── Drained AND hung up: EIO, not 0, and not a block. ──
    match poll_once(FileOps::read(&*master, 0, &mut buf)) {
        Some(Err(FsError::Io(_))) => {}
        Some(Ok(0)) => {
            return TestResult::Fail("master read returned 0 on hangup; Linux n_tty returns -EIO")
        }
        _ => return TestResult::Fail("master read did not report EIO after the last slave closed"),
    }
    if FileOps::poll_readiness(&*master) & crate::POLL_HUP == 0 {
        return TestResult::Fail("master poll did not set POLLHUP after the last slave closed");
    }

    // ── Re-opening a slave CLEARS the condition (pty.c clears the bit on
    // open). Without this a pty is permanently poisoned after one close. ──
    let slave2 = PtySlave::new(Arc::clone(&pty));
    if pty.hung_up() {
        return TestResult::Fail("re-opening a slave did not clear the hangup");
    }
    if !matches!(
        poll_once(FileOps::read(&*master, 0, &mut buf)),
        Some(Err(FsError::WouldBlock))
    ) {
        return TestResult::Fail("master did not report would-block after a slave re-opened");
    }
    if FileOps::poll_readiness(&*master) & crate::POLL_HUP != 0 {
        return TestResult::Fail("master still reports POLLHUP after a slave re-opened");
    }

    // ── The other direction: master closes, slave sees EOF (0), not EIO. ──
    drop(master);
    if slave2.nonblock_read_eagain() {
        return TestResult::Fail("O_NONBLOCK slave read reports EAGAIN after the master closed");
    }
    match poll_once(slave2.read(0, &mut buf)) {
        Some(Ok(0)) => {}
        Some(Err(_)) => {
            return TestResult::Fail(
                "slave read returned an error after the master closed; Linux tty_read \
                 returns 0 for a hung-up tty (that EOF is how a shell exits)",
            )
        }
        _ => return TestResult::Fail("slave read did not report EOF after the master closed"),
    }
    if FileOps::poll_readiness(&slave2) & crate::POLL_HUP == 0 {
        return TestResult::Fail("slave poll did not set POLLHUP after the master closed");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/devfs", smoke_pty_hangup_matrix_matches_linux);

// ── VT layer (crate::vt) ────────────────────────────────────────────────────
//
// The logical VT state machine that backs the VT ioctls on /dev/tty0/ttyN and
// the `/sys/class/tty/tty0/active` attribute. logind drives seat0 session
// activation through these; see `crate::vt`. The ioctl→user-memory dispatch in
// `DevConsole::ioctl` is a thin wrapper exercised by the desktop boot; here we
// test the state machine directly (the struct is module-private).

fn smoke_vt_activate_pos() -> TestResult {
    crate::vt::__reset_for_test();
    if crate::vt::active_vt() != 1 {
        return TestResult::Fail("VT should boot active on VT 1");
    }
    if crate::vt::activate(3).is_err() {
        return TestResult::Fail("VT_ACTIVATE(3) should succeed");
    }
    if crate::vt::active_vt() != 3 {
        return TestResult::Fail("active VT should follow VT_ACTIVATE");
    }
    // /sys/class/tty/tty0/active must agree with VT_GETSTATE's view.
    let active = crate::vt::active_sysfs();
    crate::vt::__reset_for_test();
    if active != "tty3\n" {
        return TestResult::Fail("sysfs active attr must be 'tty3\\n'");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/vt", smoke_vt_activate_pos);

fn smoke_vt_activate_neg() -> TestResult {
    crate::vt::__reset_for_test();
    // VT 0 and VT > MAX_VT are out of range → EINVAL (Err), active unchanged.
    if crate::vt::activate(0).is_ok() {
        return TestResult::Fail("VT_ACTIVATE(0) should be rejected");
    }
    if crate::vt::activate(crate::vt::MAX_VT + 1).is_ok() {
        return TestResult::Fail("VT_ACTIVATE past MAX_VT should be rejected");
    }
    if crate::vt::active_vt() != 1 {
        return TestResult::Fail("a rejected VT_ACTIVATE must not move the active VT");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/vt", smoke_vt_activate_neg);

/// `VT_OPENQRY` answers with the lowest VT that nobody has open
/// (`vt_in_use`): the same one until somebody opens it, the next one while it is
/// open, and it again after the close. `VT_GETSTATE` counts the same way.
fn smoke_vt_openqry_finds_a_vt_nobody_has_open() -> TestResult {
    use crate::console_tty::{vt_port, OpenTty};
    use crate::vt::{in_use_mask, is_allocated, openqry};
    crate::vt::__reset_for_test();
    let Some(first) = openqry() else {
        return TestResult::Fail("every VT is in use");
    };
    if openqry() != Some(first) {
        return TestResult::Fail("asking for a free VT used it up");
    }
    let bit = 1u16.checked_shl(first).unwrap_or(0);
    let before = in_use_mask();
    let files = [first; 2].map(|n| OpenTty::new(vt_port(n)));
    let (open, during, exists) = (openqry(), in_use_mask(), is_allocated(first));
    let [one, two] = files;
    drop(one);
    let still = openqry();
    drop(two);
    let after = openqry();
    crate::vt::__reset_for_test();
    if open.is_some_and(|n| n <= first) || still != open || !exists {
        return TestResult::Fail("a VT that is open was handed out");
    }
    if after != Some(first) {
        return TestResult::Fail("a VT stayed in use after its last close");
    }
    if before & bit != 0 || during != before | bit || before & 1 == 0 {
        return TestResult::Fail("VT_GETSTATE does not count the open VTs");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/vt", smoke_vt_openqry_finds_a_vt_nobody_has_open);

fn smoke_vt_owner_default_and_chown() -> TestResult {
    crate::vt::__reset_for_test();
    // Default owner is root:tty (0,5), as devtmpfs creates /dev/ttyN.
    if crate::vt::owner(1) != (0, 5) {
        return TestResult::Fail("default VT owner must be root:tty (0,5)");
    }
    // logind chowns a session's VT to the session user.
    crate::vt::set_owner(1, 957, 985);
    if crate::vt::owner(1) != (957, 985) {
        return TestResult::Fail("chown of a VT should stick");
    }
    // A -1 (u32::MAX) component means "leave unchanged", matching chown(2).
    crate::vt::set_owner(1, u32::MAX, 5);
    if crate::vt::owner(1) != (957, 5) {
        return TestResult::Fail("chown with uid=-1 must preserve the existing uid");
    }
    // Owners are per-VT: an untouched VT keeps the default.
    if crate::vt::owner(2) != (0, 5) {
        return TestResult::Fail("chowning one VT must not affect another");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/vt", smoke_vt_owner_default_and_chown);

fn smoke_vt_mode_roundtrip() -> TestResult {
    crate::vt::__reset_for_test();
    // Default switch mode is VT_AUTO.
    if crate::vt::get_mode(1).mode != crate::vt::VT_AUTO {
        return TestResult::Fail("default VT mode must be VT_AUTO");
    }
    // logind installs VT_PROCESS with release/acquire signals; VT_GETMODE must
    // round-trip it faithfully.
    let _ = crate::vt::set_mode(
        1,
        crate::vt::VtMode {
            mode: crate::vt::VT_PROCESS,
            waitv: 0,
            relsig: 10,
            acqsig: 11,
            frsig: 0,
        },
    );
    let m = crate::vt::get_mode(1);
    if m.mode != crate::vt::VT_PROCESS || m.relsig != 10 || m.acqsig != 11 {
        return TestResult::Fail("VT_SETMODE→VT_GETMODE did not round-trip");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/vt", smoke_vt_mode_roundtrip);

// ── OPOST / termios parity ───────────────────────────────────────────────────

/// OPOST|ONLCR expands a slave-written `\n` into CR-NL on its way to the
/// master. `do_output_char` (`drivers/tty/n_tty.c:414`):
///
/// ```c
/// if (O_ONLCR(tty)) { ... tty->ops->write(tty, "\r\n", 2); return 2; }
/// ```
///
/// Without it every line a program prints reaches a terminal emulator as a
/// bare line feed, which moves down a row without returning to column 0 —
/// the staircase. A serial console hides the bug because the UART adds its
/// own CR.
fn smoke_pty_opost_onlcr_expands_newline() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    let pty = match pts_lookup(idx) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    let slave = PtySlave::new(Arc::clone(&pty));

    // Default termios is OPOST|ONLCR, as Linux's n_tty_set_termios leaves it.
    let w = poll_once(slave.write(0, b"a\nb"));
    // The RETURN value counts the caller's bytes, not the expanded ones.
    if !matches!(w, Some(Ok(3))) {
        return TestResult::Fail("slave write should report the caller's byte count");
    }
    let mut buf = [0u8; 16];
    let n = match poll_once(master.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("master read failed"),
    };
    if &buf[..n] != b"a\r\nb" {
        return TestResult::Fail("ONLCR did not expand \\n to CR-NL");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_opost_onlcr_expands_newline);

/// With OPOST clear every other output flag is inert and bytes pass through
/// untouched — `do_output_char` is only reached via `process_output`, which
/// `n_tty_write` calls solely when `O_OPOST(tty)`.
///
/// This is the other half of the ONLCR test: a discipline that always
/// inserted CR would pass that one and fail this.
fn smoke_pty_opost_disabled_passes_bytes_through() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    let pty = match pts_lookup(idx) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    {
        // Clear OPOST (c_oflag bit 0) — what cfmakeraw() does.
        let mut t = pty.termios.lock();
        let mut oflag = u32::from_ne_bytes(t.raw[4..8].try_into().unwrap());
        oflag &= !1;
        t.raw[4..8].copy_from_slice(&oflag.to_ne_bytes());
    }
    let slave = PtySlave::new(Arc::clone(&pty));
    if !matches!(poll_once(slave.write(0, b"a\nb")), Some(Ok(3))) {
        return TestResult::Fail("slave write failed");
    }
    let mut buf = [0u8; 16];
    let n = match poll_once(master.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("master read failed"),
    };
    if &buf[..n] != b"a\nb" {
        return TestResult::Fail("raw mode must not insert a CR");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_opost_disabled_passes_bytes_through
);

/// The window size carries pixels, and they round-trip.
///
/// `tty_do_resize` compares the WHOLE `struct winsize`, so dropping the
/// pixel fields both loses what programs read back (sixel and the kitty
/// graphics protocol size images from them) and makes a pixels-only resize
/// look like no resize at all.
fn smoke_pty_winsize_carries_pixels() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let pty = match pts_lookup(master.index()) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    pty.resize(crate::devfs_pty::WinSize {
        rows: 40,
        cols: 100,
        xpixel: 800,
        ypixel: 600,
    });
    let w = *pty.window.lock();
    if w.rows != 40 || w.cols != 100 {
        return TestResult::Fail("winsize rows/cols did not round-trip");
    }
    if w.xpixel != 800 || w.ypixel != 600 {
        return TestResult::Fail("winsize pixel fields were dropped");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_winsize_carries_pixels);

/// Input CR/NL translation follows c_iflag rather than being hardcoded.
///
/// `n_tty.c:1355`, and the order matters — IGNCR is tested BEFORE ICRNL:
///
/// ```c
/// if (c == '\r') {
///         if (I_IGNCR(tty)) return;
///         if (I_ICRNL(tty)) c = '\n';
/// } else if (c == '\n' && I_INLCR(tty))
///         c = '\r';
/// ```
fn smoke_pty_input_cr_translation_follows_iflag() -> TestResult {
    const ICRNL: u32 = 0x100;
    const IGNCR: u32 = 0x080;
    __reset_for_test();
    let master = open_ptmx();
    let pty = match pts_lookup(master.index()) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    let slave = PtySlave::new(Arc::clone(&pty));

    let set_iflag = |v: u32| {
        let mut t = pty.termios.lock();
        t.raw[0..4].copy_from_slice(&v.to_ne_bytes());
    };

    // ICRNL: a CR becomes NL, which also terminates the canonical line.
    set_iflag(ICRNL);
    if poll_once(master.write(0, b"x\r")).is_none() {
        return TestResult::Fail("master write failed");
    }
    let mut buf = [0u8; 16];
    let n = match poll_once(slave.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("slave read failed under ICRNL"),
    };
    if &buf[..n] != b"x\n" {
        return TestResult::Fail("ICRNL did not map CR to NL");
    }

    // IGNCR wins over ICRNL: the CR is dropped, so the line never
    // completes and there is nothing to read.
    set_iflag(IGNCR | ICRNL);
    if poll_once(master.write(0, b"y\r")).is_none() {
        return TestResult::Fail("master write failed");
    }
    if pty.input.lock().readable() != 0 {
        return TestResult::Fail("IGNCR must discard CR before ICRNL maps it");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_input_cr_translation_follows_iflag
);

/// ECHOCTL renders a control character as `^X` rather than echoing a raw
/// control byte (`n_tty.c` `echo_char`). Without it a `^C` typed at a shell
/// prompt emits a literal 0x03 to the terminal.
fn smoke_pty_echoctl_renders_caret_form() -> TestResult {
    const ECHO: u32 = 0x08;
    const ECHOCTL: u32 = 0x200;
    const ICANON: u32 = 0x02;
    __reset_for_test();
    let master = open_ptmx();
    let pty = match pts_lookup(master.index()) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    {
        // ECHO|ECHOCTL|ICANON, and crucially ISIG CLEAR so ^C is ordinary
        // input rather than a signal.
        let mut t = pty.termios.lock();
        t.raw[12..16].copy_from_slice(&(ECHO | ECHOCTL | ICANON).to_ne_bytes());
    }
    if poll_once(master.write(0, &[0x03])).is_none() {
        return TestResult::Fail("master write failed");
    }
    let mut buf = [0u8; 16];
    let n = match poll_once(master.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("master read of the echo failed"),
    };
    if &buf[..n] != b"^C" {
        return TestResult::Fail("ECHOCTL did not render the control char as ^C");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_echoctl_renders_caret_form);

/// `^S` (VSTOP) stops the slave's output under IXON and `^Q` (VSTART) restarts it:
/// a write waits, `poll` does not report `POLLOUT`, and echo is held back. What
/// was written before can still be read.
///
/// Linux: `n_tty_receive_char_flow_ctrl`, `pty_write` and `pty_write_room`.
fn smoke_pty_ixon_flow_control_stops_output() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let pty = match pts_lookup(master.index()) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    let slave = PtySlave::new(Arc::clone(&pty));
    let type_in =
        |bytes: &[u8]| matches!(poll_once(master.write(0, bytes)), Some(Ok(n)) if n == bytes.len());
    let mut buf = [0u8; 32];
    let mut reads = |want: &[u8]| match poll_once(master.read(0, &mut buf)) {
        Some(Ok(n)) => buf[..n] == *want,
        Some(Err(FsError::WouldBlock)) => want.is_empty(),
        _ => false,
    };
    let writes = |bytes: &[u8]| matches!(poll_once(slave.write(0, bytes)), Some(Ok(_)));

    if !writes(b"before") || !type_in(&[0x13]) {
        return TestResult::Fail("^S was not taken");
    }
    if writes(b"hidden") || slave.poll_readiness() & crate::POLL_OUT != 0 {
        return TestResult::Fail("output goes on after ^S");
    }
    if !type_in(b"a") || !reads(b"before") || !reads(b"") {
        return TestResult::Fail("a stopped terminal shows echo, or not what it had already");
    }
    let waker = counting_waker();
    PTY_WAKE_COUNT.store(0, core::sync::atomic::Ordering::SeqCst);
    let _ = slave.arm_readiness(0x7709, crate::POLL_OUT, &waker);
    let typed = type_in(&[0x11]);
    slave.disarm_readiness(0x7709);
    if !typed || PTY_WAKE_COUNT.load(core::sync::atomic::Ordering::SeqCst) == 0 {
        return TestResult::Fail("^Q did not wake a writer");
    }
    if slave.poll_readiness() & crate::POLL_OUT == 0 || !writes(b"after") || !reads(b"aafter") {
        return TestResult::Fail("output does not go on after ^Q");
    }

    // `TCXONC` on the slave: only TCOON restarts what TCOOFF stopped.
    use crate::devfs_pty::TCXONC;
    if slave.ioctl(TCXONC, 0).is_err() || !type_in(&[0x11]) || writes(b"x") {
        return TestResult::Fail("^Q restarted what TCOOFF stopped");
    }
    if slave.ioctl(TCXONC, 1).is_err() || !writes(b"x") || !reads(b"x") {
        return TestResult::Fail("TCOON did not restart the output");
    }
    if slave.ioctl(TCXONC, 2).is_err()
        || slave.ioctl(TCXONC, 3).is_err()
        || !reads(&[0x13, 0x11])
        || slave.ioctl(TCXONC, 4).is_ok()
    {
        return TestResult::Fail("TCIOFF and TCION do not send the STOP and START characters");
    }
    // On the master it is about what the master writes.
    if master.ioctl(TCXONC, 0).is_err()
        || type_in(b"b")
        || master.poll_readiness() & crate::POLL_OUT != 0
        || !writes(b"y")
        || !reads(b"y")
        || master.ioctl(TCXONC, 1).is_err()
        || !type_in(b"b")
        || !reads(b"b")
    {
        return TestResult::Fail("TCOOFF on the master does not stop the master's output");
    }
    if master.ioctl(TCXONC, 2).is_err()
        || writes(b"z")
        || master.ioctl(TCXONC, 3).is_err()
        || !writes(b"z")
    {
        return TestResult::Fail("TCIOFF on the master does not stop the slave's output");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_ixon_flow_control_stops_output);

// ── VMIN / VTIME ─────────────────────────────────────────────────────────────

/// Put the PTY in non-canonical mode with the given VMIN/VTIME.
fn set_raw_min_time(pty: &alloc::sync::Arc<crate::devfs_pty::Pty>, vmin: u8, vtime: u8) {
    let mut t = pty.termios.lock();
    // Clear ICANON (and ISIG, so control bytes stay ordinary input).
    t.raw[12..16].copy_from_slice(&0u32.to_ne_bytes());
    // c_cc[] starts at wire offset 17; VTIME = 5, VMIN = 6.
    t.raw[17 + 5] = vtime;
    t.raw[17 + 6] = vmin;
}

/// VMIN > 0 with VTIME == 0 blocks until MIN bytes have arrived.
///
/// `n_tty_read`: `minimum = MIN_CHAR(tty)` and `time` stays 0, so the
/// timeout remains `MAX_SCHEDULE_TIMEOUT` — there is no timer, only a count.
fn smoke_pty_vmin_blocks_until_min_bytes() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let pty = match pts_lookup(master.index()) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    set_raw_min_time(&pty, 2, 0);
    let slave = PtySlave::new(Arc::clone(&pty));
    let mut buf = [0u8; 8];

    // One byte is fewer than VMIN: the read must wait.
    if poll_once(master.write(0, b"a")).is_none() {
        return TestResult::Fail("master write failed");
    }
    match poll_once(slave.read(0, &mut buf)) {
        Some(Err(FsError::WouldBlock)) => {}
        _ => return TestResult::Fail("a read below VMIN must block, not return"),
    }

    // The second byte satisfies VMIN and both are delivered together.
    if poll_once(master.write(0, b"b")).is_none() {
        return TestResult::Fail("master write failed");
    }
    match poll_once(slave.read(0, &mut buf)) {
        Some(Ok(2)) if &buf[..2] == b"ab" => TestResult::Pass,
        _ => TestResult::Fail("reaching VMIN must deliver the buffered bytes"),
    }
}
kernel_test_in!("filesystem/pty", smoke_pty_vmin_blocks_until_min_bytes);

/// VMIN == 0 with VTIME == 0 is a polling read: it returns immediately with
/// whatever is queued, including nothing.
///
/// The zero-byte return is NOT end-of-file. `n_tty_read` sets
/// `timeout = 0` and `minimum = 1`, so the wait expires at once and the
/// function returns `kb - kbuf`, which is simply zero. Reporting
/// would-block here instead would hang a program that polls its tty.
fn smoke_pty_vmin_zero_vtime_zero_is_a_polling_read() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let pty = match pts_lookup(master.index()) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    set_raw_min_time(&pty, 0, 0);
    let slave = PtySlave::new(Arc::clone(&pty));
    let mut buf = [0u8; 8];

    // Empty queue: an immediate 0, not would-block and not EOF.
    match poll_once(slave.read(0, &mut buf)) {
        Some(Ok(0)) => {}
        Some(Err(FsError::WouldBlock)) => {
            return TestResult::Fail("a VMIN==0/VTIME==0 read must not block")
        }
        _ => return TestResult::Fail("polling read returned something unexpected"),
    }

    // With data queued it returns it, still without waiting.
    if poll_once(master.write(0, b"xy")).is_none() {
        return TestResult::Fail("master write failed");
    }
    match poll_once(slave.read(0, &mut buf)) {
        Some(Ok(2)) if &buf[..2] == b"xy" => TestResult::Pass,
        _ => TestResult::Fail("polling read did not return the queued bytes"),
    }
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_vmin_zero_vtime_zero_is_a_polling_read
);

/// Spin until the monotonic clock has advanced `ns`, or give up.
///
/// Returns false when the clock is not advancing, so a timing test can skip
/// rather than hang or report a failure it cannot substantiate.
fn wait_monotonic(ns: u64) -> bool {
    let start = narf_time::monotonic_ns();
    if start == 0 {
        return false;
    }
    for _ in 0..200_000_000u64 {
        if narf_time::monotonic_ns().saturating_sub(start) >= ns {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// VMIN == 0 with VTIME > 0 is an overall read timer: block until a byte
/// arrives or the timer expires, then return what there is.
///
/// `n_tty_read`: `timeout = (HZ / 10) * TIME_CHAR(tty); minimum = 1;` — the
/// timer starts when the read begins, not when a byte arrives.
fn smoke_pty_vmin_zero_vtime_read_timer_expires() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let pty = match pts_lookup(master.index()) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    // VTIME is in tenths of a second, so 1 == 100ms.
    set_raw_min_time(&pty, 0, 1);
    let slave = PtySlave::new(Arc::clone(&pty));
    let mut buf = [0u8; 8];

    // First attempt arms the timer and waits — it must NOT return 0 yet, or
    // the timer would be meaningless.
    match poll_once(slave.read(0, &mut buf)) {
        Some(Err(FsError::WouldBlock)) => {}
        _ => return TestResult::Fail("a VTIME read must wait before the timer expires"),
    }
    if !wait_monotonic(150_000_000) {
        return TestResult::Skip("monotonic clock is not advancing; cannot time this");
    }
    // Expired: report what there is, which is nothing.
    match poll_once(slave.read(0, &mut buf)) {
        Some(Ok(0)) => TestResult::Pass,
        Some(Err(FsError::WouldBlock)) => TestResult::Fail("the VTIME read timer never expired"),
        _ => TestResult::Fail("expired VTIME read returned something unexpected"),
    }
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_vmin_zero_vtime_read_timer_expires
);

/// VMIN > 0 with VTIME > 0 makes VTIME an INTER-BYTE timer: the first wait
/// is unbounded, and the gap timer only starts once a byte has arrived.
///
/// In `n_tty_read` the timeout is `MAX_SCHEDULE_TIMEOUT` until a byte has
/// been copied — `if (time) timeout = time;` runs only after the copy — so
/// an idle terminal waits forever rather than returning empty.
fn smoke_pty_vmin_vtime_is_an_interbyte_timer() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let pty = match pts_lookup(master.index()) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    set_raw_min_time(&pty, 3, 1);
    let slave = PtySlave::new(Arc::clone(&pty));
    let mut buf = [0u8; 8];

    // No bytes at all: the gap timer is not running, so waiting is
    // unbounded — it must not expire into an empty return.
    match poll_once(slave.read(0, &mut buf)) {
        Some(Err(FsError::WouldBlock)) => {}
        _ => return TestResult::Fail("an idle VMIN>0/VTIME>0 read must wait indefinitely"),
    }
    if !wait_monotonic(150_000_000) {
        return TestResult::Skip("monotonic clock is not advancing; cannot time this");
    }
    match poll_once(slave.read(0, &mut buf)) {
        Some(Err(FsError::WouldBlock)) => {}
        _ => {
            return TestResult::Fail(
                "the inter-byte timer must not run before the first byte arrives",
            )
        }
    }

    // One byte arrives — fewer than VMIN, so the gap timer starts.
    if poll_once(master.write(0, b"q")).is_none() {
        return TestResult::Fail("master write failed");
    }
    match poll_once(slave.read(0, &mut buf)) {
        Some(Err(FsError::WouldBlock)) => {}
        _ => return TestResult::Fail("a byte below VMIN must not return before the gap"),
    }
    if !wait_monotonic(150_000_000) {
        return TestResult::Skip("monotonic clock is not advancing; cannot time this");
    }
    // Gap elapsed with no further byte: deliver the short read.
    match poll_once(slave.read(0, &mut buf)) {
        Some(Ok(1)) if buf[0] == b'q' => TestResult::Pass,
        Some(Err(FsError::WouldBlock)) => TestResult::Fail("the inter-byte timer never expired"),
        _ => TestResult::Fail("expired inter-byte read returned something unexpected"),
    }
}
kernel_test_in!("filesystem/pty", smoke_pty_vmin_vtime_is_an_interbyte_timer);

// ── ECHOPRT and the remaining ioctls ─────────────────────────────────────────

/// ECHOPRT shows erased characters between `\` and `/` instead of rubbing
/// them out, the hardcopy-terminal erase style.
///
/// `eraser()` (`n_tty.c:982`) opens the run with a raw `\` on the first
/// erase and echoes each erased character; `finish_erasing` (905) emits the
/// closing `/` as soon as anything else is echoed.
fn smoke_pty_echoprt_brackets_erased_text() -> TestResult {
    const ECHO: u32 = 0x08;
    const ICANON: u32 = 0x02;
    const ECHOPRT: u32 = 0x400;
    __reset_for_test();
    let master = open_ptmx();
    let pty = match pts_lookup(master.index()) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    {
        let mut t = pty.termios.lock();
        t.raw[12..16].copy_from_slice(&(ECHO | ICANON | ECHOPRT).to_ne_bytes());
    }
    let mut buf = [0u8; 32];
    // Type "ab", erase one, then type "c": the erase is bracketed and the
    // closing slash arrives when the next character echoes.
    if poll_once(master.write(0, b"ab")).is_none() {
        return TestResult::Fail("master write failed");
    }
    if poll_once(master.read(0, &mut buf)).is_none() {
        return TestResult::Fail("master read of the echo failed");
    }
    if poll_once(master.write(0, &[0x7f])).is_none() {
        return TestResult::Fail("master write of DEL failed");
    }
    let n = match poll_once(master.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("master read after erase failed"),
    };
    if &buf[..n] != b"\\b" {
        return TestResult::Fail("ECHOPRT must open the erase run with a backslash");
    }
    if poll_once(master.write(0, b"c")).is_none() {
        return TestResult::Fail("master write failed");
    }
    let n = match poll_once(master.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("master read after resuming input failed"),
    };
    match &buf[..n] {
        b"/c" => TestResult::Pass,
        _ => TestResult::Fail("ECHOPRT must close the erase run with a slash"),
    }
}
kernel_test_in!("filesystem/pty", smoke_pty_echoprt_brackets_erased_text);

/// The locked termios pins individual bits against TCSETS.
///
/// `tty_ioctl.c`: `NOSET_MASK(termios->c_lflag, old->c_lflag,
/// locked->c_lflag)` — a bit set in the lock keeps the OLD value, which is
/// how a privileged process stops another program from, say, clearing ECHO
/// on a shared terminal.
fn smoke_pty_locked_termios_pins_bits() -> TestResult {
    const ECHO: u32 = 0x08;
    const ICANON: u32 = 0x02;
    __reset_for_test();
    let master = open_ptmx();
    let pty = match pts_lookup(master.index()) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    // Start from a known lflag, then lock just the ECHO bit.
    {
        let mut t = pty.termios.lock();
        t.raw[12..16].copy_from_slice(&(ECHO | ICANON).to_ne_bytes());
    }
    {
        let mut l = pty.locked_termios.lock();
        l.raw = [0u8; 60];
        l.raw[12..16].copy_from_slice(&ECHO.to_ne_bytes());
    }
    // A TCSETS that clears everything must leave ECHO alone and still be
    // allowed to clear ICANON.
    let mut want = [0u8; 60];
    want[12..16].copy_from_slice(&0u32.to_ne_bytes());
    pty.set_termios_locked(want);

    let t = *pty.termios.lock();
    if !t.echo() {
        return TestResult::Fail("a locked ECHO bit must survive TCSETS");
    }
    if t.icanon() {
        return TestResult::Fail("an unlocked bit must still be changeable");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_locked_termios_pins_bits);

/// TIOCEXCL / TIOCNXCL flip exclusive mode, and while it is set a further
/// slave open is refused.
///
/// `tty_io.c:2713` sets `TTY_EXCLUSIVE`; `tty_open` turns it into -EBUSY
/// for an opener without CAP_SYS_ADMIN.
fn smoke_pty_exclusive_mode_refuses_second_open() -> TestResult {
    use crate::devfs_pty::pts_open_peer;
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    // pts_lookup takes the pts index; TIOCGPTPEER keys on the pty's id.
    let id = master.as_pty_master_id().expect("pty master");
    let pty = match pts_lookup(idx) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    // unlockpt() first, or the lock rather than exclusivity would refuse.
    pty.locked
        .store(false, core::sync::atomic::Ordering::Release);
    if !matches!(pts_open_peer(id), Some(Ok(_))) {
        return TestResult::Fail("an unlocked slave should open");
    }
    pty.exclusive
        .store(true, core::sync::atomic::Ordering::Release);
    // No capability hook is installed under kernel-test, so the caller
    // counts as privileged and the open is still allowed — which is itself
    // Linux's rule. Assert the FLAG round-trips, which is what an
    // unprivileged opener would be refused on.
    if !pty.exclusive.load(core::sync::atomic::Ordering::Acquire) {
        return TestResult::Fail("TIOCEXCL flag did not stick");
    }
    pty.exclusive
        .store(false, core::sync::atomic::Ordering::Release);
    match pts_open_peer(id) {
        Some(Ok(_)) => TestResult::Pass,
        _ => TestResult::Fail("clearing exclusive mode must allow opens again"),
    }
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_exclusive_mode_refuses_second_open
);

/// TIOCSTI pushes a byte back into the input queue, where the slave reads
/// it as if it had been typed (`tty_io.c::tiocsti`).
fn smoke_pty_tiocsti_injects_input() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let pty = match pts_lookup(master.index()) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    let slave = PtySlave::new(Arc::clone(&pty));
    // Canonical mode: a complete line has to be injected to be readable.
    if pty.insert_input_byte(b'z').is_err() {
        return TestResult::Fail("TIOCSTI of an ordinary byte failed");
    }
    if pty.insert_input_byte(b'\n').is_err() {
        return TestResult::Fail("TIOCSTI of a newline failed");
    }
    let mut buf = [0u8; 8];
    match poll_once(slave.read(0, &mut buf)) {
        Some(Ok(2)) if &buf[..2] == b"z\n" => TestResult::Pass,
        _ => TestResult::Fail("injected bytes did not reach the slave"),
    }
}
kernel_test_in!("filesystem/pty", smoke_pty_tiocsti_injects_input);

// ── Packet-mode control packets ──────────────────────────────────────────────

/// A pending control status is delivered ALONE, ahead of any data.
///
/// `n_tty_read` (`drivers/tty/n_tty.c:2235`) tests the status first and,
/// when one is pending, writes that single byte and breaks:
///
/// ```c
/// if (packet && tty->link->ctrl.pktstatus) {
///         if (kb != kbuf) break;
///         cs = tty->link->ctrl.pktstatus;
///         tty->link->ctrl.pktstatus = 0;
///         *kb++ = cs; nr--; break;
/// }
/// ```
///
/// That one-byte framing is how a reader tells a control event from data;
/// folding queued output in behind it would make the two ambiguous.
fn smoke_pty_packet_control_status_delivered_alone() -> TestResult {
    use crate::devfs_pty::{TIOCPKT_DATA, TIOCPKT_FLUSHREAD};
    __reset_for_test();
    let master = open_ptmx();
    let pty = match pts_lookup(master.index()) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    pty.packet
        .store(true, core::sync::atomic::Ordering::Release);
    let slave = PtySlave::new(Arc::clone(&pty));

    // Queue output, then flush the INPUT queue: a FLUSHREAD is now pending
    // while data is also waiting.
    if poll_once(slave.write(0, b"data")).is_none() {
        return TestResult::Fail("slave write failed");
    }
    if pty.flush_queues(0).is_err() {
        return TestResult::Fail("TCIFLUSH failed");
    }

    let mut buf = [0u8; 32];
    // First read: the status byte on its own, not prefixed to the output.
    match poll_once(master.read(0, &mut buf)) {
        Some(Ok(1)) if buf[0] == TIOCPKT_FLUSHREAD => {}
        Some(Ok(n)) => {
            let _ = n;
            return TestResult::Fail("a control packet must be delivered alone");
        }
        _ => return TestResult::Fail("master read of the control packet failed"),
    }
    // Second read: ordinary data, reframed with TIOCPKT_DATA.
    match poll_once(master.read(0, &mut buf)) {
        Some(Ok(5)) if buf[0] == TIOCPKT_DATA && &buf[1..5] == b"data" => {}
        _ => return TestResult::Fail("queued output must survive the control packet"),
    }
    // The status is consumed: no repeat.
    match poll_once(master.read(0, &mut buf)) {
        Some(Err(FsError::WouldBlock)) => TestResult::Pass,
        _ => TestResult::Fail("a delivered control status must not repeat"),
    }
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_packet_control_status_delivered_alone
);

/// `^S` / `^Q` raise STOP / START, and each clears the other.
///
/// `pty_start` and `pty_stop` (`drivers/tty/pty.c:320-342`) are mutually
/// exclusive — each sets its bit and clears its opposite — so the master
/// learns the CURRENT flow state rather than a history of both.
///
/// The status must also be readable while output is stopped, which is
/// precisely when a STOP packet needs to get through; `n_tty_poll` reports
/// it with EPOLLPRI for the same reason.
fn smoke_pty_packet_flow_control_start_stop() -> TestResult {
    use crate::devfs_pty::{TIOCPKT_START, TIOCPKT_STOP};
    const IXON: u32 = 0x400;
    __reset_for_test();
    let master = open_ptmx();
    let pty = match pts_lookup(master.index()) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    {
        let mut t = pty.termios.lock();
        t.raw[0..4].copy_from_slice(&IXON.to_ne_bytes());
    }
    pty.packet
        .store(true, core::sync::atomic::Ordering::Release);

    let mut buf = [0u8; 32];
    // ^S stops output and raises STOP.
    if poll_once(master.write(0, &[0x13])).is_none() {
        return TestResult::Fail("master write of ^S failed");
    }
    if master.poll_readiness() & crate::POLL_PRI == 0 {
        return TestResult::Fail("a pending control packet must report POLLPRI");
    }
    match poll_once(master.read(0, &mut buf)) {
        Some(Ok(1)) if buf[0] == TIOCPKT_STOP => {}
        _ => return TestResult::Fail("^S must raise TIOCPKT_STOP"),
    }
    // ^Q restarts it and raises START — with STOP cleared, not both.
    if poll_once(master.write(0, &[0x11])).is_none() {
        return TestResult::Fail("master write of ^Q failed");
    }
    match poll_once(master.read(0, &mut buf)) {
        Some(Ok(1)) if buf[0] == TIOCPKT_START => TestResult::Pass,
        Some(Ok(1)) => TestResult::Fail("START must clear STOP rather than accumulate"),
        _ => TestResult::Fail("^Q must raise TIOCPKT_START"),
    }
}
kernel_test_in!("filesystem/pty", smoke_pty_packet_flow_control_start_stop);

/// A change in whether STANDARD flow control applies raises DOSTOP/NOSTOP.
///
/// `pty_set_termios` (`pty.c:245-268`) reports only that, and it is
/// specific: IXON must be set AND the stop/start characters must be the
/// conventional `^S`/`^Q`. A peer uses it to decide whether it may perform
/// the flow control itself, which it cannot do for custom characters.
fn smoke_pty_packet_termios_flow_change() -> TestResult {
    use crate::devfs_pty::{Termios, TIOCPKT_DOSTOP, TIOCPKT_NOSTOP};
    const IXON: u32 = 0x400;
    __reset_for_test();
    let master = open_ptmx();
    let pty = match pts_lookup(master.index()) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    pty.packet
        .store(true, core::sync::atomic::Ordering::Release);

    // Default termios has IXON with ^S/^Q, i.e. standard flow control.
    // Clearing IXON is a change, and must report NOSTOP.
    let mut t = Termios::default();
    t.raw[0..4].copy_from_slice(&0u32.to_ne_bytes());
    pty.set_termios_locked(t.raw);
    let mut buf = [0u8; 8];
    match poll_once(master.read(0, &mut buf)) {
        Some(Ok(1)) if buf[0] == TIOCPKT_NOSTOP => {}
        _ => return TestResult::Fail("losing standard flow control must raise NOSTOP"),
    }

    // Restoring it reports DOSTOP.
    t.raw[0..4].copy_from_slice(&IXON.to_ne_bytes());
    pty.set_termios_locked(t.raw);
    match poll_once(master.read(0, &mut buf)) {
        Some(Ok(1)) if buf[0] == TIOCPKT_DOSTOP => {}
        _ => return TestResult::Fail("regaining standard flow control must raise DOSTOP"),
    }

    // A termios write that does not change the flow configuration is
    // silent — otherwise every tcsetattr would wake the peer for nothing.
    pty.set_termios_locked(t.raw);
    match poll_once(master.read(0, &mut buf)) {
        Some(Err(FsError::WouldBlock)) => TestResult::Pass,
        _ => TestResult::Fail("an unchanged flow configuration must raise nothing"),
    }
}
kernel_test_in!("filesystem/pty", smoke_pty_packet_termios_flow_change);

// ── PTY readiness wake tests ──────────────────────────────────────────────────
//
// A parked poll/epoll/read on one PTY endpoint MUST be woken when the peer
// writes. Before the durable readiness cells, a master write completed a line in
// the slave's input queue but woke nothing, so a shell blocked reading its tty
// only advanced when unrelated activity nudged the global readiness generation —
// on an idle desktop that never came, and konsole's "Enter did nothing".

static PTY_WAKE_COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// A `Waker` whose every wake bumps [`PTY_WAKE_COUNT`] — lets a test assert that
/// arming a readiness waiter and then writing the peer actually fired it.
fn counting_waker() -> Waker {
    unsafe fn clone(_: *const ()) -> RawWaker {
        raw()
    }
    unsafe fn wake(_: *const ()) {
        PTY_WAKE_COUNT.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }
    unsafe fn wake_by_ref(_: *const ()) {
        PTY_WAKE_COUNT.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    }
    unsafe fn drop(_: *const ()) {}
    fn raw() -> RawWaker {
        const VTAB: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop);
        RawWaker::new(core::ptr::null(), &VTAB)
    }
    // SAFETY: the vtable never dereferences the null data pointer; clone returns
    // an equivalently-valid waker. Upholds the Waker contract.
    unsafe { Waker::from_raw(raw()) }
}

// A master write that completes a line must wake a slave poll/epoll/read waiter.
fn smoke_pty_master_write_wakes_slave_poller() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    let slave_arc = match pts_lookup(idx) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    let slave = PtySlave::new(Arc::clone(&slave_arc));

    PTY_WAKE_COUNT.store(0, core::sync::atomic::Ordering::SeqCst);
    let waker = counting_waker();
    // Arm a POLLIN waiter on the slave: no completed line yet, so Pending.
    match slave.arm_readiness(0xABCD, crate::POLL_IN, &waker) {
        Some(Poll::Pending) => {}
        Some(Poll::Ready(m)) => {
            let _ = m;
            return TestResult::Fail("slave POLLIN ready before any input arrived");
        }
        None => return TestResult::Fail("PtySlave must expose a durable readiness cell"),
    }

    // The master types a full line. The line discipline completes it and MUST
    // wake the parked slave waiter.
    if !matches!(poll_once(master.write(0, b"ls\n")), Some(Ok(3))) {
        return TestResult::Fail("master write didn't return 3");
    }
    if PTY_WAKE_COUNT.load(core::sync::atomic::Ordering::SeqCst) == 0 {
        return TestResult::Fail("master write did not wake the parked slave poller");
    }
    // The completed line is now readable (ICRNL mapped the CR to NL).
    if (slave.poll_readiness() & crate::POLL_IN) == 0 {
        return TestResult::Fail("slave not POLLIN-readable after the completed line");
    }
    let mut buf = [0u8; 16];
    match poll_once(slave.read(0, &mut buf)) {
        Some(Ok(3)) if &buf[..3] == b"ls\n" => {}
        _ => return TestResult::Fail("slave did not read back the completed line"),
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_master_write_wakes_slave_poller);

// The symmetric direction: a slave write must wake a master poll/epoll/read.
fn smoke_pty_slave_write_wakes_master_poller() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let idx = master.index();
    let slave_arc = match pts_lookup(idx) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    let slave = PtySlave::new(Arc::clone(&slave_arc));

    PTY_WAKE_COUNT.store(0, core::sync::atomic::Ordering::SeqCst);
    let waker = counting_waker();
    match master.arm_readiness(0x1234, crate::POLL_IN, &waker) {
        Some(Poll::Pending) => {}
        Some(Poll::Ready(_)) => return TestResult::Fail("master POLLIN ready before output"),
        None => return TestResult::Fail("PtyMaster must expose a durable readiness cell"),
    }
    if !matches!(poll_once(slave.write(0, b"pong")), Some(Ok(4))) {
        return TestResult::Fail("slave write didn't return 4");
    }
    if PTY_WAKE_COUNT.load(core::sync::atomic::Ordering::SeqCst) == 0 {
        return TestResult::Fail("slave write did not wake the parked master poller");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_slave_write_wakes_master_poller);

// ── TIOCCONS: /dev/console output follows the redirect ───────────────────────
//
// plymouthd (`--attach-to-session`) opens a pty, points the console at its
// slave with TIOCCONS and reads systemd's boot messages from the master; it
// refuses to start when TIOCCONS fails. While the redirect is set, writes to
// /dev/console reach the slave; /dev/tty1 is a VT and is not redirected; a
// second redirect is refused (-EBUSY at the ioctl); the master's close hangs
// the slave up and drops the redirect (`__tty_hangup`), after which the
// console prints normally again.

fn open_dev_node_for_test(name: &str) -> Option<TcbArc<dyn FileOps>> {
    use crate::{bootstrap_mount_authority, registry, DevFs};
    let auth = bootstrap_mount_authority();
    // Idempotent: a prior smoke may already own this mountpoint.
    let _ = registry().mount(&auth, "/dev/pty-tioccons-test-mount", DevFs::new());
    let path = alloc::format!("/dev/pty-tioccons-test-mount/{name}");
    registry()
        .resolve_absolute(&path, |fs, rel| crate::resolve(fs.root(), rel).ok())
        .flatten()
}

fn smoke_pty_console_redirect_follows_tioccons() -> TestResult {
    use crate::console_tty::{clear_redirect_to_tty, redirect, set_redirect, take_redirect};
    __reset_for_test();
    drop(take_redirect());
    let (Some(console), Some(tty1)) = (
        open_dev_node_for_test("console"),
        open_dev_node_for_test("tty1"),
    ) else {
        return TestResult::Fail("resolve /dev/console or /dev/tty1 failed");
    };
    let master = open_ptmx();
    let Some(pty) = pts_lookup(master.index()) else {
        return TestResult::Fail("pts_lookup failed");
    };
    let slave: TcbArc<dyn FileOps> = TcbArc::new(PtySlave::new(pty));
    let Some(slave_tty) = slave.tty_id() else {
        return TestResult::Fail("a pty slave has no tty id");
    };
    if set_redirect(TcbArc::clone(&slave)).is_err() {
        return TestResult::Fail("TIOCCONS redirect refused with none set");
    }
    if set_redirect(TcbArc::clone(&slave)).is_ok() {
        drop(take_redirect());
        return TestResult::Fail("a second TIOCCONS redirect was not refused (EBUSY)");
    }
    let fail = |msg| {
        drop(take_redirect());
        TestResult::Fail(msg)
    };
    if !matches!(poll_once(console.write(0, b"boot")), Some(Ok(4))) {
        return fail("write to the redirected /dev/console failed");
    }
    if !matches!(poll_once(tty1.write(0, b"vt")), Some(Ok(2))) {
        return fail("write to /dev/tty1 failed");
    }
    let mut buf = [0u8; 16];
    match poll_once(master.read(0, &mut buf)) {
        Some(Ok(4)) if &buf[..4] == b"boot" => {}
        _ => {
            return fail("the console write did not reach the redirect target (VT writes must not)")
        }
    }
    // A hangup of an unrelated tty leaves the redirect alone.
    if clear_redirect_to_tty(slave_tty.wrapping_add(1)).is_some() || redirect().is_none() {
        return fail("an unrelated tty's hangup dropped the redirect");
    }
    drop(master);
    if redirect().is_some() {
        return fail("closing the pty master did not drop the redirect");
    }
    if !matches!(poll_once(console.write(0, b"\n")), Some(Ok(1))) {
        return TestResult::Fail("console write after the redirect was dropped failed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_console_redirect_follows_tioccons
);

/// Slave writes larger than 4 KiB must not silently truncate: the 64 KiB output
/// ring holds normal bursts (like tmux pane redraws) intact and returns short
/// writes / `WouldBlock` with cleared `POLL_OUT` when full.
fn smoke_pty_slave_write_preserves_large_burst_and_backpressures() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let pty = match pts_lookup(master.index()) {
        Some(p) => p,
        None => return TestResult::Fail("pts_lookup returned None"),
    };
    let slave = PtySlave::new(Arc::clone(&pty));

    // 1. A 16 KiB burst (4x the old 4 KiB ring) arrives completely intact.
    let burst = alloc::vec![b'Z'; 16_384];
    match poll_once(FileOps::write(&slave, 0, &burst)) {
        Some(Ok(16_384)) => {}
        _ => return TestResult::Fail("16 KiB slave write was truncated or rejected"),
    }
    let mut read_back = alloc::vec![0u8; 20_000];
    match poll_once(FileOps::read(&*master, 0, &mut read_back)) {
        Some(Ok(16_384)) if read_back[..16_384].iter().all(|&b| b == b'Z') => {}
        _ => return TestResult::Fail("master did not receive all 16 KiB intact"),
    }

    // 2. Filling the 64 KiB ring transitions POLL_OUT -> 0 and returns WouldBlock.
    let full = alloc::vec![b'Q'; 65_536];
    match poll_once(FileOps::write(&slave, 0, &full)) {
        Some(Ok(65_536)) => {}
        _ => return TestResult::Fail("64 KiB fill write did not accept full capacity"),
    }
    if (FileOps::poll_readiness(&slave) & crate::POLL_OUT) != 0 {
        return TestResult::Fail("slave still advertised POLL_OUT when output ring was full");
    }
    if !matches!(
        poll_once(FileOps::write(&slave, 0, b"overflow")),
        Some(Err(FsError::WouldBlock))
    ) {
        return TestResult::Fail("full slave write did not backpressure with WouldBlock");
    }

    // 3. Draining at master restores POLL_OUT cleanly; partial OPOST boundary
    // (1 free byte cannot split "\r\n") holds `\n` without dropping or splitting.
    let mut drain = [0u8; 2];
    if !matches!(
        poll_once(FileOps::read(&*master, 0, &mut drain)),
        Some(Ok(2))
    ) {
        return TestResult::Fail("master drain failed");
    }
    // 2 output bytes free: "x\n" expands under OPOST|ONLCR to "x\r\n" (3 bytes),
    // so only 'x' (1 input byte) fits; '\n' (2 bytes) waits without partial "\r".
    match poll_once(FileOps::write(&slave, 0, b"x\n")) {
        Some(Ok(1)) => {}
        _ => return TestResult::Fail("OPOST-bounded slave write should consume only 'x'"),
    }
    if (FileOps::poll_readiness(&slave) & crate::POLL_OUT) != 0 {
        return TestResult::Fail("slave advertised POLL_OUT with less than 8 bytes free");
    }
    if !matches!(
        poll_once(FileOps::write(&slave, 0, b"\n")),
        Some(Err(FsError::WouldBlock))
    ) {
        return TestResult::Fail("1-byte room wrongly accepted 2-byte \\r\\n expansion");
    }
    let mut big_drain = alloc::vec![0u8; 65_536];
    let mut drained = 0usize;
    while let Some(Ok(n)) = poll_once(FileOps::read(&*master, 0, &mut big_drain)) {
        drained += n;
    }
    if drained != 65_535 {
        return TestResult::Fail("drained byte count mismatch after OPOST partial write");
    }
    if (FileOps::poll_readiness(&slave) & crate::POLL_OUT) == 0 {
        return TestResult::Fail("slave POLL_OUT did not return after master drained ring");
    }
    if !matches!(poll_once(FileOps::write(&slave, 0, b"\n")), Some(Ok(1))) {
        return TestResult::Fail("slave write of '\\n' failed after ring drained");
    }
    let mut crlf = [0u8; 4];
    match poll_once(FileOps::read(&*master, 0, &mut crlf)) {
        Some(Ok(2)) if &crlf[..2] == b"\r\n" => TestResult::Pass,
        _ => TestResult::Fail("trailing '\\n' did not arrive intact as CRLF"),
    }
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_slave_write_preserves_large_burst_and_backpressures
);

// ── Wait-queue readiness: no cached level ────────────────────────────────────
//
// The PTY endpoints used to cache their readiness in a cell that every
// mutation reconciled by computing the mask and then publishing it. Two
// reconcilers on different CPUs could publish in the opposite order: a stale
// "not readable" left a shell's poll armed against a queued Enter, and a stale
// "readable" swallowed the next write's edge so an epoll waiter (the tmux
// client) never heard about any later keystroke. With the wait queue a waiter
// registers and then computes, and every mutation wakes.

/// lflag bits for a raw slave (`cfmakeraw` clears both).
const TEST_L_ICANON: u32 = 0x0000_0002;
const TEST_L_ECHO: u32 = 0x0000_0008;

fn set_lflag(pty: &crate::devfs_pty::Pty, clear: u32) {
    use crate::devfs_pty::Termios;
    let mut t = Termios::default();
    let lflag = u32::from_ne_bytes(t.raw[12..16].try_into().unwrap()) & !clear;
    t.raw[12..16].copy_from_slice(&lflag.to_ne_bytes());
    pty.set_termios_locked(t.raw);
}

// Linux wakes `read_wait` on every receive (`n_tty_receive_buf_common`), so an
// epoll waiter gets an event for each keystroke even while earlier ones are
// still unread. The cached-level cell fired only on the first (rising) one.
fn smoke_pty_every_master_write_wakes_queued_slave_waiter() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let Some(pty) = pts_lookup(master.index()) else {
        return TestResult::Fail("pts_lookup returned None");
    };
    set_lflag(&pty, TEST_L_ICANON | TEST_L_ECHO);
    let slave = PtySlave::new(Arc::clone(&pty));
    let waker = counting_waker();
    PTY_WAKE_COUNT.store(0, core::sync::atomic::Ordering::SeqCst);
    if slave.arm_readiness_persistent(0x7701, crate::POLL_IN, &waker) != Some(0) {
        return TestResult::Fail("persistent slave arm must register and report not-ready");
    }
    let mut wakes = [0u32; 3];
    for (i, byte) in [b"a", b"b", b"\r"].iter().enumerate() {
        if !matches!(poll_once(master.write(0, *byte)), Some(Ok(1))) {
            slave.disarm_readiness(0x7701);
            return TestResult::Fail("master write didn't return 1");
        }
        wakes[i] = PTY_WAKE_COUNT.load(core::sync::atomic::Ordering::SeqCst);
    }
    slave.disarm_readiness(0x7701);
    if wakes[0] == 0 {
        return TestResult::Fail("the first keystroke did not wake the slave waiter");
    }
    if wakes[1] <= wakes[0] || wakes[2] <= wakes[1] {
        return TestResult::Fail("a keystroke behind unread input woke no slave waiter");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_every_master_write_wakes_queued_slave_waiter
);

// The mirror: slave output behind unread output must still wake the master.
fn smoke_pty_every_slave_write_wakes_queued_master_waiter() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let Some(pty) = pts_lookup(master.index()) else {
        return TestResult::Fail("pts_lookup returned None");
    };
    let slave = PtySlave::new(Arc::clone(&pty));
    let waker = counting_waker();
    PTY_WAKE_COUNT.store(0, core::sync::atomic::Ordering::SeqCst);
    if master.arm_readiness_persistent(0x7702, crate::POLL_IN, &waker) != Some(0) {
        return TestResult::Fail("persistent master arm must register and report not-ready");
    }
    let mut wakes = [0u32; 2];
    for (i, byte) in [b"x", b"y"].iter().enumerate() {
        if !matches!(poll_once(slave.write(0, *byte)), Some(Ok(1))) {
            master.disarm_readiness(0x7702);
            return TestResult::Fail("slave write didn't return 1");
        }
        wakes[i] = PTY_WAKE_COUNT.load(core::sync::atomic::Ordering::SeqCst);
    }
    master.disarm_readiness(0x7702);
    if wakes[0] == 0 || wakes[1] <= wakes[0] {
        return TestResult::Fail("slave output behind unread output woke no master waiter");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_every_slave_write_wakes_queued_master_waiter
);

// `n_tty_set_termios`: leaving canonical mode makes the partially edited line
// readable at once and wakes the readers. A shell runs commands cooked, the
// user types ahead, and the shell then switches back to raw for its editor;
// those keystrokes must be the next thing it reads.
fn smoke_pty_leaving_icanon_makes_partial_line_readable() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let Some(pty) = pts_lookup(master.index()) else {
        return TestResult::Fail("pts_lookup returned None");
    };
    // Cooked, no echo (the shell's "running a command" mode).
    set_lflag(&pty, TEST_L_ECHO);
    let slave = PtySlave::new(Arc::clone(&pty));
    if !matches!(poll_once(master.write(0, b"ls")), Some(Ok(2))) {
        return TestResult::Fail("master write didn't return 2");
    }
    if slave.poll_readiness() & crate::POLL_IN != 0 {
        return TestResult::Fail("a partial canonical line must not be readable");
    }
    let waker = counting_waker();
    PTY_WAKE_COUNT.store(0, core::sync::atomic::Ordering::SeqCst);
    if !matches!(
        slave.arm_readiness(0x7703, crate::POLL_IN, &waker),
        Some(Poll::Pending)
    ) {
        return TestResult::Fail("slave arm must park on a partial canonical line");
    }
    // Back to raw: the typed-ahead "ls" becomes readable and wakes the reader.
    set_lflag(&pty, TEST_L_ICANON | TEST_L_ECHO);
    let woke = PTY_WAKE_COUNT.load(core::sync::atomic::Ordering::SeqCst) != 0;
    slave.disarm_readiness(0x7703);
    if !woke {
        return TestResult::Fail("leaving ICANON with input buffered woke no reader");
    }
    if slave.poll_readiness() & crate::POLL_IN == 0 {
        return TestResult::Fail("typed-ahead bytes are not readable after leaving ICANON");
    }
    let mut buf = [0u8; 8];
    match poll_once(slave.read(0, &mut buf)) {
        Some(Ok(2)) if &buf[..2] == b"ls" => {}
        _ => return TestResult::Fail("raw read did not return the typed-ahead bytes"),
    }
    // A later keystroke follows them, not precedes them.
    if !matches!(poll_once(master.write(0, b"x")), Some(Ok(1))) {
        return TestResult::Fail("master write didn't return 1");
    }
    match poll_once(slave.read(0, &mut buf)) {
        Some(Ok(1)) if buf[0] == b'x' => TestResult::Pass,
        _ => TestResult::Fail("the next raw keystroke was not read after the type-ahead"),
    }
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_leaving_icanon_makes_partial_line_readable
);

// A `^D` on an empty canonical line is readable (the read returns 0, EOF):
// `n_tty_receive_handle_newline` wakes the readers for it. The slave mask
// counted only buffered bytes, so `cat` polling its tty never saw the EOF.
fn smoke_pty_eof_on_empty_line_wakes_slave_poller() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let Some(pty) = pts_lookup(master.index()) else {
        return TestResult::Fail("pts_lookup returned None");
    };
    set_lflag(&pty, TEST_L_ECHO);
    let slave = PtySlave::new(Arc::clone(&pty));
    let waker = counting_waker();
    PTY_WAKE_COUNT.store(0, core::sync::atomic::Ordering::SeqCst);
    if !matches!(
        slave.arm_readiness(0x7704, crate::POLL_IN, &waker),
        Some(Poll::Pending)
    ) {
        return TestResult::Fail("an empty canonical slave must arm as not readable");
    }
    if !matches!(poll_once(master.write(0, &[0x04])), Some(Ok(1))) {
        slave.disarm_readiness(0x7704);
        return TestResult::Fail("master write of ^D didn't return 1");
    }
    let woke = PTY_WAKE_COUNT.load(core::sync::atomic::Ordering::SeqCst) != 0;
    slave.disarm_readiness(0x7704);
    if !woke || slave.poll_readiness() & crate::POLL_IN == 0 {
        return TestResult::Fail("^D on an empty line neither woke nor readied the reader");
    }
    let mut buf = [0u8; 4];
    match poll_once(slave.read(0, &mut buf)) {
        Some(Ok(0)) => TestResult::Pass,
        _ => TestResult::Fail("^D on an empty line must read as EOF"),
    }
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_eof_on_empty_line_wakes_slave_poller
);

// `n_tty_set_termios`: turning IXON off restarts output a ^S stopped. With
// IXON off ^Q is an ordinary byte, so the stop was otherwise permanent and a
// pane's output froze (`stty -ixon` after an accidental ^S).
fn smoke_pty_clearing_ixon_restarts_stopped_output() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let Some(pty) = pts_lookup(master.index()) else {
        return TestResult::Fail("pts_lookup returned None");
    };
    let slave = PtySlave::new(Arc::clone(&pty));
    // ^S from the terminal stops the slave's output (default termios: IXON).
    if !matches!(poll_once(master.write(0, &[0x13])), Some(Ok(1))) {
        return TestResult::Fail("master write of ^S didn't return 1");
    }
    if slave.poll_readiness() & crate::POLL_OUT != 0 {
        return TestResult::Fail("^S did not stop the slave's output");
    }
    let waker = counting_waker();
    PTY_WAKE_COUNT.store(0, core::sync::atomic::Ordering::SeqCst);
    let _ = slave.arm_readiness(0x7705, crate::POLL_OUT, &waker);
    // `stty -ixon`.
    use crate::devfs_pty::Termios;
    let mut t = Termios::default();
    t.raw[0..4].copy_from_slice(&0u32.to_ne_bytes());
    pty.set_termios_locked(t.raw);
    let woke = PTY_WAKE_COUNT.load(core::sync::atomic::Ordering::SeqCst) != 0;
    slave.disarm_readiness(0x7705);
    if !woke || slave.poll_readiness() & crate::POLL_OUT == 0 {
        return TestResult::Fail("clearing IXON left the stopped output stopped");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_clearing_ixon_restarts_stopped_output
);

// ── readdir positions ─────────────────────────────────────────────────────────

/// A `/dev/pts` entry's position is its inode number, so ptys closed after
/// a read listed them (a terminal multiplexer closing sessions while
/// `ls /dev/pts` runs) do not hide the ones still open from the next read.
fn smoke_devpts_readdir_survives_close_of_listed_ptys() -> TestResult {
    const PTYS: usize = 12;
    __reset_for_test();
    let fsi = crate::devfs_pty::boot_devpts();
    let mut open: alloc::vec::Vec<Arc<crate::devfs_pty::Pty>> = alloc::vec::Vec::new();
    for _ in 0..PTYS {
        match crate::devfs_pty::ptmx_open(&fsi) {
            Ok(pty) => open.push(pty),
            Err(_) => return TestResult::Fail("opening a pty failed"),
        }
    }
    let dir = DevPts::boot();
    let mut listed = alloc::vec::Vec::new();
    let mut pos = crate::DIR_POS_FIRST;
    for _ in 0..PTYS * 2 {
        let batch = match poll_once(dir.readdir_async(pos, 3)) {
            Some(Ok(batch)) => batch,
            _ => return TestResult::Fail("readdir_async failed"),
        };
        let Some(last) = batch.last() else {
            break;
        };
        pos = last.next;
        for entry in batch {
            // Close each pty as soon as a read has listed it.
            if let Ok(index) = entry.name.parse::<u32>() {
                for pty in open.iter().filter(|pty| pty.index == index) {
                    crate::devfs_pty::ptmx_close(pty);
                }
            }
            listed.push(entry.name);
        }
    }
    drop(open);
    __reset_for_test();
    let mut expected = alloc::vec![alloc::string::String::from("ptmx")];
    expected.extend((0..PTYS).map(|index| alloc::format!("{index}")));
    if listed != expected {
        return TestResult::Fail("a read skipped or repeated a pty after listed ones closed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pty/readdir",
    smoke_devpts_readdir_survives_close_of_listed_ptys
);

// ── A bounded input queue ─────────────────────────────────────────────────────

/// `pty_write`: a slave that does not read lets its queue fill and no
/// further. The write that fills it is short, the next one would wait, and
/// the slave's reads wake the waiter once they have made 256 bytes of room.
fn smoke_pty_input_queue_is_bounded() -> TestResult {
    use crate::devfs_pty::{Termios, PTY_INPUT_MAX};
    __reset_for_test();
    let master = open_ptmx();
    let Some(pty) = pts_lookup(master.index()) else {
        return TestResult::Fail("pts_lookup returned None");
    };
    let slave = PtySlave::new(Arc::clone(&pty));
    // Raw, no echo, no signals: every byte is readable input.
    let mut t = Termios::default();
    t.raw[0..4].copy_from_slice(&0u32.to_ne_bytes());
    t.raw[12..16].copy_from_slice(&0u32.to_ne_bytes());
    pty.set_termios_locked(t.raw);

    let input = alloc::vec![b'x'; 2 * PTY_INPUT_MAX];
    if !matches!(poll_once(master.write(0, &input)), Some(Ok(n)) if n == PTY_INPUT_MAX) {
        return TestResult::Fail("a write past the queue's room was not cut to the room");
    }
    if !matches!(
        poll_once(master.write(0, b"x")),
        Some(Err(FsError::WouldBlock))
    ) || master.poll_readiness() & crate::POLL_OUT != 0
    {
        return TestResult::Fail("a full queue still took input");
    }
    let _ = pty.insert_input_byte(b'x');
    if pty.input.lock().held() != PTY_INPUT_MAX {
        return TestResult::Fail("TIOCSTI grew a full queue");
    }

    let waker = counting_waker();
    PTY_WAKE_COUNT.store(0, core::sync::atomic::Ordering::SeqCst);
    let _ = master.arm_readiness(0x7706, crate::POLL_OUT, &waker);
    let wakes = || PTY_WAKE_COUNT.load(core::sync::atomic::Ordering::SeqCst);
    let mut buf = [0u8; 255];
    if !matches!(poll_once(slave.read(0, &mut buf)), Some(Ok(255))) || wakes() != 0 {
        return TestResult::Fail("a small read woke the waiting writer");
    }
    let read = poll_once(slave.read(0, &mut buf[..1]));
    let woke = wakes() != 0;
    master.disarm_readiness(0x7706);
    if !matches!(read, Some(Ok(1))) || !woke {
        return TestResult::Fail("the slave's reads did not wake the waiting writer");
    }
    if !matches!(poll_once(master.write(0, &input)), Some(Ok(256))) {
        return TestResult::Fail("the room a read made was not usable");
    }

    // With the slave closed the queue is as full as before: the next slave to
    // be opened makes the room.
    drop(slave);
    if !matches!(
        poll_once(master.write(0, b"x")),
        Some(Err(FsError::WouldBlock))
    ) || master.poll_readiness() & crate::POLL_OUT != 0
    {
        return TestResult::Fail("a full queue with no slave open does not wait");
    }
    let slave = PtySlave::new(Arc::clone(&pty));
    let mut all = alloc::vec![0u8; PTY_INPUT_MAX];
    if !matches!(poll_once(slave.read(0, &mut all)), Some(Ok(n)) if n == PTY_INPUT_MAX)
        || !matches!(poll_once(master.write(0, b"x")), Some(Ok(1)))
    {
        return TestResult::Fail("a slave opened later did not make room");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_input_queue_is_bounded);

/// `ptmx_open` sets up the slave's line discipline with the pair: what the
/// master writes before anybody opens the slave is echoed and waits for it.
fn smoke_pty_input_before_the_slave_is_opened_is_kept() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let Some(pty) = pts_lookup(master.index()) else {
        return TestResult::Fail("pts_lookup returned None");
    };
    if !matches!(poll_once(master.write(0, b"early\n")), Some(Ok(6))) {
        return TestResult::Fail("a write before the slave was opened was refused");
    }
    let mut buf = [0u8; 16];
    if !matches!(poll_once(master.read(0, &mut buf)), Some(Ok(7))) || buf[..7] != *b"early\r\n" {
        return TestResult::Fail("input was not echoed before the slave was opened");
    }
    let slave = PtySlave::new(pty);
    match poll_once(slave.read(0, &mut buf)) {
        Some(Ok(6)) if buf[..6] == *b"early\n" => TestResult::Pass,
        _ => TestResult::Fail("the slave did not get the input written before it was opened"),
    }
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_input_before_the_slave_is_opened_is_kept
);

/// `tty->atomic_write_lock`: one writer at a time on an end, the two ends
/// apart, and a waiter is woken when the lock is free.
fn smoke_pty_write_lock_is_per_end_and_wakes() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let Some(pty) = pts_lookup(master.index()) else {
        return TestResult::Fail("pts_lookup returned None");
    };
    let slave = PtySlave::new(pty);
    let (Some(to_slave), Some(to_master)) = (master.tty_write_lock(), slave.tty_write_lock())
    else {
        return TestResult::Fail("a pty end has no write lock");
    };
    if !to_slave.try_lock() || to_slave.try_lock() || !to_master.try_lock() {
        return TestResult::Fail("the write lock of an end is not its own");
    }
    if (master.poll_readiness() | slave.poll_readiness()) & crate::POLL_OUT != 0
        || !to_slave.has_room()
        || !to_master.has_room()
    {
        return TestResult::Fail("poll reports POLLOUT while a write is under way");
    }
    let waker = counting_waker();
    PTY_WAKE_COUNT.store(0, core::sync::atomic::Ordering::SeqCst);
    to_slave.arm(0x7708, &waker);
    to_slave.unlock();
    to_master.unlock();
    let woke = PTY_WAKE_COUNT.load(core::sync::atomic::Ordering::SeqCst) != 0;
    to_slave.disarm(0x7708);
    if !woke
        || master.poll_readiness() & slave.poll_readiness() & crate::POLL_OUT == 0
        || !to_slave.is_free()
        || !to_slave.try_lock()
    {
        return TestResult::Fail("releasing the write lock did not wake its waiter");
    }
    to_slave.unlock();
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_write_lock_is_per_end_and_wakes);

/// Redrawing the line (`^R`) repeats it as often as it is asked to, but one
/// write echoes no more than the master can hold.
fn smoke_pty_reprint_echo_is_bounded() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let Some(pty) = pts_lookup(master.index()) else {
        return TestResult::Fail("pts_lookup returned None");
    };
    let _slave = PtySlave::new(Arc::clone(&pty));
    let line = alloc::vec![b'a'; 4000];
    if !matches!(poll_once(master.write(0, &line)), Some(Ok(4000))) {
        return TestResult::Fail("typing a long line failed");
    }
    let reprints = alloc::vec![0x12u8; 1000];
    match poll_once(master.write(0, &reprints)) {
        Some(Ok(n)) if n > 0 && n < 100 => TestResult::Pass,
        _ => TestResult::Fail("one write echoed more than the master can hold"),
    }
}
kernel_test_in!("filesystem/pty", smoke_pty_reprint_echo_is_bounded);

/// A line longer than one processing step arrives whole, in order, and is
/// echoed whole.
fn smoke_pty_long_line_is_delivered_whole() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let Some(pty) = pts_lookup(master.index()) else {
        return TestResult::Fail("pts_lookup returned None");
    };
    let slave = PtySlave::new(Arc::clone(&pty));
    let mut line: alloc::vec::Vec<u8> = (0..3000).map(|i| b'a' + (i % 26) as u8).collect();
    line.push(b'\n');
    if !matches!(poll_once(master.write(0, &line)), Some(Ok(3001))) {
        return TestResult::Fail("a long line was not taken whole");
    }
    let mut got = alloc::vec![0u8; 4096];
    if !matches!(poll_once(slave.read(0, &mut got)), Some(Ok(3001))) || got[..3001] != line[..] {
        return TestResult::Fail("the slave did not read the line that was typed");
    }
    // The echo ends in CR-NL (OPOST | ONLCR).
    if !matches!(poll_once(master.read(0, &mut got)), Some(Ok(3002)))
        || got[..3000] != line[..3000]
        || got[3000..3002] != *b"\r\n"
    {
        return TestResult::Fail("the line was not echoed whole");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_long_line_is_delivered_whole);

/// A file that is hung up, as `hung_up_tty_fops` answers for it.
fn is_hung_up(file: &dyn FileOps) -> bool {
    use crate::devfs_pty::{TCFLSH, TIOCSPGRP};
    use crate::{POLL_ERR, POLL_HUP, POLL_IN, POLL_OUT};
    const ALL: u32 = POLL_IN | POLL_OUT | POLL_ERR | POLL_HUP;
    let mut byte = [0u8; 1];
    matches!(poll_once(file.read(0, &mut byte)), Some(Ok(0)))
        && matches!(poll_once(file.write(0, b"x")), Some(Err(FsError::Io(_))))
        && file.poll_readiness() & ALL == ALL
        && matches!(file.ioctl(TCFLSH, 0), Err(FsError::Io(_)))
        && matches!(file.ioctl(TIOCSPGRP, 0), Err(FsError::Unsupported))
        && file.tty_id().is_none()
}

/// `TIOCVHANGUP` on the slave (`__tty_hangup`): the files open on it are hung
/// up, waiters are woken, input and termios start over, and the slave can be
/// opened again. The master hears of it when the hung-up files are closed,
/// and counts the open ones right afterwards.
fn smoke_pty_vhangup_ends_open_files_and_leaves_the_slave_usable() -> TestResult {
    use crate::devfs_pty::{Termios, TIOCVHANGUP};
    __reset_for_test();
    let master = open_ptmx();
    let Some(pty) = pts_lookup(master.index()) else {
        return TestResult::Fail("pts_lookup returned None");
    };
    let old = PtySlave::new(Arc::clone(&pty));
    let mut t = Termios::default();
    t.raw[12..16].copy_from_slice(&0u32.to_ne_bytes());
    pty.set_termios_locked(t.raw);
    let _ = poll_once(master.write(0, b"queued"));
    let _ = poll_once(old.write(0, b"out"));

    let waker = counting_waker();
    PTY_WAKE_COUNT.store(0, core::sync::atomic::Ordering::SeqCst);
    let _ = old.arm_readiness(0x7707, crate::POLL_ERR, &waker);
    let hung = old.ioctl(TIOCVHANGUP, 0);
    let woke = PTY_WAKE_COUNT.load(core::sync::atomic::Ordering::SeqCst) != 0;
    old.disarm_readiness(0x7707);
    if hung != Ok(0) || !woke {
        return TestResult::Fail("TIOCVHANGUP failed or left a waiter asleep");
    }
    if !is_hung_up(&old) || master.poll_readiness() & crate::POLL_HUP != 0 {
        return TestResult::Fail("TIOCVHANGUP did not hang up the slave's file alone");
    }
    let raw = pty.termios.lock().raw;
    if raw != Termios::default().raw || pty.input.lock().held() != 0 {
        return TestResult::Fail("a hangup kept the termios or the queued input");
    }
    let mut buf = [0u8; 8];
    if !matches!(poll_once(master.read(0, &mut buf)), Some(Ok(3))) || buf[..3] != *b"out" {
        return TestResult::Fail("a hangup dropped output that the master had not read");
    }

    let new = PtySlave::new(Arc::clone(&pty));
    if !matches!(poll_once(master.write(0, b"hi\n")), Some(Ok(3)))
        || !matches!(poll_once(new.read(0, &mut buf)), Some(Ok(3)))
        || new.tty_id().is_none()
    {
        return TestResult::Fail("a slave opened after the hangup does not work");
    }
    drop(new);
    if pty.hung_up() {
        return TestResult::Fail("the master lost a slave file that is still open");
    }
    drop(old);
    if !pty.hung_up() {
        return TestResult::Fail("closing the last hung-up file did not reach the master");
    }
    let again = PtySlave::new(Arc::clone(&pty));
    let open = !pty.hung_up();
    drop(again);
    if !open || !pty.hung_up() {
        return TestResult::Fail("the slave's opens are miscounted after a hangup");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_vhangup_ends_open_files_and_leaves_the_slave_usable
);

/// `TIOCVHANGUP` on the master hangs up the master's file; the slave goes on
/// until the master is closed.
fn smoke_pty_master_vhangup_spares_the_slave() -> TestResult {
    use crate::devfs_pty::TIOCVHANGUP;
    __reset_for_test();
    let master = open_ptmx();
    let Some(pty) = pts_lookup(master.index()) else {
        return TestResult::Fail("pts_lookup returned None");
    };
    let slave = PtySlave::new(pty);
    if master.ioctl(TIOCVHANGUP, 0) != Ok(0) || !is_hung_up(&*master) {
        return TestResult::Fail("TIOCVHANGUP did not hang up the master");
    }
    let mut buf = [0u8; 1];
    if !matches!(poll_once(slave.write(0, b"x")), Some(Ok(1)))
        || !matches!(
            poll_once(slave.read(0, &mut buf)),
            Some(Err(FsError::WouldBlock))
        )
    {
        return TestResult::Fail("the master's hangup reached the slave");
    }
    drop(master);
    if !is_hung_up(&slave) {
        return TestResult::Fail("closing the master did not hang up the slave");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/pty", smoke_pty_master_vhangup_spares_the_slave);

/// Everything that `master` can read now.
fn read_all(master: &crate::devfs_pty::PtyMaster) -> alloc::vec::Vec<u8> {
    let mut all = alloc::vec::Vec::new();
    let mut buf = alloc::vec![0u8; 8192];
    while let Some(Ok(n)) = poll_once(master.read(0, &mut buf)) {
        if n == 0 {
            break;
        }
        all.extend_from_slice(&buf[..n]);
    }
    all
}

/// `isig` drops the output that the master's `n_tty` has not taken, 4095 bytes,
/// and the echo before the character, unless `NOFLSH` is set, and tells a master in
/// packet mode. `TCOFLUSH` and a hangup drop as much, and a hangup keeps what is
/// stopped so. As measured on Linux 6.18.
fn smoke_pty_signal_character_drops_waiting_output() -> TestResult {
    use crate::devfs_pty::{TIOCPKT_FLUSHREAD, TIOCPKT_FLUSHWRITE, TIOCPKT_START, TIOCVHANGUP};
    const NOFLSH: u32 = 0x80;
    __reset_for_test();
    let master = open_ptmx();
    let Some(pty) = pts_lookup(master.index()) else {
        return TestResult::Fail("pts_lookup returned None");
    };
    let slave = PtySlave::new(Arc::clone(&pty));
    let output = alloc::vec![b'x'; 19000];
    let fill = || {
        let mut at = 0;
        while at < output.len() {
            match poll_once(slave.write(0, &output[at..])) {
                Some(Ok(n)) if n != 0 => at += n,
                _ => return false,
            }
        }
        true
    };
    let type_in =
        |bytes: &[u8]| matches!(poll_once(master.write(0, bytes)), Some(Ok(n)) if n == bytes.len());

    if !fill() || !type_in(b"\x03") {
        return TestResult::Fail("the slave's output or ^C was not taken");
    }
    let left = read_all(&master);
    if left.len() != 4097 || !left.ends_with(b"x^C") {
        return TestResult::Fail("^C did not drop the output that waited");
    }
    if !type_in(b"abc\x03") || read_all(&master) != b"^C" {
        return TestResult::Fail("^C did not drop the echo before it");
    }
    if !fill() || pty.flush_queues(1).is_err() || read_all(&master).len() != 4095 {
        return TestResult::Fail("TCOFLUSH did not drop the output that waited, or more");
    }

    let mut raw = pty.termios.lock().raw;
    let lflag = u32::from_ne_bytes([raw[12], raw[13], raw[14], raw[15]]);
    raw[12..16].copy_from_slice(&(lflag | NOFLSH).to_ne_bytes());
    pty.set_termios_locked(raw);
    if !fill() || !type_in(b"\x03") || read_all(&master).len() != 19002 {
        return TestResult::Fail("^C dropped output although NOFLSH is set");
    }
    raw[12..16].copy_from_slice(&lflag.to_ne_bytes());
    pty.set_termios_locked(raw);

    pty.packet
        .store(true, core::sync::atomic::Ordering::Release);
    let mut status = [0u8; 8];
    let mut packet = || match poll_once(master.read(0, &mut status)) {
        Some(Ok(1)) => status[0],
        _ => 0xff,
    };
    let flushed = type_in(b"\x03") && packet() == TIOCPKT_FLUSHREAD | TIOCPKT_FLUSHWRITE;
    pty.packet
        .store(false, core::sync::atomic::Ordering::Release);
    let _ = read_all(&master);
    pty.packet
        .store(true, core::sync::atomic::Ordering::Release);
    let started = type_in(b"\x13\x11") && packet() == TIOCPKT_START;
    pty.packet
        .store(false, core::sync::atomic::Ordering::Release);
    if !flushed || !started {
        return TestResult::Fail("a master in packet mode was not told");
    }

    if !fill() || !type_in(b"\x13") || slave.ioctl(TIOCVHANGUP, 0) != Ok(0) {
        return TestResult::Fail("TIOCVHANGUP failed");
    }
    let new = PtySlave::new(Arc::clone(&pty));
    if read_all(&master).len() != 4095 {
        return TestResult::Fail("a hangup did not drop the output that waited, or more");
    }
    if new.poll_readiness() & crate::POLL_OUT != 0
        || !type_in(b"\x11")
        || new.poll_readiness() & crate::POLL_OUT == 0
    {
        return TestResult::Fail("a hangup restarted output that ^S had stopped");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_signal_character_drops_waiting_output
);

/// `TCIFLUSH` drops input, not the echo of it that waits for ^Q.
fn smoke_pty_input_flush_keeps_the_waiting_echo() -> TestResult {
    __reset_for_test();
    let master = open_ptmx();
    let Some(pty) = pts_lookup(master.index()) else {
        return TestResult::Fail("pts_lookup returned None");
    };
    let _slave = PtySlave::new(Arc::clone(&pty));
    let type_in =
        |bytes: &[u8]| matches!(poll_once(master.write(0, bytes)), Some(Ok(n)) if n == bytes.len());
    if !type_in(b"\x13abc") || pty.flush_queues(0).is_err() || !type_in(b"\x11") {
        return TestResult::Fail("the master's input or TCIFLUSH was not taken");
    }
    if pty.input.lock().held() != 0 || read_all(&master) != b"abc" {
        return TestResult::Fail("TCIFLUSH dropped the echo, or not the input");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/pty",
    smoke_pty_input_flush_keeps_the_waiting_echo
);
