// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — kernel-AIO (libaio) group.
//!
//! Exercises the synchronous libaio backend (see [[narf-libaio-sync-backend]]):
//! io_setup mints a context, io_submit runs each iocb synchronously and
//! queues an io_event, io_getevents reaps them, io_cancel/io_destroy behave
//! per Linux. All user-pointer buffers here are kernel-owned arrays passed by
//! address — the handlers access them through copy_from_user / copy_to_user,
//! so the tests are deterministic and SMAP-agnostic in the test harness.
use crate::abi_test_support::*;

// ── iocb / io_event field layout (Linux <uapi/linux/aio_abi.h>) ─────
const IOCB_SIZE: usize = 64;
const IO_EVENT_SIZE: usize = 32;

const IOCB_CMD_PREAD: u16 = 0;
const IOCB_CMD_PWRITE: u16 = 1;
const IOCB_CMD_FSYNC: u16 = 2;
const IOCB_CMD_FDSYNC: u16 = 3;
const IOCB_CMD_NOOP: u16 = 6;
const IOCB_CMD_PREADV: u16 = 7;
const IOCB_CMD_PWRITEV: u16 = 8;
const IOCB_FLAG_RESFD: u32 = 1 << 0;

/// Build a 64-byte iocb with the fields we test set.
fn make_iocb(
    data: u64,
    opcode: u16,
    fildes: u32,
    buf: u64,
    nbytes: u64,
    offset: i64,
) -> [u8; IOCB_SIZE] {
    let mut b = [0u8; IOCB_SIZE];
    b[0..8].copy_from_slice(&data.to_le_bytes()); // aio_data
    b[16..18].copy_from_slice(&opcode.to_le_bytes()); // aio_lio_opcode
    b[20..24].copy_from_slice(&fildes.to_le_bytes()); // aio_fildes
    b[24..32].copy_from_slice(&buf.to_le_bytes()); // aio_buf
    b[32..40].copy_from_slice(&nbytes.to_le_bytes()); // aio_nbytes
    b[40..48].copy_from_slice(&offset.to_le_bytes()); // aio_offset
    b
}

/// Decode an io_event from a 32-byte kernel buffer.
fn decode_event(b: &[u8]) -> (u64, u64, i64, i64) {
    let data = u64::from_le_bytes(b[0..8].try_into().unwrap());
    let obj = u64::from_le_bytes(b[8..16].try_into().unwrap());
    let res = i64::from_le_bytes(b[16..24].try_into().unwrap());
    let res2 = i64::from_le_bytes(b[24..32].try_into().unwrap());
    (data, obj, res, res2)
}

fn open_fd(path: &[u8]) -> Result<u32, &'static str> {
    open_with(path, crate::fd::O_RDWR)
}

fn open_with(path: &[u8], flags: u32) -> Result<u32, &'static str> {
    match call_open(path.as_ptr() as u64, u64::from(flags)) {
        Some(fd) if fd >= 0 => Ok(fd as u32),
        _ => Err("open failed"),
    }
}

/// One `struct iovec`.
fn one_iovec(base: u64, len: u64) -> [u8; 16] {
    let mut iov = [0u8; 16];
    iov[0..8].copy_from_slice(&base.to_le_bytes());
    iov[8..16].copy_from_slice(&len.to_le_bytes());
    iov
}

/// Submit one iocb and reap its completion; the `io_event.res`.
fn run_one(ctx: u64, iocb: &[u8; IOCB_SIZE]) -> Result<i64, &'static str> {
    let list = [iocb.as_ptr() as u64];
    if call(Syscall::IoSubmit.raw(), a2(ctx, 1, list.as_ptr() as u64)) != Some(1) {
        return Err("io_submit of one iocb should return 1");
    }
    let mut event = [0u8; IO_EVENT_SIZE];
    if call(
        Syscall::IoGetevents.raw(),
        a3(ctx, 1, 1, event.as_mut_ptr() as u64),
    ) != Some(1)
    {
        return Err("io_getevents should reap the one completion");
    }
    Ok(decode_event(&event).2)
}

/// io_setup(nr_events, &ctx_id) → 0 and a non-zero ctx id written out.
fn io_setup(nr_events: u32) -> Result<u64, &'static str> {
    let mut ctx_id: u64 = 0;
    let r = call(
        Syscall::IoSetup.raw(),
        a1(nr_events as u64, (&mut ctx_id as *mut u64) as u64),
    );
    match r {
        Some(0) if ctx_id != 0 => Ok(ctx_id),
        _ => Err("io_setup did not return 0 + non-zero ctx id"),
    }
}

// ── io_setup / io_destroy ───────────────────────────────────────────

fn smoke_abi_aio_setup_writes_ctx() -> TestResult {
    with_setup(|| {
        let _ctx = io_setup(32)?;
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_setup_writes_ctx);

fn smoke_abi_aio_setup_requires_zero_context_word() -> TestResult {
    with_setup(|| {
        let mut ctx_id: u64 = 1;
        match call(
            Syscall::IoSetup.raw(),
            a1(8, (&mut ctx_id as *mut u64) as u64),
        ) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("io_setup must reject a non-zero context word"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_aio_setup_requires_zero_context_word
);

fn smoke_abi_aio_destroy_unknown() -> TestResult {
    with_setup(|| {
        // io_destroy of a ctx that was never set up → -EINVAL.
        match call(Syscall::IoDestroy.raw(), a0(0xdead_beef)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("io_destroy of unknown ctx should be -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_destroy_unknown);

fn smoke_abi_aio_setup_destroy_roundtrip() -> TestResult {
    with_setup(|| {
        let ctx = io_setup(8)?;
        match call(Syscall::IoDestroy.raw(), a0(ctx)) {
            Some(0) => Ok(()),
            _ => Err("io_destroy of a live ctx should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_setup_destroy_roundtrip);

// ── io_submit PWRITE then PREAD round-trip ──────────────────────────

fn smoke_abi_aio_write_read_roundtrip() -> TestResult {
    with_memfs("/aio", "aio", &[("f", b"")], || {
        let fd = open_fd(b"/aio/f\0")?;
        let ctx = io_setup(8)?;

        // Submit a PWRITE of "abcd" at offset 0.
        let payload = *b"abcd";
        let wr_iocb = make_iocb(
            0x1111,
            IOCB_CMD_PWRITE,
            fd,
            payload.as_ptr() as u64,
            payload.len() as u64,
            0,
        );
        let wr_ptr_arr = [(&wr_iocb as *const u8) as u64];
        let submitted = call(
            Syscall::IoSubmit.raw(),
            a2(ctx, 1, wr_ptr_arr.as_ptr() as u64),
        );
        if submitted != Some(1) {
            return Err("io_submit(PWRITE) should return 1");
        }

        // Reap the write completion.
        let mut evbuf = [0u8; IO_EVENT_SIZE];
        let got = call(
            Syscall::IoGetevents.raw(),
            a3(ctx, 1, 1, evbuf.as_mut_ptr() as u64),
        );
        if got != Some(1) {
            return Err("io_getevents after PWRITE should return 1");
        }
        let (data, obj, res, res2) = decode_event(&evbuf);
        if data != 0x1111 || res != 4 || res2 != 0 || obj != (&wr_iocb as *const u8) as u64 {
            return Err("PWRITE io_event fields wrong");
        }

        // Submit a PREAD of 4 bytes at offset 0 into a fresh buffer.
        let mut rbuf = [0u8; 4];
        let rd_iocb = make_iocb(
            0x2222,
            IOCB_CMD_PREAD,
            fd,
            rbuf.as_mut_ptr() as u64,
            rbuf.len() as u64,
            0,
        );
        let rd_ptr_arr = [(&rd_iocb as *const u8) as u64];
        let submitted = call(
            Syscall::IoSubmit.raw(),
            a2(ctx, 1, rd_ptr_arr.as_ptr() as u64),
        );
        if submitted != Some(1) {
            return Err("io_submit(PREAD) should return 1");
        }
        let mut evbuf2 = [0u8; IO_EVENT_SIZE];
        let got = call(
            Syscall::IoGetevents.raw(),
            a3(ctx, 1, 1, evbuf2.as_mut_ptr() as u64),
        );
        if got != Some(1) {
            return Err("io_getevents after PREAD should return 1");
        }
        let (data, _obj, res, _res2) = decode_event(&evbuf2);
        if data != 0x2222 || res != 4 || &rbuf != b"abcd" {
            return Err("PREAD did not round-trip the bytes");
        }
        let _ = call(Syscall::IoDestroy.raw(), a0(ctx));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_write_read_roundtrip);

// ── batch submit returns 2 events ───────────────────────────────────

fn smoke_abi_aio_batch_two_events() -> TestResult {
    with_memfs("/aio", "aio", &[("f", b"XYZW")], || {
        let fd = open_fd(b"/aio/f\0")?;
        let ctx = io_setup(8)?;

        let mut r1 = [0u8; 2];
        let mut r2 = [0u8; 2];
        let iocb1 = make_iocb(0xa1, IOCB_CMD_PREAD, fd, r1.as_mut_ptr() as u64, 2, 0);
        let iocb2 = make_iocb(0xa2, IOCB_CMD_PREAD, fd, r2.as_mut_ptr() as u64, 2, 2);
        let arr = [(&iocb1 as *const u8) as u64, (&iocb2 as *const u8) as u64];
        let submitted = call(Syscall::IoSubmit.raw(), a2(ctx, 2, arr.as_ptr() as u64));
        if submitted != Some(2) {
            return Err("io_submit of 2 iocbs should return 2");
        }
        // Reap both events at once.
        let mut evs = [0u8; IO_EVENT_SIZE * 2];
        let got = call(
            Syscall::IoGetevents.raw(),
            a3(ctx, 2, 2, evs.as_mut_ptr() as u64),
        );
        if got != Some(2) {
            return Err("io_getevents should reap 2 events");
        }
        let (d0, _, res0, _) = decode_event(&evs[..IO_EVENT_SIZE]);
        let (d1, _, res1, _) = decode_event(&evs[IO_EVENT_SIZE..]);
        if d0 != 0xa1 || d1 != 0xa2 || res0 != 2 || res1 != 2 {
            return Err("batch events have wrong data/res");
        }
        if &r1 != b"XY" || &r2 != b"ZW" {
            return Err("batch reads returned wrong bytes");
        }
        let _ = call(Syscall::IoDestroy.raw(), a0(ctx));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_batch_two_events);

// ── bad fd → event res == -EBADF (not a syscall error) ──────────────

fn smoke_abi_aio_badfd_event() -> TestResult {
    with_setup(|| {
        let ctx = io_setup(4)?;
        let mut buf = [0u8; 4];
        let iocb = make_iocb(0x77, IOCB_CMD_PREAD, 4242, buf.as_mut_ptr() as u64, 4, 0);
        let arr = [(&iocb as *const u8) as u64];
        // io_submit still succeeds (returns 1) — the failure is in the event.
        let submitted = call(Syscall::IoSubmit.raw(), a2(ctx, 1, arr.as_ptr() as u64));
        if submitted != Some(1) {
            return Err("io_submit with a bad fd should still submit (return 1)");
        }
        let mut ev = [0u8; IO_EVENT_SIZE];
        let got = call(
            Syscall::IoGetevents.raw(),
            a3(ctx, 1, 1, ev.as_mut_ptr() as u64),
        );
        if got != Some(1) {
            return Err("io_getevents should return the bad-fd event");
        }
        let (data, _obj, res, _res2) = decode_event(&ev);
        if data != 0x77 || res != EBADF {
            return Err("bad-fd io_event.res should be -EBADF");
        }
        let _ = call(Syscall::IoDestroy.raw(), a0(ctx));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_badfd_event);

// ── NOOP succeeds with res == 0 ─────────────────────────────────────

fn smoke_abi_aio_noop() -> TestResult {
    with_setup(|| {
        let ctx = io_setup(4)?;
        let iocb = make_iocb(0x5a, IOCB_CMD_NOOP, 0, 0, 0, 0);
        let arr = [(&iocb as *const u8) as u64];
        let submitted = call(Syscall::IoSubmit.raw(), a2(ctx, 1, arr.as_ptr() as u64));
        if submitted != Some(1) {
            return Err("io_submit(NOOP) should return 1");
        }
        let mut ev = [0u8; IO_EVENT_SIZE];
        let got = call(
            Syscall::IoGetevents.raw(),
            a3(ctx, 1, 1, ev.as_mut_ptr() as u64),
        );
        let (data, _obj, res, _res2) = decode_event(&ev);
        if got != Some(1) || data != 0x5a || res != 0 {
            return Err("NOOP event should be res=0");
        }
        let _ = call(Syscall::IoDestroy.raw(), a0(ctx));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_noop);

// ── io_getevents on an empty ctx → 0 ────────────────────────────────

fn smoke_abi_aio_getevents_empty() -> TestResult {
    with_setup(|| {
        let ctx = io_setup(4)?;
        let mut ev = [0u8; IO_EVENT_SIZE];
        match call(
            Syscall::IoGetevents.raw(),
            a3(ctx, 0, 1, ev.as_mut_ptr() as u64),
        ) {
            Some(0) => {}
            _ => return Err("io_getevents on an empty ctx should return 0"),
        }
        let _ = call(Syscall::IoDestroy.raw(), a0(ctx));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_getevents_empty);

// ── io_getevents on an unknown ctx → -EINVAL ────────────────────────

fn smoke_abi_aio_getevents_unknown() -> TestResult {
    with_setup(|| {
        let mut ev = [0u8; IO_EVENT_SIZE];
        match call(
            Syscall::IoGetevents.raw(),
            a3(0xbadc0de, 0, 1, ev.as_mut_ptr() as u64),
        ) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("io_getevents on unknown ctx should be -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_getevents_unknown);

// ── io_cancel → -EINVAL (synchronous completions can't be cancelled) ─

fn smoke_abi_aio_cancel_einval() -> TestResult {
    with_setup(|| {
        let ctx = io_setup(4)?;
        match call(Syscall::IoCancel.raw(), a2(ctx, 0, 0)) {
            Some(v) if v == EINVAL => {}
            _ => return Err("io_cancel should return -EINVAL"),
        }
        let _ = call(Syscall::IoDestroy.raw(), a0(ctx));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_cancel_einval);

// ── io_submit on an unknown ctx → -EINVAL ───────────────────────────

fn smoke_abi_aio_submit_unknown_ctx() -> TestResult {
    with_setup(|| {
        let iocb = make_iocb(1, IOCB_CMD_NOOP, 0, 0, 0, 0);
        let arr = [(&iocb as *const u8) as u64];
        match call(Syscall::IoSubmit.raw(), a2(0xfeed, 1, arr.as_ptr() as u64)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("io_submit on unknown ctx should be -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_submit_unknown_ctx);

// ── PREADV / PWRITEV (iovec opcodes) ────────────────────────────────
//
// aio_buf carries the iovec-array pointer and aio_nbytes the iovcnt (the
// `preadv`/`pwritev` body). Two segments prove the gather/
// scatter accumulates across iov entries.
fn smoke_abi_aio_pwritev_preadv_roundtrip() -> TestResult {
    with_memfs("/aiov", "aiov", &[("f", b"")], || {
        let fd = open_fd(b"/aiov/f\0")?;
        let ctx = io_setup(8)?;

        // PWRITEV of "ab" + "cde" = 5 bytes at offset 0.
        let seg0 = *b"ab";
        let seg1 = *b"cde";
        // struct iovec { void *iov_base; size_t iov_len; } — 16 bytes each.
        let mut iov = [0u8; 32];
        iov[0..8].copy_from_slice(&(seg0.as_ptr() as u64).to_le_bytes());
        iov[8..16].copy_from_slice(&(seg0.len() as u64).to_le_bytes());
        iov[16..24].copy_from_slice(&(seg1.as_ptr() as u64).to_le_bytes());
        iov[24..32].copy_from_slice(&(seg1.len() as u64).to_le_bytes());
        let wv = make_iocb(0xA1, IOCB_CMD_PWRITEV, fd, iov.as_ptr() as u64, 2, 0);
        let wv_arr = [(&wv as *const u8) as u64];
        if call(Syscall::IoSubmit.raw(), a2(ctx, 1, wv_arr.as_ptr() as u64)) != Some(1) {
            return Err("io_submit(PWRITEV) should return 1");
        }
        let mut ev = [0u8; IO_EVENT_SIZE];
        if call(
            Syscall::IoGetevents.raw(),
            a3(ctx, 1, 1, ev.as_mut_ptr() as u64),
        ) != Some(1)
        {
            return Err("io_getevents after PWRITEV should return 1");
        }
        let (data, _obj, res, _) = decode_event(&ev);
        if data != 0xA1 || res != 5 {
            return Err("PWRITEV must report 5 bytes across both iov segments");
        }

        // PREADV back into two segments (3 + 2) — scatter across iovs.
        let mut r0 = [0u8; 3];
        let mut r1 = [0u8; 2];
        let mut riov = [0u8; 32];
        riov[0..8].copy_from_slice(&(r0.as_mut_ptr() as u64).to_le_bytes());
        riov[8..16].copy_from_slice(&(r0.len() as u64).to_le_bytes());
        riov[16..24].copy_from_slice(&(r1.as_mut_ptr() as u64).to_le_bytes());
        riov[24..32].copy_from_slice(&(r1.len() as u64).to_le_bytes());
        let rv = make_iocb(0xA2, IOCB_CMD_PREADV, fd, riov.as_ptr() as u64, 2, 0);
        let rv_arr = [(&rv as *const u8) as u64];
        if call(Syscall::IoSubmit.raw(), a2(ctx, 1, rv_arr.as_ptr() as u64)) != Some(1) {
            return Err("io_submit(PREADV) should return 1");
        }
        let mut ev2 = [0u8; IO_EVENT_SIZE];
        if call(
            Syscall::IoGetevents.raw(),
            a3(ctx, 1, 1, ev2.as_mut_ptr() as u64),
        ) != Some(1)
        {
            return Err("io_getevents after PREADV should return 1");
        }
        let (data, _obj, res, _) = decode_event(&ev2);
        if data != 0xA2 || res != 5 || &r0 != b"abc" || &r1 != b"de" {
            return Err("PREADV must scatter 'abcde' across the two iov segments");
        }
        let _ = call(Syscall::IoDestroy.raw(), a0(ctx));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_pwritev_preadv_roundtrip);

// ── IOCB_FLAG_RESFD → completion bumps the eventfd ──────────────────
//
// A submitted iocb with IOCB_FLAG_RESFD names an eventfd in aio_resfd;
// its synchronous completion must bump that eventfd by 1,
// so a userspace read(efd, .., 8) sees the count.
fn smoke_abi_aio_resfd_bumps_eventfd() -> TestResult {
    with_memfs("/aird", "aird", &[("f", b"")], || {
        // eventfd(0, 0) → fd. (Syscall::Eventfd, legacy 1-arg initval form.)
        let efd = match call(Syscall::Eventfd.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("eventfd(0) should return a fd"),
        };
        let fd = open_fd(b"/aird/f\0")?;
        let ctx = io_setup(8)?;

        // PWRITE with RESFD set → aio_flags@56 = IOCB_FLAG_RESFD,
        // aio_resfd@60 = efd.
        let payload = *b"z";
        let mut iocb = make_iocb(0xF1, IOCB_CMD_PWRITE, fd, payload.as_ptr() as u64, 1, 0);
        iocb[56..60].copy_from_slice(&IOCB_FLAG_RESFD.to_le_bytes());
        iocb[60..64].copy_from_slice(&efd.to_le_bytes());
        let arr = [(&iocb as *const u8) as u64];
        if call(Syscall::IoSubmit.raw(), a2(ctx, 1, arr.as_ptr() as u64)) != Some(1) {
            return Err("io_submit(RESFD) should return 1");
        }
        // The completion bumped the eventfd during io_submit (sync backend),
        // so read returns the count (1) without blocking.
        let mut cnt = [0u8; 8];
        let n = call(
            Syscall::Read.raw(),
            a2(efd as u64, cnt.as_mut_ptr() as u64, 8),
        );
        if n != Some(8) {
            return Err("read(eventfd, .., 8) should return 8 bytes");
        }
        if u64::from_le_bytes(cnt) != 1 {
            return Err("RESFD completion must bump the eventfd count to 1");
        }
        let _ = call(Syscall::IoDestroy.raw(), a0(ctx));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_resfd_bumps_eventfd);

// ── task-exit sweep reclaims contexts (release_task_aio) ────────────
//
// A process that skips io_destroy must not leak: the release_task_tables
// exit path drops its AIO contexts. After the sweep the ctx is unknown
// → io_getevents(-EINVAL).
fn smoke_abi_aio_exit_sweep_reclaims() -> TestResult {
    with_setup(|| {
        let ctx = io_setup(8)?;
        // Live: getevents on the empty ctx returns 0, not EINVAL.
        let mut ev = [0u8; IO_EVENT_SIZE];
        if call(
            Syscall::IoGetevents.raw(),
            a3(ctx, 0, 1, ev.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("io_getevents on a live empty ctx should return 0");
        }
        // Run the exit sweep for this task (what a real exit triggers).
        crate::handlers::__test_release_task_aio(crate::handlers::current_task_id());
        // Swept: the ctx is now unknown.
        if call(
            Syscall::IoGetevents.raw(),
            a3(ctx, 0, 1, ev.as_mut_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("io_getevents after the exit sweep should be -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_exit_sweep_reclaims);

// ── io_pgetevents(2) ──────────────────────────────────────────────────
//
// `io_getevents` with a signal mask applied for the duration. The mask is
// the whole point: a caller that wants a signal to interrupt the wait must
// unblock it, and doing that around the call instead of inside it leaves a
// window where the signal arrives and is lost.

/// A `struct __aio_sigset { const sigset_t *sigmask; size_t sigsetsize; }`.
fn aio_sigset(mask_ptr: u64, sigsetsize: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&mask_ptr.to_ne_bytes());
    b[8..16].copy_from_slice(&sigsetsize.to_ne_bytes());
    b
}

/// `io_pgetevents` reaps the same completions `io_getevents` does.
///
/// The first five arguments are `io_getevents`'s, in the same registers, so
/// the load-bearing check is that the sixth does not disturb them — a
/// mis-shaped forward would reap zero, or reap into the wrong buffer.
fn smoke_abi_aio_pgetevents_reaps_completions() -> TestResult {
    with_memfs("/paio", "paio", &[("f", b"")], || {
        let fd = open_fd(b"/paio/f\0")?;
        let ctx = io_setup(8)?;
        let payload = *b"pget";
        let iocb = make_iocb(
            0x3131,
            IOCB_CMD_PWRITE,
            fd,
            payload.as_ptr() as u64,
            payload.len() as u64,
            0,
        );
        let ptr_arr = [(&iocb as *const u8) as u64];
        if call(Syscall::IoSubmit.raw(), a2(ctx, 1, ptr_arr.as_ptr() as u64)) != Some(1) {
            return Err("io_submit should queue the write");
        }
        // No timeout, no sigset: the plain form, which must behave exactly
        // like io_getevents.
        let mut evbuf = [0u8; IO_EVENT_SIZE];
        let args = SyscallArgs {
            arg0: ctx,
            arg1: 1,
            arg2: 1,
            arg3: evbuf.as_mut_ptr() as u64,
            arg4: 0,
            arg5: 0,
        };
        if call(Syscall::IoPgetevents.raw(), args) != Some(1) {
            return Err("io_pgetevents should reap the queued completion");
        }
        let (data, _obj, res, _res2) = decode_event(&evbuf);
        if data != 0x3131 || res != 4 {
            return Err("io_pgetevents returned the wrong io_event");
        }
        // The queue is now empty, so a second call reaps nothing — proving
        // the first actually consumed rather than peeked.
        let mut ev2 = [0u8; IO_EVENT_SIZE];
        let args2 = SyscallArgs {
            arg0: ctx,
            arg1: 0,
            arg2: 1,
            arg3: ev2.as_mut_ptr() as u64,
            arg4: 0,
            arg5: 0,
        };
        if call(Syscall::IoPgetevents.raw(), args2) != Some(0) {
            return Err("io_pgetevents should reap nothing from a drained queue");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_pgetevents_reaps_completions);

/// The sigset argument's rules, which are `set_user_sigmask`'s.
///
/// ```text
/// if (!umask)                         return 0;
/// if (sigsetsize != sizeof(sigset_t)) return -EINVAL;
/// if (copy_from_user(...))            return -EFAULT;
/// ```
///
/// The POINTER is tested before the SIZE, so a NULL sigmask with a nonsense
/// sigsetsize is accepted — checking the size first, which is the obvious
/// way to write it, would reject a call Linux allows. And the timeout is
/// read before the sigset, so a bad timeout pointer wins over a bad sigset.
fn smoke_abi_aio_pgetevents_sigset_rules() -> TestResult {
    const BAD_PTR: u64 = 0x0001_0000_0000_0000;
    with_memfs("/paio2", "paio2", &[("f", b"")], || {
        let ctx = io_setup(8)?;
        let evbuf = [0u8; IO_EVENT_SIZE];
        let mk = |timeout: u64, usig: u64| SyscallArgs {
            arg0: ctx,
            arg1: 0,
            arg2: 1,
            arg3: evbuf.as_ptr() as u64,
            arg4: timeout,
            arg5: usig,
        };
        // A NULL sigmask with a deliberately wrong sigsetsize: accepted,
        // because `set_user_sigmask` returns before it looks at the size.
        let null_mask = aio_sigset(0, 999);
        if call(
            Syscall::IoPgetevents.raw(),
            mk(0, null_mask.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("a NULL sigmask must be accepted whatever the sigsetsize");
        }
        // A real sigmask with a wrong sigsetsize: -EINVAL.
        let mask: u64 = 0;
        let bad_size = aio_sigset(&mask as *const u64 as u64, 4);
        if call(Syscall::IoPgetevents.raw(), mk(0, bad_size.as_ptr() as u64)) != Some(EINVAL) {
            return Err("a sigsetsize that is not sizeof(sigset_t) must be -EINVAL");
        }
        // A real sigmask, right size, but unreadable: -EFAULT.
        let bad_mask = aio_sigset(BAD_PTR, 8);
        if call(Syscall::IoPgetevents.raw(), mk(0, bad_mask.as_ptr() as u64)) != Some(EFAULT) {
            return Err("an unreadable sigmask must be -EFAULT");
        }
        // An unreadable __aio_sigset itself: -EFAULT.
        if call(Syscall::IoPgetevents.raw(), mk(0, BAD_PTR)) != Some(EFAULT) {
            return Err("an unreadable __aio_sigset must be -EFAULT");
        }
        // The timeout is read FIRST, so a bad timeout beats a bad sigset.
        if call(Syscall::IoPgetevents.raw(), mk(BAD_PTR, BAD_PTR)) != Some(EFAULT) {
            return Err("an unreadable timeout must be -EFAULT");
        }
        // A good sigmask round-trips and leaves the caller's mask alone —
        // the mask is meant to apply for the duration of the call only.
        // `Sigprocmask` returns the PREVIOUS mask, so BLOCK-with-an-empty-set
        // reads it without changing it.
        let before = call(Syscall::Sigprocmask.raw(), a1(0, 0));
        let good = aio_sigset(&mask as *const u64 as u64, 8);
        if call(Syscall::IoPgetevents.raw(), mk(0, good.as_ptr() as u64)) != Some(0) {
            return Err("a well-formed sigset must be accepted");
        }
        let after = call(Syscall::Sigprocmask.raw(), a1(0, 0));
        if before != after {
            return Err("io_pgetevents left the caller under the temporary mask");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_pgetevents_sigset_rules);

// ── the descriptor's access mode decides what a request may do ──────
//
// `aio_read`/`aio_write`: `if (!(file->f_mode & FMODE_READ)) return -EBADF;`
// and the FMODE_WRITE twin, on a file from `fget`, which does not see an
// `O_PATH` descriptor.
fn smoke_abi_aio_honours_access_mode() -> TestResult {
    with_memfs("/aiom", "aiom", &[("f", b"seed")], || {
        let ctx = io_setup(8)?;
        let reader = open_with(b"/aiom/f\0", 0)?;
        let writer = open_with(b"/aiom/f\0", crate::fd::O_WRONLY)?;
        let path_only = open_with(b"/aiom/f\0", crate::fd::O_PATH)?;

        let payload = *b"SEED";
        let mut buf = [0u8; 4];
        let write_iov = one_iovec(payload.as_ptr() as u64, 4);
        let read_base = buf.as_mut_ptr() as u64;
        let read_iov = one_iovec(read_base, 4);
        let request = |opcode: u16, fd: u32| {
            let (addr, len) = match opcode {
                IOCB_CMD_PWRITE => (payload.as_ptr() as u64, 4),
                IOCB_CMD_PWRITEV => (write_iov.as_ptr() as u64, 1),
                IOCB_CMD_PREAD => (read_base, 4),
                _ => (read_iov.as_ptr() as u64, 1),
            };
            make_iocb(1, opcode, fd, addr, len, 0)
        };

        for opcode in [IOCB_CMD_PWRITE, IOCB_CMD_PWRITEV] {
            for fd in [reader, path_only] {
                if run_one(ctx, &request(opcode, fd))? != EBADF {
                    return Err("a write needs a descriptor opened for writing");
                }
            }
        }
        for opcode in [IOCB_CMD_PREAD, IOCB_CMD_PREADV] {
            for fd in [writer, path_only] {
                if run_one(ctx, &request(opcode, fd))? != EBADF {
                    return Err("a read needs a descriptor opened for reading");
                }
            }
            if run_one(ctx, &request(opcode, reader))? != 4 {
                return Err("a read through a read-only descriptor should succeed");
            }
        }
        if &buf != b"seed" {
            return Err("the refused writes must leave the file as it was");
        }
        for opcode in [IOCB_CMD_PWRITE, IOCB_CMD_PWRITEV] {
            if run_one(ctx, &request(opcode, writer))? != 4 {
                return Err("a write through a write-only descriptor should succeed");
            }
        }
        if run_one(ctx, &request(IOCB_CMD_PREAD, reader))? != 4 || &buf != b"SEED" {
            return Err("the permitted writes must reach the file");
        }
        let _ = call(Syscall::IoDestroy.raw(), a0(ctx));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_honours_access_mode);

/// `aio_fsync` on a file from `fget`: an `O_PATH` descriptor is -EBADF, a
/// pipe has no fsync, and a regular file is synced.
fn smoke_abi_aio_fsync_checks_the_file() -> TestResult {
    with_memfs("/aios", "aios", &[("f", b"seed")], || {
        let ctx = io_setup(8)?;
        let file = open_with(b"/aios/f\0", 0)?;
        let path_only = open_with(b"/aios/f\0", crate::fd::O_PATH)?;
        let mut pipe = [0i32; 2];
        if call(Syscall::Pipe2.raw(), a1(pipe.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 failed");
        }
        for opcode in [IOCB_CMD_FSYNC, IOCB_CMD_FDSYNC] {
            for (fd, expected) in [(file, 0), (path_only, EBADF), (pipe[1] as u32, EINVAL)] {
                if run_one(ctx, &make_iocb(1, opcode, fd, 0, 0, 0))? != expected {
                    return Err("an fsync request must answer as fsync(2) does");
                }
            }
        }
        let _ = call(Syscall::IoDestroy.raw(), a0(ctx));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_fsync_checks_the_file);

/// `eventfd_ctx_fdget`: only an eventfd is told of a completion, and a
/// request that names anything else is refused before it transfers a byte.
fn smoke_abi_aio_resfd_must_be_an_eventfd() -> TestResult {
    with_memfs("/aire", "aire", &[("f", b"seed"), ("g", b"others")], || {
        let ctx = io_setup(8)?;
        let target = open_fd(b"/aire/f\0")?;
        let other = open_fd(b"/aire/g\0")?;
        let payload = *b"SEED";
        for (resfd, expected) in [(other, EINVAL), (4242, EBADF)] {
            let mut iocb = make_iocb(1, IOCB_CMD_PWRITE, target, payload.as_ptr() as u64, 4, 0);
            iocb[56..60].copy_from_slice(&IOCB_FLAG_RESFD.to_le_bytes());
            iocb[60..64].copy_from_slice(&resfd.to_le_bytes());
            if run_one(ctx, &iocb)? != expected {
                return Err("aio_resfd must name an open eventfd");
            }
        }
        for (fd, content) in [(target, &b"seed"[..]), (other, &b"others"[..])] {
            let mut buf = [0u8; 16];
            let read = run_one(
                ctx,
                &make_iocb(1, IOCB_CMD_PREAD, fd, buf.as_mut_ptr() as u64, 16, 0),
            )?;
            if read != content.len() as i64 || &buf[..content.len()] != content {
                return Err("a refused request must change neither file");
            }
        }
        let _ = call(Syscall::IoDestroy.raw(), a0(ctx));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_resfd_must_be_an_eventfd);

/// `rw_verify_area`: a negative position, and one the length carries past
/// `LLONG_MAX`, are -EINVAL for every transfer, whatever backs the file.
fn smoke_abi_aio_checks_the_offset() -> TestResult {
    with_setup(|| {
        let ctx = io_setup(8)?;
        let fd = match call(Syscall::MemfdCreate.raw(), a1(c"aio".as_ptr() as u64, 0)) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("memfd_create failed"),
        };
        let mut buf = *b"data";
        let base = buf.as_mut_ptr() as u64;
        let iov = one_iovec(base, 4);
        for offset in [-1i64, -4, i64::MIN, i64::MAX - 1] {
            for (opcode, buf, len) in [
                (IOCB_CMD_PWRITE, base, 4),
                (IOCB_CMD_PWRITEV, iov.as_ptr() as u64, 1),
                (IOCB_CMD_PREAD, base, 4),
                (IOCB_CMD_PREADV, iov.as_ptr() as u64, 1),
            ] {
                if run_one(ctx, &make_iocb(1, opcode, fd, buf, len, offset))? != EINVAL {
                    return Err("an offset outside the file range must be -EINVAL");
                }
            }
        }
        if run_one(ctx, &make_iocb(1, IOCB_CMD_PWRITE, fd, base, 4, 0))? != 4 {
            return Err("a write at a valid offset should succeed");
        }
        let _ = call(Syscall::IoDestroy.raw(), a0(ctx));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_checks_the_offset);

/// `get_reqs_available()`: a completion keeps its slot in the ring until it is
/// reaped. A context whose ring is full takes no request, and takes one again
/// for each completion reaped.
fn smoke_abi_aio_full_ring_is_eagain() -> TestResult {
    with_setup(|| {
        let ctx = io_setup(1)?;
        let iocb = make_iocb(7, IOCB_CMD_NOOP, 0, 0, 0, 0);
        let list = [iocb.as_ptr() as u64; 64];
        let submit = |nr: u64| call(Syscall::IoSubmit.raw(), a2(ctx, nr, list.as_ptr() as u64));

        // `ioctx_alloc()` sizes the ring for four requests on each CPU,
        // doubles that, and fills the page.
        let most = i64::from(narf_lib::smp::cpu_count().max(1)) * 8 + 130;
        let mut queued = 0;
        loop {
            match submit(64) {
                Some(taken) if (1..=64).contains(&taken) => queued += taken,
                Some(errno) if errno == EAGAIN => break,
                _ => return Err("io_submit to a full ring must be -EAGAIN"),
            }
            if queued > most {
                return Err("io_submit took more requests than the ring has slots");
            }
        }
        if queued == 0 {
            return Err("an empty ring must take a request");
        }

        let mut event = [0u8; IO_EVENT_SIZE];
        let reaped = call(
            Syscall::IoGetevents.raw(),
            a3(ctx, 1, 1, event.as_mut_ptr() as u64),
        );
        if reaped != Some(1) || decode_event(&event).0 != 7 {
            return Err("a completion should be reaped from the full ring");
        }
        if submit(2) != Some(1) || submit(1) != Some(EAGAIN) {
            return Err("one reaped completion must make room for one request");
        }
        let _ = call(Syscall::IoDestroy.raw(), a0(ctx));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_full_ring_is_eagain);

/// A context always has room for the events it was set up for, and one larger
/// than the largest ring is -EINVAL, not a matter of `aio-max-nr`.
fn smoke_abi_aio_ring_holds_nr_events() -> TestResult {
    with_setup(|| {
        const NR: usize = 600;
        let ctx = io_setup(NR as u32)?;
        let iocb = make_iocb(7, IOCB_CMD_NOOP, 0, 0, 0, 0);
        let list = alloc::vec![iocb.as_ptr() as u64; NR];
        if call(
            Syscall::IoSubmit.raw(),
            a2(ctx, NR as u64, list.as_ptr() as u64),
        ) != Some(NR as i64)
        {
            return Err("io_submit must take nr_events requests at once");
        }
        let _ = call(Syscall::IoDestroy.raw(), a0(ctx));

        let mut word = 0u64;
        let word_ptr = &mut word as *mut u64 as u64;
        if call(Syscall::IoSetup.raw(), a1(u64::from(u32::MAX), word_ptr)) != Some(EINVAL) {
            return Err("io_setup past the largest ring must be -EINVAL");
        }
        if call(Syscall::IoSubmit.raw(), a2(ctx, u64::MAX, 0)) != Some(EINVAL) {
            return Err("a negative request count must be -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_aio_ring_holds_nr_events);

/// A request and a `splice` that write to a terminal are writes like `write(2)`:
/// they wait for one that is under way, or are EAGAIN with `O_NONBLOCK`, and take
/// nothing from the pipe then.
fn smoke_abi_aio_and_splice_heed_a_ttys_write_lock() -> TestResult {
    with_setup(|| {
        narf_filesystem::vt::__reset_for_test();
        narf_filesystem::console_tty::__test_reset_cooked();
        let flags = crate::fd::O_RDWR | crate::fd::O_NONBLOCK | 0o400; // O_NOCTTY
        let tty = open_with(b"/dev/tty1\0", flags)?;
        let ctx = io_setup(8)?;
        let mut pipe = [0i32; 2];
        if call(Syscall::Pipe2.raw(), a1(pipe.as_mut_ptr() as u64, 0)) != Some(0)
            || call(
                Syscall::Write.raw(),
                a2(pipe[1] as u64, b"hello".as_ptr() as u64, 5),
            ) != Some(5)
        {
            return Err("the pipe does not work");
        }
        let splice = || {
            call(
                Syscall::Splice.raw(),
                a5(pipe[0] as u64, 0, u64::from(tty), 0, 64, 0),
            )
        };
        let iov = one_iovec(b"abc".as_ptr() as u64, 3);
        let request = [
            make_iocb(1, IOCB_CMD_PWRITE, tty, b"abc".as_ptr() as u64, 3, 0),
            make_iocb(1, IOCB_CMD_PWRITEV, tty, iov.as_ptr() as u64, 1, 0),
        ];
        let lock = narf_filesystem::console_tty::vt_port(1)
            .write_lock()
            .filter(|lock| lock.try_lock())
            .ok_or("the terminal has no free write lock")?;
        let busy = [
            Ok(splice().unwrap_or(0)),
            run_one(ctx, &request[0]),
            run_one(ctx, &request[1]),
        ];
        lock.unlock();
        if busy != [Ok(EAGAIN); 3] {
            return Err("a second write to the terminal did not have to wait");
        }
        if splice() != Some(5) || run_one(ctx, &request[0])? != 3 || run_one(ctx, &request[1])? != 3
        {
            return Err("a write to the terminal was not whole");
        }
        let _ = call(Syscall::IoDestroy.raw(), a0(ctx));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_aio_and_splice_heed_a_ttys_write_lock
);
