// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `poll(2)` — synchronous readiness-wait on a set of file descriptors.
//!
//! Linux ref: `fs/select.c` `do_poll` / `poll_poll`.
//!
//! Wire layout on the user side matches POSIX `struct pollfd`:
//! ```text
//! struct pollfd {
//!     fd:      i32  // offset 0
//!     events:  u16  // offset 4
//!     revents: u16  // offset 6
//! }               // total 8 bytes
//! ```
//!
//! This is a synchronous spin-style poll: we query every fd's
//! `poll_readiness()` once; if nothing is ready we busy-yield (via
//! `sleep_pumps::run()`) until either something becomes ready or the
//! deadline expires.  The waker/async path is the epoll layer.
//!
//! `sys_poll` is called from `handlers.rs`; `do_poll` is the shared
//! body re-used by `sys_select` / `sys_pselect6`.

use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::FileOps;

use crate::errno::{to_ret, *};
use crate::fd;

// ── Re-export POLL_* constants ───────────────────────────────────────
pub use narf_filesystem::{POLL_ERR, POLL_HUP, POLL_IN, POLL_NVAL, POLL_OUT, POLL_PRI};

/// Kernel-internal representation of a single poll item.
#[derive(Copy, Clone, Debug)]
pub struct PollFd {
    pub fd: i32,
    pub events: u16,
    pub revents: u16,
}

/// Core poll implementation.  `fds` is the kernel-side item array
/// (pre-parsed from the user pointer by the syscall shim).
/// `timeout_ms` is -1 for indefinite, 0 for non-blocking, >0 for
/// bounded wait.
///
/// Returns the number of fds with non-zero revents, or 0 on timeout.
///
/// Linux ref: `fs/select.c`:do_poll (GPL-2.0-or-later, kernel.org).
pub fn do_poll(task_id: u64, fds: &mut [PollFd], timeout_ms: i64) -> usize {
    let deadline_ns: Option<u64> = if timeout_ms == 0 {
        Some(0) // non-blocking: exactly one pass
    } else if timeout_ms > 0 {
        let now = narf_scheduler::narf_time::monotonic_ns();
        Some(now.saturating_add((timeout_ms as u64) * 1_000_000))
    } else {
        None // infinite
    };

    do_poll_until(task_id, fds, deadline_ns)
}

/// Core readiness loop with an already-resolved absolute deadline.
///
/// `Some(0)` is the non-blocking sentinel, a non-zero value is an absolute
/// monotonic deadline, and `None` is an infinite wait. Keeping this separate
/// from [`do_poll`] lets `ppoll(2)` preserve its `timespec` nanoseconds rather
/// than truncating them to the millisecond `poll(2)` ABI.
fn do_poll_until(task_id: u64, fds: &mut [PollFd], deadline_ns: Option<u64>) -> usize {
    loop {
        // --- one pass: query every fd ---
        // Snapshot each open fd's `TcbArc<dyn FileOps>` under the fd-table lock,
        // then release the lock BEFORE calling `poll_readiness()`. A nested
        // epoll fd's `poll_readiness` re-enters `fd::with_table` to poll its
        // children; polling while still holding the (non-reentrant) lock
        // deadlocks the task — libinput/libwayland nest event loops, so a
        // `poll()` over an inner-epoll fd would otherwise hang. Mirrors
        // `poll_fd_readiness` / `EpollInstance::poll_readiness`.
        let mut n_ready = 0usize;
        for part in fds.chunks_mut(POLL_CHUNK) {
            let files: Vec<Option<(TcbArc<dyn FileOps>, u64)>> = fd::with_table(task_id, |t| {
                part.iter()
                    .map(|item| {
                        if item.fd < 0 {
                            None
                        } else {
                            let entry = t.get(item.fd as u32)?;
                            Some((entry.ops.clone(), t.offset(item.fd as u32)?))
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
            // The readiness given to the caller takes any per-open change edge
            // in it. In particular, procfs mountinfo reports POLLPRI|POLLERR
            // once per namespace change; leaving that edge pending after
            // ppoll() makes GLib rescan the mount table in a zero-timeout
            // loop. Passive probes use installed_poll_files_ready() instead
            // and deliberately do not acknowledge.
            n_ready += scan_files(part, &files);
        }

        if n_ready > 0 {
            return n_ready;
        }

        // --- check deadline ---
        match deadline_ns {
            Some(0) => return 0, // non-blocking, one shot only
            Some(d) => {
                let now = narf_scheduler::narf_time::monotonic_ns();
                if now >= d {
                    return 0; // timed out
                }
                // Yield to let background work run, then retry.
                narf_scheduler::sleep_pumps::run();
                core::hint::spin_loop();
            }
            None => {
                // Indefinite: yield and retry.
                narf_scheduler::sleep_pumps::run();
                core::hint::spin_loop();
            }
        }
    }
}

/// Parse a user `pollfd` array at `ptr` with `nfds` entries into
/// a kernel `Vec<PollFd>`. A null or zero-length input or a failed copy
/// is EFAULT, and an array the heap cannot hold is ENOMEM
/// (`do_sys_poll`).
///
/// The import goes through the fault-guarded user copy
/// (`handlers::copy_from_user_vec`), never a bare dereference.
/// Validation admits every in-range address, and an in-range but
/// unmapped page — or one a sibling thread `munmap`ed after
/// validation — must report -EFAULT, not fault the kernel. The old
/// bare `read_unaligned` loop did exactly that on aarch64: a
/// `pollfd*` at `1 << 47` is in range under the 48-bit `TASK_SIZE`
/// but unmapped, so the read took a current-EL data abort with no
/// probe armed and the fatal path exited the guest (exit 42),
/// killing the whole syscall-abi group with no verdict on the tests
/// after it.
///
/// # Safety
/// Caller must guarantee `ptr` points to `nfds * 8` bytes in the
/// currently-active user address space; the guarded copy re-checks
/// the range itself, so this is the same contract
/// `handlers::validate_user_range` enforces.
pub unsafe fn parse_pollfds(ptr: *const u8, nfds: usize) -> Result<Vec<PollFd>, i64> {
    if ptr.is_null() || nfds == 0 {
        return Err(EFAULT);
    }
    let len = nfds.checked_mul(8).ok_or(EFAULT)?;
    // SAFETY: `copy_from_user_vec` range-validates the `len` bytes and
    // runs the transfer inside the fault-guarded copy (SMAP bracket +
    // recoverable probe on x86_64, probe-armed byte loop on aarch64),
    // so a validated-but-unmapped page returns Err instead of
    // faulting the kernel — Linux's extable-fixup -EFAULT semantics.
    let bytes = unsafe { crate::handlers::copy_from_user_vec(ptr as u64, len) }
        .map_err(|errno| errno as i64)?;
    let mut out = Vec::new();
    out.try_reserve_exact(nfds).map_err(|_| ENOMEM)?;
    for chunk in bytes.chunks_exact(8) {
        out.push(PollFd {
            fd: i32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
            events: u16::from_ne_bytes([chunk[4], chunk[5]]),
            revents: 0,
        });
    }
    Ok(out)
}

/// Write `revents` back to the user `pollfd` array at `ptr`. `Err` is an errno:
/// `EFAULT` where the array cannot be written (`do_sys_poll`).
///
/// # Safety
/// Same pointer-validity contract as `parse_pollfds`.
pub unsafe fn write_pollfds(ptr: *mut u8, fds: &[PollFd]) -> Result<(), i64> {
    // SAFETY: the caller's contract is that of `write_revents`.
    unsafe { write_revents(ptr as u64, fds.len(), |i| fds[i].revents) }
}

/// Write `revents(i)` to each of the `count` entries of the user `pollfd`
/// array at `ptr`.
///
/// Like the parse, the writeback goes through the fault-guarded copy, never a
/// bare store: the array was mapped at parse time, but a sibling thread can
/// `munmap` it before the writeback.
///
/// Only the `revents` slots change: each part of the array is read again first
/// so a concurrent user edit of `fd`/`events` survives the writeback, matching
/// Linux's writeback of just the `revents` fields.
///
/// # Safety
/// The address space of the array is active. The copies check the range.
unsafe fn write_revents(ptr: u64, count: usize, revents: impl Fn(usize) -> u16) -> Result<(), i64> {
    let mut room = [0u8; POLL_CHUNK * 8];
    for first in (0..count).step_by(POLL_CHUNK) {
        let at = ptr.wrapping_add(first as u64 * 8);
        let bytes = &mut room[..(count - first).min(POLL_CHUNK) * 8];
        // SAFETY: a guarded copy, see `parse_pollfds`.
        unsafe { crate::handlers::copy_from_user(bytes, at) }.map_err(|errno| errno as i64)?;
        for (i, entry) in bytes.chunks_exact_mut(8).enumerate() {
            entry[6..].copy_from_slice(&revents(first + i).to_ne_bytes());
        }
        // SAFETY: as above.
        unsafe { crate::handlers::copy_to_user(at, bytes) }.map_err(|errno| errno as i64)?;
    }
    Ok(())
}

/// The end of `do_sys_poll`: `revents` go back, then `result`, the count or an
/// error, unless the array cannot be written.
fn finish_poll(
    ctx: &mut dyn TrapContext,
    ptr: *mut u8,
    fds: &[PollFd],
    result: Result<usize, i64>,
) {
    // SAFETY: the pointer and the length of the parse step; the user address
    // space is still active.
    let written = unsafe { write_pollfds(ptr, fds) };
    ctx.set_return(match written.and(result) {
        Ok(ready) => SyscallReturn::ok(ready as u64),
        Err(errno) => to_ret(errno),
    });
}

// ── Syscall body ────────────────────────────────────────────────────

use crate::handlers::current_task_id;
use crate::syscall::{SyscallReturn, TrapContext};

/// `sys_poll(pollfds_ptr, nfds, timeout_ms)`
///
/// - arg0 = ptr to packed `[{i32 fd, u16 events, u16 revents}]` array
/// - arg1 = element count (nfds_t)
/// - arg2 = timeout in milliseconds (-1 = block, 0 = nonblock, >0 = bounded)
///
/// Returns the number of ready fds, 0 on timeout, or -1 on error.
///
/// Linux ref: `fs/select.c`:do_sys_poll (GPL-2.0-or-later, kernel.org).
pub fn sys_poll(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let timeout_ms = args.arg2 as i32; // `int timeout_msecs`
    let timeout_ns = if timeout_ms < 0 {
        None
    } else {
        Some((timeout_ms as u64).saturating_mul(1_000_000))
    };
    poll_common(ctx, args.arg0 as *mut u8, args.arg1 as u32, timeout_ns);
}

/// Convert a validated `ppoll(2)` timespec to its exact relative timeout.
///
/// The wire ABI supplies nanoseconds.  It is tempting to reuse the
/// millisecond `poll(2)` timeout by flooring this value, but a positive
/// sub-millisecond duration would then become a non-blocking poll and can
/// make compositor frame-deadline loops spin.
#[inline]
pub(crate) fn ppoll_timeout_ns(seconds: u64, nanoseconds: u64) -> u64 {
    seconds
        .saturating_mul(1_000_000_000)
        .saturating_add(nanoseconds)
}

/// `ppoll(fds, nfds, timespec*, sigmask, sigsetsize)` — poll with a
/// `timespec` timeout (NULL = block indefinitely) and an ignored sigmask.
/// Unlike `poll(2)`, its timeout retains nanosecond precision through the
/// parked-poll deadline.
pub fn sys_ppoll(ctx: &mut dyn TrapContext) {
    use core::sync::atomic::Ordering;
    let args = *ctx.args();
    let (timeout_ns, _seconds, _nanoseconds): (Option<u64>, u64, u64) = if args.arg2 == 0 {
        (None, 0, 0)
    } else {
        // SAFETY: `arg2` is a user `timespec*` in-pointer; copy_from_user_vec
        // range-validates the 16-byte read.
        match unsafe { crate::handlers::copy_from_user_vec(args.arg2, 16) } {
            Ok(b) => {
                let secs = u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                let nsec =
                    u64::from_ne_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
                // poll_select_set_timeout(): a negative field or tv_nsec
                // outside [0, 1e9) is -EINVAL, not a clamped timeout.
                if (secs as i64) < 0 || nsec >= 1_000_000_000 {
                    ctx.set_return(to_ret(EINVAL));
                    return;
                }
                (Some(ppoll_timeout_ns(secs, nsec)), secs, nsec)
            }
            Err(_) => {
                ctx.set_return(to_ret(EFAULT));
                return;
            }
        }
    };
    #[cfg(feature = "syscall-trace")]
    crate::syscall::syscall_trace_account_ppoll_timeout(args.arg2 == 0, _seconds, _nanoseconds);
    let task = current_task_id();
    let mut mask_active = false;
    if args.arg3 != 0 {
        if args.arg4 != 8 {
            ctx.set_return(to_ret(EINVAL));
            return;
        }
        let mut buf = [0u8; 8];
        // SAFETY: arg4 (sigsetsize) == 8 checked above; copy_from_user
        // range-validates `args.arg3` and SMAP-brackets the read into `buf`.
        if unsafe { crate::handlers::copy_from_user(&mut buf, args.arg3) }.is_ok() {
            // `set_user_sigmask`: the wait — park included — runs under this
            // mask, and the caller's is saved for the return. A re-execution
            // after a park finds it installed and keeps the saved original.
            let mask = u64::from_ne_bytes(buf); // user sigset_t == NARF N-1 layout
            crate::handlers::install_temporary_signal_mask(task, mask);
            mask_active = true;
        } else {
            ctx.set_return(to_ret(EFAULT));
            return;
        }
    }

    // `poll_select_finish` writes the time left back to a non-zero timeout
    // whenever the call completes. Track the pointer and this call's deadline
    // (the one `poll_common` persists across re-executions) so the completing
    // path — here, or the signal delivery that ends a parked call as -EINTR —
    // can do that.
    let uctx = crate::user_task::current_user_task();
    let tracked = match (uctx, timeout_ns) {
        (Some(u), Some(duration)) if duration != 0 => {
            // SAFETY: the in-flight task's live ctx; atomic fields only.
            let uc = unsafe { &*u };
            uc.ppoll_timeout_ptr.store(args.arg2, Ordering::Release);
            let persisted = uc.blocking_deadline_ns.load(Ordering::Acquire);
            Some(if persisted != 0 {
                persisted
            } else {
                narf_scheduler::narf_time::monotonic_ns().saturating_add(duration)
            })
        }
        _ => None,
    };
    let entry_rip = ctx.rip();

    poll_common(ctx, args.arg0 as *mut u8, args.arg1 as u32, timeout_ns);

    // A parked call rewound RIP to re-execute, under the same mask; any other
    // return completed it.
    if ctx.rip() == entry_rip.wrapping_sub(2) {
        return;
    }
    // `restore_saved_sigmask_unless(ret == -ERESTARTNOHAND)`: a delivered
    // signal's frame took the saved mask over (sigreturn restores it); any
    // other return puts it back now.
    if mask_active {
        crate::handlers::restore_temporary_signal_mask(task);
    }
    if let (Some(u), Some(deadline)) = (uctx, tracked) {
        // SAFETY: as above.
        let uc = unsafe { &*u };
        uc.ppoll_timeout_ptr.store(0, Ordering::Release);
        write_ppoll_remaining(args.arg2, deadline);
    }
}

/// Write the time left before `deadline_ns` to ppoll's `timespec` (Linux
/// `poll_select_finish`, `PT_TIMESPEC`). A fault leaves the result alone.
fn write_ppoll_remaining(ptr: u64, deadline_ns: u64) {
    let left = deadline_ns.saturating_sub(narf_scheduler::narf_time::monotonic_ns());
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&((left / 1_000_000_000) as i64).to_ne_bytes());
    out[8..].copy_from_slice(&((left % 1_000_000_000) as i64).to_ne_bytes());
    // SAFETY: `ptr` is the caller's user `timespec *`; `copy_to_user`
    // range-validates it and SMAP-brackets the 16-byte write.
    let _ = unsafe { crate::handlers::copy_to_user(ptr, &out) };
}

/// One readiness pass over `fds`: fills each `revents`, returns the ready
/// count. The blocking-park path uses this for its pre-park scan (the spin
/// path keeps using `do_poll`). Same per-fd rules as `do_poll`: negative fd
/// ignored, closed fd → POLLNVAL, open fd → `poll_readiness() & (events|ERR|HUP|NVAL)`.
pub(crate) fn poll_scan(task_id: u64, fds: &mut [PollFd]) -> usize {
    let mut n_ready = 0usize;
    for at in (0..fds.len()).step_by(POLL_CHUNK) {
        let files = resolve_poll_files(task_id, fds, at);
        n_ready += scan_files(&mut fds[at..], &files);
    }
    n_ready
}

/// `do_pollfd` for each of `fds` that `files` has a slot for, `None` being a
/// closed descriptor.
fn scan_files(fds: &mut [PollFd], files: &[Option<(TcbArc<dyn FileOps>, u64)>]) -> usize {
    let mut n_ready = 0usize;
    for (item, slot) in fds.iter_mut().zip(files) {
        if item.fd < 0 {
            // POSIX: negative fd → ignored, revents = 0.
            item.revents = 0;
            continue;
        }
        match slot {
            None => {
                // fd not open → POLLNVAL regardless of events.
                item.revents = POLL_NVAL as u16;
                n_ready += 1;
            }
            Some((o, offset)) => {
                // ERR/HUP/NVAL are always returned, even if the caller didn't
                // ask for them (POSIX).
                let always = (POLL_ERR | POLL_HUP | POLL_NVAL) as u16;
                let interest = item.events | always;
                let mask = o.poll_readiness_for(*offset, u32::from(interest));
                let ready = (mask as u16) & interest;
                item.revents = ready;
                if ready != 0 {
                    // The scans are used only by paths that immediately
                    // return this result to the poll caller. Retire a
                    // source-local edge now; readiness-only park probes must
                    // use installed_poll_files_ready(), which is passive.
                    o.acknowledge_poll_readiness(ready as u32);
                    n_ready += 1;
                }
            }
        }
    }
    n_ready
}

/// How many descriptors a poll resolves at a time, so that what it allocates
/// for that does not grow with their number.
const POLL_CHUNK: usize = 64;

/// The file (and current offset) that `fds` polls from index `at` on, for up to
/// [`POLL_CHUNK`] slots. The scan, the
/// wait-queue registration and its teardown all use this one resolution, so a
/// poll registers on, rechecks, and finally leaves exactly the files it holds
/// (Linux `do_sys_poll` resolves each fd once and `poll_freewait` removes the
/// entries from the same files' queues).
fn resolve_poll_files(
    task_id: u64,
    fds: &[PollFd],
    at: usize,
) -> Vec<Option<(TcbArc<dyn FileOps>, u64)>> {
    let part = &fds[at..fds.len().min(at + POLL_CHUNK)];
    // Snapshot ops under the lock, poll OUTSIDE it — a nested epoll fd's
    // `poll_readiness` re-enters the fd-table lock (see `do_poll`).
    //
    // `entry_files` is the entry-time resolution held by `Task::poll_files`
    // for a blocking poll. It is what makes a SIBLING THREAD's `close()`
    // invisible to a poll already in flight, matching `do_sys_poll`, which
    // resolves each fd once and holds the `struct file` for the whole call.
    // Re-resolving on every park wake instead turned such a close into an
    // instant POLLNVAL, and an event loop that reads that as a spurious wake
    // re-polls at once and spins.
    let entry_files = crate::task::task_get_local(task_id).and_then(|t| {
        let held = t.poll_files.lock();
        (held.len() == fds.len()).then(|| held[at..at + part.len()].to_vec())
    });
    let files: Vec<Option<(TcbArc<dyn FileOps>, u64)>> = fd::with_table(task_id, |t| {
        part.iter()
            .enumerate()
            .map(|(i, item)| {
                if item.fd < 0 {
                    return None;
                }
                let live = t
                    .get(item.fd as u32)
                    .and_then(|e| Some((e.ops.clone(), t.offset(item.fd as u32)?)));
                match (&entry_files, live) {
                    // Still open: poll the file we resolved at entry, at its
                    // CURRENT offset. In Linux the offset lives inside the
                    // very `struct file` being polled, so it stays live —
                    // that is what keeps `/dev/kmsg` re-evaluating as its
                    // reader drains.
                    (Some(entry), Some((_, offset))) => {
                        entry[i].as_ref().map(|(ops, _, _)| (ops.clone(), offset))
                    }
                    // Closed since entry: keep polling the file we hold, at
                    // the offset it had. This is the whole point — the fd
                    // number is gone but the file is not.
                    (Some(entry), None) => {
                        entry[i].as_ref().map(|(ops, off, _)| (ops.clone(), *off))
                    }
                    (None, live) => live,
                }
            })
            .collect()
    })
    .unwrap_or_default();
    files
}

/// Earliest absolute monotonic-ns deadline at which any fd becomes ready with
/// no readiness `notify` — i.e. an armed timerfd expiry. A parked poll clamps
/// its scheduler wake-up to this. Mirrors `EpollInstance::nearest_poll_deadline`.
fn poll_nearest_deadline(task_id: u64, fds: &[PollFd]) -> Option<u64> {
    // Snapshot ops under the fd-table lock, query `poll_deadline` OUTSIDE
    // it — an epoll fd forwards to its children through `fd::with_table`
    // (same re-entrancy as `poll_readiness`; see `poll_scan`).
    let mut best: Option<u64> = None;
    for part in fds.chunks(POLL_CHUNK) {
        let ops: Vec<TcbArc<dyn FileOps>> = fd::with_table(task_id, |t| {
            part.iter()
                .filter(|item| item.fd >= 0)
                .filter_map(|item| t.get(item.fd as u32).map(|e| e.ops.clone()))
                .collect()
        })
        .unwrap_or_default();
        for o in &ops {
            if let Some(d) = o.poll_deadline() {
                best = Some(best.map_or(d, |b: u64| b.min(d)));
            }
        }
    }
    best
}

/// Scheduler wake deadline, distinct from the caller's actual timeout.
/// Shared by poll/ppoll and the kernel-owned select/pselect fd array.
///
/// It is the caller's deadline clamped to any time-driven provider's next
/// event (`FileOps::poll_deadline`: an armed timerfd, a DRM flip's vblank).
/// The one exception is `arms.needs_rescan`: a provider that declares
/// [`FileOps::poll_requires_rescan`] (polled hardware with no interrupt) can
/// change state with no wake at all, so a set holding one rescans it every
/// [`UNNOTIFIED_RESCAN_NS`]. Every other provider wakes its poller through its
/// wait queue, and no timer is armed for it.
pub(crate) fn poll_wake_deadline(
    task_id: u64,
    fds: &[PollFd],
    current: u64,
    now: u64,
    arms: ReadinessArms,
) -> u64 {
    let wake = poll_nearest_deadline(task_id, fds).map_or(current, |d| {
        if current == 0 {
            d
        } else {
            current.min(d)
        }
    });
    if arms.needs_rescan {
        let retry = now.saturating_add(UNNOTIFIED_RESCAN_NS);
        if wake == 0 {
            retry
        } else {
            wake.min(retry)
        }
    } else {
        wake
    }
}

/// Rescan period for a poll set holding a provider with no wake source
/// ([`FileOps::poll_requires_rescan`]).
pub(crate) const UNNOTIFIED_RESCAN_NS: u64 = 10_000_000;

/// Record a blocking poll park's fd set into the task ctx for the stall
/// watchdog (see `UserTaskCtx::poll_wait_fds`): slot = `events<<32 | (fd+1)`.
fn record_poll_wait(uc: &crate::user_task::UserTaskCtx, fds: &[PollFd]) {
    use core::sync::atomic::Ordering;
    // Diagnostics only: recording the fd set costs up to
    // POLL_WAIT_RECORD_MAX atomic stores on EVERY poll park, which is a
    // hot path. Off unless the stall watchdog asked for it, so a normal
    // build pays one relaxed load.
    if !crate::user_task::poll_wait_recording_enabled() {
        return;
    }
    for (i, slot) in uc.poll_wait_fds.iter().enumerate() {
        let v = match fds.get(i) {
            Some(item) if item.fd >= 0 => {
                ((item.events as u64) << 32) | ((item.fd as u32 as u64) + 1)
            }
            _ => 0,
        };
        slot.store(v, Ordering::Relaxed);
    }
    uc.poll_wait_nfds.store(fds.len() as u32, Ordering::Release);
}

/// A parked poll/ppoll/select that signal delivery just completed as -EINTR
/// (`abort_restart_pending_park_state`) never re-executes, so its return-path
/// teardown runs here: write poll's `revents` (none) and ppoll's remaining time
/// back, disarm the readiness cells its park armed and release the entry-time
/// file references.
/// Left held, the task's NEXT poll of the same length took them as its own
/// resolution (`install_poll_files`) and waited on the old call's files.
pub(crate) fn abort_interrupted(task_id: u64, uc: &crate::user_task::UserTaskCtx) {
    use core::sync::atomic::Ordering;
    let ppoll_timeout = uc.ppoll_timeout_ptr.swap(0, Ordering::AcqRel);
    let deadline = uc.blocking_deadline_ns.load(Ordering::Acquire);
    if ppoll_timeout != 0 && deadline != 0 {
        write_ppoll_remaining(ppoll_timeout, deadline);
    }
    let pollfds = uc.poll_fds_ptr.swap(0, Ordering::AcqRel);
    if let Some(t) = crate::task::task_get_local(task_id) {
        if pollfds != 0 {
            let count = t.poll_files.lock().len();
            // SAFETY: the array of the call that the running task was parked
            // in. A fault leaves the result alone.
            let _ = unsafe { write_revents(pollfds, count, |_| 0) };
        }
        let mut at = 0;
        loop {
            let files = held_poll_files(&t, at);
            if files.is_empty() {
                break;
            }
            for (ops, _, _) in files.iter().flatten() {
                ops.disarm_readiness(task_id);
            }
            at += files.len();
        }
    }
    clear_poll_wait_record(task_id, uc);
}

/// The end of a wait that a task's own death cut short, before `exit_files`.
/// Linux returns out of `do_poll`, `do_select` or `ep_poll` first, and
/// `poll_freewait` drops the files they waited on, so an exited task that is not
/// collected yet holds none. The file references go outside the lock; user
/// memory is not written.
pub(crate) fn release_waits(task_id: u64) {
    let Some(t) = crate::task::task_get_local(task_id) else {
        return;
    };
    let files = core::mem::take(&mut *t.poll_files.lock());
    for (ops, _, _) in files.iter().flatten() {
        ops.disarm_readiness(task_id);
    }
    let selected = t.select_park.lock().take();
    drop((files, selected));
    t.uctx
        .poll_wait_nfds
        .store(0, core::sync::atomic::Ordering::Release);
    t.uctx
        .epoll_wait_fd
        .store(0, core::sync::atomic::Ordering::Release);
    crate::epoll::abort_task_wait(&t.uctx.epoll_wait_node);
}

/// Clear the watchdog poll-park record on a poll return path, and RELEASE the
/// entry-time file references this poll was holding (`Task::poll_files`).
///
/// `task_id` is passed explicitly rather than read from `current_task_id()`:
/// the release must name the SAME task whose files were installed, and
/// binding it to an implicit global made the release silently target a
/// different task whenever the two diverge.
///
/// Called on every `poll_common` return path, which is what bounds the
/// holder's lifetime to the syscall — the analogue of `do_sys_poll` dropping
/// its `struct file` references when the call returns. Leaking them would
/// keep a closed file alive indefinitely and, worse, make the NEXT poll on
/// this task reuse a stale resolution.
pub(crate) fn clear_poll_wait_record(task_id: u64, uc: &crate::user_task::UserTaskCtx) {
    use core::sync::atomic::Ordering;
    uc.poll_wait_nfds.store(0, Ordering::Release);
    uc.poll_fds_ptr.store(0, Ordering::Release);
    if let Some(t) = crate::task::task_get_local(task_id) {
        let mut held = t.poll_files.lock();
        if !held.is_empty() {
            // Drop the Arcs OUTSIDE the lock: releasing the last reference to
            // a file can run a destructor that takes other locks.
            let files = core::mem::take(&mut *held);
            drop(held);
            drop(files);
        }
    }
}

/// Up to [`POLL_CHUNK`] of the files that a blocking poll of `task` holds, from
/// index `at` on; empty past the last.
fn held_poll_files(task: &crate::task::Task, at: usize) -> Vec<crate::task::PollFileSlot> {
    let held = task.poll_files.lock();
    held.iter().skip(at).take(POLL_CHUNK).cloned().collect()
}

/// Authoritative park re-check for a non-epoll `poll(2)`/`select` waiter: are
/// ANY of the task's installed poll files ready for their interest RIGHT NOW?
///
/// This REPLACES the coarse global readiness-generation compare. The global
/// generation is bumped by every fd system-wide, so treating an advance as "my
/// interest is ready" either spins (re-executing forever on unrelated activity)
/// or, if bounded, drops a wake. Querying each installed fd's ACTUAL readiness
/// for its recorded events is exact for cell-backed, `readiness_notifies`, and
/// legacy fds alike: it neither spins on unrelated activity nor misses a wake
/// that raced the scan→register window (this runs AFTER waiter registration).
///
/// Returns `false` when no poll files are installed — a blocking `recv` parks on
/// its socket's targeted io-owner wake + the `register_io_waiter` latch, not on
/// a poll-file set. Snapshots under the lock and polls OUTSIDE it: a nested
/// epoll fd's `poll_readiness_at` re-enters the fd table (see `poll_scan`).
pub(crate) fn installed_poll_files_ready(task_id: u64) -> bool {
    let Some(t) = crate::task::task_get_local(task_id) else {
        return false;
    };
    let always = (POLL_ERR | POLL_HUP | POLL_NVAL) as u16;
    let mut at = 0;
    loop {
        let files = held_poll_files(&t, at);
        if files.is_empty() {
            return false;
        }
        // `.flatten()` skips the `None` slots — an ignored negative-fd entry
        // (poll skips it), never ready.
        for (ops, offset, events) in files.iter().flatten() {
            let interest = (*events as u16) | always;
            let mask = ops.poll_readiness_for(*offset, u32::from(interest)) as u16;
            if mask & interest != 0 {
                return true;
            }
        }
        at += files.len();
    }
}

/// Resolve every fd of a blocking poll ONCE, at syscall entry, and hold the
/// resulting file references for the duration of the call (see
/// [`crate::task::Task::poll_files`]). No-op when a resolution is already
/// held — the park re-executes this syscall on every wake, and re-resolving
/// then is precisely the bug this prevents.
///
/// `ENOMEM` when there is no memory to hold them (`do_sys_poll`).
pub(crate) fn install_poll_files(task_id: u64, fds: &[PollFd]) -> Result<(), i64> {
    let Some(t) = crate::task::task_get_local(task_id) else {
        return Ok(());
    };
    {
        let held = t.poll_files.lock();
        if held.len() == fds.len() {
            return Ok(());
        }
    }
    let mut resolved: Vec<crate::task::PollFileSlot> = Vec::new();
    resolved.try_reserve_exact(fds.len()).map_err(|_| ENOMEM)?;
    let _ = fd::with_table(task_id, |tbl| {
        resolved.extend(fds.iter().map(|item| {
            if item.fd < 0 {
                None
            } else {
                let entry = tbl.get(item.fd as u32)?;
                Some((
                    entry.ops.clone(),
                    tbl.offset(item.fd as u32)?,
                    item.events as u32,
                ))
            }
        }));
    });
    if resolved.len() == fds.len() {
        // Swap under the lock, drop the OLD resolution OUTSIDE it —
        // releasing the last reference to a file can run a destructor
        // that takes other locks (the same rule `clear_poll_wait_record`
        // documents). A plain `*lock() = resolved` ran those drops while
        // holding `poll_files`.
        let old = {
            let mut held = t.poll_files.lock();
            core::mem::replace(&mut *held, resolved)
        };
        drop(old);
    }
    Ok(())
}

/// Result of arming a poll set's durable readiness cells.
///
/// `all_armed` is true only when every live descriptor is protected by a
/// wait queue's arm-vs-wake lock. In that case the generic I/O waiter is
/// redundant and harmful: its broadcast wake re-executes this poll on every
/// unrelated readiness transition. A set containing even one descriptor
/// without a wait queue keeps the generic waiter. `needs_rescan` is set only
/// by a provider that declares [`FileOps::poll_requires_rescan`]: hardware
/// polled without an interrupt, the one case where no wake exists at all.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ReadinessArms {
    pub(crate) any_ready: bool,
    pub(crate) all_armed: bool,
    pub(crate) needs_rescan: bool,
}

impl ReadinessArms {
    /// No registration was possible: the legacy (non-own-stack) execution
    /// model has no stackful waker to queue. That model cannot promise a wake
    /// from any provider, so its infinite park keeps the bounded rescan.
    const NONE: Self = Self {
        any_ready: false,
        all_armed: false,
        needs_rescan: true,
    };
}

/// Queue this task on every polled file's wait queue (`FileOps::arm_readiness`,
/// Linux `poll_wait`), keyed by its task id. `any_ready` reports that some
/// provider found itself ready while arming, in which case it did NOT stay
/// registered. `all_armed` distinguishes a fully durable set from a mixed set
/// that still needs the generic wake path.
///
/// Arming runs outside the fd-table lock on the files `poll_scan` polls (see
/// [`resolve_poll_files`]): a provider's arm may take its own locks or poll a
/// nested epoll, and the teardown must find the same files after a sibling
/// thread's `close()`.
pub(crate) fn arm_readiness_cells(
    task_id: u64,
    fds: &[PollFd],
    waker: &core::task::Waker,
) -> ReadinessArms {
    let mut any_ready = false;
    let mut all_armed = true;
    let mut needs_rescan = false;
    for at in (0..fds.len()).step_by(POLL_CHUNK) {
        let files = resolve_poll_files(task_id, fds, at);
        for (pfd, slot) in fds[at..].iter().zip(files.iter()) {
            if pfd.fd < 0 {
                continue;
            }
            let Some((ops, _)) = slot else {
                // Closed with no held file: `poll_scan` reports POLLNVAL and
                // the poll returns before it can park.
                all_armed = false;
                continue;
            };
            let interest = (pfd.events as u32) | POLL_ERR | POLL_HUP | POLL_NVAL;
            match ops.arm_readiness(task_id, interest, waker) {
                Some(poll) => {
                    if poll.is_ready() {
                        any_ready = true;
                    }
                }
                None => {
                    all_armed = false;
                    needs_rescan |= ops.poll_requires_rescan();
                }
            }
        }
    }
    ReadinessArms {
        any_ready,
        all_armed,
        needs_rescan,
    }
}

/// Remove this task's registration from every polled file's wait queue.
/// Called on every non-park return (ready / timeout / EINTR) so a woken-but-
/// returned poll leaves no stale waiter behind (Linux `poll_freewait`).
fn disarm_readiness_cells(task_id: u64, fds: &[PollFd]) {
    for at in (0..fds.len()).step_by(POLL_CHUNK) {
        let files = resolve_poll_files(task_id, fds, at);
        for (pfd, slot) in fds[at..].iter().zip(files.iter()) {
            if pfd.fd < 0 {
                continue;
            }
            if let Some((ops, _)) = slot {
                ops.disarm_readiness(task_id);
            }
        }
    }
}

/// How a blocking poll's registering pass ended.
pub(crate) enum ArmedScan {
    /// The post-registration scan found `n` ready descriptors; every
    /// registration has already been removed.
    Ready(usize),
    /// Nothing is ready and the waiters stay queued; park with these arms.
    Park(ReadinessArms),
}

/// Bound on re-registration passes when a provider arm keeps reporting ready
/// while the provider's own poll delivers nothing (see [`arm_then_scan`]).
const ARM_RETRY_PASSES: usize = 4;

/// `do_poll`'s order: queue on every file's wait queue FIRST, then compute
/// each file's readiness. A producer publishes its state and then wakes the
/// queue; either the scan below sees the published state, or the wake finds
/// this task queued. There is no third outcome, so no timer is needed to
/// recover a wake that landed between a first look and the registration.
///
/// The scan runs on the same files the arm used (`resolve_poll_files`) and
/// reuses `poll_scan`, so a ready result is acknowledged exactly as the
/// ordinary return path acknowledges it.
///
/// A provider arm that reports ready did not register. If the scan then finds
/// nothing, another consumer drained the source between the two looks; the
/// next pass registers against the drained level. A provider that reports a
/// ready arm its own poll never delivers on every pass disagrees with itself
/// — a provider bug. Rather than park unregistered on it, the set parks on
/// the generic waiter with a bounded rescan and says so on the console.
pub(crate) fn arm_then_scan(
    task_id: u64,
    fds: &mut [PollFd],
    waker: &core::task::Waker,
) -> ArmedScan {
    for _ in 0..ARM_RETRY_PASSES {
        let arms = arm_readiness_cells(task_id, fds, waker);
        let n = poll_scan(task_id, fds);
        if n != 0 {
            disarm_readiness_cells(task_id, fds);
            return ArmedScan::Ready(n);
        }
        if !arms.any_ready {
            return ArmedScan::Park(arms);
        }
    }
    note_arm_scan_disagreement(task_id, fds);
    ArmedScan::Park(ReadinessArms {
        any_ready: false,
        all_armed: false,
        needs_rescan: true,
    })
}

/// Report a provider whose arm says ready while its poll delivers nothing.
/// Rate-limited: one line per 2^10 occurrences after the first eight.
#[cold]
fn note_arm_scan_disagreement(task_id: u64, fds: &[PollFd]) {
    use core::fmt::Write as _;
    use core::sync::atomic::{AtomicU64, Ordering};
    static SEEN: AtomicU64 = AtomicU64::new(0);
    let n = SEEN.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 8 && n % 1024 != 0 {
        return;
    }
    let _ = write!(
        narf_console::ConsoleOnlyWriter,
        "poll: tid={task_id} provider arm reports ready but poll finds nothing (#{n}); fds=["
    );
    for pfd in fds.iter().take(16) {
        let _ = write!(
            narf_console::ConsoleOnlyWriter,
            "{}:{:#x} ",
            pfd.fd,
            pfd.events
        );
    }
    let _ = writeln!(narf_console::ConsoleOnlyWriter, "]");
}

/// Result of the kernel-buffer poll wait used by select/pselect. `deadline_ns`
/// is the original absolute deadline and lets the raw syscall write the
/// remaining timeout back exactly as Linux does.
pub(crate) enum KernelPollWait {
    Ready {
        deadline_ns: Option<u64>,
    },
    TimedOut {
        deadline_ns: Option<u64>,
    },
    Interrupted {
        deadline_ns: Option<u64>,
    },
    /// The files of the set cannot be held for the wait.
    OutOfMemory {
        deadline_ns: Option<u64>,
    },
    /// The task was parked after its RIP was rewound. The syscall must return
    /// without copying result sets or restoring a temporary signal mask; it
    /// will be re-entered on wake.
    Parked,
}

/// Complete a park prepared by [`poll_wait_kernel`]. Keeping the scheduler
/// handoff separate lets select persist its entry-time kernel snapshot before
/// a legacy yield hook (which does not return) transfers control.
pub(crate) fn complete_kernel_poll_park(ctx: &mut dyn TrapContext) {
    let Some(uctx_ptr) = crate::user_task::current_user_task() else {
        return;
    };
    if narf_scheduler::stackful::user_own_stack_enabled() {
        crate::handlers::own_stack_block(ctx);
        return;
    }
    if let Some(yield_hook) = crate::user_task::yield_hook() {
        // SAFETY: poll_wait_kernel prepared the current live UserTaskCtx and
        // the legacy scheduler hook transfers control without returning.
        unsafe { yield_hook(uctx_ptr) }
    }
}

fn finish_kernel_poll_wait(task_id: u64, fds: &[PollFd], uctx: &crate::user_task::UserTaskCtx) {
    use core::sync::atomic::Ordering;
    disarm_readiness_cells(task_id, fds);
    uctx.sleep_deadline_ns.store(0, Ordering::Release);
    uctx.blocking_deadline_ns.store(0, Ordering::Release);
    uctx.net_io_wait.store(false, Ordering::Release);
    clear_poll_wait_record(task_id, uctx);
}

/// Poll a kernel-owned fd array with nanosecond timeout precision and the same
/// interruptible park/re-execution machinery as poll(2). This exists so
/// select/pselect do not fall back to the old busy-spin `do_poll` path.
///
/// `timeout_ns == None` means infinite, `Some(0)` is nonblocking, and any
/// other value is a relative duration on first entry. The absolute deadline
/// is persisted in `UserTaskCtx::blocking_deadline_ns` across RIP rewinds.
pub(crate) fn poll_wait_kernel(
    ctx: &mut dyn TrapContext,
    task_id: u64,
    fds: &mut [PollFd],
    timeout_ns: Option<u64>,
    syscall_no: u32,
) -> KernelPollWait {
    use core::sync::atomic::Ordering;

    let now = narf_scheduler::narf_time::monotonic_ns();
    let uctx_opt = crate::user_task::current_user_task();
    let deadline_ns = match (timeout_ns, uctx_opt) {
        (None, _) => None,
        (Some(0), _) => Some(0),
        (Some(duration), Some(p)) => {
            // SAFETY: current_user_task returns the live context for this trap.
            let uctx = unsafe { &*p };
            let persisted = uctx.blocking_deadline_ns.load(Ordering::Acquire);
            let deadline = if persisted != 0 {
                persisted
            } else {
                let deadline = now.saturating_add(duration);
                uctx.blocking_deadline_ns.store(deadline, Ordering::Release);
                deadline
            };
            Some(deadline)
        }
        (Some(duration), None) => Some(now.saturating_add(duration)),
    };

    // Kernel-test/early-boot fallback: there is no schedulable user context,
    // so retain exact readiness/deadline/signal semantics by cooperatively
    // pumping. Production userspace always has a UserTaskCtx and takes the
    // park path below.
    let Some(uctx_ptr) = uctx_opt else {
        loop {
            let ready = poll_scan(task_id, fds);
            if ready != 0 {
                return KernelPollWait::Ready { deadline_ns };
            }
            let now = narf_scheduler::narf_time::monotonic_ns();
            if deadline_ns.is_some_and(|d| d == 0 || now >= d) {
                return KernelPollWait::TimedOut { deadline_ns };
            }
            if crate::handlers::has_interrupting_signal(task_id) {
                ctx.set_return(to_ret(EINTR));
                if let Some(hook) = crate::signal_delivery_hook() {
                    let _ = hook(ctx, syscall_no);
                }
                return KernelPollWait::Interrupted { deadline_ns };
            }
            narf_scheduler::sleep_pumps::run();
            core::hint::spin_loop();
        }
    };

    // SAFETY: current_user_task returned this live context for the trap.
    let uctx = unsafe { &*uctx_ptr };
    uctx.net_io_wait.store(false, Ordering::Release);
    uctx.durable_io_wait.store(false, Ordering::Release);
    uctx.epoll_park_gen
        .store(narf_net::readiness::generation(), Ordering::Release);
    uctx.signal_park_gen.store(
        crate::handlers::signal_raise_generation(task_id),
        Ordering::Release,
    );
    match deadline_ns {
        None => uctx.sleep_deadline_ns.store(u64::MAX, Ordering::Release),
        Some(0) => uctx.sleep_deadline_ns.store(0, Ordering::Release),
        Some(deadline) => {
            // `do_select` / `do_poll`: `select_estimate_accuracy(end_time)`.
            uctx.note_select_timeout(deadline, now, crate::handlers::nice_of_task(task_id));
            uctx.sleep_deadline_ns.store(deadline, Ordering::Release)
        }
    }

    // Snapshot the net readiness generation (kept for the epoll snapshot
    // convention). The non-epoll `net_io_wait` park no longer consults it: after
    // registering, it authoritatively re-checks THIS waiter's own installed poll
    // files (`installed_poll_files_ready`), which is exact per-fd — so a racing
    // `notify` cannot be lost and unrelated fd activity cannot spin it.
    uctx.epoll_park_gen
        .store(narf_net::readiness::generation(), Ordering::Release);
    if install_poll_files(task_id, fds).is_err() {
        finish_kernel_poll_wait(task_id, fds, uctx);
        return KernelPollWait::OutOfMemory { deadline_ns };
    }
    let ready = poll_scan(task_id, fds);
    if ready != 0 {
        finish_kernel_poll_wait(task_id, fds, uctx);
        return KernelPollWait::Ready { deadline_ns };
    }

    let now = narf_scheduler::narf_time::monotonic_ns();
    if deadline_ns.is_some_and(|d| d == 0 || now >= d) {
        finish_kernel_poll_wait(task_id, fds, uctx);
        return KernelPollWait::TimedOut { deadline_ns };
    }

    // Linux checks deliverable signals after its readiness scan, so a ready
    // fd wins over an otherwise simultaneous signal.
    if crate::handlers::has_interrupting_signal(task_id) {
        ctx.set_return(to_ret(EINTR));
        if let Some(hook) = crate::signal_delivery_hook() {
            let _ = hook(ctx, syscall_no);
        }
        finish_kernel_poll_wait(task_id, fds, uctx);
        return KernelPollWait::Interrupted { deadline_ns };
    }

    let Some(_yield_hook) = crate::user_task::yield_hook() else {
        // A userspace context without a scheduler hook can only occur during
        // early bring-up. Keep pumping rather than incorrectly returning 0.
        loop {
            let ready = poll_scan(task_id, fds);
            if ready != 0 {
                finish_kernel_poll_wait(task_id, fds, uctx);
                return KernelPollWait::Ready { deadline_ns };
            }
            let now = narf_scheduler::narf_time::monotonic_ns();
            if deadline_ns.is_some_and(|d| now >= d) {
                finish_kernel_poll_wait(task_id, fds, uctx);
                return KernelPollWait::TimedOut { deadline_ns };
            }
            if crate::handlers::has_interrupting_signal(task_id) {
                ctx.set_return(to_ret(EINTR));
                if let Some(hook) = crate::signal_delivery_hook() {
                    let _ = hook(ctx, syscall_no);
                }
                finish_kernel_poll_wait(task_id, fds, uctx);
                return KernelPollWait::Interrupted { deadline_ns };
            }
            narf_scheduler::sleep_pumps::run();
            core::hint::spin_loop();
        }
    };

    // `do_select`: queue on every file, then compute readiness (see
    // `arm_then_scan`).
    let arms = if let Some(waker) = narf_scheduler::stackful::current_stackful_waker() {
        match arm_then_scan(task_id, fds, &waker) {
            ArmedScan::Ready(_) => {
                finish_kernel_poll_wait(task_id, fds, uctx);
                return KernelPollWait::Ready { deadline_ns };
            }
            ArmedScan::Park(arms) => arms,
        }
    } else {
        ReadinessArms::NONE
    };

    uctx.net_io_wait.store(true, Ordering::Release);
    // Not an epoll park: route the park recheck to THIS poll set, never to
    // an epoll fd an earlier interrupted epoll_wait left recorded.
    uctx.epoll_wait_fd.store(0, Ordering::Release);
    uctx.durable_io_wait
        .store(arms.all_armed, Ordering::Release);
    record_poll_wait(uctx, fds);
    let wake_deadline = poll_wake_deadline(
        task_id,
        fds,
        uctx.sleep_deadline_ns.load(Ordering::Acquire),
        now,
        arms,
    );
    uctx.sleep_deadline_ns
        .store(wake_deadline, Ordering::Release);
    ctx.set_rip(ctx.rip().wrapping_sub(2));
    // SAFETY: this is the current task's live context and the scheduler owns
    // the subsequent state transition.
    unsafe {
        ctx.save_user_state(uctx.state.get() as *mut u8);
        *uctx.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
    }
    KernelPollWait::Parked
}

/// Whether `task` is back in a poll of `nfds` entries that it waited in:
/// `do_sys_poll` looks at RLIMIT_NOFILE once, as the call starts.
fn poll_resumes(task: u64, nfds: usize) -> bool {
    crate::task::task_get_local(task).is_some_and(|t| t.poll_files.lock().len() == nfds)
}

fn poll_common(ctx: &mut dyn TrapContext, ptr: *mut u8, nfds: u32, timeout_ns: Option<u64>) {
    use core::sync::atomic::Ordering;
    // `fs/select.c::do_sys_poll` answers an over-large nfds with -EINVAL and a
    // faulting `struct pollfd[]` with -EFAULT. The old `-1` sentinel reached
    // userspace as EPERM, an errno poll(2) never returns, so a caller could
    // neither retry nor degrade on it.

    let task = current_task_id();
    if u64::from(nfds) > crate::handlers::task_nofile_limit(task)
        && !poll_resumes(task, nfds as usize)
    {
        ctx.set_return(to_ret(EINVAL));
        return;
    }
    let nfds = nfds as usize;

    // `poll(NULL, 0, timeout)` is legal, and its WAIT is real: `do_sys_poll`
    // has no fds to watch, so it simply sleeps on the timeout and returns 0
    // when that expires — or blocks until a signal when the timeout is
    // indefinite. Returning 0 at once for `timeout < 0` is wrong twice over:
    // poll(2) returns 0 only when a timeout has expired, and there is no
    // timeout here to expire. Busy-spinning a whole core for a finite one is
    // not wrong, but it is a core.
    //
    // Both are avoided by taking the ordinary park below with an empty set.
    // The only thing nfds == 0 must still skip is the pointer work: the
    // caller typically passes NULL, which `validate_user_range` rightly
    // rejects, and there is nothing to parse or write back either way
    // (`write_pollfds` over an empty slice writes nothing).
    let mut fds = if nfds == 0 {
        Vec::new()
    } else {
        // Validate the whole `struct pollfd[nfds]` before touching a byte of
        // it.
        //
        // This is the one thing `parse_pollfds` / `write_pollfds` cannot do
        // for themselves: the import and the writeback run through the
        // fault-guarded copy, which re-validates the range, but only this
        // check rejects a kernel-half pointer before the copy's SMAP
        // bracket makes a mapped kernel page silently readable/writable.
        // The old comment here asserted "user pointer in the active AS"
        // and nothing checked it, which made `revents` — two bytes
        // written at `ptr + i*8 + 6` for every `i` — an arbitrary kernel
        // write, and the parse an arbitrary kernel read. `poll(2)` and
        // `ppoll(2)` take no credential, so unlike the `bpf(2)` gadget
        // of the same class this was reachable by any task.
        //
        // One check covers both directions: the parse reads
        // `[ptr, ptr + nfds*8)` and every write lands inside it. `nfds` is
        // already bounded above, so the multiply cannot wrap, and
        // `validate_user_range` rejects an out-of-range end (kernel half,
        // canonical hole, end-overflow). A null base is refused by
        // `parse_pollfds`' null check, and an in-range but unmapped
        // address is reported -EFAULT by the guarded copy, not here.
        let Some(bytes) = nfds.checked_mul(8) else {
            ctx.set_return(to_ret(EINVAL));
            return;
        };
        if crate::handlers::validate_user_range(ptr as u64, bytes).is_err() {
            ctx.set_return(to_ret(EFAULT));
            return;
        }

        // SAFETY: the range was just validated as `nfds * 8` bytes wholly
        // inside the user half, which is exactly the contract
        // `parse_pollfds` documents.
        match unsafe { parse_pollfds(ptr, nfds) } {
            Ok(v) => v,
            Err(errno) => {
                ctx.set_return(to_ret(errno));
                return;
            }
        }
    };

    let uctx_opt = crate::user_task::current_user_task();

    // A blocking wait PARKS instead of busy-spinning — that frees the
    // cooperative own-stack CPU. Busy-polling pins the core at 100% and, since
    // the spin only drives kernel `sleep_pump`s (never yielding to same-CPU
    // user tasks), starves every peer: a compositor looping poll() over
    // {wayland, DRM, input, dbus, ...} otherwise wedges the whole session.
    //
    // Every file whose readiness can change has a wait queue: `arm_readiness`
    // queues this task on it and the producer wakes it after publishing (the
    // Linux `->poll` + `poll_wait` contract), so the park is revived by the
    // file itself, never by a periodic rescan. The only exception is a provider
    // that declares `poll_requires_rescan` (polled hardware with no interrupt);
    // see `poll_wake_deadline`. A closed fd is caught by `poll_scan`'s POLLNVAL
    // on the first pass below (immediate return, no park). Only a non-blocking
    // poll or one with no task context (early boot) still takes the one-shot
    // busy path.
    let can_park = timeout_ns != Some(0) && uctx_opt.is_some();
    if !can_park {
        #[cfg(feature = "syscall-trace")]
        if timeout_ns != Some(0) && uctx_opt.is_none() {
            crate::syscall::syscall_trace_account_park(
                crate::syscall::SyscallTraceParkEvent::NoContext,
            );
        }
        let deadline_ns = timeout_ns.map(|duration| {
            if duration == 0 {
                0
            } else {
                narf_scheduler::narf_time::monotonic_ns().saturating_add(duration)
            }
        });
        let n = do_poll_until(task, &mut fds, deadline_ns);
        finish_poll(ctx, ptr, &fds, Ok(n));
        return;
    }

    // ── Park path. Mirrors `epoll_wait_common`. ──
    // SAFETY: `current_user_task()` returned Some, checked in `can_park`.
    let uctx_ptr = uctx_opt.unwrap();

    // Reset net-I/O-wait + snapshot the readiness generation BEFORE the scan so
    // a `notify` racing our scan→park window is caught by the park routine's
    // lost-wake guard. Re-armed every cycle (the syscall re-executes on wake).
    // SAFETY: in-flight task's UserTaskCtx, live for this trap; atomics.
    unsafe {
        (*uctx_ptr).net_io_wait.store(false, Ordering::Release);
        (*uctx_ptr).durable_io_wait.store(false, Ordering::Release);
        (*uctx_ptr)
            .epoll_park_gen
            .store(narf_net::readiness::generation(), Ordering::Release);
        // Same scan→register lost-wake guard for a parked signalfd (see
        // UserTaskCtx::signal_park_gen): snapshot the raise generation before
        // the scan so a signal raised in the window is caught by the park.
        (*uctx_ptr).signal_park_gen.store(
            crate::handlers::signal_raise_generation(task),
            Ordering::Release,
        );
    }

    // Park deadline. `blocking_deadline_ns` persists across the RIP-rewind
    // re-executions so a finite timeout detects expiry instead of re-arming
    // now+timeout forever (the scheduler clears `sleep_deadline_ns` on expiry).
    let deadline_ns: Option<u64> = {
        // SAFETY: as above.
        let uctx = unsafe { &*uctx_ptr };
        if let Some(duration) = timeout_ns {
            let persisted = uctx.blocking_deadline_ns.load(Ordering::Acquire);
            let now = narf_scheduler::narf_time::monotonic_ns();
            let d = if persisted != 0 {
                persisted
            } else {
                let d = now.saturating_add(duration);
                uctx.blocking_deadline_ns.store(d, Ordering::Release);
                d
            };
            // `do_poll`: the timeout's slack is `select_estimate_accuracy`.
            uctx.note_select_timeout(
                d,
                now,
                crate::handlers::nice_of_task(crate::handlers::current_task_id()),
            );
            uctx.sleep_deadline_ns.store(d, Ordering::Release);
            Some(d)
        } else {
            // Infinite wait.
            uctx.sleep_deadline_ns.store(u64::MAX, Ordering::Release);
            None
        }
    };

    // Resolve the fd set ONCE for this blocking poll and hold the files for
    // the whole call, so a sibling thread's close() cannot turn it into a
    // POLLNVAL return (Linux `do_sys_poll`). No-op on a park re-execution.
    if let Err(errno) = install_poll_files(task, &fds) {
        // SAFETY: `current_user_task()` returned Some, checked in `can_park`.
        unsafe {
            (*uctx_ptr).sleep_deadline_ns.store(0, Ordering::Release);
            (*uctx_ptr).blocking_deadline_ns.store(0, Ordering::Release);
        }
        ctx.set_return(to_ret(errno));
        return;
    }

    // One readiness pass. Count it: this is the park path's own readiness
    // question, and the stall watchdog compares its answer against this
    // task's (see `UserTaskCtx::dbg_poll_scans`). A parked poller whose
    // scan count climbs while the watchdog still sees a ready fd is
    // re-asking and getting a different answer; one whose count is frozen
    // is not re-executing at all.
    // SAFETY: `current_user_task()` returned Some, checked in `can_park`.
    unsafe {
        (*uctx_ptr).dbg_poll_scans.fetch_add(1, Ordering::Relaxed);
    }
    let ready = poll_scan(task, &mut fds);
    // DIAG (syscall-trace): for a trace target, log the polled fd set + each
    // fd's events/revents so a poll that churns (re-executes with ready==0
    // forever, woken by the notify(0) herd) can be attributed to WHICH fd
    // never becomes level-ready — the lost-wake fd. Throttled: first few, then
    // sparse, so a busy re-execution loop does not itself flood the console.
    #[cfg(feature = "syscall-trace")]
    if ready == 0 && crate::syscall::syscall_trace_target_task() {
        use core::fmt::Write as _;
        static POLLDIAG_N: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
        let n = POLLDIAG_N.fetch_add(1, Ordering::Relaxed) + 1;
        if n <= 8 || n % 8192 == 0 {
            let _ = write!(
                narf_console::ConsoleOnlyWriter,
                "POLLDIAG t={task} #{n} fds=["
            );
            for pfd in fds.iter().take(16) {
                let _ = write!(
                    narf_console::ConsoleOnlyWriter,
                    "{}:ev{:#x}:re{:#x} ",
                    pfd.fd,
                    pfd.events,
                    pfd.revents
                );
            }
            let _ = writeln!(narf_console::ConsoleOnlyWriter, "]");
        }
    }
    if ready > 0 {
        // A re-execution that found readiness: tear down any cell arm from the
        // prior park before returning.
        disarm_readiness_cells(task, &fds);
        // SAFETY: as above.
        unsafe {
            (*uctx_ptr).sleep_deadline_ns.store(0, Ordering::Release);
            (*uctx_ptr).blocking_deadline_ns.store(0, Ordering::Release);
            clear_poll_wait_record(task, &*uctx_ptr);
        }
        finish_poll(ctx, ptr, &fds, Ok(ready));
        return;
    }

    // Finite timeout already elapsed across re-executions → return 0.
    if let Some(d) = deadline_ns {
        if d != u64::MAX && narf_scheduler::narf_time::monotonic_ns() >= d {
            disarm_readiness_cells(task, &fds);
            // SAFETY: as above.
            unsafe {
                (*uctx_ptr).sleep_deadline_ns.store(0, Ordering::Release);
                (*uctx_ptr).blocking_deadline_ns.store(0, Ordering::Release);
                clear_poll_wait_record(task, &*uctx_ptr);
            }
            finish_poll(ctx, ptr, &fds, Ok(0));
            return;
        }
    }

    // Park: register the net-I/O waker + a timer fallback, re-execute on wake.
    if let Some(hook) = crate::user_task::yield_hook() {
        #[cfg(feature = "syscall-trace")]
        crate::syscall::syscall_trace_account_park(crate::syscall::SyscallTraceParkEvent::Enter);
        // A pending unblocked signal interrupts the wait with -EINTR. The
        // return value goes in BEFORE delivery: the handler frame saves the
        // registers as they are now, and sigreturn restores exactly those —
        // set after, the caller got the syscall number back instead.
        if crate::handlers::has_interrupting_signal(task) {
            finish_poll(ctx, ptr, &fds, Err(EINTR));
            if let Some(h) = crate::signal_delivery_hook() {
                let _ = h(ctx, crate::Syscall::Poll.raw());
            }
            disarm_readiness_cells(task, &fds);
            // SAFETY: clearing this task's own park deadlines.
            unsafe {
                (*uctx_ptr).sleep_deadline_ns.store(0, Ordering::Release);
                (*uctx_ptr).blocking_deadline_ns.store(0, Ordering::Release);
                clear_poll_wait_record(task, &*uctx_ptr);
            }
            return;
        }
        // `do_poll`: queue this task on every polled file's wait queue, THEN
        // compute readiness (`arm_then_scan`). A producer that publishes and
        // wakes in the gap since the scan above is either seen by that second
        // scan or finds this task queued — no recheck timer recovers it.
        let arms = if let Some(w) = narf_scheduler::stackful::current_stackful_waker() {
            match arm_then_scan(task, &mut fds, &w) {
                ArmedScan::Ready(n) => {
                    // SAFETY: clearing this task's own park deadlines.
                    unsafe {
                        (*uctx_ptr).sleep_deadline_ns.store(0, Ordering::Release);
                        (*uctx_ptr).blocking_deadline_ns.store(0, Ordering::Release);
                        clear_poll_wait_record(task, &*uctx_ptr);
                    }
                    finish_poll(ctx, ptr, &fds, Ok(n));
                    return;
                }
                ArmedScan::Park(arms) => arms,
            }
        } else {
            ReadinessArms::NONE
        };
        // SAFETY: in-flight task's UserTaskCtx; we park exactly this task.
        unsafe {
            let uc = &*uctx_ptr;
            uc.net_io_wait.store(true, Ordering::Release);
            // Not an epoll park (see `poll_wait_kernel`).
            uc.epoll_wait_fd.store(0, Ordering::Release);
            uc.durable_io_wait.store(arms.all_armed, Ordering::Release);
            // Record the parked fd set for the stall watchdog (the poll twin
            // of `epoll_wait_fd`) so a wedged poller's readiness can be
            // re-evaluated from the watchdog tick. Refreshed on every
            // re-execution; cleared on every return path.
            record_poll_wait(uc, &fds);
            uc.poll_fds_ptr.store(ptr as u64, Ordering::Release);
            let wake_deadline = poll_wake_deadline(
                task,
                &fds,
                uc.sleep_deadline_ns.load(Ordering::Acquire),
                narf_scheduler::narf_time::monotonic_ns(),
                arms,
            );
            uc.sleep_deadline_ns.store(wake_deadline, Ordering::Release);
            // Rewind RIP over the 2-byte syscall so we re-execute poll on wake.
            ctx.set_rip(ctx.rip().wrapping_sub(2));
            ctx.save_user_state(uc.state.get() as *mut u8);
            *uc.exit_reason.get() = crate::user_task::EXIT_REASON_YIELDED;
            if narf_scheduler::stackful::user_own_stack_enabled() {
                crate::handlers::own_stack_block(ctx);
                return;
            }
            hook(uctx_ptr);
        }
        // unreachable
    }

    // No yield hook (early boot): can't block — report nothing ready.
    #[cfg(feature = "syscall-trace")]
    crate::syscall::syscall_trace_account_park(crate::syscall::SyscallTraceParkEvent::NoHook);
    finish_poll(ctx, ptr, &fds, Ok(0));
}
