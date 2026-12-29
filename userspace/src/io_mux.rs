// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! I/O multiplexing primitives — eventfd, timerfd, signalfd, plus
//! the per-task epoll interest-list table.
//!
//! Each event-style fd is a `FileOps` impl that lives in the same
//! per-task fd table as everything else. `poll_readiness()` is the
//! shared probe — sys_poll / sys_epoll_wait walk the listed fds,
//! call this on each, OR the bits, return matches.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::{FileOps, FsError, FsFuture, Mode, Stat, POLL_IN, POLL_OUT};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;

// ── eventfd ─────────────────────────────────────────────────────

/// `eventfd(2)` — a kernel-side u64 counter exposed as an fd. Each
/// `read` returns 8 bytes (the counter; resets to 0 by default;
/// EFD_SEMAPHORE mode decrements by 1). Each `write` (8 bytes)
/// adds the value. Readable when the counter is non-zero; writable
/// when adding the new value would not overflow u64::MAX.
#[derive(Debug)]
pub struct EventFd {
    counter: AtomicU64,
    semaphore: bool,
    /// `eventfd_ctx::id`, shown as `eventfd-id:` in fdinfo.
    id: u32,
    /// `eventfd_ctx::wqh`: poll/epoll waiters and blocking readers/writers
    /// register here and then compute the level from `counter`; every counter
    /// change wakes it afterwards (see [`EventFd::sync_readiness`]).
    ///
    /// There is deliberately no cached level. A cell mirroring the counter was
    /// reconciled by loading the counter and then publishing under the cell
    /// lock, so concurrent writers and a reader (a GLib/Qt wakeup eventfd is
    /// written from many threads) could publish in the opposite order and
    /// leave the cell "readable" over an empty counter: every poll arm then
    /// disagreed with the poll scan, and a blocking read re-executed into
    /// EAGAIN until the next write.
    wait: narf_lib::readiness::WaitQueue,
}

pub const EFD_SEMAPHORE: u32 = 1;

impl EventFd {
    pub fn new(initval: u64, flags: u32) -> TcbArc<Self> {
        TcbArc::new(Self {
            counter: AtomicU64::new(initval),
            semaphore: (flags & EFD_SEMAPHORE) != 0,
            id: NEXT_EVENTFD_ID.fetch_add(1, Ordering::Relaxed),
            wait: narf_lib::readiness::WaitQueue::new(),
        })
    }

    /// The value of an eventfd write: exactly eight bytes, as Linux
    /// `eventfd_write` requires (`count != sizeof(ucnt)` is `-EINVAL`).
    fn write_value(buf: &[u8]) -> Option<u64> {
        Some(u64::from_le_bytes(buf.try_into().ok()?))
    }

    /// Linux `ULLONG_MAX - ctx->count > ucnt`: the counter never passes
    /// `ULLONG_MAX - 1`.
    fn fits(count: u64, add: u64) -> bool {
        u64::MAX - count > add
    }

    /// `wake_up_locked_poll(&ctx->wqh, event)`: after a counter change, wake
    /// the waiters for `event` (POLL_IN after a write, POLL_OUT after a read)
    /// if the counter now satisfies it. Every write wakes, readable already or
    /// not, so an EPOLLET consumer sees each one as Linux's does.
    fn sync_readiness(&self, event: u32, _same_level_event: bool) {
        let bits = event & self.poll_readiness();
        if bits != 0 {
            self.wait.wake(bits);
        }
    }
}

impl FileOps for EventFd {
    /// Explicit FRAME declaration: syscall-object state is shared FRAME core. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }

    /// Lets `eventfd_ctx_fdget` callers tell an eventfd from any other file.
    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    fn signal_eventfd(&self) -> bool {
        // Linux fs/eventfd.c eventfd_signal_mask permits ULLONG_MAX.
        // A saturated kernel signal is still a readable/error wake.
        let _ = self
            .counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1));
        self.sync_readiness(POLL_IN | narf_filesystem::POLL_ERR, true);
        true
    }

    /// Linux `eventfd2` creates its file with `anon_inode_getfile_fmode("[eventfd]")`: every such file shares the ONE `anon_inodefs` inode
    /// (`fs/anon_inodes.c::anon_inode_inode`), so all of them report the
    /// same `(st_dev, st_ino)`.
    fn ino(&self) -> u64 {
        narf_filesystem::inode_id::anon_inode().ino
    }
    fn anon_name(&self) -> Option<&'static str> {
        Some("[eventfd]")
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::inode_id::anon_inode().attrs()
    }

    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { self.read_now(buf) })
    }

    /// Linux `eventfd_read` and `eventfd_write` are plain calls; so are
    /// these, and `read(2)`/`write(2)` reach them without a future.
    fn sync_io(&self) -> bool {
        true
    }

    fn read_now(&self, buf: &mut [u8]) -> Result<usize, FsError> {
        if buf.len() < 8 {
            return Err(FsError::InvalidPath);
        }
        let (v, _was_saturated) = if self.semaphore {
            let mut cur = self.counter.load(Ordering::Acquire);
            loop {
                if cur == 0 {
                    // Linux fs/eventfd.c::eventfd_read — a zero counter is
                    // -EAGAIN, never 0. Ok(0) here would read as EOF to any
                    // consumer that did not also consult an opt-in.
                    return Err(FsError::WouldBlock);
                }
                match self.counter.compare_exchange_weak(
                    cur,
                    cur - 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break (1, cur >= u64::MAX - 1),
                    Err(observed) => cur = observed,
                }
            }
        } else {
            let cur = self.counter.swap(0, Ordering::AcqRel);
            if cur == 0 {
                return Err(FsError::WouldBlock);
            }
            (cur, cur >= u64::MAX - 1)
        };
        // Linux `wake_up_locked_poll(&ctx->wqh, EPOLLOUT)`: every read wakes
        // the tasks waiting to write, whose values may fit now.
        self.sync_readiness(POLL_OUT, false);
        buf[..8].copy_from_slice(&v.to_le_bytes());
        Ok(8)
    }

    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { self.write_now(buf) })
    }

    /// Linux `eventfd_write` (fs/eventfd.c): the count must be exactly
    /// eight bytes, `ULLONG_MAX` is refused, and a value that would take the
    /// counter past `ULLONG_MAX - 1` does not fit yet. That last case is
    /// `WouldBlock`: `EAGAIN` for `O_NONBLOCK`, otherwise the caller waits
    /// (see [`FileOps::arm_write_now`]) until a read makes room.
    fn write_now(&self, buf: &[u8]) -> Result<usize, FsError> {
        let Some(add) = Self::write_value(buf) else {
            return Err(FsError::InvalidPath);
        };
        // u64::MAX is the eventfd "overflow" sentinel; reject.
        if add == u64::MAX {
            return Err(FsError::InvalidPath);
        }
        let mut cur = self.counter.load(Ordering::Acquire);
        loop {
            if !Self::fits(cur, add) {
                return Err(FsError::WouldBlock);
            }
            match self.counter.compare_exchange_weak(
                cur,
                cur + add,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => cur = observed,
            }
        }
        // Wake the tasks waiting on THIS eventfd for input, readable already
        // or not: Linux `wake_up_locked_poll(&ctx->wqh, EPOLLIN)` runs on
        // every write, so an EPOLLET consumer sees each one. The wake is
        // targeted at this counter's own queue; nothing else in the system
        // is woken.
        self.sync_readiness(POLL_IN, cur != 0);
        Ok(8)
    }

    /// Linux `wait_event_interruptible_locked_irq(ctx->wqh, ULLONG_MAX -
    /// ctx->count > ucnt)`: sleep until this value fits. The condition is
    /// the writer's own, not `POLL_OUT`: a counter far below its limit is
    /// writable for poll and still has no room for a large enough value.
    /// Every read wakes the queue for `POLL_OUT`.
    fn arm_write_now(
        &self,
        id: u64,
        buf: &[u8],
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        let Some(add) = Self::write_value(buf).filter(|add| *add != u64::MAX) else {
            // Not a value this counter takes: let the retry report it.
            return Some(core::task::Poll::Ready(POLL_OUT));
        };
        Some(self.wait.arm(id, POLL_OUT, waker, || {
            if Self::fits(self.counter.load(Ordering::Acquire), add) {
                POLL_OUT
            } else {
                0
            }
        }))
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: narf_filesystem::FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }

    /// eventfd `write` fires `readiness::notify` (above), so a blocking poll
    /// over an eventfd can PARK instead of busy-spinning — the write wakes it.
    /// An empty eventfd read must WAIT, never report end-of-file.
    ///
    /// `read()` on an eventfd whose counter is 0 blocks on Linux, or returns
    /// EAGAIN on an O_NONBLOCK fd. It NEVER returns 0 — `read() == 0` means
    /// hangup, and eventfd is the wakeup primitive under every Qt/GLib event
    /// loop, so a phantom EOF there makes the loop treat its own wakeup
    /// channel as dead.
    ///
    /// The read op returns [`FsError::WouldBlock`] on an empty counter, which
    /// `sys_read` turns into a park or EAGAIN without re-classifying `Ok(0)`.
    fn nonblock_read_eagain(&self) -> bool {
        true
    }

    fn readiness_notifies(&self) -> bool {
        true
    }

    fn poll_readiness(&self) -> u32 {
        let count = self.counter.load(Ordering::Acquire);
        let mut bits = 0;
        if count > 0 {
            bits |= POLL_IN;
        }
        if count < u64::MAX - 1 {
            bits |= POLL_OUT;
        }
        if count == u64::MAX {
            bits |= narf_filesystem::POLL_ERR;
        }
        bits
    }

    /// `eventfd_poll`: `poll_wait(file, &ctx->wqh, wait)`, then the counter.
    fn arm_readiness(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        Some(self.wait.arm(id, interest, waker, || self.poll_readiness()))
    }

    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        Some(
            self.wait
                .arm_persistent(id, interest, waker, || self.poll_readiness()),
        )
    }

    fn disarm_readiness(&self, id: u64) -> bool {
        self.wait.disarm(id);
        true
    }

    /// `eventfd_show_fdinfo`: the counter, the fd's id and its mode.
    fn show_fdinfo(&self, out: &mut alloc::string::String) {
        use core::fmt::Write as _;
        let _ = write!(
            out,
            "eventfd-count: {:16x}\neventfd-id: {}\neventfd-semaphore: {}\n",
            self.counter.load(Ordering::Acquire),
            self.id,
            u8::from(self.semaphore),
        );
    }
}

/// `eventfd_ida`: the id each eventfd reports in its fdinfo.
static NEXT_EVENTFD_ID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

// ── timerfd ─────────────────────────────────────────────────────

/// `timerfd_create(2)` — a fd that becomes readable when a deadline
/// passes. `read` returns the number of expirations since the last
/// read (u64).
///
/// Linux `fs/timerfd.c`: the fd owns an hrtimer on its clock's base whose
/// callback (`timerfd_tmrproc`) counts the expiry and wakes pollers. Here the
/// callback runs in hard-IRQ context: it takes only the fd's IRQ-safe state
/// lock, forwards a periodic timer, and raises POLL_IN on the readiness cell
/// (IRQ-safe, releases no reference).
#[repr(C)]
pub struct TimerFd {
    /// First field: the callback recovers the fd from it (`container_of`).
    ///
    /// An alarm timer for an alarm clock. For CLOCK_REALTIME its clock is
    /// CLOCK_MONOTONIC while the value is a relative one: setting the former
    /// does not move that (`hrtimer_setup` with `HRTIMER_MODE_REL`).
    timer: narf_scheduler::narf_time::hrtimer::HrTimer,
    /// `clockid`: CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_BOOTTIME, or one of
    /// the alarm clocks.
    clockid: i32,
    state: IrqSafeSpinLock<TimerState>,
    readiness: narf_lib::readiness::Readiness,
}

impl core::fmt::Debug for TimerFd {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TimerFd")
            .field("clockid", &self.clockid)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct TimerState {
    /// Absolute deadline in the timer's clock (ns); 0 = disarmed. While
    /// `expired` is set it is the deadline that expired.
    next_fire_ns: u64,
    /// Re-arm interval in ns; 0 = one-shot.
    interval_ns: u64,
    /// Pending expirations not yet read out.
    expirations: u64,
    /// A periodic timer has expired and nobody has asked about it since, so
    /// it is not running (`timerfd_ctx::expired`). [`Self::restart`] counts
    /// the periods that pass meanwhile.
    expired: bool,
    /// The flags of the last `timerfd_settime` that succeeded, for fdinfo.
    settime_flags: u32,
    /// The fd is on [`CANCEL_LIST`].
    might_cancel: bool,
    /// `moffs`: CLOCK_REALTIME's lead over CLOCK_MONOTONIC when the fd was
    /// made or a cancellation last reported, `None` (`KTIME_MAX`) for one that
    /// is yet to be.
    moffs: Option<i64>,
}

/// `ktime_mono_to_real(0)`.
fn mono_to_real() -> i64 {
    use narf_scheduler::narf_time::hrtimer::{clock_base_offset, ClockId};
    clock_base_offset(ClockId::Realtime as usize)
}

/// A timerfd on [`CANCEL_LIST`].
#[derive(Debug)]
struct Cancelable(*const TimerFd);

// SAFETY: the pointer is followed only under the list's lock, and `TimerFd`,
// which is `Sync`, leaves the list before it goes.
unsafe impl Send for Cancelable {}

/// `cancel_list`: the timerfds set with TFD_TIMER_CANCEL_ON_SET. Lock order:
/// the list, then an fd's state.
static CANCEL_LIST: IrqSafeSpinLock<TcbChunks<Cancelable>> = IrqSafeSpinLock::new(TcbChunks::new());

/// `timerfd_clock_was_set`: CLOCK_REALTIME may have been set. Cancel the timers
/// that asked for it and wake whoever waits for them, which needs `expirations`
/// to be nonzero. From any context, a resume with interrupts off included.
fn timerfd_clock_was_set() {
    let moffs = Some(mono_to_real());
    for fd in CANCEL_LIST.lock().iter() {
        // SAFETY: on the list, so live while its lock is held.
        let tfd = unsafe { &*fd.0 };
        let mut s = tfd.state.lock();
        if s.moffs != moffs {
            s.moffs = None;
            s.expirations = s.expirations.saturating_add(1);
            // "wake_up_locked_poll(&ctx->wqh, EPOLLIN);"
            tfd.readiness.set_event(POLL_IN, 0, POLL_IN);
        }
    }
}

/// Have every step of CLOCK_REALTIME reach the timerfds.
pub(crate) fn install_clock_was_set_hook() {
    narf_scheduler::narf_time::hrtimer::set_clock_was_set_notifier(timerfd_clock_was_set);
}

impl TimerState {
    /// `timerfd_canceled`: whether the clock was set since the timer was. Says
    /// so once.
    fn canceled(&mut self) -> bool {
        if !self.might_cancel || self.moffs.is_some() {
            return false;
        }
        self.moffs = Some(mono_to_real());
        true
    }

    /// Whether the running timer's deadline has passed.
    fn due(&self, now: u64) -> bool {
        self.next_fire_ns != 0 && !self.expired && now >= self.next_fire_ns
    }

    /// `timerfd_triggered`: count the expiry the timer was armed for.
    fn trigger(&mut self) {
        self.expirations = self.expirations.saturating_add(1);
        if self.interval_ns == 0 {
            self.next_fire_ns = 0;
        } else {
            self.expired = true;
        }
    }

    /// `hrtimer_forward_now` for an expired periodic timer: count the periods
    /// that passed since and move the deadline after `now`. Returns the
    /// deadline the caller must start the timer for.
    ///
    /// If the clock was set back before the deadline nothing is counted and
    /// the same deadline is due again. The expiry that did happen stays
    /// counted; Linux subtracts it there, so a read returns 0 bytes.
    fn restart(&mut self, now: u64) -> Option<u64> {
        if !core::mem::take(&mut self.expired) {
            return None;
        }
        let (periods, next) = crate::posix_timer::forward(self.next_fire_ns, self.interval_ns, now);
        self.expirations = self.expirations.saturating_add(periods.saturating_sub(1));
        self.next_fire_ns = next;
        Some(next)
    }
}

/// `timerfd_tmrproc`: the fd's hrtimer expired.
///
/// As Linux's (`fs/timerfd.c`: `timerfd_tmrproc` → `timerfd_triggered`), it
/// counts the expiry, wakes the fd's wait queue (`wake_up_locked_poll(
/// &ctx->wqh, EPOLLIN)`, which runs `ep_poll_callback` for an epoll watching
/// it), and leaves a periodic timer stopped. `read` and `timerfd_gettime`
/// restart it: "We avoid doing it in the timer callback to avoid DoS attacks
/// specifying a very short timer period" (`timerfd_read_iter`). A callback
/// that restarted the timer kept the CPU in hard IRQ for as long as the
/// period was shorter than the callback.
///
/// It must not re-read the clock and re-check the deadline: the hrtimer core
/// decided the timer was due against the base time it sampled once
/// (`__hrtimer_run_queues`' `basenow`), and a wall-offset change in between
/// makes the re-read earlier than the deadline.
fn timerfd_tmrproc(
    t: &narf_scheduler::narf_time::hrtimer::HrTimer,
) -> narf_scheduler::narf_time::hrtimer::HrtimerRestart {
    use narf_scheduler::narf_time::hrtimer::HrtimerRestart;
    // SAFETY: only `TimerFd` uses this callback, and `timer` is the first
    // field of the repr(C) struct.
    let tfd = unsafe { &*(t as *const _ as *const TimerFd) };
    let mut s = tfd.state.lock();
    // Nothing to count if a `tick()` in task context already counted this
    // expiry, or if the timer was set or restarted while this callback waited
    // for the lock: it is queued again then, for a later deadline.
    if s.next_fire_ns != 0 && !s.expired && !t.is_queued() {
        s.trigger();
        // Published under the state lock, as `timerfd_triggered` does under
        // `ctx->wqh.lock`: a read draining concurrently then cannot
        // interleave its clear between this expiry's count and its
        // publication and leave the cell "readable" over zero expirations.
        tfd.readiness.set_event(POLL_IN, 0, POLL_IN);
    }
    HrtimerRestart::NoRestart
}

/// `include/uapi/linux/timerfd.h`.
pub(crate) const TFD_TIMER_ABSTIME: u32 = 1 << 0;
const TFD_TIMER_CANCEL_ON_SET: u32 = 1 << 1;
/// What `timerfd_settime` takes (`fs/timerfd.c`).
pub(crate) const TFD_SETTIME_FLAGS: u32 = TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET;

impl TimerFd {
    /// A timerfd on CLOCK_REALTIME, CLOCK_MONOTONIC or CLOCK_BOOTTIME.
    pub fn new(clock: narf_scheduler::narf_time::hrtimer::ClockId) -> TcbArc<Self> {
        use crate::posix_timer::{CLOCKID_BOOTTIME, CLOCKID_MONOTONIC, CLOCKID_REALTIME};
        use narf_scheduler::narf_time::hrtimer::ClockId;
        Self::with_clockid(match clock {
            ClockId::Realtime => CLOCKID_REALTIME,
            ClockId::Boottime => CLOCKID_BOOTTIME,
            _ => CLOCKID_MONOTONIC,
        })
    }

    /// `timerfd_create`, for a clock that it has checked.
    pub(crate) fn with_clockid(clockid: i32) -> TcbArc<Self> {
        use crate::posix_timer::{clock_base_of, is_alarm_clock};
        use narf_scheduler::narf_time::hrtimer::{HrTimer, HrtimerMode};
        let mode = match is_alarm_clock(clockid) {
            true => HrtimerMode::ABS_HARD.union(HrtimerMode::ALARM),
            false => HrtimerMode::ABS_HARD,
        };
        TcbArc::new(Self {
            timer: HrTimer::new(timerfd_tmrproc, clock_base_of(clockid), mode),
            clockid,
            state: IrqSafeSpinLock::new(TimerState {
                next_fire_ns: 0,
                interval_ns: 0,
                expirations: 0,
                expired: false,
                settime_flags: 0,
                might_cancel: false,
                moffs: Some(mono_to_real()),
            }),
            readiness: narf_lib::readiness::Readiness::new(0),
        })
    }

    /// `isalarm`.
    pub(crate) fn is_alarm(&self) -> bool {
        self.timer.is_alarm()
    }

    /// `timens_ktime_to_host`: the time `value` on the fd's clock that the
    /// current task gave, as the kernel's clock has it.
    pub(crate) fn time_to_host(&self, value: u64) -> u64 {
        crate::time_ns::ktime_to_host(crate::posix_timer::clock_base_of(self.clockid), value)
    }

    /// Current time of the timer's clock.
    pub fn now(&self) -> u64 {
        narf_scheduler::narf_time::hrtimer::clock_now(self.timer.clock())
    }

    /// Start the hrtimer for `deadline`. Called with the state lock held
    /// (lock order state → hrtimer base), so the timer is always queued for
    /// the deadline the state names.
    fn start(&self, deadline: u64) {
        use narf_scheduler::narf_time::hrtimer::{self, HrtimerMode};
        // SAFETY: the fd is Arc-allocated and Drop cancels the timer.
        unsafe { hrtimer::hrtimer_start_range_ns(&self.timer, deadline, 0, HrtimerMode::ABS) };
    }

    /// Set the timer for `value_ns` on the fd's clock (0 = disarm), then every
    /// `interval_ns` (0 = one-shot).
    pub fn arm(&self, value_ns: u64, interval_ns: u64) {
        // Cannot fail without TFD_TIMER_CANCEL_ON_SET.
        let _ = self.settime(TFD_TIMER_ABSTIME, value_ns, interval_ns);
    }

    /// `do_timerfd_settime`, after its checks: the old setting, as
    /// [`Self::current`] has it. `Canceled` if CLOCK_REALTIME was set since it
    /// was made with TFD_TIMER_CANCEL_ON_SET: the timer runs with the new one
    /// all the same.
    pub(crate) fn settime(
        &self,
        flags: u32,
        value_ns: u64,
        interval_ns: u64,
    ) -> Result<(u64, u64), FsError> {
        use crate::posix_timer::{clock_base_of, CLOCKID_REALTIME, CLOCKID_REALTIME_ALARM};
        use narf_scheduler::narf_time::hrtimer::{self, ClockId};
        let absolute = flags & TFD_TIMER_ABSTIME != 0;
        self.set_might_cancel(
            matches!(self.clockid, CLOCKID_REALTIME | CLOCKID_REALTIME_ALARM)
                && absolute
                && flags & TFD_TIMER_CANCEL_ON_SET != 0,
        );
        // Stop the timer and wait out its callback, which takes the state lock:
        // an expiry of the old setting can no longer count.
        let mut s = loop {
            let s = self.state.lock();
            if hrtimer::hrtimer_try_to_cancel(&self.timer) >= 0 {
                break s;
            }
            drop(s);
            narf_lib::sync::service_masked_spin();
            core::hint::spin_loop();
        };
        let now = self.now();
        let _ = s.restart(now);
        let old = (s.next_fire_ns.saturating_sub(now), s.interval_ns);

        self.timer.set_clock(match self.clockid {
            CLOCKID_REALTIME if !absolute => ClockId::Monotonic,
            clockid => clock_base_of(clockid),
        });
        s.next_fire_ns = match value_ns {
            0 => 0,
            _ if absolute => value_ns,
            _ => self.now().saturating_add(value_ns),
        };
        s.interval_ns = interval_ns;
        s.expirations = 0;
        s.expired = false;
        self.readiness.set(0, POLL_IN);
        if s.next_fire_ns != 0 {
            self.start(s.next_fire_ns);
            if s.canceled() {
                return Err(FsError::Canceled);
            }
        }
        s.settime_flags = flags;
        Ok(old)
    }

    /// `timerfd_setup_cancel`: put the fd on [`CANCEL_LIST`], or take it off.
    fn set_might_cancel(&self, might_cancel: bool) {
        let mut list = CANCEL_LIST.lock();
        let mut s = self.state.lock();
        if s.might_cancel == might_cancel {
            return;
        }
        s.might_cancel = might_cancel;
        if might_cancel {
            list.push(Cancelable(self));
        } else if let Some(at) = list.iter().position(|fd| core::ptr::eq(fd.0, self)) {
            list.swap_remove(at);
        }
    }

    /// Wave-64: `timerfd_gettime(2)` snapshot.
    ///
    /// Returns `(value_remaining_ns, interval_ns)` — the time
    /// remaining until the next expiration and the configured
    /// re-arm interval (0 = one-shot). Both relative.
    ///
    /// Restarts an expired periodic timer, whose expirations stay pending.
    ///
    /// Linux ref: `fs/timerfd.c`:do_timerfd_gettime
    /// (GPL-2.0-or-later, kernel.org).
    pub fn current(&self) -> (u64, u64) {
        let now = self.now();
        let mut s = self.state.lock();
        if let Some(next) = s.restart(now) {
            self.start(next);
        }
        (s.next_fire_ns.saturating_sub(now), s.interval_ns)
    }

    /// Unlink the timer and run its callback now, as the hrtimer core does
    /// once it finds the timer due (tests: an expiry whose clock re-read is
    /// early).
    #[doc(hidden)]
    pub fn __test_run_expiry(&self) {
        let _ = narf_scheduler::narf_time::hrtimer::hrtimer_try_to_cancel(&self.timer);
        let _ = timerfd_tmrproc(&self.timer);
    }

    /// Pending expirations not yet read out (tests).
    #[doc(hidden)]
    pub fn __test_expirations(&self) -> u64 {
        self.state.lock().expirations
    }

    /// Count an expiry the callback has not delivered yet (its interrupt may
    /// still be on its way). Called from `read` and `poll_readiness`.
    fn tick(&self) {
        let now = self.now();
        let mut s = self.state.lock();
        // Count and publish under one hold (see `timerfd_tmrproc`).
        if s.due(now) {
            s.trigger();
            self.readiness.set(POLL_IN, 0);
        }
    }
}

impl Drop for TimerFd {
    fn drop(&mut self) {
        if self.state.lock().might_cancel {
            self.set_might_cancel(false);
        }
        narf_scheduler::narf_time::hrtimer::hrtimer_cancel(&self.timer);
    }
}

impl FileOps for TimerFd {
    /// Linux `timerfd_create` uses `anon_inode_getfile_fmode("[timerfd]")`: every such file shares the ONE `anon_inodefs` inode
    /// (`fs/anon_inodes.c::anon_inode_inode`), so all of them report the
    /// same `(st_dev, st_ino)`.
    fn ino(&self) -> u64 {
        narf_filesystem::inode_id::anon_inode().ino
    }
    fn anon_name(&self) -> Option<&'static str> {
        Some("[timerfd]")
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::inode_id::anon_inode().attrs()
    }

    /// An unexpired timerfd read must WAIT, never report end-of-file.
    ///
    /// Linux blocks a `read()` on a timerfd with no expirations, or returns
    /// EAGAIN on an O_NONBLOCK fd. It never returns 0 — `read() == 0` means
    /// hangup. The old comment here ("libc loops until non-zero") described
    /// the SYMPTOM as if it were the contract: a caller handed a 0 has
    /// nothing to wait on, so it re-reads immediately and BURNS CPU. That is
    /// a busy-spin the kernel is inflicting on userspace, not libc's design.
    ///
    /// `sys_read` turns its explicit `WouldBlock` result into a park or an
    /// EAGAIN. Same class as the pipe, PTY, /dev/uinput, and EventFd.
    fn nonblock_read_eagain(&self) -> bool {
        true
    }

    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { self.read_now(buf) })
    }

    /// `timerfd_read_iter` takes the fd's lock and copies eight bytes out.
    fn sync_io(&self) -> bool {
        true
    }

    /// `timerfd_read_iter`.
    fn read_now(&self, buf: &mut [u8]) -> Result<usize, FsError> {
        let Some(out) = buf.first_chunk_mut::<8>() else {
            return Err(FsError::InvalidPath); // EINVAL
        };
        self.tick();
        let mut s = self.state.lock();
        // "If clock has changed, we do not care about the ticks and we do not
        // rearm the timer. Userspace must reevaluate anyway."
        if s.canceled() {
            s.expirations = 0;
            if core::mem::take(&mut s.expired) {
                s.next_fire_ns = 0;
            }
            self.readiness.set(0, POLL_IN);
            return Err(FsError::Canceled);
        }
        if s.expirations == 0 {
            // An unexpired timer is -EAGAIN, never 0.
            return Err(FsError::WouldBlock);
        }
        // The reader restarts a periodic timer, not its expiry (see
        // `timerfd_tmrproc`), and gets the periods it missed meanwhile.
        let restart = s.restart(self.now());
        *out = s.expirations.to_le_bytes();
        s.expirations = 0;
        // Clear under the same hold the expiry publishes under, so the
        // last writer of the cell is the last change to `expirations`.
        self.readiness.set(0, POLL_IN);
        if let Some(next) = restart {
            self.start(next);
        }
        Ok(8)
    }

    /// `timerfd_fops` has no write (`vfs_write`: -EINVAL).
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: narf_filesystem::FileType::Special,
                perms: 0o400,
            },
            mtime_cycles: 0,
        }
    }

    fn poll_readiness(&self) -> u32 {
        self.tick();
        // `timerfd_poll`: "if (ctx->ticks) events |= EPOLLIN;" and nothing
        // else. A cancellation counts as a tick, and the read that EPOLLIN
        // asks for says ECANCELED.
        if self.state.lock().expirations > 0 {
            POLL_IN
        } else {
            0
        }
    }

    /// The fd's hrtimer raises POLL_IN on this cell when it expires, so a
    /// parked poll/epoll waiter is woken by the expiry itself.
    fn readiness_notifies(&self) -> bool {
        true
    }

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        f(&self.readiness);
        true
    }

    /// The armed deadline in CLOCK_MONOTONIC, for waiters that clamp a park to
    /// it (a `poll` on an epoll fd forwards its nested timerfds' deadlines). A
    /// clock step that moves it expires or cancels the timer on its own, which
    /// wakes them. Ticks first, so
    /// an already-elapsed timer folds into `expirations` and reports `None`
    /// ("ready now") rather than a past deadline, which would make such a
    /// waiter re-park on the same past instant in a 100%-CPU loop.
    fn poll_deadline(&self) -> Option<u64> {
        self.tick();
        let s = self.state.lock();
        if s.next_fire_ns == 0 || s.expirations > 0 {
            return None;
        }
        use narf_scheduler::narf_time::hrtimer::clock_base_offset;
        let lead = clock_base_offset(self.timer.clock() as usize);
        let deadline = i128::from(s.next_fire_ns) - i128::from(lead);
        Some(deadline.clamp(1, i128::from(u64::MAX - 1)) as u64)
    }

    /// `timerfd_ioctl` (CONFIG_CHECKPOINT_RESTORE): TFD_IOC_SET_TICKS gives a
    /// restored fd the expirations that were pending when it was saved.
    /// Explicit FRAME declaration: syscall-object state is shared FRAME core (timer wheel, poll/epoll). Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        context: &'a dyn narf_filesystem::IoctlContext,
    ) -> FsFuture<'a, u64> {
        /// `_IOW('T', 0, __u64)`.
        const TFD_IOC_SET_TICKS: u32 = 0x4008_5400;
        Box::pin(async move {
            if cmd != TFD_IOC_SET_TICKS {
                return Err(FsError::Unsupported); // ENOTTY
            }
            let mut ticks = [0u8; 8];
            context.read(arg, &mut ticks)?;
            let ticks = u64::from_ne_bytes(ticks);
            if ticks == 0 {
                return Err(FsError::InvalidData);
            }
            let mut s = self.state.lock();
            if s.canceled() {
                return Err(FsError::Canceled);
            }
            s.expirations = ticks;
            self.readiness.set_event(POLL_IN, 0, POLL_IN);
            Ok(0)
        })
    }

    /// `timerfd_show`: clock, pending expirations, the flags it was set with,
    /// and the `timerfd_gettime` view of the timer.
    fn show_fdinfo(&self, out: &mut alloc::string::String) {
        use core::fmt::Write as _;
        // A look at the timer, which unlike `timerfd_gettime` does not
        // restart it.
        let (ticks, flags, value, interval) = {
            let s = self.state.lock();
            let left = s.next_fire_ns.saturating_sub(self.now());
            (s.expirations, s.settime_flags, left, s.interval_ns)
        };
        const NS: u64 = 1_000_000_000;
        let _ = write!(
            out,
            "clockid: {}\nticks: {ticks}\nsettime flags: 0{flags:o}\n\
             it_value: ({}, {})\nit_interval: ({}, {})\n",
            self.clockid,
            value / NS,
            value % NS,
            interval / NS,
            interval % NS,
        );
    }
}

// ── signalfd ────────────────────────────────────────────────────

/// Per-owner-task registry of live signalfd readiness cells. A signal raised
/// for a task fires every signalfd cell registered here (Linux wakes the
/// signalfd wait queue on delivery), so an EPOLLET consumer re-fires even on a
/// drain→re-raise refill where the readiness mask stays POLL_IN. Keyed by owner
/// task; multiple signalfds per task are held as `Weak` and reaped lazily. A
/// list is replaced, never changed, so that it can be walked without the lock.
static SIGNALFD_CELLS: IrqSafeSpinLock<
    alloc::collections::BTreeMap<
        u64,
        Arc<TcbChunks<alloc::sync::Weak<narf_lib::readiness::Readiness>>>,
    >,
> = IrqSafeSpinLock::new(alloc::collections::BTreeMap::new());

/// Number of tasks in [`SIGNALFD_CELLS`]. The overwhelmingly common process
/// has no signalfd, so signal delivery can bypass the global registry lock
/// entirely. A task whose signalfds are all closed is taken out lazily by
/// `wake_signalfds`.
static SIGNALFD_TASKS: AtomicUsize = AtomicUsize::new(0);

/// Register a signalfd's readiness cell for `task` so [`wake_signalfds`] fires it
/// on every signal raised for that task. Used by both the io_mux `SignalFd` and
/// the linux-compat `SignalFdFile`.
pub fn register_signalfd_cell(task: u64, cell: &Arc<narf_lib::readiness::Readiness>) {
    loop {
        // The new list is made with the lock free: it is as long as a program
        // opens signalfds.
        let old = SIGNALFD_CELLS.lock().get(&task).cloned();
        let open = old.iter().flat_map(|cells| cells.iter());
        let open = open.filter(|cell| cell.strong_count() != 0).cloned();
        let cells = Arc::new(open.chain(core::iter::once(Arc::downgrade(cell))).collect());
        let mut map = SIGNALFD_CELLS.lock();
        let now = map.get(&task);
        if now.map(Arc::as_ptr) != old.as_ref().map(Arc::as_ptr) {
            continue;
        }
        if map.insert(task, cells).is_none() {
            SIGNALFD_TASKS.fetch_add(1, Ordering::Release);
        }
        return;
    }
}

/// Whether any signalfd readiness cell is registered (one atomic load).
#[inline]
pub(crate) fn signalfds_armed() -> bool {
    SIGNALFD_TASKS.load(Ordering::Acquire) != 0
}

/// Fire the readiness wait-queue of every signalfd owned by `task` — called from
/// the signal-raise path, in a timer interrupt too, so it never allocates.
/// `set`+`notify` POLL_IN so an armed poll/epoll waiter (including an EPOLLET
/// consumer between non-parking waits) wakes; the fd's `poll_readiness` still
/// gates actual delivery on `pending_in_mask`, so firing on a signal outside
/// the fd's mask is a harmless spurious wake.
pub fn wake_signalfds(task: u64) {
    if !signalfds_armed() {
        return;
    }
    let Some(cells) = SIGNALFD_CELLS.lock().get(&task).cloned() else {
        return;
    };
    let mut open = false;
    for cell in cells.iter().filter_map(alloc::sync::Weak::upgrade) {
        open = true;
        cell.set(POLL_IN, 0);
        cell.notify(POLL_IN);
    }
    if !open {
        let mut map = SIGNALFD_CELLS.lock();
        // Unless another was registered meanwhile.
        if map.get(&task).is_some_and(|now| Arc::ptr_eq(now, &cells)) {
            map.remove(&task);
            SIGNALFD_TASKS.fetch_sub(1, Ordering::Release);
        }
    }
}

/// `signalfd(2)` — receive signals as a `read` instead of as an
/// async handler delivery. `read` returns one or more `signalfd_siginfo`
/// records (128 B each).
#[derive(Debug)]
pub struct SignalFd {
    /// Mask of signum bits this fd watches. Signals not in the
    /// mask are not delivered through it.
    pub mask: AtomicU64,
    /// Owning task id — only signals queued to this task are
    /// reported. Multi-process signalfd is a Stage-2 follow-up.
    pub owner_task: u64,
    /// Durable readiness cell (Linux signalfd wait queue). POLL_IN when a
    /// masked signal is pending; fired by [`wake_signalfds`] on every raise for
    /// `owner_task` so an EPOLLET consumer re-fires on a drain→re-raise refill.
    readiness: Arc<narf_lib::readiness::Readiness>,
}

impl SignalFd {
    pub fn new(mask: u64, owner: u64) -> TcbArc<Self> {
        let readiness = Arc::new(narf_lib::readiness::Readiness::new(0));
        register_signalfd_cell(owner, &readiness);
        TcbArc::new(Self {
            mask: AtomicU64::new(mask),
            owner_task: owner,
            readiness,
        })
    }

    /// Test whether any pending signal in the mask is set for the
    /// owner. Looked up against the existing per-task signal pending
    /// table via the public accessor.
    fn pending_in_mask(&self) -> u64 {
        let mask = self.mask.load(Ordering::Acquire);
        let pending =
            crate::handlers::signal_pending_of(crate::handlers::signalfd_reader(self.owner_task));
        pending & mask
    }
}

impl FileOps for SignalFd {
    /// Explicit FRAME declaration: syscall-object state is shared FRAME core. Retained
    /// allocations are shared-heap and FRAME-reachable from
    /// every scope; see `ioctl_domain` module docs.
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::FRAME
    }

    /// Linux `signalfd4` uses `anon_inode_getfile_fmode("[signalfd]")`: every such file shares the ONE `anon_inodefs` inode
    /// (`fs/anon_inodes.c::anon_inode_inode`), so all of them report the
    /// same `(st_dev, st_ino)`.
    fn ino(&self) -> u64 {
        narf_filesystem::inode_id::anon_inode().ino
    }
    fn anon_name(&self) -> Option<&'static str> {
        Some("[signalfd]")
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::inode_id::anon_inode().attrs()
    }

    /// A signalfd with nothing pending must WAIT, never report end-of-file.
    ///
    /// Linux blocks a `read()` on a signalfd with no pending signal in its
    /// mask, or returns EAGAIN on an O_NONBLOCK fd; 0 would mean hangup.
    /// Handing back 0 makes a signal-driven loop treat its own signal
    /// channel as closed — and a caller that retries instead burns CPU.
    ///
    /// Same class as pipe / PtyMaster / uinput / EventFd / TimerFd.
    fn nonblock_read_eagain(&self) -> bool {
        true
    }

    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            let pending = self.pending_in_mask();
            if pending == 0 {
                // Linux fs/signalfd.c::signalfd_read — no pending signal is
                // -EAGAIN, never 0.
                return Err(FsError::WouldBlock);
            }
            // Drain the lowest pending bit. signalfd_siginfo is
            // 128 bytes; we fill only the first 4 (ssi_signo) and
            // zero the rest. Real consumers read the signo and
            // dispatch.
            // Dequeue for the reading thread: private set first, then its
            // group's shared set (Linux `signalfd_dequeue` -> `dequeue_signal`).
            let reader = crate::handlers::signalfd_reader(self.owner_task);
            let Some((signum, src)) =
                crate::handlers::next_deliverable(reader, self.mask.load(Ordering::Acquire))
            else {
                return Err(FsError::WouldBlock);
            };
            const SI_LEN: usize = 128;
            if buf.len() < SI_LEN {
                return Err(FsError::InvalidPath);
            }
            // Take the signal, so subsequent reads see the next one. Another
            // consumer may have had it since the look above.
            if crate::handlers::sigwait_take_locked(src, crate::handlers::sig_bit(signum)).is_none()
            {
                return Err(FsError::WouldBlock);
            }
            buf[..SI_LEN].fill(0);
            buf[..4].copy_from_slice(&signum.to_le_bytes());
            Ok(SI_LEN)
        })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: narf_filesystem::FileType::Special,
                perms: 0o400,
            },
            mtime_cycles: 0,
        }
    }

    fn poll_readiness(&self) -> u32 {
        if self.pending_in_mask() != 0 {
            POLL_IN
        } else {
            0
        }
    }

    /// `signalfd_show_fdinfo`: `render_sigset_t(m, "sigmask:\t", ..)`. The
    /// internal mask is the user `sigset_t` layout (signal N is bit N-1).
    fn show_fdinfo(&self, out: &mut alloc::string::String) {
        use core::fmt::Write as _;
        let _ = writeln!(out, "sigmask:\t{:016x}", self.mask.load(Ordering::Acquire));
    }

    fn with_readiness(&self, f: &mut dyn FnMut(&narf_lib::readiness::Readiness)) -> bool {
        f(&self.readiness);
        true
    }

    /// Publish the waiter before reconciling the cell to the live pending level.
    /// This both clears a stale POLL_IN after a drain and makes a signal racing
    /// the external-state sample durable through the already-installed waker.
    /// `wake_signalfds` re-latches + notifies on every raise.
    fn arm_readiness(
        &self,
        task_id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<core::task::Poll<u32>> {
        // Publish the waiter before sampling the external signal bitmap. If a
        // signal lands between that sample and level reconciliation, its cell
        // wake is already captured even if the sampled clear wins the level.
        self.readiness.arm_persistent(task_id, interest, waker);
        let readable = self.pending_in_mask() != 0;
        self.readiness.set(
            if readable { POLL_IN } else { 0 },
            if readable { 0 } else { POLL_IN },
        );
        let ready = self.readiness.mask() & interest;
        if ready != 0 {
            self.readiness.disarm(task_id);
            Some(core::task::Poll::Ready(ready))
        } else {
            Some(core::task::Poll::Pending)
        }
    }

    fn arm_readiness_persistent(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.readiness.arm_persistent(id, interest, waker);
        let readable = self.pending_in_mask() != 0;
        self.readiness.set(
            if readable { POLL_IN } else { 0 },
            if readable { 0 } else { POLL_IN },
        );
        Some(self.readiness.mask() & interest)
    }

    fn arm_readiness_persistent_exclusive(
        &self,
        id: u64,
        interest: u32,
        waker: &core::task::Waker,
    ) -> Option<u32> {
        self.readiness.arm_persistent_exclusive(id, interest, waker);
        let readable = self.pending_in_mask() != 0;
        self.readiness.set(
            if readable { POLL_IN } else { 0 },
            if readable { 0 } else { POLL_IN },
        );
        Some(self.readiness.mask() & interest)
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    // `timerfd_tmrproc`: the fd's own hrtimer counts the expiry and raises
    // POLL_IN on its readiness cell, so a parked poll/epoll waiter is woken by
    // the expiry itself, without anyone calling `read` or `poll_readiness`.
    // A disarmed or future timer stays unreadable; a re-arm clears the count.
    fn smoke_timerfd_hrtimer_expiry_raises_readiness() -> TestResult {
        use narf_scheduler::narf_time::hrtimer::{self, ClockId};
        let tfd = TimerFd::new(ClockId::Monotonic);
        let now = tfd.now();
        tfd.arm(now.saturating_add(1_000_000), 0);
        if tfd.readiness.mask() & POLL_IN != 0 {
            return TestResult::Fail("a future timer must not be readable");
        }
        let end = now.saturating_add(500_000_000);
        while tfd.readiness.mask() & POLL_IN == 0 && tfd.now() < end {
            // Expire this CPU's due timers even if its interrupt is masked.
            hrtimer::hrtimer_run_softirq();
            core::hint::spin_loop();
        }
        if tfd.readiness.mask() & POLL_IN == 0 {
            return TestResult::Fail("the timerfd hrtimer never raised POLL_IN");
        }
        if tfd.current().0 != 0 {
            return TestResult::Fail("an expired one-shot must report no time remaining");
        }
        tfd.arm(now.saturating_add(60_000_000_000), 0);
        if tfd.poll_readiness() & POLL_IN != 0 {
            return TestResult::Fail("re-arming must clear the pending expirations");
        }
        let disarmed = TimerFd::new(ClockId::Monotonic);
        if disarmed.poll_readiness() & POLL_IN != 0 {
            return TestResult::Fail("a disarmed timer must not be readable");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/io_mux",
        smoke_timerfd_hrtimer_expiry_raises_readiness
    );

    // `timerfd_read_iter`: "We avoid doing it in the timer callback to avoid
    // DoS attacks specifying a very short timer period." A periodic timerfd
    // nobody reads takes one interrupt. Its callback used to restart it, and
    // 12 tasks with a nanosecond period kept 12 CPUs in hard IRQ for good
    // (stress-ng --timerfd). The period here is long enough that a callback
    // restarting the timer fails the test instead of hanging it.
    fn smoke_timerfd_unread_periodic_stops_until_read() -> TestResult {
        use narf_scheduler::narf_time::hrtimer::{self, ClockId};
        const PERIOD: u64 = 1_000_000;
        let read = |tfd: &TimerFd| {
            let mut buf = [0u8; 8];
            let mut read = tfd.read(0, &mut buf);
            let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
            match core::future::Future::poll(read.as_mut(), &mut cx) {
                core::task::Poll::Ready(Ok(8)) => {
                    drop(read);
                    Some(u64::from_le_bytes(buf))
                }
                _ => None,
            }
        };
        let wait = |until: &dyn Fn() -> bool| {
            let end = narf_scheduler::narf_time::monotonic_ns().saturating_add(500_000_000);
            while !until() && narf_scheduler::narf_time::monotonic_ns() < end {
                hrtimer::hrtimer_run_softirq();
                core::hint::spin_loop();
            }
            until()
        };
        let tfd = TimerFd::new(ClockId::Monotonic);
        let first = tfd.now().saturating_add(PERIOD);
        tfd.arm(first, PERIOD);
        if !wait(&|| tfd.__test_expirations() != 0) {
            return TestResult::Fail("the timerfd never expired");
        }
        if tfd.timer.is_queued() {
            return TestResult::Fail("the expiry restarted an unread periodic timerfd");
        }
        // Periods go by uncounted until somebody asks.
        let _ = wait(&|| tfd.now() >= first + 5 * PERIOD);
        if tfd.__test_expirations() != 1 || tfd.poll_readiness() != POLL_IN {
            return TestResult::Fail("an unread periodic timerfd must stay readable with one tick");
        }
        // The read counts them all and restarts the timer in phase.
        let before = (tfd.now() - first) / PERIOD + 1;
        let Some(ticks) = read(&tfd) else {
            return TestResult::Fail("reading the expired timerfd failed");
        };
        let after = (tfd.now() - first) / PERIOD + 1;
        if ticks < before || ticks > after {
            return TestResult::Fail("the read did not count the periods that passed");
        }
        if tfd.state.lock().next_fire_ns != first + ticks * PERIOD {
            return TestResult::Fail("the read did not restart the timer on its own period");
        }
        if !wait(&|| tfd.__test_expirations() != 0) {
            return TestResult::Fail("the timerfd did not expire again after the read");
        }
        // `timerfd_gettime` restarts it too and leaves the ticks to be read.
        let (left, interval) = tfd.current();
        if left > PERIOD || interval != PERIOD || tfd.__test_expirations() == 0 {
            return TestResult::Fail("gettime must report the next period and keep the ticks");
        }
        if !wait(&|| tfd.state.lock().expired) {
            return TestResult::Fail("the timerfd did not expire again after gettime");
        }
        tfd.arm(0, 0);
        if tfd.timer.is_queued() || read(&tfd).is_some() {
            return TestResult::Fail("a disarmed timerfd still runs or is readable");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace/io_mux",
        smoke_timerfd_unread_periodic_stops_until_read
    );

    // Regression: a parked epoll_wait clamps its scheduler wake-up to a
    // timerfd's `poll_deadline()`. A deadline already in the PAST made the
    // waiter re-park on the same instant forever (a 100%-CPU epoll_wait;
    // kwin's greeter never presented). An already-elapsed one-shot must fold
    // into `expirations` and report None, never a past deadline.
    fn smoke_timerfd_poll_deadline_never_past() -> TestResult {
        use narf_scheduler::narf_time::hrtimer::ClockId;
        let now = narf_scheduler::narf_time::monotonic_ns();
        let elapsed = TimerFd::new(ClockId::Monotonic);
        elapsed.arm(1, 0);
        match elapsed.poll_deadline() {
            None => {}
            Some(d) if d <= now => {
                return TestResult::Fail("poll_deadline returned a PAST deadline (epoll spin)");
            }
            Some(_) => return TestResult::Fail("elapsed one-shot poll_deadline should be None"),
        }
        if elapsed.poll_readiness() != POLL_IN {
            return TestResult::Fail("elapsed timer should be POLL_IN after the tick");
        }
        let future = TimerFd::new(ClockId::Monotonic);
        future.arm(now.saturating_add(60_000_000_000), 0);
        match future.poll_deadline() {
            Some(d) if d > now => {}
            _ => return TestResult::Fail("future one-shot must report its future deadline"),
        }
        if TimerFd::new(ClockId::Monotonic).poll_deadline().is_some() {
            return TestResult::Fail("disarmed timer must report no deadline");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/io_mux", smoke_timerfd_poll_deadline_never_past);

    // `timerfd_poll`: an unreported CLOCK_REALTIME cancellation is EPOLLIN
    // and not EPOLLERR, and polling must not consume it: the read still
    // reports ECANCELED, after which the fd is not readable.
    fn smoke_timerfd_canceled_polls_readable() -> TestResult {
        use narf_scheduler::narf_time::hrtimer::ClockId;
        let tfd = TimerFd::new(ClockId::Realtime);
        {
            let mut s = tfd.state.lock();
            s.might_cancel = true;
            s.moffs = None;
            s.expirations = 1;
        }
        if tfd.poll_readiness() != POLL_IN {
            return TestResult::Fail("a canceled timerfd must poll EPOLLIN alone");
        }
        if tfd.poll_readiness() != POLL_IN {
            return TestResult::Fail("polling consumed the timerfd cancellation");
        }
        let mut buf = [0u8; 8];
        if tfd.read_now(&mut buf) != Err(FsError::Canceled) {
            return TestResult::Fail("canceled timerfd read was not ECANCELED");
        }
        if tfd.poll_readiness() != 0 {
            return TestResult::Fail("reported cancellation stayed readable");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/io_mux", smoke_timerfd_canceled_polls_readable);

    /// `/proc/<pid>/fdinfo/<fd>` carries each event fd's own state, as
    /// Linux's `show_fdinfo` hooks print it: a hung eventfd consumer's
    /// counter, a timerfd's pending ticks and schedule, a signalfd's mask.
    fn smoke_event_fds_show_linux_fdinfo() -> TestResult {
        use narf_scheduler::narf_time::hrtimer::ClockId;
        let mut out = alloc::string::String::new();
        EventFd::new(0x2a, EFD_SEMAPHORE).show_fdinfo(&mut out);
        if !out.contains("eventfd-count:               2a\n")
            || !out.contains("eventfd-id: ")
            || !out.contains("eventfd-semaphore: 1\n")
        {
            return TestResult::Fail("eventfd fdinfo lacks Linux's count/id/semaphore lines");
        }
        out.clear();
        let tfd = TimerFd::new(ClockId::Monotonic);
        // `arm` takes an absolute deadline in the fd's clock.
        tfd.arm(tfd.now() + 60_000_000_000, 1_500_000_000);
        tfd.show_fdinfo(&mut out);
        if !out.starts_with("clockid: 1\nticks: 0\nsettime flags: 01\nit_value: (")
            || !out.contains("it_interval: (1, 500000000)\n")
        {
            return TestResult::Fail("timerfd fdinfo does not match timerfd_show");
        }
        tfd.arm(0, 0);
        out.clear();
        SignalFd::new(1 << 16, 0).show_fdinfo(&mut out);
        if out != "sigmask:\t0000000000010000\n" {
            return TestResult::Fail("signalfd fdinfo does not render its sigmask");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/io_mux", smoke_event_fds_show_linux_fdinfo);
}
