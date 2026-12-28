// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright 2006 Michael Buesch <m@bues.ch>
// Copyright 2005 (c) MontaVista Software, Inc.
// Copyright (C) 2017-2024 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
// Copyright Matt Mackall <mpm@selenic.com>, 2003, 2004, 2005
// Copyright Theodore Ts'o, 1994, 1995, 1996, 1997, 1998, 1999. All rights reserved.
// Linux sources for portions of this file:
// - drivers/char/hw_random/core.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/char/hw_random/core.c
//   Original authors: Michael Buesch; MontaVista Software, Inc.
//   Taken: the selection rules (hwrng_register, enable_best_rng,
//   set_current_rng, rng_current_store, rng_quality_store), the
//   feeder's credit arithmetic and ten-second back-off
//   (hwrng_fillfn), reading_mutex, the wait in hwrng_unregister,
//   hwrng_pm_notifier and RNG_BUFFER_SIZE.
// - drivers/char/random.c (GPL-2.0 OR BSD-3-Clause)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/drivers/char/random.c
//   Original authors: Jason A. Donenfeld; Matt Mackall; Theodore Ts'o
//   Taken: the crng_reseed_interval schedule.
// Related Linux source (v7.3-rc4): include/linux/hw_random.h,
// drivers/char/random.c (add_hwgenerator_randomness).
// Modified for NARF. Attribution updated 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! Hardware RNG core (Linux `drivers/char/hw_random/core.c`).
//!
//! Device drivers register named entropy sources here
//! ([`register`]); the core keeps one of them *current*, serves it
//! to `/dev/hwrng` ([`read`]) and runs the feeder that moves its
//! output into the kernel pool with an entropy credit (Linux
//! `hwrng_fillfn`).
//!
//! # Selection (Linux `hwrng_register` / `enable_best_rng`)
//!
//! - Each source carries a **quality**: bits of entropy per 1024
//!   bits of output, 0..=1024. A registration with quality 0 means
//!   "unspecified" and takes the default, [`QUALITY_MAX`] (Linux
//!   `default_quality`, 1024 since v5.19).
//! - Unless the user picked a source, a newly registered source
//!   becomes current when there is none or its quality is strictly
//!   higher than the current one's (ties keep the earlier source).
//! - The user picks through `rng_current`
//!   ([`store_current`]): a name selects that source, `"none"`
//!   drops the current source, and `""` returns to automatic
//!   selection of the best source. Either explicit choice sets
//!   `rng_selected`; writing `rng_quality` re-runs the automatic
//!   choice and clears it, as Linux's `rng_quality_store` does.
//! - Unregistering the current source falls back to the best of
//!   the rest.
//!
//! # Lifecycle
//!
//! A source's [`HwRng::init`] runs before it first becomes current
//! and [`HwRng::cleanup`] once it is no longer current and the last
//! in-flight read of it has returned (Linux's `kref` +
//! `cleanup_work`); [`unregister`] waits for that (Linux
//! `cleanup_done`), so a module's callbacks are not running once its
//! source is gone. An `init` failure leaves the source registered
//! but not current — at registration it fails the registration, as
//! Linux's does.
//!
//! # Reads
//!
//! One read runs at a time, whichever source it is on and whoever
//! asks (Linux `reading_mutex`), so a source needs no lock against
//! itself. The mutex is a sleeping one, and the core reads through
//! [`HwRng::read_sleeping`]: a source that waits for its device
//! sleeps, and the CPU runs others meanwhile. A reader's signals end its
//! read between two reads of the source ([`Interrupt`]). A source whose
//! device may take for ever (virtio-rng) waits as long as that takes, and
//! only a fatal signal or the freezer ends such a wait
//! ([`HwRng::killable`]).
//!
//! # Feeder
//!
//! While a source is current and an entropy sink is installed
//! ([`set_entropy_sink`], the CSPRNG pool's
//! `add_hwgenerator_randomness`), an async task on the
//! `narf_scheduler` executor reads up to [`RNG_BUFFER_SIZE`] bytes
//! from the current source and hands them to the sink with a credit
//! of `bytes * 8 * quality / 1024` bits, carrying the fractional
//! remainder to the next read (Linux keeps it in 1/1024 bit units
//! too). The sink reports whether the pool is ready; once it is, the
//! task sleeps for the pool's reseed interval between reads (one
//! second growing to a minute over the first two minutes of uptime,
//! Linux `crng_reseed_interval`), and after a failed or empty read it
//! sleeps ten seconds (Linux `hwrng_msleep(rng, 10000)`). It never
//! spins. A system sleep stops it before the tasks are frozen and
//! starts it again after they are thawed ([`pm_suspend_prepare`],
//! [`pm_post_suspend`]; Linux `hwrng_pm_notifier`).
//!
//! Each source's feeder output also passes the SP 800-90B §4.4
//! continuous health tests (repetition count and adaptive proportion,
//! at the conservative cutoffs `crate::entropy` uses for the
//! architectural source). A source that trips them still has its
//! bytes mixed — mixing cannot hurt — but is credited nothing for
//! the rest of the boot. Linux has no such check; it is NARF's floor
//! for device sources whose silicon health tests it cannot see.
//!
//! # Module boundary
//!
//! The registration surface is plain data and trait objects —
//! `register(&str, u16, Arc<dyn HwRng>)`, `unregister(&str)` — so a
//! loadable module can register a source without sharing generics
//! with the kernel.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::{poll_fn, Future};
use core::pin::{pin, Pin};
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};

use narf_lib::mutex::{Mutex, MutexGuard};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbString, TcbVec};

/// Maximum (and default) quality: full entropy, 1024 bits per 1024
/// bits of output.
pub const QUALITY_MAX: u16 = 1024;

/// Bytes the feeder and each `/dev/hwrng` chunk read at once (Linux
/// `RNG_BUFFER_SIZE`, `max(32, SMP_CACHE_BYTES)`).
pub const RNG_BUFFER_SIZE: usize = 64;

/// Misc-device minor of `/dev/hwrng` (Linux `HWRNG_MINOR`).
pub const HWRNG_MINOR: u32 = 183;

/// Errors from the core and from sources.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HwRngError {
    /// No current source (`-ENODEV`).
    NoDevice,
    /// A source with that name is already registered (`-EEXIST`).
    Exists,
    /// Empty name or quality above [`QUALITY_MAX`] (`-EINVAL`).
    Invalid,
    /// The source failed (`-EIO`), including an `init` refusal.
    Io,
    /// Nothing available without waiting (`-EAGAIN`).
    WouldBlock,
    /// The reader's [`Interrupt`] ended the read before it got anything
    /// (`-ERESTARTSYS`).
    Interrupted,
}

impl HwRngError {
    /// The Linux errno this error is reported as (positive).
    pub const fn errno(self) -> i32 {
        match self {
            HwRngError::NoDevice => 19,   // ENODEV
            HwRngError::Exists => 17,     // EEXIST
            HwRngError::Invalid => 22,    // EINVAL
            HwRngError::Io => 5,          // EIO
            HwRngError::WouldBlock => 11, // EAGAIN
            HwRngError::Interrupted => 4, // EINTR
        }
    }
}

/// What ends a reader's [`read_sleeping`] early: its signals, which this
/// crate knows nothing of (`signal_pending(current)`).
pub trait Interrupt: Send {
    /// Whether the read is to end, with what it has. Asked after every
    /// read of the source.
    fn pending(&mut self) -> bool;
    /// The reader is about to sleep until another read has ended (Linux
    /// `mutex_lock_interruptible(&reading_mutex)`): have `waker` woken
    /// when that has to stop, and say whether it has to now.
    fn sleep(&mut self, waker: &Waker) -> bool;
    /// The same while a [`HwRng::killable`] source waits for its device
    /// (Linux `wait_for_completion_killable`): only a fatal signal, or the
    /// freezer, ends that.
    fn killed(&mut self, waker: &Waker) -> bool;
}

/// The [`Interrupt`] of a reader that nothing interrupts.
#[derive(Copy, Clone, Debug)]
pub struct Uninterrupted;

impl Interrupt for Uninterrupted {
    fn pending(&mut self) -> bool {
        false
    }
    fn sleep(&mut self, _waker: &Waker) -> bool {
        false
    }
    fn killed(&mut self, _waker: &Waker) -> bool {
        false
    }
}

/// The future of [`HwRng::read_sleeping`].
pub type HwRngRead<'a> = Pin<Box<dyn Future<Output = Result<usize, HwRngError>> + Send + 'a>>;

/// A hardware entropy source (Linux `struct hwrng`).
///
/// The core runs one read at a time (Linux `reading_mutex`), from the
/// feeder or a `/dev/hwrng` reader, on whichever CPU. A read must never
/// wait unboundedly, unless the source is [`Self::killable`].
pub trait HwRng: Send + Sync {
    /// Fill up to `buf.len()` bytes and return how many were written
    /// (Linux `hwrng::read`). With `wait == false` return what is
    /// available now, possibly 0; with `wait == true` the source may
    /// wait a bounded time for data. Errors mean the device failed.
    fn read(&self, buf: &mut [u8], wait: bool) -> Result<usize, HwRngError>;

    /// [`Self::read`] as the core calls it. A source whose read waits
    /// for its device implements it to sleep meanwhile, as Linux's
    /// sources do (`usleep_range`, `wait_for_completion`), instead of
    /// keeping the CPU. Default: [`Self::read`], for a source that
    /// answers at once.
    fn read_sleeping<'a>(&'a self, buf: &'a mut [u8], wait: bool) -> HwRngRead<'a> {
        Box::pin(async move { self.read(buf, wait) })
    }

    /// Whether a [`Self::read_sleeping`] that waits for the device may be
    /// given up, its future dropped: when the reader is killed or has to
    /// freeze, and when the feeder has to stop. For a source that waits in
    /// `wait_for_completion_killable`, for as long as its device takes; what
    /// the dropped read had is lost, as in Linux. Before such a source is
    /// unregistered, its driver ends the wait of a read in flight (Linux
    /// `remove_common` in virtio-rng.c). Default: no, the read goes on to
    /// its end.
    fn killable(&self) -> bool {
        false
    }

    /// Prepare the device before it first becomes current (Linux
    /// `hwrng::init`). Default: nothing to do.
    fn init(&self) -> Result<(), HwRngError> {
        Ok(())
    }

    /// Quiesce the device once it is no longer current and no read of
    /// it is in flight (Linux `hwrng::cleanup`). Default: nothing.
    fn cleanup(&self) {}
}

/// Wait up to `timeout_ms` for `ready`: the bounded wait a source's
/// `read(.., wait = true)` may do on a status register (Linux sources
/// sleep in `usleep_range`). Ticks the sleep pumps between checks
/// (`narf_scheduler::responsive_spin_until`) instead of spinning bare,
/// so drivers need no scheduler dependency of their own. Returns
/// whether `ready` held before the deadline.
pub fn wait_until(ready: &mut dyn FnMut() -> bool, timeout_ms: u64) -> bool {
    narf_scheduler::responsive_spin_until(
        ready,
        narf_scheduler::narf_time::Deadline::after_ms(timeout_ms),
    )
}

/// Wait up to `timeout_ms` for `ready`, asleep between two looks: the
/// bounded wait of a source's [`HwRng::read_sleeping`] on a status
/// register (Linux sources sleep in `usleep_range`). Returns whether
/// `ready` held.
pub async fn sleep_until_ready(ready: &mut (dyn FnMut() -> bool + Send), timeout_ms: u64) -> bool {
    use narf_scheduler::narf_time;
    let deadline = narf_time::Deadline::after_ms(timeout_ms);
    loop {
        if ready() {
            return true;
        }
        if deadline.expired() {
            return ready();
        }
        narf_time::usleep_range(100, 500).await;
    }
}

/// Drive `fut` for a synchronous caller in process context: between
/// polls the calling task yields its CPU, or, where there is no task to
/// yield (a kernel test, a plain task's poll), the CPU runs a round of
/// its other tasks — so a task that `fut` waits for can finish on this
/// CPU too. The caller holds no spinlock.
fn drive<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
            return out;
        }
        if !narf_scheduler::cooperative_yield() {
            let _ = narf_scheduler::poll_one_round_nested();
            core::hint::spin_loop();
        }
    }
}

/// Where the feeder delivers bytes: mixes `buf` into the kernel pool
/// with a credit of `entropy_bits` and returns whether the pool is
/// ready (Linux `add_hwgenerator_randomness` + `crng_ready`). A ready
/// pool throttles the feeder to the reseed interval.
pub type EntropySink = fn(buf: &[u8], entropy_bits: u32) -> bool;

struct Source {
    name: TcbString,
    rng: Arc<dyn HwRng>,
    quality: AtomicU16,
    /// References: one for being current plus one per in-flight read.
    /// Changed under the core's `reg` lock.
    refs: AtomicUsize,
    /// `init` ran and `cleanup` has not finished. Changed under
    /// `config`.
    live: AtomicBool,
    /// Feeder-side SP 800-90B continuous tests over this source.
    health: IrqSafeSpinLock<crate::entropy::HealthTests>,
    /// The continuous tests tripped: credit nothing from here on.
    unhealthy: AtomicBool,
}

struct Registry {
    list: TcbVec<TcbArc<Source>>,
    current: Option<TcbArc<Source>>,
    /// `rng_selected`: the current choice (a name or "none") came
    /// from the user, so registrations do not override it.
    by_user: bool,
}

/// One hwrng core: the kernel's is [`CORE`]; kernel tests build
/// private ones so they never disturb the sources the boot
/// registered.
struct Core {
    reg: IrqSafeSpinLock<Registry>,
    /// Serializes configuration changes (register, unregister,
    /// current and quality stores, cleanup) so `init` and `cleanup`
    /// never race on one device. Not an IRQ-safe lock: `init` may
    /// take a while and runs under it, never under `reg`.
    config: AtomicBool,
    /// Linux `reading_mutex`: held across every read of a source, by
    /// the feeder and by [`Core::read_sleeping`]. Never taken under
    /// `reg` or `config`.
    reading: Mutex<()>,
    /// Held by the feeder from before it takes `reading` until its read is
    /// over, so that a system sleep can wait for it alone (Linux
    /// `kthread_stop`) and not for a reader that the freezer will end.
    feeding: Mutex<()>,
    /// Linux `hwrng_fillfn_stopped`: how many system sleeps in progress
    /// have stopped the feeder (one may still be ending when the next
    /// begins).
    fill_stopped: AtomicU32,
    /// Fractional feeder credit carried between reads, 1/1024 bit.
    remainder: AtomicU64,
    /// This core drives the kernel's feeder task.
    feeds: bool,
}

static CORE: Core = Core::new(true);

struct ConfigGuard<'a>(&'a AtomicBool);

impl Drop for ConfigGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// A read in flight: [`Core::get_current`]'s reference to the source,
/// dropped with it even when the read's future is dropped half way.
struct ReadRef<'a> {
    core: &'a Core,
    src: TcbArc<Source>,
}

impl Drop for ReadRef<'_> {
    fn drop(&mut self) {
        self.core.put(&self.src);
    }
}

/// What stops the feeder in a read or before it (Linux
/// `kthread_should_stop`): a system sleep, or the end of generation `gen`.
struct FeederStop<'a> {
    core: &'a Core,
    gen: Option<u64>,
}

impl Interrupt for FeederStop<'_> {
    fn pending(&mut self) -> bool {
        self.core.feeder_is_stopped()
    }
    fn sleep(&mut self, waker: &Waker) -> bool {
        let over = self.gen.is_some_and(|gen| !feeder_listens(gen, waker));
        over || self.core.feeder_is_stopped()
    }
    fn killed(&mut self, waker: &Waker) -> bool {
        self.sleep(waker)
    }
}

/// Linux `rng_get_data`: one read of `rng`, under `reading`.
async fn get_data(
    rng: &dyn HwRng,
    buf: &mut [u8],
    wait: bool,
    interrupt: &mut dyn Interrupt,
) -> Result<usize, HwRngError> {
    let mut read = rng.read_sleeping(buf, wait);
    if !rng.killable() {
        return read.await;
    }
    poll_fn(|cx| match read.as_mut().poll(cx) {
        Poll::Pending if interrupt.killed(cx.waker()) => Poll::Ready(Err(HwRngError::Interrupted)),
        polled => polled,
    })
    .await
}

impl Core {
    const fn new(feeds: bool) -> Self {
        Self {
            reg: IrqSafeSpinLock::new(Registry {
                list: TcbVec::new(),
                current: None,
                by_user: false,
            }),
            config: AtomicBool::new(false),
            reading: Mutex::new(()),
            feeding: Mutex::new(()),
            fill_stopped: AtomicU32::new(0),
            remainder: AtomicU64::new(0),
            feeds,
        }
    }

    fn config_lock(&self) -> ConfigGuard<'_> {
        while self
            .config
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        ConfigGuard(&self.config)
    }

    /// The source currently selected, with a read reference taken.
    fn get_current(&self) -> Option<ReadRef<'_>> {
        let reg = self.reg.lock();
        let src = reg.current.clone()?;
        src.refs.fetch_add(1, Ordering::AcqRel);
        Some(ReadRef { core: self, src })
    }

    /// Drop a reference; the last one of a source that is no longer
    /// current runs its cleanup.
    fn put(&self, src: &TcbArc<Source>) {
        let last = {
            let _reg = self.reg.lock();
            src.refs.fetch_sub(1, Ordering::AcqRel) == 1
        };
        if last {
            let _cfg = self.config_lock();
            self.cleanup_if_idle(src);
        }
    }

    /// Under `config`: run `cleanup` if `src` is live with no
    /// references. `live` goes last: [`Core::unregister`] waits for it
    /// (Linux `complete(&rng->cleanup_done)` in `cleanup_rng_work`).
    fn cleanup_if_idle(&self, src: &TcbArc<Source>) {
        let run = {
            let _reg = self.reg.lock();
            src.refs.load(Ordering::Acquire) == 0 && src.live.load(Ordering::Acquire)
        };
        if run {
            src.rng.cleanup();
            src.live.store(false, Ordering::Release);
        }
    }

    /// Under `config`: make `new` current (Linux `set_current_rng`),
    /// running its `init` first if it is not live.
    fn set_current(&self, new: &TcbArc<Source>) -> Result<(), HwRngError> {
        if !new.live.load(Ordering::Acquire) {
            new.rng.init()?;
            new.live.store(true, Ordering::Release);
        }
        let (old, was_none) = {
            let mut reg = self.reg.lock();
            if reg.current.as_ref().is_some_and(|c| TcbArc::ptr_eq(c, new)) {
                return Ok(());
            }
            new.refs.fetch_add(1, Ordering::AcqRel);
            let old = reg.current.replace(new.clone());
            if let Some(o) = &old {
                o.refs.fetch_sub(1, Ordering::AcqRel);
            }
            let was_none = old.is_none();
            (old, was_none)
        };
        if let Some(o) = old {
            self.cleanup_if_idle(&o);
        }
        if was_none && self.feeds {
            start_feeder();
        }
        Ok(())
    }

    /// Under `config`: leave no source current (Linux
    /// `drop_current_rng`).
    fn drop_current(&self) {
        let old = self.reg.lock().current.take();
        if let Some(o) = old {
            o.refs.fetch_sub(1, Ordering::AcqRel);
            if self.feeds {
                stop_feeder();
            }
            self.cleanup_if_idle(&o);
        }
    }

    /// Under `config`: select the best-quality source, or none when
    /// the list is empty; clears the user selection on success
    /// (Linux `enable_best_rng`).
    fn enable_best(&self) -> Result<(), HwRngError> {
        let best = {
            let reg = self.reg.lock();
            let mut best: Option<TcbArc<Source>> = None;
            for s in &reg.list {
                let q = s.quality.load(Ordering::Relaxed);
                if best
                    .as_ref()
                    .is_none_or(|b| q > b.quality.load(Ordering::Relaxed))
                {
                    best = Some(s.clone());
                }
            }
            best
        };
        let r = match best {
            None => {
                self.drop_current();
                Ok(())
            }
            Some(b) => self.set_current(&b),
        };
        if r.is_ok() {
            self.reg.lock().by_user = false;
        }
        r
    }

    fn register(&self, name: &str, quality: u16, rng: Arc<dyn HwRng>) -> Result<(), HwRngError> {
        if name.is_empty() {
            return Err(HwRngError::Invalid);
        }
        let quality = if quality == 0 {
            QUALITY_MAX
        } else {
            quality.min(QUALITY_MAX)
        };
        let _cfg = self.config_lock();
        let src = TcbArc::new(Source {
            name: TcbString::copy_from_str(name),
            rng,
            quality: AtomicU16::new(quality),
            refs: AtomicUsize::new(0),
            live: AtomicBool::new(false),
            health: IrqSafeSpinLock::new(crate::entropy::HealthTests::new()),
            unhealthy: AtomicBool::new(false),
        });
        let take_over = {
            let mut reg = self.reg.lock();
            if reg.list.iter().any(|s| s.name.as_str() == name) {
                return Err(HwRngError::Exists);
            }
            reg.list.push(src.clone());
            !reg.by_user
                && reg
                    .current
                    .as_ref()
                    .is_none_or(|c| quality > c.quality.load(Ordering::Relaxed))
        };
        if take_over {
            if let Err(e) = self.set_current(&src) {
                self.reg.lock().list.retain(|s| !TcbArc::ptr_eq(s, &src));
                return Err(e);
            }
        }
        Ok(())
    }

    /// Linux `hwrng_unregister`, with its `wait_for_completion` of the
    /// source's `cleanup_done` at the end.
    fn unregister(&self, name: &str) -> bool {
        let Some(removed) = self.remove(name) else {
            return false;
        };
        drive(poll_fn(|_| {
            if removed.live.load(Ordering::Acquire) {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        }));
        true
    }

    /// Take the source named `name` off the list; its cleanup follows
    /// the last read in flight.
    fn remove(&self, name: &str) -> Option<TcbArc<Source>> {
        let _cfg = self.config_lock();
        let (removed, was_current) = {
            let mut reg = self.reg.lock();
            let pos = reg.list.iter().position(|s| s.name.as_str() == name)?;
            let removed = reg.list.remove(pos);
            let was_current = reg
                .current
                .as_ref()
                .is_some_and(|c| TcbArc::ptr_eq(c, &removed));
            (removed, was_current)
        };
        if was_current && self.enable_best().is_err() {
            self.drop_current();
            self.reg.lock().by_user = false;
        }
        self.cleanup_if_idle(&removed);
        Some(removed)
    }

    /// `mutex_lock_interruptible(&reading_mutex)`; `None` if `interrupt`
    /// ended the wait.
    async fn reading_lock(&self, interrupt: &mut dyn Interrupt) -> Option<MutexGuard<'_, ()>> {
        let mut lock = pin!(self.reading.lock());
        poll_fn(|cx| match lock.as_mut().poll(cx) {
            Poll::Ready(reading) => Poll::Ready(Some(reading)),
            Poll::Pending if interrupt.sleep(cx.waker()) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        })
        .await
    }

    async fn read_sleeping(
        &self,
        buf: &mut [u8],
        wait: bool,
        interrupt: &mut dyn Interrupt,
    ) -> Result<usize, HwRngError> {
        const MAX_EMPTY: u32 = 3;
        // Linux `rng_dev_read`'s `return ret ? : err`.
        let interrupted = |done: usize| match done {
            0 => Err(HwRngError::Interrupted),
            done => Ok(done),
        };
        let mut done = 0usize;
        let mut empty = 0u32;
        while done < buf.len() {
            let Some(cur) = self.get_current() else {
                return if done > 0 {
                    Ok(done)
                } else {
                    Err(HwRngError::NoDevice)
                };
            };
            let end = buf.len().min(done + RNG_BUFFER_SIZE);
            let Some(reading) = self.reading_lock(interrupt).await else {
                return interrupted(done);
            };
            let r = get_data(&*cur.src.rng, &mut buf[done..end], wait, interrupt).await;
            drop(reading);
            drop(cur);
            match r {
                Ok(n) if n > 0 => {
                    done += n.min(end - done);
                    empty = 0;
                }
                Ok(_) => {
                    empty += 1;
                    if !wait || empty >= MAX_EMPTY {
                        return if done > 0 {
                            Ok(done)
                        } else {
                            Err(HwRngError::WouldBlock)
                        };
                    }
                }
                Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
            }
            if interrupt.pending() {
                return interrupted(done);
            }
        }
        Ok(done)
    }

    fn current_name(&self) -> String {
        self.reg
            .lock()
            .current
            .as_ref()
            .map_or_else(|| String::from("none"), |c| String::from(c.name.as_str()))
    }

    fn available(&self) -> Vec<String> {
        self.reg
            .lock()
            .list
            .iter()
            .map(|s| String::from(s.name.as_str()))
            .collect()
    }

    fn selected_by_user(&self) -> bool {
        self.reg.lock().by_user
    }

    fn current_quality(&self) -> Result<u16, HwRngError> {
        self.reg
            .lock()
            .current
            .as_ref()
            .map(|c| c.quality.load(Ordering::Relaxed))
            .ok_or(HwRngError::NoDevice)
    }

    fn find(&self, name: &str) -> Option<TcbArc<Source>> {
        self.reg
            .lock()
            .list
            .iter()
            .find(|s| s.name.as_str() == name)
            .cloned()
    }

    fn store_current(&self, name: &str) -> Result<(), HwRngError> {
        let _cfg = self.config_lock();
        if name.is_empty() {
            return self.enable_best();
        }
        if name == "none" {
            self.reg.lock().by_user = true;
            self.drop_current();
            return Ok(());
        }
        if let Some(src) = self.find(name) {
            self.set_current(&src)?;
            self.reg.lock().by_user = true;
        }
        Ok(())
    }

    fn store_quality(&self, quality: u16) -> Result<(), HwRngError> {
        if quality > QUALITY_MAX {
            return Err(HwRngError::Invalid);
        }
        let _cfg = self.config_lock();
        {
            let reg = self.reg.lock();
            let cur = reg.current.as_ref().ok_or(HwRngError::NoDevice)?;
            cur.quality.store(quality, Ordering::Relaxed);
        }
        self.enable_best()
    }

    /// One `hwrng_fillfn` iteration, for the feeder of generation `gen` if
    /// there is one.
    async fn feed(&self, sink: EntropySink, gen: Option<u64>) -> Feed {
        let feeding = self.feeding.lock().await;
        let Some(cur) = self.get_current() else {
            return Feed::NoSource;
        };
        let src = &cur.src;
        let mut buf = zeroize::Zeroizing::new([0u8; RNG_BUFFER_SIZE]);
        let mut stop = FeederStop { core: self, gen };
        // `pm_suspend_prepare` takes `feeding` after it stopped the
        // feeder, so no read starts behind its back.
        if stop.pending() {
            return Feed::Stopped;
        }
        let Some(reading) = self.reading_lock(&mut stop).await else {
            return Feed::Stopped;
        };
        let r = get_data(&*src.rng, &mut buf[..], true, &mut stop).await;
        drop(reading);
        drop(feeding);
        let quality = src.quality.load(Ordering::Relaxed);
        let n = match r {
            Ok(n) if n > 0 => n.min(RNG_BUFFER_SIZE),
            Err(HwRngError::Interrupted) => return Feed::Stopped,
            _ => return Feed::Empty,
        };
        if src.health.lock().feed_all(&buf[..n]).is_err() {
            src.unhealthy.store(true, Ordering::Release);
        }
        let unhealthy = src.unhealthy.load(Ordering::Acquire);
        drop(cur);
        let bits = if unhealthy {
            0
        } else {
            let mut rem = self.remainder.load(Ordering::Relaxed);
            let bits = credit_for(n, quality, &mut rem);
            self.remainder.store(rem, Ordering::Relaxed);
            bits
        };
        let ready = sink(&buf[..n], bits);
        if self.feeds {
            CREDITED_BITS.fetch_add(u64::from(bits), Ordering::Relaxed);
        }
        Feed::Fed {
            bytes: n,
            bits,
            ready,
        }
    }

    /// [`Self::feed`] outside the feeder task.
    async fn feed_once_into(&self, sink: EntropySink) -> Feed {
        self.feed(sink, None).await
    }

    /// Whether a system sleep has the feeder stopped.
    fn feeder_is_stopped(&self) -> bool {
        self.fill_stopped.load(Ordering::Acquire) != 0
    }

    /// `hwrng_pm_notifier` on `PM_SUSPEND_PREPARE`: stop the feeder and
    /// wait for the read it has in flight, which ends at once if the source
    /// is [`HwRng::killable`].
    async fn pm_suspend_prepare(&self) {
        self.fill_stopped.fetch_add(1, Ordering::AcqRel);
        if self.feeds {
            wake_feeder();
        }
        drop(self.feeding.lock().await);
    }

    /// `hwrng_pm_notifier` on `PM_POST_SUSPEND`: let the feeder run
    /// again, or start one for a source that arrived meanwhile.
    fn pm_post_suspend(&self) {
        self.fill_stopped.fetch_sub(1, Ordering::AcqRel);
        if self.feeds {
            wake_feeder();
            if self.reg.lock().current.is_some() {
                start_feeder();
            }
        }
    }
}

/// Register a source (Linux `hwrng_register`). `quality` 0 takes the
/// default ([`QUALITY_MAX`]); above [`QUALITY_MAX`] is clamped, as
/// Linux's `min3` does. The source becomes current when the user has
/// not chosen one and it beats the current source's quality; its
/// `init` failing then fails the registration.
///
/// The feeder, in its own domain, and the readers of `/dev/hwrng` call through
/// it: `rng` is shared memory (`narf_lib::sync::shared_arc`).
pub fn register(name: &str, quality: u16, rng: Arc<dyn HwRng>) -> Result<(), HwRngError> {
    narf_memory::debug_assert_shared(&*rng);
    CORE.register(name, quality, rng)
}

/// Unregister the source named `name` (Linux `hwrng_unregister`):
/// when it was current, the best remaining source takes over. Returns
/// once no read of it is in flight and its `cleanup` has run, so the
/// caller may take the device or its module away. The wait lets other
/// tasks run; call it from process context, not from the source's own
/// read. Returns whether a source was removed.
pub fn unregister(name: &str) -> bool {
    CORE.unregister(name)
}

/// Read from the current source (the core of Linux `rng_dev_read`):
/// fills `buf` in [`RNG_BUFFER_SIZE`] chunks, re-reading which source
/// is current for each. Without `wait`, returns what the source had
/// at once, or [`HwRngError::WouldBlock`] if that was nothing. With
/// `wait`, a source that keeps returning nothing after its own
/// bounded wait ends the read short (or `WouldBlock` when nothing at
/// all was read) instead of hanging the caller; a [`HwRng::killable`]
/// source waits as long as its device takes. The caller sleeps
/// while another read has the source and while the source waits for
/// its device. `interrupt` ends the read between two reads of the
/// source, the sleep for another reader, and the wait of a killable
/// source: with what was read, or [`HwRngError::Interrupted`] if that was
/// nothing.
pub async fn read_sleeping(
    buf: &mut [u8],
    wait: bool,
    interrupt: &mut dyn Interrupt,
) -> Result<usize, HwRngError> {
    CORE.read_sleeping(buf, wait, interrupt).await
}

/// [`read_sleeping`] for a synchronous caller in process context.
pub fn read(buf: &mut [u8], wait: bool) -> Result<usize, HwRngError> {
    drive(CORE.read_sleeping(buf, wait, &mut Uninterrupted))
}

// ── System sleep (Linux `hwrng_pm_notifier`) ─────────────────────────

/// Before a system sleep freezes the tasks (`PM_SUSPEND_PREPARE`,
/// `PM_HIBERNATION_PREPARE`): stop the feeder, and return once its read
/// in flight has. A `/dev/hwrng` reader is the freezer's to stop. Nothing
/// starts the feeder until [`pm_post_suspend`].
pub async fn pm_suspend_prepare() {
    CORE.pm_suspend_prepare().await;
}

/// [`pm_suspend_prepare`] for a synchronous caller in process context
/// (`PM_RESTORE_PREPARE`, before a boot restores a hibernation image).
/// While a read is in flight, its CPU runs its other tasks.
pub fn pm_suspend_prepare_sync() {
    drive(CORE.pm_suspend_prepare());
}

/// After the tasks are thawed (`PM_POST_SUSPEND`,
/// `PM_POST_HIBERNATION`, `PM_POST_RESTORE`), or when the sleep was
/// given up: the feeder runs again if a source is current. Once for
/// each [`pm_suspend_prepare`] or [`pm_suspend_prepare_sync`].
pub fn pm_post_suspend() {
    CORE.pm_post_suspend();
}

// ── sysfs (`/sys/class/misc/hw_random/`) ─────────────────────────────

/// `rng_current`: the current source's name, or `"none"`.
pub fn current_name() -> String {
    CORE.current_name()
}

/// `rng_available`: registered names in registration order (the
/// sysfs show appends `"none"`).
pub fn available() -> Vec<String> {
    CORE.available()
}

/// `rng_selected`: whether the current choice came from the user.
pub fn selected_by_user() -> bool {
    CORE.selected_by_user()
}

/// `rng_quality` show: the current source's quality.
pub fn current_quality() -> Result<u16, HwRngError> {
    CORE.current_quality()
}

/// Quality of the source named `name`.
pub fn quality_of(name: &str) -> Option<u16> {
    CORE.find(name).map(|s| s.quality.load(Ordering::Relaxed))
}

/// `rng_current` store (Linux `rng_current_store`), `name` already
/// stripped of its trailing newline: `""` re-selects the best source
/// automatically, `"none"` drops the current source, a registered
/// name selects it. Both explicit choices set `rng_selected`. An
/// unknown name changes nothing and is not an error, as in Linux.
pub fn store_current(name: &str) -> Result<(), HwRngError> {
    CORE.store_current(name)
}

/// `rng_quality` store (Linux `rng_quality_store`): set the current
/// source's quality, then re-run the automatic choice (which clears
/// `rng_selected`).
pub fn store_quality(quality: u16) -> Result<(), HwRngError> {
    CORE.store_quality(quality)
}

/// Parse a `rng_quality` write the way `kstrtou16(buf, 0, …)` does:
/// decimal, `0x` hex or leading-`0` octal, one trailing newline.
pub fn parse_quality(text: &[u8]) -> Result<u16, HwRngError> {
    let s = core::str::from_utf8(text).map_err(|_| HwRngError::Invalid)?;
    let s = s.strip_suffix('\n').unwrap_or(s);
    let s = s.strip_prefix('+').unwrap_or(s);
    let (digits, radix) = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (h, 16)
    } else if s.len() > 1 && s.starts_with('0') {
        (&s[1..], 8)
    } else {
        (s, 10)
    };
    if digits.is_empty() || digits.starts_with('+') {
        return Err(HwRngError::Invalid);
    }
    u16::from_str_radix(digits, radix).map_err(|_| HwRngError::Invalid)
}

/// Whether the source named `name` failed its continuous health
/// tests (it is fed but credited nothing).
pub fn source_unhealthy(name: &str) -> Option<bool> {
    CORE.find(name).map(|s| s.unhealthy.load(Ordering::Relaxed))
}

// ── Feeder (Linux `hwrng_fillfn`) ────────────────────────────────────

static SINK: AtomicUsize = AtomicUsize::new(0);
/// Generation of the running feeder task; 0 = none. A task exits when
/// it sees a generation other than its own.
static FEEDER_GEN: AtomicU64 = AtomicU64::new(0);
static FEEDER_NEXT: AtomicU64 = AtomicU64::new(1);
/// Spawning the feeder is on; kernel tests turn it off so their fake
/// sources are fed only through [`feed_once_into`].
static FEEDER_AUTOSTART: AtomicBool = AtomicBool::new(true);
/// Total bits credited to the sink since boot.
static CREDITED_BITS: AtomicU64 = AtomicU64::new(0);
/// The sleeping feeder's waker, for [`wake_feeder`].
static FEEDER_WAKER: IrqSafeSpinLock<Option<Waker>> = IrqSafeSpinLock::new(None);

/// Install the pool's entropy sink and, when a source is current,
/// start the feeder. The CSPRNG pool installs
/// `add_hwgenerator_randomness` here at its init.
pub fn set_entropy_sink(sink: EntropySink) {
    SINK.store(sink as usize, Ordering::Release);
    if CORE.reg.lock().current.is_some() {
        start_feeder();
    }
}

fn sink() -> Option<EntropySink> {
    let addr = SINK.load(Ordering::Acquire);
    if addr == 0 {
        return None;
    }
    // SAFETY: only `set_entropy_sink` stores here, always a valid
    // `EntropySink` fn pointer cast to usize; fn pointers are
    // address-sized and never null.
    Some(unsafe { core::mem::transmute::<usize, EntropySink>(addr) })
}

/// Bits of entropy credited to the pool since boot.
pub fn credited_bits() -> u64 {
    CREDITED_BITS.load(Ordering::Relaxed)
}

/// Whether the feeder task exists: running, or stopped for a system
/// sleep.
pub fn feeder_running() -> bool {
    FEEDER_GEN.load(Ordering::Acquire) != 0
}

/// One feeder step.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Feed {
    /// No source is current.
    NoSource,
    /// The source returned nothing or failed.
    Empty,
    /// The feeder is stopped, for a system sleep or for good; nothing was
    /// read.
    Stopped,
    /// `bytes` were delivered with a credit of `bits`; `ready` is the
    /// sink's answer.
    Fed {
        bytes: usize,
        bits: u32,
        ready: bool,
    },
}

/// Credit for `bytes` at `quality`, with `remainder` (1/1024 bit) in
/// and out: `floor((bytes*8*quality + remainder) / 1024)` bits.
pub fn credit_for(bytes: usize, quality: u16, remainder: &mut u64) -> u32 {
    let total = (bytes as u64) * 8 * u64::from(quality) + *remainder;
    *remainder = total & 1023;
    u32::try_from(total >> 10).unwrap_or(u32::MAX)
}

/// One `hwrng_fillfn` iteration into `sink`: read up to
/// [`RNG_BUFFER_SIZE`] bytes from the current source (waiting), run
/// the continuous health tests, compute the credit and deliver.
pub async fn feed_once_into(sink: EntropySink) -> Feed {
    CORE.feed_once_into(sink).await
}

/// One step of the feeder of generation `gen` into the installed sink;
/// [`Feed::NoSource`] when no sink is installed yet.
async fn feed_once(gen: u64) -> Feed {
    match sink() {
        Some(s) => CORE.feed(s, Some(gen)).await,
        None => Feed::NoSource,
    }
}

/// Linux `crng_reseed_interval`: during the first two minutes of
/// uptime, half the uptime but at least a second; then a minute.
pub fn reseed_interval_ms(uptime_ns: u64) -> u64 {
    const INTERVAL_MS: u64 = 60_000;
    let uptime_s = uptime_ns / 1_000_000_000;
    if uptime_s >= 2 * INTERVAL_MS / 1000 {
        INTERVAL_MS
    } else {
        (uptime_s / 2 * 1000).max(1000)
    }
}

/// Sleep between two feeder reads (Linux `hwrng_msleep`, and the
/// throttle in `add_hwgenerator_randomness`). A system sleep ends it, as
/// `kthread_stop` does, so that no timer of the feeder is left to run
/// out while the machine sleeps; so does the end of generation `gen`.
async fn feeder_sleep(gen: u64, ms: u64) {
    let mut sleep = pin!(narf_scheduler::narf_time::sleep_ms(ms));
    poll_fn(|cx| {
        if !feeder_listens(gen, cx.waker()) || CORE.feeder_is_stopped() {
            return Poll::Ready(());
        }
        sleep.as_mut().poll(cx)
    })
    .await;
}

/// Wait, without a timer, for the end of the system sleep that stopped
/// the feeder.
async fn feeder_stopped(gen: u64) {
    poll_fn(|cx| {
        if feeder_listens(gen, cx.waker()) && CORE.feeder_is_stopped() {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
}

/// Register the feeder of generation `gen` for [`wake_feeder`]; false
/// when that generation is over. The caller looks at its condition
/// afterwards, so a wake before that is not missed.
fn feeder_listens(gen: u64, waker: &Waker) -> bool {
    let mut slot = FEEDER_WAKER.lock();
    if FEEDER_GEN.load(Ordering::Acquire) != gen {
        return false;
    }
    *slot = Some(waker.clone());
    true
}

/// Have a sleeping feeder look at its state again.
fn wake_feeder() {
    let waker = FEEDER_WAKER.lock().take();
    if let Some(waker) = waker {
        waker.wake();
    }
}

async fn feeder_task(gen: u64) {
    use narf_scheduler::narf_time;
    while FEEDER_GEN.load(Ordering::Acquire) == gen {
        match feed_once(gen).await {
            Feed::NoSource => break,
            Feed::Stopped => feeder_stopped(gen).await,
            Feed::Empty => feeder_sleep(gen, 10_000).await,
            Feed::Fed { bits, ready, .. } => {
                if ready || bits == 0 {
                    let ms = reseed_interval_ms(narf_time::monotonic_ns());
                    feeder_sleep(gen, ms).await;
                } else {
                    narf_scheduler::yield_now().await;
                }
            }
        }
    }
    let _ = FEEDER_GEN.compare_exchange(gen, 0, Ordering::AcqRel, Ordering::Acquire);
}

fn start_feeder() {
    // `hwrng_start_hwrng_fillfn`: not between a system sleep's
    // preparation and its end; [`pm_post_suspend`] starts it then.
    if CORE.feeder_is_stopped() {
        return;
    }
    if !FEEDER_AUTOSTART.load(Ordering::Acquire) || sink().is_none() {
        return;
    }
    let gen = FEEDER_NEXT.fetch_add(1, Ordering::Relaxed);
    if FEEDER_GEN
        .compare_exchange(0, gen, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        // Built-in domain scoping (#4011 S4): the feeder declares
        // DRIVER_4 ("crypto"). Audit: it reads the selected hardware
        // RNG source (built-in device state, FRAME heap) and credits
        // the pool sink; a module RNG source's read nests its module
        // scope through the call gate. No foreign tagged heap,
        // private slot or confined BPF window; sleeping is between
        // polls, so the per-poll scope never spans it.
        narf_scheduler::spawn_in_domain(feeder_task(gen), narf_lib::id::DomainId::DRIVER_4);
    }
}

fn stop_feeder() {
    FEEDER_GEN.store(0, Ordering::Release);
    wake_feeder();
}

/// Test support: turn feeder spawning on or off, returning the old
/// setting. Turning it off also stops a running feeder at its next
/// wake, so a test's fake sources are only fed explicitly.
#[doc(hidden)]
pub fn __test_set_feeder_autostart(on: bool) -> bool {
    let old = FEEDER_AUTOSTART.swap(on, Ordering::AcqRel);
    if on {
        if CORE.reg.lock().current.is_some() {
            start_feeder();
        }
    } else {
        stop_feeder();
    }
    old
}

/// Test support: the registry's user-visible state (current name,
/// `rng_selected`), to restore after a test.
#[doc(hidden)]
pub fn __test_snapshot() -> (String, bool) {
    (current_name(), selected_by_user())
}

/// Test support: restore a [`__test_snapshot`].
#[doc(hidden)]
pub fn __test_restore(snap: &(String, bool)) {
    let (name, by_user) = snap;
    if *by_user {
        let _ = store_current(name);
    } else {
        let _ = store_current("");
    }
}

#[path = "hwrng_tests.rs"]
mod tests;
