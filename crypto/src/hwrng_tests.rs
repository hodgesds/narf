// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/char/hw_random/core.c.
// Linux kernel credits: see LICENSES.md.

//! Smokes for the hwrng core (subsystem `crypto/rng`). Each runs on a
//! private [`Core`], so the sources the boot registered (virtio-rng,
//! TPM, …) and the kernel feeder are never disturbed.

use alloc::sync::Arc;
use alloc::vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

use super::*;

/// A scripted source: counts init/cleanup, fills with a byte pattern
/// (or a constant), can refuse init or report empty.
struct Fake {
    byte: AtomicU8,
    constant: bool,
    empty: AtomicBool,
    fail_init: bool,
    inits: AtomicU32,
    cleanups: AtomicU32,
    reads: AtomicU32,
}

impl Fake {
    fn new(byte: u8) -> Arc<Self> {
        Arc::new(Self {
            byte: AtomicU8::new(byte),
            constant: false,
            empty: AtomicBool::new(false),
            fail_init: false,
            inits: AtomicU32::new(0),
            cleanups: AtomicU32::new(0),
            reads: AtomicU32::new(0),
        })
    }
}

impl HwRng for Fake {
    fn read(&self, buf: &mut [u8], _wait: bool) -> Result<usize, HwRngError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        if self.empty.load(Ordering::Relaxed) {
            return Ok(0);
        }
        for b in buf.iter_mut() {
            *b = if self.constant {
                self.byte.load(Ordering::Relaxed)
            } else {
                self.byte.fetch_add(1, Ordering::Relaxed)
            };
        }
        Ok(buf.len())
    }

    fn init(&self) -> Result<(), HwRngError> {
        self.inits.fetch_add(1, Ordering::Relaxed);
        if self.fail_init {
            Err(HwRngError::Io)
        } else {
            Ok(())
        }
    }

    fn cleanup(&self) {
        self.cleanups.fetch_add(1, Ordering::Relaxed);
    }
}

fn smoke_hwrng_best_quality_wins() -> TestResult {
    let core = Core::new(false);
    kt_assert_eq!(core.current_name(), "none");
    kt_assert_eq!(core.current_quality(), Err(HwRngError::NoDevice));
    let (a, b, c) = (Fake::new(1), Fake::new(2), Fake::new(3));
    kt_assert!(core.register("kt-a", 500, a.clone()).is_ok());
    kt_assert_eq!(core.current_name(), "kt-a");
    kt_assert!(core.register("kt-b", 700, b.clone()).is_ok());
    kt_assert_eq!(core.current_name(), "kt-b");
    // A tie does not take over: the new source must be strictly better.
    kt_assert!(core.register("kt-c", 700, c.clone()).is_ok());
    kt_assert_eq!(core.current_name(), "kt-b");
    kt_assert_eq!(
        core.register("kt-c", 900, Fake::new(4)),
        Err(HwRngError::Exists)
    );
    kt_assert_eq!(
        core.register("", 900, Fake::new(4)),
        Err(HwRngError::Invalid)
    );
    kt_assert_eq!(core.available(), vec!["kt-a", "kt-b", "kt-c"]);
    kt_assert!(!core.selected_by_user());
    // The displaced source was initialised and then cleaned up.
    kt_assert_eq!(a.inits.load(Ordering::Relaxed), 1);
    kt_assert_eq!(a.cleanups.load(Ordering::Relaxed), 1);
    kt_assert_eq!(c.inits.load(Ordering::Relaxed), 0);
    // Unregistering the current source falls back to the best rest.
    kt_assert!(core.unregister("kt-b"));
    kt_assert!(!core.unregister("kt-b"));
    kt_assert_eq!(b.cleanups.load(Ordering::Relaxed), 1);
    kt_assert_eq!(core.current_name(), "kt-c");
    kt_assert_eq!(core.current_quality(), Ok(700));
    kt_assert!(core.unregister("kt-c"));
    kt_assert!(core.unregister("kt-a"));
    kt_assert_eq!(core.current_name(), "none");
    kt_assert_eq!(c.cleanups.load(Ordering::Relaxed), 1);
    kt_assert_eq!(a.inits.load(Ordering::Relaxed), 2);
    kt_assert_eq!(a.cleanups.load(Ordering::Relaxed), 2);
    // Quality 0 is "unspecified" and takes the 1024 default.
    kt_assert!(core.register("kt-d", 0, Fake::new(5)).is_ok());
    kt_assert_eq!(core.current_quality(), Ok(QUALITY_MAX));
    kt_assert!(core.unregister("kt-d"));
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_hwrng_best_quality_wins);

fn smoke_hwrng_user_selection() -> TestResult {
    let core = Core::new(false);
    kt_assert!(core.register("kt-a", 100, Fake::new(1)).is_ok());
    kt_assert!(core.register("kt-b", 200, Fake::new(2)).is_ok());
    kt_assert!(core.store_current("kt-a").is_ok());
    kt_assert_eq!(core.current_name(), "kt-a");
    kt_assert!(core.selected_by_user());
    // A better source does not override a user choice.
    kt_assert!(core.register("kt-c", 900, Fake::new(3)).is_ok());
    kt_assert_eq!(core.current_name(), "kt-a");
    // An unknown name changes nothing and is not an error.
    kt_assert!(core.store_current("kt-missing").is_ok());
    kt_assert_eq!(core.current_name(), "kt-a");
    // "" returns to automatic selection.
    kt_assert!(core.store_current("").is_ok());
    kt_assert_eq!(core.current_name(), "kt-c");
    kt_assert!(!core.selected_by_user());
    // "none" drops the current source and counts as a user choice.
    kt_assert!(core.store_current("none").is_ok());
    kt_assert_eq!(core.current_name(), "none");
    kt_assert!(core.selected_by_user());
    kt_assert!(core.register("kt-d", 1000, Fake::new(4)).is_ok());
    kt_assert_eq!(core.current_name(), "none");
    let mut buf = [0u8; 8];
    kt_assert_eq!(
        drive(core.read_sleeping(&mut buf, false, &mut Uninterrupted)),
        Err(HwRngError::NoDevice)
    );
    // Unregistering a non-current source leaves the choice alone.
    kt_assert!(core.unregister("kt-d"));
    kt_assert!(core.selected_by_user());
    kt_assert!(core.store_current("").is_ok());
    kt_assert_eq!(core.current_name(), "kt-c");
    for n in ["kt-a", "kt-b", "kt-c"] {
        kt_assert!(core.unregister(n));
    }
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_hwrng_user_selection);

fn smoke_hwrng_quality_store() -> TestResult {
    let core = Core::new(false);
    kt_assert_eq!(core.store_quality(10), Err(HwRngError::NoDevice));
    kt_assert!(core.register("kt-a", 300, Fake::new(1)).is_ok());
    kt_assert!(core.register("kt-b", 600, Fake::new(2)).is_ok());
    kt_assert!(core.store_current("kt-b").is_ok());
    kt_assert_eq!(core.store_quality(1025), Err(HwRngError::Invalid));
    // Lowering the current source's quality re-runs the automatic
    // choice and clears rng_selected.
    kt_assert!(core.store_quality(10).is_ok());
    kt_assert_eq!(core.current_name(), "kt-a");
    kt_assert!(!core.selected_by_user());
    kt_assert_eq!(
        core.find("kt-b").map(|s| s.quality.load(Ordering::Relaxed)),
        Some(10)
    );
    kt_assert_eq!(parse_quality(b"512\n"), Ok(512));
    kt_assert_eq!(parse_quality(b"0x200"), Ok(512));
    kt_assert_eq!(parse_quality(b"01000\n"), Ok(512));
    kt_assert_eq!(parse_quality(b"0"), Ok(0));
    kt_assert_eq!(parse_quality(b"+7"), Ok(7));
    kt_assert_eq!(parse_quality(b""), Err(HwRngError::Invalid));
    kt_assert_eq!(parse_quality(b"12a"), Err(HwRngError::Invalid));
    kt_assert_eq!(parse_quality(b"70000"), Err(HwRngError::Invalid));
    kt_assert_eq!(parse_quality(b"-1"), Err(HwRngError::Invalid));
    kt_assert!(core.unregister("kt-a"));
    kt_assert!(core.unregister("kt-b"));
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_hwrng_quality_store);

fn smoke_hwrng_init_failure() -> TestResult {
    let core = Core::new(false);
    let bad = Arc::new(Fake {
        fail_init: true,
        ..Arc::try_unwrap(Fake::new(1)).ok().unwrap()
    });
    // Becoming current at registration runs init; its failure fails
    // the registration and leaves nothing behind.
    kt_assert_eq!(
        core.register("kt-bad", 500, bad.clone()),
        Err(HwRngError::Io)
    );
    kt_assert!(core.available().is_empty());
    kt_assert_eq!(core.current_name(), "none");
    // Registered below a working source it is accepted, but selecting
    // it fails and keeps the working one.
    kt_assert!(core.register("kt-ok", 900, Fake::new(2)).is_ok());
    kt_assert!(core.register("kt-bad", 500, bad.clone()).is_ok());
    kt_assert_eq!(core.store_current("kt-bad"), Err(HwRngError::Io));
    kt_assert_eq!(core.current_name(), "kt-ok");
    kt_assert_eq!(bad.cleanups.load(Ordering::Relaxed), 0);
    kt_assert!(core.unregister("kt-bad"));
    kt_assert!(core.unregister("kt-ok"));
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_hwrng_init_failure);

fn smoke_hwrng_read() -> TestResult {
    let core = Core::new(false);
    let f = Fake::new(0);
    kt_assert!(core.register("kt-a", 1024, f.clone()).is_ok());
    // A read longer than one chunk is served in RNG_BUFFER_SIZE pieces.
    let mut buf = [0u8; RNG_BUFFER_SIZE * 2 + 5];
    kt_assert_eq!(
        drive(core.read_sleeping(&mut buf, false, &mut Uninterrupted)),
        Ok(buf.len())
    );
    kt_assert_eq!(f.reads.load(Ordering::Relaxed), 3);
    kt_assert!(buf.iter().enumerate().all(|(i, &b)| b == i as u8));
    // An empty source: non-blocking is EAGAIN at once, blocking gives
    // up after a bounded number of empty reads instead of hanging.
    f.empty.store(true, Ordering::Relaxed);
    f.reads.store(0, Ordering::Relaxed);
    kt_assert_eq!(
        drive(core.read_sleeping(&mut buf, false, &mut Uninterrupted)),
        Err(HwRngError::WouldBlock)
    );
    kt_assert_eq!(f.reads.load(Ordering::Relaxed), 1);
    kt_assert_eq!(
        drive(core.read_sleeping(&mut buf, true, &mut Uninterrupted)),
        Err(HwRngError::WouldBlock)
    );
    kt_assert_eq!(f.reads.load(Ordering::Relaxed), 4);
    kt_assert!(core.unregister("kt-a"));
    kt_assert_eq!(f.cleanups.load(Ordering::Relaxed), 1);
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_hwrng_read);

static SINK_BYTES: AtomicU32 = AtomicU32::new(0);
static SINK_BITS: AtomicU32 = AtomicU32::new(0);

fn test_sink(buf: &[u8], bits: u32) -> bool {
    SINK_BYTES.fetch_add(buf.len() as u32, Ordering::Relaxed);
    SINK_BITS.fetch_add(bits, Ordering::Relaxed);
    false
}

fn smoke_hwrng_feeder_credit() -> TestResult {
    // The credit arithmetic: bytes * 8 * quality / 1024 with the
    // fractional part carried.
    let mut rem = 0u64;
    kt_assert_eq!(credit_for(64, 1024, &mut rem), 512);
    kt_assert_eq!(credit_for(64, 512, &mut rem), 256);
    kt_assert_eq!(credit_for(64, 3, &mut rem), 1);
    kt_assert_eq!(rem, 512);
    kt_assert_eq!(credit_for(64, 3, &mut rem), 2);
    kt_assert_eq!(rem, 0);
    kt_assert_eq!(credit_for(64, 0, &mut rem), 0);
    kt_assert_eq!(reseed_interval_ms(0), 1000);
    kt_assert_eq!(reseed_interval_ms(30_000_000_000), 15_000);
    kt_assert_eq!(reseed_interval_ms(200_000_000_000), 60_000);

    let core = Core::new(false);
    kt_assert_eq!(drive(core.feed_once_into(test_sink)), Feed::NoSource);
    let f = Fake::new(0x40);
    kt_assert!(core.register("kt-feed", 3, f.clone()).is_ok());
    SINK_BYTES.store(0, Ordering::Relaxed);
    SINK_BITS.store(0, Ordering::Relaxed);
    kt_assert_eq!(
        drive(core.feed_once_into(test_sink)),
        Feed::Fed {
            bytes: RNG_BUFFER_SIZE,
            bits: 1,
            ready: false
        }
    );
    kt_assert_eq!(
        drive(core.feed_once_into(test_sink)),
        Feed::Fed {
            bytes: RNG_BUFFER_SIZE,
            bits: 2,
            ready: false
        }
    );
    kt_assert_eq!(
        SINK_BYTES.load(Ordering::Relaxed),
        2 * RNG_BUFFER_SIZE as u32
    );
    kt_assert_eq!(SINK_BITS.load(Ordering::Relaxed), 3);
    f.empty.store(true, Ordering::Relaxed);
    kt_assert_eq!(drive(core.feed_once_into(test_sink)), Feed::Empty);
    kt_assert!(core.unregister("kt-feed"));
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_hwrng_feeder_credit);

fn smoke_hwrng_feeder_health_latch() -> TestResult {
    let core = Core::new(false);
    let stuck = Arc::new(Fake {
        constant: true,
        ..Arc::try_unwrap(Fake::new(0xA5)).ok().unwrap()
    });
    kt_assert!(core.register("kt-stuck", 1024, stuck).is_ok());
    // 64 identical bytes trip the repetition count test (cutoff 33):
    // the bytes are still mixed, but nothing is credited, from then on.
    kt_assert_eq!(
        drive(core.feed_once_into(test_sink)),
        Feed::Fed {
            bytes: RNG_BUFFER_SIZE,
            bits: 0,
            ready: false
        }
    );
    kt_assert_eq!(
        core.find("kt-stuck")
            .map(|s| s.unhealthy.load(Ordering::Relaxed)),
        Some(true)
    );
    // A healthy source next to it is unaffected.
    kt_assert!(core.register("kt-good", 1024, Fake::new(0)).is_ok());
    kt_assert!(core.store_current("kt-good").is_ok());
    kt_assert_eq!(
        drive(core.feed_once_into(test_sink)),
        Feed::Fed {
            bytes: RNG_BUFFER_SIZE,
            bits: 512,
            ready: false
        }
    );
    kt_assert!(core.unregister("kt-stuck"));
    kt_assert!(core.unregister("kt-good"));
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_hwrng_feeder_health_latch);

/// A source whose read waits for its device: it sleeps through a few
/// polls, and notes a read that starts while another is in progress.
struct Slow {
    active: AtomicU32,
    overlapped: AtomicBool,
    reads: AtomicU32,
    cleanups: AtomicU32,
}

impl Slow {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            active: AtomicU32::new(0),
            overlapped: AtomicBool::new(false),
            reads: AtomicU32::new(0),
            cleanups: AtomicU32::new(0),
        })
    }
}

impl HwRng for Slow {
    fn read(&self, buf: &mut [u8], _wait: bool) -> Result<usize, HwRngError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = i as u8;
        }
        Ok(buf.len())
    }

    fn read_sleeping<'a>(&'a self, buf: &'a mut [u8], wait: bool) -> HwRngRead<'a> {
        Box::pin(async move {
            if self.active.fetch_add(1, Ordering::SeqCst) != 0 {
                self.overlapped.store(true, Ordering::SeqCst);
            }
            for _ in 0..3 {
                narf_scheduler::yield_now().await;
            }
            let r = self.read(buf, wait);
            self.active.fetch_sub(1, Ordering::SeqCst);
            r
        })
    }

    fn cleanup(&self) {
        self.cleanups.fetch_add(1, Ordering::SeqCst);
    }
}

fn poll_once<F: Future>(fut: Pin<&mut F>) -> Poll<F::Output> {
    fut.poll(&mut Context::from_waker(Waker::noop()))
}

/// Linux `reading_mutex`: a `/dev/hwrng` read and the feeder's read of
/// one source take turns.
fn smoke_hwrng_reads_take_turns() -> TestResult {
    let core = Core::new(false);
    let slow = Slow::new();
    kt_assert!(core.register("kt-slow", 1024, slow.clone()).is_ok());
    let mut buf = [0u8; RNG_BUFFER_SIZE];
    {
        let mut no_signals = Uninterrupted;
        let mut reader = pin!(core.read_sleeping(&mut buf, true, &mut no_signals));
        let mut feeder = pin!(core.feed_once_into(test_sink));
        kt_assert!(poll_once(reader.as_mut()).is_pending());
        kt_assert!(poll_once(feeder.as_mut()).is_pending());
        // The feeder waits for the reader, not for the source.
        kt_assert_eq!(slow.active.load(Ordering::SeqCst), 1);
        kt_assert_eq!(drive(reader.as_mut()), Ok(RNG_BUFFER_SIZE));
        kt_assert_eq!(
            drive(feeder.as_mut()),
            Feed::Fed {
                bytes: RNG_BUFFER_SIZE,
                bits: 512,
                ready: false
            }
        );
    }
    kt_assert!(!slow.overlapped.load(Ordering::SeqCst));
    kt_assert_eq!(slow.reads.load(Ordering::SeqCst), 2);
    kt_assert!(core.unregister("kt-slow"));
    kt_assert_eq!(slow.cleanups.load(Ordering::SeqCst), 1);
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_hwrng_reads_take_turns);

/// Linux `hwrng_unregister` waits for `cleanup_done`: it returns after
/// the read in flight and the cleanup that follows it.
fn smoke_hwrng_unregister_waits_for_the_read() -> TestResult {
    narf_scheduler::__reset_queues_for_test();
    let core = Arc::new(Core::new(false));
    let slow = Slow::new();
    kt_assert!(core.register("kt-slow", 1024, slow.clone()).is_ok());
    let read = Arc::new(AtomicU32::new(0));
    let (task_core, task_read) = (core.clone(), read.clone());
    narf_scheduler::spawn(async move {
        let mut buf = [0u8; 16];
        if let Ok(n) = task_core
            .read_sleeping(&mut buf, true, &mut Uninterrupted)
            .await
        {
            task_read.store(n as u32, Ordering::SeqCst);
        }
    });
    for _ in 0..64 {
        if slow.active.load(Ordering::SeqCst) != 0 {
            break;
        }
        let _ = narf_scheduler::poll_one_round_nested();
    }
    kt_assert_eq!(slow.active.load(Ordering::SeqCst), 1);
    kt_assert_eq!(slow.cleanups.load(Ordering::SeqCst), 0);
    kt_assert!(core.unregister("kt-slow"));
    kt_assert_eq!(slow.active.load(Ordering::SeqCst), 0);
    kt_assert_eq!(slow.reads.load(Ordering::SeqCst), 1);
    kt_assert_eq!(slow.cleanups.load(Ordering::SeqCst), 1);
    narf_scheduler::run_until_empty();
    kt_assert_eq!(read.load(Ordering::SeqCst), 16);
    // A read dropped half way gives its reference back.
    kt_assert!(core.register("kt-slow", 1024, slow.clone()).is_ok());
    {
        let mut buf = [0u8; 16];
        let mut no_signals = Uninterrupted;
        let mut reader = pin!(core.read_sleeping(&mut buf, true, &mut no_signals));
        kt_assert!(poll_once(reader.as_mut()).is_pending());
    }
    kt_assert!(core.unregister("kt-slow"));
    kt_assert_eq!(slow.cleanups.load(Ordering::SeqCst), 2);
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_hwrng_unregister_waits_for_the_read);

/// Linux `hwrng_pm_notifier`: the preparation of a system sleep waits
/// for the feeder's read and lets no other start until its end.
fn smoke_hwrng_system_sleep_stops_the_feeder() -> TestResult {
    let core = Core::new(false);
    let slow = Slow::new();
    kt_assert!(core.register("kt-slow", 1024, slow.clone()).is_ok());
    {
        let mut feeder = pin!(core.feed_once_into(test_sink));
        let mut prepare = pin!(core.pm_suspend_prepare());
        kt_assert!(poll_once(feeder.as_mut()).is_pending());
        kt_assert!(poll_once(prepare.as_mut()).is_pending());
        kt_assert!(matches!(drive(feeder.as_mut()), Feed::Fed { .. }));
        drive(prepare.as_mut());
    }
    kt_assert_eq!(slow.reads.load(Ordering::SeqCst), 1);
    kt_assert_eq!(drive(core.feed_once_into(test_sink)), Feed::Stopped);
    kt_assert_eq!(slow.reads.load(Ordering::SeqCst), 1);
    core.pm_post_suspend();
    kt_assert!(matches!(
        drive(core.feed_once_into(test_sink)),
        Feed::Fed { .. }
    ));
    kt_assert!(core.unregister("kt-slow"));
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_hwrng_system_sleep_stops_the_feeder);

/// A reader's signals: one is there at the `at`th look between two reads
/// of the source, or as soon as the reader sleeps for another or for the
/// device.
struct Signals {
    looks: u32,
    at: u32,
    in_sleep: bool,
}

impl Interrupt for Signals {
    fn pending(&mut self) -> bool {
        self.looks += 1;
        self.looks == self.at
    }
    fn sleep(&mut self, _waker: &Waker) -> bool {
        self.in_sleep
    }
    fn killed(&mut self, _waker: &Waker) -> bool {
        self.in_sleep
    }
}

/// Linux `rng_dev_read`: a signal ends a read between two pieces, with
/// what it has, and the wait for `reading_mutex`.
fn smoke_hwrng_signals_end_a_read() -> TestResult {
    let core = Core::new(false);
    let slow = Slow::new();
    kt_assert!(core.register("kt-slow", 1024, slow.clone()).is_ok());
    let mut buf = [0u8; RNG_BUFFER_SIZE * 3];
    let mut second_look = Signals {
        looks: 0,
        at: 2,
        in_sleep: false,
    };
    kt_assert_eq!(
        drive(core.read_sleeping(&mut buf, true, &mut second_look)),
        Ok(RNG_BUFFER_SIZE * 2)
    );
    kt_assert_eq!(slow.reads.load(Ordering::SeqCst), 2);
    {
        let mut other_buf = [0u8; RNG_BUFFER_SIZE];
        let mut no_signals = Uninterrupted;
        let mut other = pin!(core.read_sleeping(&mut other_buf, true, &mut no_signals));
        kt_assert!(poll_once(other.as_mut()).is_pending());
        let mut in_sleep = Signals {
            looks: 0,
            at: 0,
            in_sleep: true,
        };
        kt_assert_eq!(
            drive(core.read_sleeping(&mut buf, true, &mut in_sleep)),
            Err(HwRngError::Interrupted)
        );
        kt_assert_eq!(drive(other.as_mut()), Ok(RNG_BUFFER_SIZE));
    }
    kt_assert_eq!(slow.reads.load(Ordering::SeqCst), 3);
    kt_assert!(core.unregister("kt-slow"));
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_hwrng_signals_end_a_read);

/// A source whose device answers when `data` is set, with up to that many
/// bytes, and whose read waits for it as long as that takes.
struct Answering {
    data: AtomicU32,
    waited_reads: AtomicU32,
    cleanups: AtomicU32,
}

impl HwRng for Answering {
    fn read(&self, buf: &mut [u8], wait: bool) -> Result<usize, HwRngError> {
        self.waited_reads
            .fetch_add(u32::from(wait), Ordering::Relaxed);
        let n = buf.len().min(self.data.load(Ordering::Relaxed) as usize);
        self.data.fetch_sub(n as u32, Ordering::Relaxed);
        for (i, b) in buf[..n].iter_mut().enumerate() {
            *b = i as u8 + 1;
        }
        Ok(n)
    }

    fn read_sleeping<'a>(&'a self, buf: &'a mut [u8], wait: bool) -> HwRngRead<'a> {
        let mut done = 0;
        Box::pin(poll_fn(move |_| {
            if let Ok(n) = self.read(&mut buf[done..], false) {
                done += n;
            }
            if wait && done < buf.len() {
                Poll::Pending
            } else {
                Poll::Ready(Ok::<_, HwRngError>(done))
            }
        }))
    }

    fn killable(&self) -> bool {
        true
    }

    fn cleanup(&self) {
        self.cleanups.fetch_add(1, Ordering::Relaxed);
    }
}

/// Linux `virtio_read` under `rng_dev_read`: a read sleeps until the buffer
/// is full, for as long as the device takes. A kill or a system sleep ends the
/// wait, and one that is given up keeps nothing of the source.
fn smoke_hwrng_read_waits_for_the_device() -> TestResult {
    let core = Core::new(false);
    let src = Arc::new(Answering {
        data: AtomicU32::new(0),
        waited_reads: AtomicU32::new(0),
        cleanups: AtomicU32::new(0),
    });
    kt_assert!(core.register("kt-irq", 1024, src.clone()).is_ok());
    let mut no_signals = Uninterrupted;
    let mut buf = [0u8; RNG_BUFFER_SIZE + 6];
    {
        let mut read = Box::pin(core.read_sleeping(&mut buf, true, &mut no_signals));
        for _ in 0..8 {
            kt_assert!(poll_once(read.as_mut()).is_pending());
        }
        // Part of the bytes: the read goes on to wait for the others.
        src.data.store(10, Ordering::Relaxed);
        kt_assert!(poll_once(read.as_mut()).is_pending());
        src.data.store(1000, Ordering::Relaxed);
        kt_assert!(poll_once(read.as_mut()) == Poll::Ready(Ok(RNG_BUFFER_SIZE + 6)));
    }
    kt_assert!(buf.iter().all(|&b| b != 0));
    kt_assert_eq!(buf[9..11], [10, 1]);

    // Without waiting: what is there, or WouldBlock.
    src.data.store(3, Ordering::Relaxed);
    for expected in [Ok(3), Err(HwRngError::WouldBlock)] {
        let mut read = Box::pin(core.read_sleeping(&mut buf, false, &mut no_signals));
        kt_assert!(poll_once(read.as_mut()) == Poll::Ready(expected));
    }

    // The first bytes are the reader's, killed or not; those of the piece that
    // the device had not finished are lost, as in Linux.
    let mut kill = Signals {
        looks: 0,
        at: 0,
        in_sleep: true,
    };
    for (data, expected) in [
        (RNG_BUFFER_SIZE as u32 + 1, Ok(RNG_BUFFER_SIZE)),
        (0, Err(HwRngError::Interrupted)),
    ] {
        src.data.store(data, Ordering::Relaxed);
        let mut read = Box::pin(core.read_sleeping(&mut buf, true, &mut kill));
        kt_assert!(poll_once(read.as_mut()) == Poll::Ready(expected));
    }

    // A system sleep ends the feeder's wait for the device, and its wait for a
    // reader that the device keeps; the reader is left to the freezer.
    {
        let mut feeder = Box::pin(core.feed_once_into(test_sink));
        kt_assert!(poll_once(feeder.as_mut()).is_pending());
        let mut prepare = Box::pin(core.pm_suspend_prepare());
        kt_assert!(poll_once(prepare.as_mut()).is_pending());
        kt_assert!(poll_once(feeder.as_mut()) == Poll::Ready(Feed::Stopped));
        kt_assert!(poll_once(prepare.as_mut()).is_ready());
    }
    core.pm_post_suspend();
    {
        let mut reader = Box::pin(core.read_sleeping(&mut buf, true, &mut no_signals));
        kt_assert!(poll_once(reader.as_mut()).is_pending());
        let mut feeder = Box::pin(core.feed_once_into(test_sink));
        kt_assert!(poll_once(feeder.as_mut()).is_pending());
        let mut prepare = Box::pin(core.pm_suspend_prepare());
        kt_assert!(poll_once(prepare.as_mut()).is_pending());
        kt_assert!(poll_once(feeder.as_mut()) == Poll::Ready(Feed::Stopped));
        kt_assert!(poll_once(prepare.as_mut()).is_ready());
        kt_assert!(poll_once(reader.as_mut()).is_pending());
    }
    core.pm_post_suspend();
    kt_assert_eq!(src.waited_reads.load(Ordering::Relaxed), 0);

    // `unregister` would wait for the read; `remove` is the part before that.
    let mut given_up = Box::pin(core.read_sleeping(&mut buf, true, &mut no_signals));
    kt_assert!(poll_once(given_up.as_mut()).is_pending());
    kt_assert!(core.remove("kt-irq").is_some());
    kt_assert_eq!(src.cleanups.load(Ordering::Relaxed), 0);
    drop(given_up);
    kt_assert_eq!(src.cleanups.load(Ordering::Relaxed), 1);
    TestResult::Pass
}
kernel_test_in!("crypto/rng", smoke_hwrng_read_waits_for_the_device);
