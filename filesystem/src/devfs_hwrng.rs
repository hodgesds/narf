// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source (v7.3-rc4): drivers/char/hw_random/core.c
// (rng_dev_open, rng_dev_read, rng_miscdev).
// Linux kernel credits: see LICENSES.md.

//! `/dev/hwrng` — the hwrng core's misc device (char 10:183): raw
//! bytes from the current hardware RNG source (`narf_crypto::hwrng`).
//!
//! - `open` refuses anything but read-only access with `EINVAL`
//!   (Linux `rng_dev_open`).
//! - `read` fills the buffer from the current source in 64-byte
//!   chunks; `ENODEV` when there is no current source. A blocking read
//!   waits as long as a device that raises an interrupt takes
//!   ([`hwrng::HwRng::killable`]), and any other source a bounded time:
//!   it returns `EAGAIN` only if such a source stays empty. An
//!   `O_NONBLOCK` read returns `EAGAIN` when nothing is available now. A
//!   short read returns what was read.
//! - A signal ends the read between two chunks, and while it waits for
//!   another reader; only SIGKILL ends the wait for the device. The read
//!   returns what it has, or, with nothing, `-ERESTARTSYS`
//!   ([`FsError::Restart`]), which a handler without `SA_RESTART` turns
//!   into `EINTR`. A task that has to freeze for a system sleep stops at all
//!   three, and its call runs again once it is thawed.
//! - Writes and seeks are refused; the node is mode 0600, as devtmpfs
//!   creates it for a misc device without a mode.
//!
//! These bytes are the device's raw output, not the kernel pool's:
//! `rngd` and similar tools read them to feed the pool themselves.

use narf_lib::tcb_arena::TcbArc;
use alloc::boxed::Box;
use alloc::sync::Arc;

use core::task::Waker;

use narf_crypto::hwrng::{self, HwRngError};

use crate::killable::SignalWatch;
use crate::{FileOps, FileType, FsError, FsFuture, Mode, ReadOptions, Stat};

/// `MISC_MAJOR`.
pub const MISC_MAJOR: u32 = 10;

fn fs_error(e: HwRngError) -> FsError {
    match e {
        HwRngError::NoDevice => FsError::NoDevice,
        HwRngError::WouldBlock => FsError::WouldBlock,
        HwRngError::Interrupted => FsError::Restart,
        HwRngError::Invalid | HwRngError::Exists => FsError::InvalidData,
        HwRngError::Io => FsError::Io(narf_block::BlockError::IOError),
    }
}

/// What ends a task's read (`signal_pending(current)`, which holds for a
/// task that has to freeze as well).
struct ReadSignals {
    task: SignalWatch,
}

impl hwrng::Interrupt for ReadSignals {
    fn pending(&mut self) -> bool {
        self.task.interrupted() || self.task.freezing()
    }

    fn sleep(&mut self, waker: &Waker) -> bool {
        self.task.arm(waker);
        if self.pending() {
            return true;
        }
        self.task.sleep_interruptible();
        false
    }

    fn killed(&mut self, waker: &Waker) -> bool {
        self.task.arm(waker);
        self.task.killed() || self.task.freezing()
    }
}

/// `/dev/hwrng`.
#[derive(Debug)]
pub struct DevHwRng;

impl FileOps for DevHwRng {
    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        self.read_with_options(offset, buf, ReadOptions { nonblocking: false })
    }

    fn read_with_options<'a>(
        &'a self,
        _offset: u64,
        buf: &'a mut [u8],
        options: ReadOptions,
    ) -> FsFuture<'a, usize> {
        // The reader sleeps while another read has the source
        // (`reading_mutex`, which Linux waits for with `O_NONBLOCK`
        // too) and while the source waits for its device.
        Box::pin(async move {
            let mut signals = ReadSignals {
                task: SignalWatch::new(),
            };
            hwrng::read_sleeping(buf, !options.nonblocking, &mut signals)
                .await
                .map_err(fs_error)
        })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        // Never opened for writing (see `open_instance_checked`).
        Box::pin(async move { Err(FsError::InvalidData) })
    }

    fn open_instance_checked(&self, write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        // rng_dev_open: read-only opens only.
        if write {
            return Err(FsError::InvalidData);
        }
        Ok(None)
    }

    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }

    fn rdev(&self) -> u64 {
        crate::devfs::linux_makedev(MISC_MAJOR, hwrng::HWRNG_MINOR)
    }

    fn ino(&self) -> u64 {
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }
}

// ── Tests ────────────────────────────────────────────────────────────

fn devfs_hwrng_node_reads_current_source() -> narf_kernel_test::TestResult {
    use crate::killable::{replace_kill_hooks, KillHooks};
    use alloc::string::String;
    use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    use core::task::Context;
    use narf_kernel_test::TestResult;

    struct Counter(AtomicU8);
    impl hwrng::HwRng for Counter {
        fn read(&self, buf: &mut [u8], _wait: bool) -> Result<usize, HwRngError> {
            for b in buf.iter_mut() {
                *b = self.0.fetch_add(1, Ordering::Relaxed);
            }
            Ok(buf.len())
        }
    }

    /// A source whose read goes on until it is given up.
    struct Stuck;
    impl hwrng::HwRng for Stuck {
        fn read(&self, _buf: &mut [u8], _wait: bool) -> Result<usize, HwRngError> {
            Ok(0)
        }
        fn read_sleeping<'a>(&'a self, _buf: &'a mut [u8], _wait: bool) -> hwrng::HwRngRead<'a> {
            Box::pin(core::future::pending())
        }
    }

    const TASK: u64 = 0x4877;
    static SIGNAL: AtomicBool = AtomicBool::new(false);
    static FREEZING: AtomicBool = AtomicBool::new(false);
    static HOOKS: KillHooks = KillHooks {
        current: || TASK,
        pending: |_| false,
        interrupted: |task| task == TASK && SIGNAL.load(Ordering::SeqCst),
        freezing: || FREEZING.load(Ordering::SeqCst),
        interruptible: |_| {},
        arm: |_, _| {},
        disarm: |_| {},
        owner: || 0,
    };

    let dev = DevHwRng;
    if dev.rdev() != crate::devfs::linux_makedev(10, 183) || dev.stat().mode.perms != 0o600 {
        return TestResult::Fail("/dev/hwrng is not char 10:183 mode 0600");
    }
    if dev.open_instance_checked(true).is_ok() || dev.open_instance_checked(false).is_err() {
        return TestResult::Fail("/dev/hwrng must open read-only only");
    }
    // The boot's own choice is restored at the end; the feeder must not
    // read the test source meanwhile.
    let autostart = hwrng::__test_set_feeder_autostart(false);
    let saved = hwrng::__test_snapshot();
    let name = String::from("kt-devfs-hwrng");
    let _ = hwrng::register(&name, 1024, Arc::new(Counter(AtomicU8::new(0))));
    let _ = hwrng::store_current(&name);
    let mut buf = [0u8; 200];
    let got = narf_scheduler::block_on_spin(dev.read(0, &mut buf));
    let ok = got == Ok(200) && buf.iter().enumerate().all(|(i, &b)| b == i as u8);
    let mut nb = [0u8; 5];
    let got_nb = narf_scheduler::block_on_spin(dev.read_with_options(
        0,
        &mut nb,
        ReadOptions { nonblocking: true },
    ));
    // rng_dev_read looks for a signal after each piece, and freezing makes
    // one up: the first piece is what the read returns.
    let hooks = replace_kill_hooks(Some(&HOOKS));
    let mut cut = [0u8; 200];
    SIGNAL.store(true, Ordering::SeqCst);
    let got_signal = narf_scheduler::block_on_spin(dev.read(0, &mut cut));
    SIGNAL.store(false, Ordering::SeqCst);
    FREEZING.store(true, Ordering::SeqCst);
    let got_freeze = narf_scheduler::block_on_spin(dev.read(0, &mut cut));
    FREEZING.store(false, Ordering::SeqCst);
    let got_whole = narf_scheduler::block_on_spin(dev.read(0, &mut cut));
    // A read that has to stop while another has the source, and so has
    // nothing yet, is to run again, with O_NONBLOCK too.
    let stuck = String::from("kt-devfs-hwrng-stuck");
    let _ = hwrng::register(&stuck, 1024, Arc::new(Stuck));
    let _ = hwrng::store_current(&stuck);
    let mut first_buf = [0u8; 4];
    let mut first = dev.read(0, &mut first_buf);
    let mut cx = Context::from_waker(Waker::noop());
    let first_waits = first.as_mut().poll(&mut cx).is_pending();
    let mut stopped = [Ok(0); 4];
    for (i, got) in stopped.iter_mut().enumerate() {
        let flag = if i < 2 { &SIGNAL } else { &FREEZING };
        let options = ReadOptions {
            nonblocking: i % 2 == 1,
        };
        flag.store(true, Ordering::SeqCst);
        *got = narf_scheduler::block_on_spin(dev.read_with_options(0, &mut cut, options));
        flag.store(false, Ordering::SeqCst);
    }
    drop(first);
    replace_kill_hooks(hooks);
    let _ = hwrng::store_current("none");
    let mut none = [0u8; 4];
    let got_none = narf_scheduler::block_on_spin(dev.read(0, &mut none));
    hwrng::unregister(&stuck);
    hwrng::unregister(&name);
    hwrng::__test_restore(&saved);
    hwrng::__test_set_feeder_autostart(autostart);
    if !ok {
        return TestResult::Fail("/dev/hwrng did not return the current source's bytes");
    }
    if got_nb != Ok(5) || nb != [200, 201, 202, 203, 204] {
        return TestResult::Fail("O_NONBLOCK read of a ready source failed");
    }
    if got_signal != Ok(hwrng::RNG_BUFFER_SIZE) || got_freeze != Ok(hwrng::RNG_BUFFER_SIZE) {
        return TestResult::Fail("a signal or the freezer did not end a read after a piece");
    }
    if got_whole != Ok(200) {
        return TestResult::Fail("a read without a signal came back short");
    }
    if !first_waits || stopped != [Err(FsError::Restart); 4] {
        return TestResult::Fail("a signal or the freezer did not have an empty read restarted");
    }
    if got_none != Err(FsError::NoDevice) {
        return TestResult::Fail("/dev/hwrng with no current source must be ENODEV");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/devfs", devfs_hwrng_node_reads_current_source);

/// SIGKILL and the freezer end a read that waits for the device, which gives the
/// source back (`wait_for_completion_killable` in `virtio_read`). Another signal
/// ends it after a chunk, with the bytes read so far.
fn devfs_hwrng_read_ends_on_signals() -> narf_kernel_test::TestResult {
    use crate::killable::{replace_kill_hooks, KillHooks};
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering::SeqCst};
    use core::task::{Context, Poll};
    use narf_kernel_test::TestResult;

    const TASK: u64 = 0x5165;
    /// 1: a signal, 2: a fatal one.
    static SIGNAL: AtomicU8 = AtomicU8::new(0);
    static FREEZING: AtomicBool = AtomicBool::new(false);
    static HOOKS: KillHooks = KillHooks {
        current: || TASK,
        pending: |task| task == TASK && SIGNAL.load(SeqCst) == 2,
        interrupted: |task| task == TASK && SIGNAL.load(SeqCst) != 0,
        freezing: || FREEZING.load(SeqCst),
        interruptible: |_| {},
        arm: |_, _| {},
        disarm: |_| {},
        owner: || 0,
    };

    /// Has data when `has_data` is set, and says so.
    struct Device {
        has_data: AtomicBool,
        cleanups: AtomicU32,
    }
    impl hwrng::HwRng for Device {
        fn read(&self, buf: &mut [u8], _wait: bool) -> Result<usize, HwRngError> {
            if !self.has_data.load(SeqCst) {
                return Ok(0);
            }
            buf.fill(0x5a);
            Ok(buf.len())
        }
        fn read_sleeping<'a>(&'a self, buf: &'a mut [u8], wait: bool) -> hwrng::HwRngRead<'a> {
            Box::pin(core::future::poll_fn(move |_| {
                if wait && !self.has_data.load(SeqCst) {
                    Poll::Pending
                } else {
                    Poll::Ready(hwrng::HwRng::read(self, buf, false))
                }
            }))
        }
        fn killable(&self) -> bool {
            true
        }
        fn cleanup(&self) {
            self.cleanups.fetch_add(1, SeqCst);
        }
    }

    let device = Arc::new(Device {
        has_data: AtomicBool::new(false),
        cleanups: AtomicU32::new(0),
    });
    let dev = DevHwRng;
    let name = "kt-devfs-hwrng-signals";
    let autostart = hwrng::__test_set_feeder_autostart(false);
    let saved = hwrng::__test_snapshot();
    SIGNAL.store(0, SeqCst);
    let previous = replace_kill_hooks(Some(&HOOKS));
    let result = (|| -> Result<(), &'static str> {
        let check = |ok: bool, msg: &'static str| ok.then_some(()).ok_or(msg);
        check(
            hwrng::register(name, 1024, device.clone()).is_ok()
                && hwrng::store_current(name).is_ok(),
            "the test source",
        )?;
        let mut cx = Context::from_waker(Waker::noop());
        let mut buf = [0u8; 200];
        let mut read = dev.read(0, &mut buf);
        check(
            read.as_mut().poll(&mut cx).is_pending(),
            "a read did not wait for the device",
        )?;
        SIGNAL.store(1, SeqCst);
        check(
            read.as_mut().poll(&mut cx).is_pending(),
            "a signal that does not kill ended the wait for the device",
        )?;
        device.has_data.store(true, SeqCst);
        check(
            read.as_mut().poll(&mut cx) == Poll::Ready(Ok(hwrng::RNG_BUFFER_SIZE)),
            "a signal did not end the read after a chunk",
        )?;
        drop(read);

        device.has_data.store(false, SeqCst);
        SIGNAL.store(0, SeqCst);
        let mut read = dev.read(0, &mut buf);
        check(
            read.as_mut().poll(&mut cx).is_pending(),
            "a second read did not wait for the device",
        )?;
        SIGNAL.store(2, SeqCst);
        check(
            read.as_mut().poll(&mut cx) == Poll::Ready(Err(FsError::Restart)),
            "SIGKILL did not end a read that waits for the device",
        )?;
        drop(read);

        SIGNAL.store(0, SeqCst);
        let mut read = dev.read(0, &mut buf);
        check(
            read.as_mut().poll(&mut cx).is_pending(),
            "a third read did not wait for the device",
        )?;
        FREEZING.store(true, SeqCst);
        check(
            read.as_mut().poll(&mut cx) == Poll::Ready(Err(FsError::Restart)),
            "the freezer did not end a read that waits for the device",
        )?;
        FREEZING.store(false, SeqCst);
        drop(read);
        check(
            hwrng::unregister(name) && device.cleanups.load(SeqCst) == 1,
            "a killed read kept the source",
        )
    })();
    replace_kill_hooks(previous);
    FREEZING.store(false, SeqCst);
    hwrng::unregister(name);
    hwrng::__test_restore(&saved);
    hwrng::__test_set_feeder_autostart(autostart);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!("filesystem/devfs", devfs_hwrng_read_ends_on_signals);
