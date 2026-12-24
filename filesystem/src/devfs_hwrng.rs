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
//!   ([`hwrng::HwRng::ready`]); SIGKILL ends that wait, and any other
//!   signal ends the read after a chunk. An `O_NONBLOCK` read returns
//!   `EAGAIN` when nothing is available now. A short read returns what
//!   was read.
//! - Writes and seeks are refused; the node is mode 0600, as devtmpfs
//!   creates it for a misc device without a mode.
//!
//! These bytes are the device's raw output, not the kernel pool's:
//! `rngd` and similar tools read them to feed the pool themselves.

use alloc::boxed::Box;
use alloc::sync::Arc;

use narf_crypto::hwrng::{self, HwRngError};

use crate::killable::{killable, SignalWatch};
use crate::{FileOps, FileType, FsError, FsFuture, Mode, ReadOptions, Stat};

/// `MISC_MAJOR`.
pub const MISC_MAJOR: u32 = 10;

fn fs_error(e: HwRngError) -> FsError {
    match e {
        HwRngError::NoDevice => FsError::NoDevice,
        HwRngError::WouldBlock => FsError::WouldBlock,
        HwRngError::Invalid | HwRngError::Exists => FsError::InvalidData,
        HwRngError::Io => FsError::Io(narf_block::BlockError::IOError),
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
        Box::pin(async move {
            let wait = !options.nonblocking;
            let signals = SignalWatch::new();
            let mut done = 0;
            while done < buf.len() {
                let end = buf.len().min(done + hwrng::RNG_BUFFER_SIZE);
                let want = end - done;
                match killable(hwrng::read_async(&mut buf[done..end], wait)).await {
                    Some(Ok(n)) => {
                        done += n;
                        if n < want {
                            break;
                        }
                    }
                    Some(Err(e)) if done == 0 => return Err(fs_error(e)),
                    None if done == 0 => return Err(FsError::Interrupted),
                    _ => break,
                }
                // `rng_dev_read`: `if (signal_pending(current))`.
                if signals.interrupted() {
                    break;
                }
            }
            Ok(done)
        })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        // Never opened for writing (see `open_instance_checked`).
        Box::pin(async move { Err(FsError::InvalidData) })
    }

    fn open_instance_checked(&self, write: bool) -> Result<Option<Arc<dyn FileOps>>, FsError> {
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
    use alloc::string::String;
    use core::sync::atomic::{AtomicU8, Ordering};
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
    let _ = hwrng::store_current("none");
    let mut none = [0u8; 4];
    let got_none = narf_scheduler::block_on_spin(dev.read(0, &mut none));
    hwrng::unregister(&name);
    hwrng::__test_restore(&saved);
    hwrng::__test_set_feeder_autostart(autostart);
    if !ok {
        return TestResult::Fail("/dev/hwrng did not return the current source's bytes");
    }
    if got_nb != Ok(5) || nb != [200, 201, 202, 203, 204] {
        return TestResult::Fail("O_NONBLOCK read of a ready source failed");
    }
    if got_none != Err(FsError::NoDevice) {
        return TestResult::Fail("/dev/hwrng with no current source must be ENODEV");
    }
    TestResult::Pass
}
narf_kernel_test::kernel_test_in!("filesystem/devfs", devfs_hwrng_node_reads_current_source);

/// SIGKILL ends a read that waits for the device, which gives the source back.
/// Another signal ends it after a chunk, with the bytes read so far.
fn devfs_hwrng_read_ends_on_signals() -> narf_kernel_test::TestResult {
    use crate::killable::{replace_kill_hooks, KillHooks};
    use core::future::Future;
    use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering::SeqCst};
    use core::task::{Context, Poll, Waker};
    use narf_kernel_test::TestResult;

    const TASK: u64 = 0x5165;
    /// 1: a signal, 2: a fatal one.
    static SIGNAL: AtomicU8 = AtomicU8::new(0);
    static HOOKS: KillHooks = KillHooks {
        current: || TASK,
        pending: |task| task == TASK && SIGNAL.load(SeqCst) == 2,
        interrupted: |task| task == TASK && SIGNAL.load(SeqCst) != 0,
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
        fn ready(&self) -> Option<hwrng::Ready<'_>> {
            Some(Box::pin(core::future::poll_fn(|_| {
                if self.has_data.load(SeqCst) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })))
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
            read.as_mut().poll(&mut cx) == Poll::Ready(Err(FsError::Interrupted)),
            "SIGKILL did not end a read that waits for the device",
        )?;
        drop(read);
        check(
            hwrng::unregister(name) && device.cleanups.load(SeqCst) == 1,
            "a killed read kept the source",
        )
    })();
    replace_kill_hooks(previous);
    hwrng::unregister(name);
    hwrng::__test_restore(&saved);
    hwrng::__test_set_feeder_autostart(autostart);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
narf_kernel_test::kernel_test_in!("filesystem/devfs", devfs_hwrng_read_ends_on_signals);
