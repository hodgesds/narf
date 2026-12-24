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
//!   lets the source wait a bounded time and returns `EAGAIN` only if
//!   the source stays empty; an `O_NONBLOCK` read returns `EAGAIN` when
//!   nothing is available now. A short read returns what was read.
//! - Writes and seeks are refused; the node is mode 0600, as devtmpfs
//!   creates it for a misc device without a mode.
//!
//! These bytes are the device's raw output, not the kernel pool's:
//! `rngd` and similar tools read them to feed the pool themselves.

use alloc::boxed::Box;
use alloc::sync::Arc;

use narf_crypto::hwrng::{self, HwRngError};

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
        // The reader sleeps while another read has the source
        // (`reading_mutex`, which Linux waits for with `O_NONBLOCK`
        // too) and while the source waits for its device.
        Box::pin(async move {
            hwrng::read_sleeping(buf, !options.nonblocking)
                .await
                .map_err(fs_error)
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
