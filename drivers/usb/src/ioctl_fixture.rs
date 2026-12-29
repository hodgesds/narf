// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors

//! What tests need to make requests of a program to a video node.

use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

/// What a file of a video node has subscribed to.
pub(crate) type FixtureEvents = Arc<IrqSafeSpinLock<narf_drivers_video::v4l2_ioctl::FdEvents>>;

/// Where the argument of a request is.
pub(crate) const FIXTURE_ARG: u64 = 512;

/// What a request that fails with `e` answers.
pub(crate) fn fixture_eno(e: i64) -> u64 {
    (-e) as u64
}

/// The number of request `nr` for video nodes.
pub(crate) fn fixture_ioc(dir: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | ((b'V' as u32) << 8) | nr
}

/// The memory of a program that makes a request.
pub(crate) struct FixtureCtx {
    mem: IrqSafeSpinLock<Vec<u8>>,
}

impl FixtureCtx {
    pub(crate) fn new() -> Self {
        Self {
            mem: IrqSafeSpinLock::new(alloc::vec![0u8; 8192]),
        }
    }
    pub(crate) fn put_u32(&self, off: usize, v: u32) {
        self.mem.lock()[FIXTURE_ARG as usize + off..FIXTURE_ARG as usize + off + 4]
            .copy_from_slice(&v.to_ne_bytes());
    }
    pub(crate) fn put_i32(&self, off: usize, v: i32) {
        self.put_u32(off, v as u32);
    }
    pub(crate) fn get_u32(&self, off: usize) -> u32 {
        let m = self.mem.lock();
        let a = FIXTURE_ARG as usize + off;
        u32::from_ne_bytes([m[a], m[a + 1], m[a + 2], m[a + 3]])
    }
    pub(crate) fn get_i32(&self, off: usize) -> i32 {
        self.get_u32(off) as i32
    }
}

impl narf_filesystem::IoctlContext for FixtureCtx {
    fn read(&self, a: u64, b: &mut [u8]) -> Result<(), narf_filesystem::FsError> {
        narf_lib::context::might_fault();
        let m = self.mem.lock();
        let a = a as usize;
        b.copy_from_slice(
            m.get(a..a + b.len())
                .ok_or(narf_filesystem::FsError::BadAddress)?,
        );
        Ok(())
    }
    fn write(&self, a: u64, b: &[u8]) -> Result<(), narf_filesystem::FsError> {
        narf_lib::context::might_fault();
        let mut m = self.mem.lock();
        let a = a as usize;
        m.get_mut(a..a + b.len())
            .ok_or(narf_filesystem::FsError::BadAddress)?
            .copy_from_slice(b);
        Ok(())
    }
    fn nonblocking(&self) -> bool {
        true
    }
}
