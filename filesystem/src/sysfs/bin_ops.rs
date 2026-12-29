// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fallible read, write and mmap for binary sysfs attributes.
//!
//! A `struct bin_attribute` may carry `read`, `write` and `mmap`
//! (`include/linux/sysfs.h`); `sysfs_kf_bin_read`, `sysfs_kf_bin_write`
//! and `sysfs_kf_bin_mmap` (`fs/sysfs/file.c`) call them and pass their
//! errors through. [`super::kobject_add_bin_attr`]'s read callback cannot
//! fail and the attribute had no write or mmap; this side table adds the
//! three for one attribute of one kobject without changing the kobject
//! layout every other projection shares.

use alloc::sync::Arc;
use alloc::sync::{Arc, Weak};
use core::sync::atomic::Ordering;
use narf_lib::tcb_arena::TcbVec;

use narf_lib::sync::{shared_arc, IrqSafeSpinLock};

use super::Kobject;
use crate::published::{self, Published};
use crate::FsError;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

/// Fallible bin read: bytes from `offset` into the buffer.
pub type BinRead = Arc<dyn Fn(u64, &mut [u8]) -> Result<usize, FsError> + Send + Sync>;
/// Bin write: bytes at `offset`, returning the count consumed.
pub type BinWrite = Arc<dyn Fn(u64, &[u8]) -> Result<usize, FsError> + Send + Sync>;

/// A device window mapped by `mmap` (`pci_mmap_resource_range`): physical
/// `phys..phys + len`, mapped from the page containing `phys`, with the
/// memory type the mapping asks for.
#[derive(Copy, Clone, Debug)]
pub struct BinMmap {
    pub phys: u64,
    pub len: u64,
    pub memory_type: narf_memory::MemoryType,
}

/// The attribute's `mmap`: the window to map now, or the error the
/// attribute answers (checked on every mapping, as Linux's callback runs
/// per `mmap`).
pub type BinMmapFn = Arc<dyn Fn() -> Result<BinMmap, FsError> + Send + Sync>;

/// The operations one binary attribute adds.
#[derive(Clone, Default)]
pub struct BinOps {
    pub read: Option<BinRead>,
    pub write: Option<BinWrite>,
    pub mmap: Option<BinMmapFn>,
}

impl core::fmt::Debug for BinOps {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BinOps")
            .field("read", &self.read.is_some())
            .field("write", &self.write.is_some())
            .field("mmap", &self.mmap.is_some())
            .finish()
    }
}

type Entry = (TcbWeak<Kobject>, &'static str, BinOps);

static OPS: IrqSafeSpinLock<TcbVec<Entry>> = IrqSafeSpinLock::new(TcbVec::new());

/// Attach `ops` to attribute `name` of `kobj` (replacing earlier ones).
pub fn set(kobj: &TcbArc<Kobject>, name: &'static str, ops: BinOps) {
    let mut g = OPS.lock();
    g.retain(|(k, n, _)| {
        k.strong_count() > 0 && !(core::ptr::eq(k.as_ptr(), TcbArc::as_ptr(kobj)) && *n == name)
    });
    g.push((TcbArc::downgrade(kobj), name, ops));
/// They run in the protection domain that is current here, as the
/// attribute's other callbacks do.
pub fn set(kobj: &Arc<Kobject>, name: &'static str, ops: BinOps) {
    let ops = BinOps {
        read: ops
            .read
            .map(|read| published::read(move |at: u64, buf: &mut [u8]| read(at, buf))),
        write: ops
            .write
            .map(|write| published::write(move |at: u64, data: &[u8]| write(at, data))),
        mmap: ops.mmap.map(|mmap| {
            let mmap = Published::new(mmap);
            shared_arc(move || mmap.run(|mmap| mmap())) as BinMmapFn
        }),
    };
    forget(|(k, n, _)| {
        k.strong_count() == 0 || (core::ptr::eq(k.as_ptr(), Arc::as_ptr(kobj)) && *n == name)
    OPS.lock().push((Arc::downgrade(kobj), name, ops));
}

/// Drop the entries that are `gone`, each with the lock released: what a
/// callback captured is a driver's.
fn forget(gone: impl Fn(&Entry) -> bool) {
    loop {
        let entry = {
            let mut ops = OPS.lock();
            let at = ops.iter().position(&gone);
            at.map(|at| ops.swap_remove(at))
        };
        if entry.is_none() {
            break;
        }
    }
}

/// Drop every attribute's operations on `kobj`.
pub fn clear_all(kobj: &Kobject) {
    forget(|(k, _, _)| k.strong_count() == 0 || core::ptr::eq(k.as_ptr(), kobj));
}

fn find(kobj: &Kobject, name: &str) -> Option<BinOps> {
    OPS.lock()
        .iter()
        .find(|(k, n, _)| core::ptr::eq(k.as_ptr(), kobj) && *n == name)
        .map(|(_, _, o)| o.clone())
}

/// `sysfs_kf_bin_read` through the attribute's fallible read, if any:
/// clamped to the attribute size, end of file at or past it.
pub(crate) fn read(
    kobj: &Kobject,
    name: &str,
    offset: u64,
    buf: &mut [u8],
) -> Option<Result<usize, FsError>> {
    let read = find(kobj, name)?.read?;
    let size = kobj.bin_attr_size(name).unwrap_or(0);
    let mut n = buf.len();
    if size != 0 {
        if offset >= size {
            return Some(Ok(0));
        }
        n = n.min((size - offset) as usize);
    }
    Some(active(kobj, name, || read(offset, &mut buf[..n])))
}

/// Run a callback of the attribute; `-ENODEV` once that is removed.
fn active<R>(
    kobj: &Kobject,
    name: &str,
    call: impl FnOnce() -> Result<R, FsError>,
) -> Result<R, FsError> {
    kobj.active(name, call).unwrap_or(Err(FsError::NoDevice))
}

/// `sysfs_kf_bin_write`, clamped to the attribute size like Linux:
/// `-EFBIG` at or past it.
pub(crate) fn write(
    kobj: &Kobject,
    name: &str,
    offset: u64,
    buf: &[u8],
) -> Option<Result<usize, FsError>> {
    let write = find(kobj, name)?.write?;
    let size = kobj.bin_attr_size(name).unwrap_or(0);
    let mut n = buf.len();
    if size != 0 {
        if offset >= size {
            return Some(Err(FsError::FileTooLarge));
        }
        n = n.min((size - offset) as usize);
    }
    if n == 0 {
        return Some(Ok(0));
    }
    Some(active(kobj, name, || write(offset, &buf[..n])))
}

/// `pci_mmap_fits`: a mapping of `len` bytes at byte offset `offset` must
/// lie inside the window's pages.
fn fits(m: &BinMmap, offset: u64, len: usize) -> bool {
    let pages = (m.len.max(1) - 1) / 4096 + 1;
    let start = offset / 4096;
    let nr = (len as u64).div_ceil(4096);
    offset % 4096 == 0 && start < pages && nr <= pages - start
}

/// `sysfs_kf_bin_mmap`: the attribute's mmap answer and the window bounds.
/// An attribute without `mmap` is not mappable (`-ENODEV` in kernfs, the
/// VFS refusal here).
pub(crate) fn validate_mmap(
    kobj: &Kobject,
    name: &str,
    offset: u64,
    len: usize,
) -> Option<Result<(), FsError>> {
    let ops = find(kobj, name)?;
    let Some(mmap) = ops.mmap else {
        return Some(Err(FsError::Unsupported));
    };
    Some(active(kobj, name, || mmap()).and_then(|m| {
        if fits(&m, offset, len) {
            Ok(())
        } else {
            Err(FsError::InvalidData)
        }
    }))
}

/// The frames and memory type of a mapping (`io_remap_pfn_range` from the
/// window's first page).
pub(crate) fn mmap_backing(
    kobj: &Kobject,
    name: &str,
    offset: u64,
    len: usize,
) -> Option<Result<crate::MmapBacking, FsError>> {
    let mmap = find(kobj, name)?.mmap?;
    let m = match active(kobj, name, || {
        // The removal waits for this, and then takes the mapping back.
        kobj.mapped.store(true, Ordering::Release);
        mmap()
    }) {
        Ok(m) => m,
        Err(e) => return Some(Err(e)),
    };
    if !fits(&m, offset, len) {
        return Some(Err(FsError::InvalidData));
    }
    let base = (m.phys & !0xfff) + offset;
    let frames = (0..(len as u64).div_ceil(4096))
        .map(|i| base + i * 4096)
        .collect();
    Some(Ok(crate::MmapBacking {
        frames,
        lifetime: None,
        memory_type: m.memory_type,
    }))
}
