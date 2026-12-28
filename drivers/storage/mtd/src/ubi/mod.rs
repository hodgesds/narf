// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) International Business Machines Corp., 2006
// Copyright (c) Nokia Corporation, 2006, 2007
// Linux sources for portions of this file:
// - drivers/mtd/ubi/build.c, drivers/mtd/ubi/ubi.h,
//   drivers/mtd/ubi/misc.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/ubi/build.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/ubi/ubi.h
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/ubi/misc.c
// - include/linux/mtd/ubi.h (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/include/linux/mtd/ubi.h
// - include/uapi/mtd/ubi-user.h (GPL-2.0+ WITH Linux-syscall-note;
//   constants only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/include/uapi/mtd/ubi-user.h
//   Original authors: Artem Bityutskiy, Frank Haverkamp
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! UBI, the unsorted block images layer (`drivers/mtd/ubi`).
//!
//! UBI turns a raw-flash MTD device into numbered volumes of logical
//! eraseblocks (LEBs). Each physical eraseblock (PEB) keeps its own
//! erase counter in an EC header; a mapped PEB names its volume and
//! LEB in a VID header with a global sequence number. Attaching scans
//! every PEB ([`attach`]), reads the volume table from the layout
//! volume ([`vtbl`]), and builds the LEB→PEB tables ([`eba`]) and the
//! wear-leveling trees ([`wl`]). Writes go to fresh PEBs picked by
//! erase count, freed PEBs are erased in the background, bad PEBs are
//! marked and replaced from a reserve, and data is moved off PEBs that
//! show bitflips or that are worn much less than the rest.
//!
//! [`attach_mtd_dev`] is `ubi_attach_mtd_dev()`; the in-kernel API of
//! `kapi.c` is on [`UbiDevice`] and [`UbiVolumeDesc`]; volumes are
//! created, removed and resized through [`UbiDevice::create_volume`],
//! [`UbiVolumeDesc::remove`] and [`UbiVolumeDesc::resize`], and static
//! volumes are written with the update calls of `upd.c`.
//!
//! One deliberate difference from Linux: there is no `ubi_bgt%dd`
//! thread. Pending erase and wear-leveling work runs on the caller's
//! context at the end of the call that queued it (and on
//! [`UbiDevice::flush`]), under the device lock that serialises all
//! UBI operations on a device. Fastmap, the character devices, sysfs,
//! debugfs, gluebi, the `ubi.mtd=` parameter and volume notifiers are
//! not ported.

mod attach;
mod eba;
mod io;
mod kapi;
pub mod media;
mod upd;
mod vmt;
mod vtbl;
mod wl;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_lib::sync::{IrqSafeSpinLock, SharedRegistryLock};

use crate::{MtdError, MtdInfo, MtdType, MTD_WRITEABLE};

pub use kapi::{
    get_device_info, open_volume, open_volume_nm, UbiDeviceInfo, UbiMkvolReq, UbiVolumeDesc,
    UbiVolumeInfo, VolumeMode, UBI_MAX_RNVOL,
};
use media::*;

/// `UBI_MAX_DEVICES`.
pub const UBI_MAX_DEVICES: usize = 32;
/// `UBI_DEV_NUM_AUTO`.
pub const UBI_DEV_NUM_AUTO: i32 = -1;
/// `UBI_VOL_NUM_AUTO`.
pub const UBI_VOL_NUM_AUTO: i32 = -1;
/// `UBI_DYNAMIC_VOLUME`.
pub const UBI_DYNAMIC_VOLUME: u8 = 3;
/// `UBI_STATIC_VOLUME`.
pub const UBI_STATIC_VOLUME: u8 = 4;
/// `UBI_VOL_SKIP_CRC_CHECK_FLG`.
pub const UBI_VOL_SKIP_CRC_CHECK_FLG: u8 = 0x1;
/// `UBI_VOL_VALID_FLGS`.
pub const UBI_VOL_VALID_FLGS: u8 = UBI_VOL_SKIP_CRC_CHECK_FLG;
/// `UBI_LEB_UNMAPPED`.
pub(crate) const UBI_LEB_UNMAPPED: i32 = -1;
/// `UBI_IO_RETRIES`.
pub(crate) const UBI_IO_RETRIES: u32 = 3;
/// `UBI_UNKNOWN`.
pub(crate) const UBI_UNKNOWN: i32 = -1;
/// `EBA_RESERVED_PEBS`.
pub(crate) const EBA_RESERVED_PEBS: i32 = 1;
/// `MAX_MTD_UBI_BEB_LIMIT`.
pub const MAX_MTD_UBI_BEB_LIMIT: i32 = 768;
/// `CONFIG_MTD_UBI_BEB_LIMIT` default.
pub const CONFIG_MTD_UBI_BEB_LIMIT: i32 = 20;
/// `CONFIG_MTD_UBI_WL_THRESHOLD` default.
pub const CONFIG_MTD_UBI_WL_THRESHOLD: i32 = 4096;

// ── Errors ──────────────────────────────────────────────────────────

/// Errors of the UBI layer, each the errno Linux returns for the
/// same condition ([`UbiError::errno`]).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum UbiError {
    /// Bad argument or malformed on-flash data (`-EINVAL`).
    Invalid,
    /// Read-only device, volume or descriptor (`-EROFS`).
    ReadOnly,
    /// No free or reserved eraseblocks (`-ENOSPC`).
    NoSpace,
    /// Flash I/O failure (`-EIO`).
    Io,
    /// Uncorrectable ECC error or CRC mismatch (`-EBADMSG`).
    BadMsg,
    /// The volume or device is in use (`-EBUSY`).
    Busy,
    /// No such device or volume (`-ENODEV`).
    NoDevice,
    /// The device, volume or name exists (`-EEXIST`).
    Exists,
    /// Out of device or volume numbers (`-ENFILE`).
    TooMany,
    /// Volume name longer than [`media::UBI_VOL_NAME_MAX`]
    /// (`-ENAMETOOLONG`).
    NameTooLong,
    /// The volume is being updated (`-EBADF`).
    BadFd,
}

impl UbiError {
    /// The positive errno value for this error.
    pub fn errno(self) -> i32 {
        match self {
            UbiError::Invalid => 22,
            UbiError::ReadOnly => 30,
            UbiError::NoSpace => 28,
            UbiError::Io => 5,
            UbiError::BadMsg => 74,
            UbiError::Busy => 16,
            UbiError::NoDevice => 19,
            UbiError::Exists => 17,
            UbiError::TooMany => 23,
            UbiError::NameTooLong => 36,
            UbiError::BadFd => 9,
        }
    }
}

impl From<MtdError> for UbiError {
    fn from(e: MtdError) -> Self {
        match e {
            MtdError::Invalid => UbiError::Invalid,
            MtdError::ReadOnly => UbiError::ReadOnly,
            MtdError::EccFailed => UbiError::BadMsg,
            MtdError::NoDevice => UbiError::NoDevice,
            MtdError::NoSpace => UbiError::NoSpace,
            MtdError::Busy => UbiError::Busy,
            MtdError::NotSupported
            | MtdError::Io
            | MtdError::EraseFailed { .. }
            | MtdError::NoData
            | MtdError::CrossDevice
            | MtdError::OutOfRange => UbiError::Io,
        }
    }
}

// ── Volumes ─────────────────────────────────────────────────────────

/// `struct ubi_volume`.
#[derive(Debug)]
pub(crate) struct Volume {
    pub vol_id: u32,
    pub reserved_pebs: i32,
    pub alignment: i32,
    pub data_pad: i32,
    /// [`UBI_DYNAMIC_VOLUME`] or [`UBI_STATIC_VOLUME`].
    pub vol_type: u8,
    pub name: String,
    pub usable_leb_size: i32,
    pub used_ebs: i32,
    pub last_eb_bytes: i32,
    pub used_bytes: i64,
    pub upd_marker: bool,
    pub corrupted: bool,
    pub checked: bool,
    pub skip_check: bool,
    /// `eba_tbl->entries[].pnum`.
    pub eba: Vec<i32>,
    pub readers: i32,
    pub writers: i32,
    pub exclusive: bool,
    pub metaonly: bool,
    pub ref_count: i32,
    pub updating: bool,
    pub changing_leb: bool,
    pub upd_ebs: i32,
    pub upd_bytes: i64,
    pub upd_received: i64,
    pub ch_lnum: i32,
    pub upd_buf: Vec<u8>,
}

impl Volume {
    pub fn new(vol_id: u32) -> Self {
        Self {
            vol_id,
            reserved_pebs: 0,
            alignment: 0,
            data_pad: 0,
            vol_type: UBI_DYNAMIC_VOLUME,
            name: String::new(),
            usable_leb_size: 0,
            used_ebs: 0,
            last_eb_bytes: 0,
            used_bytes: 0,
            upd_marker: false,
            corrupted: false,
            checked: false,
            skip_check: false,
            eba: Vec::new(),
            readers: 0,
            writers: 0,
            exclusive: false,
            metaonly: false,
            ref_count: 0,
            updating: false,
            changing_leb: false,
            upd_ebs: 0,
            upd_bytes: 0,
            upd_received: 0,
            ch_lnum: 0,
            upd_buf: Vec::new(),
        }
    }

    /// `ubi_leb_valid()`.
    pub fn leb_valid(&self, lnum: i32) -> bool {
        lnum >= 0 && lnum < self.reserved_pebs
    }
}

// ── The device state ────────────────────────────────────────────────

/// `struct ubi_device`: everything the UBI code of one device works
/// on, reached only under [`UbiDevice`]'s lock.
#[derive(Debug)]
pub(crate) struct Ubi {
    pub mtd: Arc<MtdInfo>,
    pub ubi_num: u32,
    // io.c geometry.
    pub peb_size: u32,
    pub peb_count: u32,
    pub flash_size: u64,
    pub bad_allowed: bool,
    pub bad_peb_limit: i32,
    pub nor_flash: bool,
    pub min_io_size: u32,
    pub hdrs_min_io_size: u32,
    pub max_write_size: u32,
    pub ec_hdr_alsize: u32,
    pub vid_hdr_alsize: u32,
    pub vid_hdr_offset: u32,
    pub vid_hdr_aloffset: u32,
    pub vid_hdr_shift: u32,
    pub leb_start: u32,
    pub leb_size: u32,
    pub max_erroneous: i32,
    pub ro_mode: bool,
    pub image_seq: u32,
    // Accounting.
    pub bad_peb_count: i32,
    pub good_peb_count: i32,
    pub corr_peb_count: i32,
    pub erroneous_peb_count: i32,
    pub max_ec: i32,
    pub mean_ec: i32,
    pub avail_pebs: i32,
    pub rsvd_pebs: i32,
    pub beb_rsvd_pebs: i32,
    pub beb_rsvd_level: i32,
    pub autoresize_vol_id: i32,
    // Volume table.
    pub vtbl_slots: u32,
    pub vtbl_size: u32,
    pub vtbl: Vec<VtblRecord>,
    pub volumes: Vec<Option<Volume>>,
    pub vol_count: i32,
    pub global_sqnum: u64,
    /// LEBs an EBA operation is working on (`ubi->ltree` write
    /// locks), so wear-leveling backs off them (`MOVE_RETRY`).
    pub ltree: Vec<(u32, u32)>,
    // Wear-leveling.
    pub wl: wl::WlState,
    pub wl_threshold: i32,
    pub wl_free_max_diff: i32,
    /// `ubi->peb_buf`.
    pub peb_buf: Vec<u8>,
}

impl Ubi {
    /// `vol_id2idx()`.
    pub fn vol_id2idx(&self, vol_id: u32) -> usize {
        if vol_id >= UBI_INTERNAL_VOL_START {
            (vol_id - UBI_INTERNAL_VOL_START + self.vtbl_slots) as usize
        } else {
            vol_id as usize
        }
    }

    /// `idx2vol_id()`.
    pub fn idx2vol_id(&self, idx: usize) -> u32 {
        if idx as u32 >= self.vtbl_slots {
            idx as u32 - self.vtbl_slots + UBI_INTERNAL_VOL_START
        } else {
            idx as u32
        }
    }

    pub fn vol(&self, idx: usize) -> &Volume {
        self.volumes[idx]
            .as_ref()
            .expect("UBI volume slot is empty")
    }

    pub fn vol_mut(&mut self, idx: usize) -> &mut Volume {
        self.volumes[idx]
            .as_mut()
            .expect("UBI volume slot is empty")
    }

    /// `ubi_ro_mode()`.
    pub fn ro_mode(&mut self) {
        if !self.ro_mode {
            self.ro_mode = true;
            self.warn(format_args!("switch to read-only mode"));
        }
    }

    /// `ubi_next_sqnum()`.
    pub fn next_sqnum(&mut self) -> u64 {
        let s = self.global_sqnum;
        self.global_sqnum += 1;
        s
    }

    /// `ubi_calc_data_len()`: the length of `buf` without trailing
    /// 0xFF bytes, aligned up to the minimal I/O unit.
    pub fn calc_data_len(&self, buf: &[u8]) -> usize {
        let len = buf.iter().rposition(|&b| b != 0xFF).map_or(0, |i| i + 1);
        align(len, self.min_io_size as usize)
    }

    /// `ubi_update_reserved()`.
    pub fn update_reserved(&mut self) {
        let need = self.beb_rsvd_level - self.beb_rsvd_pebs;
        if need <= 0 || self.avail_pebs == 0 {
            return;
        }
        let need = need.min(self.avail_pebs);
        self.avail_pebs -= need;
        self.rsvd_pebs += need;
        self.beb_rsvd_pebs += need;
        self.msg(format_args!(
            "reserved more {need} PEBs for bad PEB handling"
        ));
    }

    /// `ubi_calculate_reserved()`.
    pub fn calculate_reserved(&mut self) {
        self.beb_rsvd_level = self.bad_peb_limit - self.bad_peb_count;
        if self.beb_rsvd_level < 0 {
            self.beb_rsvd_level = 0;
            self.warn(format_args!(
                "number of bad PEBs ({}) is above the expected limit ({}), not reserving any PEBs for bad PEB handling, will use available PEBs (if any)",
                self.bad_peb_count, self.bad_peb_limit
            ));
        }
    }

    pub fn msg(&self, args: core::fmt::Arguments<'_>) {
        narf_console::klog!("ubi{}: {}", self.ubi_num, args);
    }

    pub fn warn(&self, args: core::fmt::Arguments<'_>) {
        narf_console::klog!("ubi{} warning: {}", self.ubi_num, args);
    }

    pub fn err(&self, args: core::fmt::Arguments<'_>) {
        narf_console::klog!("ubi{} error: {}", self.ubi_num, args);
    }
}

/// `ALIGN(x, a)` for a power-of-two `a`.
pub(crate) fn align(x: usize, a: usize) -> usize {
    (x + a - 1) & !(a - 1)
}

/// `ubi_check_pattern()`.
pub(crate) fn check_pattern(buf: &[u8], patt: u8) -> bool {
    buf.iter().all(|&b| b == patt)
}

// ── Locking ─────────────────────────────────────────────────────────

/// Spin lock around one device's state (Linux's `device_mutex`,
/// `volumes_lock`, `wl_lock`, `move_mutex`, `buf_mutex`, ... folded
/// into one), taken with interrupts left on since erases and
/// wear-leveling moves take milliseconds.
struct DevLock {
    busy: AtomicBool,
    state: UnsafeCell<Ubi>,
}

// SAFETY: `state` is only reached through `DevGuard`, which `busy`
// makes exclusive, and `Ubi` is `Send`.
unsafe impl Sync for DevLock {}

struct DevGuard<'a>(&'a DevLock);

impl DevLock {
    fn lock(&self) -> DevGuard<'_> {
        while self
            .busy
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        DevGuard(self)
    }
}

impl core::ops::Deref for DevGuard<'_> {
    type Target = Ubi;
    fn deref(&self) -> &Ubi {
        // SAFETY: the guard holds `busy`, so no `&mut` exists.
        unsafe { &*self.0.state.get() }
    }
}

impl core::ops::DerefMut for DevGuard<'_> {
    fn deref_mut(&mut self) -> &mut Ubi {
        // SAFETY: the guard holds `busy`, so this is the only
        // reference to `state` while it lives.
        unsafe { &mut *self.0.state.get() }
    }
}

impl Drop for DevGuard<'_> {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Release);
    }
}

// ── The device handle and registry ──────────────────────────────────

/// An attached UBI device (`ubiN`).
pub struct UbiDevice {
    ubi_num: u32,
    mtd: Arc<MtdInfo>,
    lock: DevLock,
    /// Open volume descriptors (`ubi->ref_count` beyond the
    /// device's own reference).
    open: IrqSafeSpinLock<u32>,
    /// Set by [`detach_mtd_dev`]; descriptors still open then get
    /// [`UbiError::NoDevice`].
    gone: AtomicBool,
}

impl core::fmt::Debug for UbiDevice {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UbiDevice")
            .field("ubi_num", &self.ubi_num)
            .field("mtd", &self.mtd.name())
            .finish()
    }
}

impl UbiDevice {
    /// The device number (`ubi_num`).
    pub fn num(&self) -> u32 {
        self.ubi_num
    }

    /// The MTD device the UBI device sits on.
    pub fn mtd(&self) -> &Arc<MtdInfo> {
        &self.mtd
    }

    /// Run `f` on the device state under the lock, then do the work
    /// it queued (what `ubi_bgt%dd` would do next).
    fn with<R>(&self, f: impl FnOnce(&mut Ubi) -> Result<R, UbiError>) -> Result<R, UbiError> {
        let mut g = self.lock.lock();
        if self.gone.load(Ordering::Acquire) {
            return Err(UbiError::NoDevice);
        }
        let r = f(&mut g);
        g.run_works();
        r
    }

    /// Run `f` on the device state under the lock, attached or not.
    fn peek<R>(&self, f: impl FnOnce(&mut Ubi) -> R) -> R {
        let mut g = self.lock.lock();
        f(&mut g)
    }

    /// `ubi_wl_flush(ubi, UBI_ALL, UBI_ALL)`: finish all pending
    /// erase and wear-leveling work.
    pub fn flush(&self) -> Result<(), UbiError> {
        self.with(|ubi| ubi.wl_flush(None, None))
    }

    /// `ubi_sync()`.
    pub fn sync(&self) {
        self.mtd.sync();
    }

    /// Test-only: free, used, scrub, erroneous and protected PEBs, and
    /// pending works.
    #[doc(hidden)]
    pub fn __wl_counts(&self) -> [usize; 6] {
        self.peek(|ubi| ubi.wl_counts())
    }

    /// Test-only: the PEB LEB `lnum` of volume `vol_id` is mapped to
    /// (-1 when unmapped) and that PEB's erase counter.
    #[doc(hidden)]
    pub fn __leb_peb(&self, vol_id: u32, lnum: i32) -> (i32, Option<i32>) {
        self.peek(|ubi| {
            let idx = ubi.vol_id2idx(vol_id);
            let pnum = ubi.vol(idx).eba[lnum as usize];
            let ec = if pnum < 0 {
                None
            } else {
                ubi.wl_ec(pnum as u32)
            };
            (pnum, ec)
        })
    }
}

/// The attached devices, and the numbers of attaches under way with
/// their MTD devices (Linux holds `ubi_devices_mutex` for the whole
/// attach; here the number is reserved instead).
struct Registry {
    devs: [Option<Arc<UbiDevice>>; UBI_MAX_DEVICES],
    attaching: [Option<usize>; UBI_MAX_DEVICES],
}

static UBI_DEVICES: SharedRegistryLock<Registry> = SharedRegistryLock::new(Registry {
    devs: [const { None }; UBI_MAX_DEVICES],
    attaching: [None; UBI_MAX_DEVICES],
});

/// Drops the reservation of an attach's device number.
struct Reservation(usize);

impl Drop for Reservation {
    fn drop(&mut self) {
        UBI_DEVICES.lock().attaching[self.0] = None;
    }
}

/// `ubi_get_device()`.
pub fn get_device(ubi_num: u32) -> Option<Arc<UbiDevice>> {
    UBI_DEVICES
        .lock()
        .devs
        .get(ubi_num as usize)
        .cloned()
        .flatten()
}

/// All attached devices, by number.
pub fn devices() -> Vec<Arc<UbiDevice>> {
    UBI_DEVICES.lock().devs.iter().flatten().cloned().collect()
}

/// `get_bad_peb_limit()`.
fn get_bad_peb_limit(mtd: &MtdInfo, max_beb_per1024: i32) -> i32 {
    if max_beb_per1024 == 0 {
        // `mtd_max_bad_blocks()` has no hook here (-EOPNOTSUPP).
        return 0;
    }
    let device_pebs = (mtd.master_size() / mtd.erasesize() as u64) as i64;
    let per = max_beb_per1024 as i64;
    let mut limit = device_pebs * per / 1024;
    if limit * 1024 / per < device_pebs {
        limit += 1;
    }
    limit as i32
}

/// `io_init()`: derive the I/O geometry from the MTD device.
#[allow(clippy::field_reassign_with_default)]
fn io_init(
    mtd: &Arc<MtdInfo>,
    ubi_num: u32,
    vid_hdr_offset: u32,
    max_beb_per1024: i32,
    wl_threshold: i32,
) -> Result<Ubi, UbiError> {
    let log =
        |args: core::fmt::Arguments<'_>| narf_console::klog!("ubi{} error: {}", ubi_num, args);
    if !mtd.erase_regions().is_empty() {
        log(format_args!("multiple regions, not implemented"));
        return Err(UbiError::Invalid);
    }
    let peb_size = mtd.erasesize();
    let peb_count = (mtd.size() / peb_size as u64) as u32;
    let bad_allowed = mtd.ops().has_bad_blocks();
    let bad_peb_limit = if bad_allowed {
        get_bad_peb_limit(mtd, max_beb_per1024)
    } else {
        0
    };
    let min_io_size = mtd.writesize();
    // No sub-page writes here (`subpage_sft` is 0).
    let hdrs_min_io_size = min_io_size;
    if !min_io_size.is_power_of_two() {
        log(format_args!(
            "min. I/O unit ({min_io_size}) is not power of 2"
        ));
        return Err(UbiError::Invalid);
    }
    let max_write_size = mtd.writebufsize();
    if max_write_size < min_io_size
        || max_write_size % min_io_size != 0
        || !max_write_size.is_power_of_two()
    {
        log(format_args!(
            "bad write buffer size {max_write_size} for {min_io_size} min. I/O unit"
        ));
        return Err(UbiError::Invalid);
    }
    let al = hdrs_min_io_size as usize;
    let ec_hdr_alsize = align(UBI_EC_HDR_SIZE, al) as u32;
    let vid_hdr_alsize = align(UBI_VID_HDR_SIZE, al) as u32;
    let (vid_hdr_offset, vid_hdr_aloffset, vid_hdr_shift) = if vid_hdr_offset == 0 {
        (ec_hdr_alsize, ec_hdr_alsize, 0)
    } else {
        let aloffset = vid_hdr_offset & !(hdrs_min_io_size - 1);
        (vid_hdr_offset, aloffset, vid_hdr_offset - aloffset)
    };
    if vid_hdr_shift as usize + UBI_VID_HDR_SIZE > vid_hdr_alsize as usize {
        log(format_args!("Invalid VID header offset {vid_hdr_offset}, VID header shift({vid_hdr_shift}) + VID header size({UBI_VID_HDR_SIZE}) > VID header aligned size({vid_hdr_alsize})."));
        return Err(UbiError::Invalid);
    }
    let leb_start = align(
        vid_hdr_offset as usize + UBI_VID_HDR_SIZE,
        min_io_size as usize,
    ) as u32;
    if vid_hdr_shift % 4 != 0 {
        log(format_args!("unaligned VID header shift {vid_hdr_shift}"));
        return Err(UbiError::Invalid);
    }
    if (vid_hdr_offset as usize) < UBI_EC_HDR_SIZE
        || (leb_start as usize) < vid_hdr_offset as usize + UBI_VID_HDR_SIZE
        || leb_start as usize > peb_size as usize - UBI_VID_HDR_SIZE
        || leb_start & (min_io_size - 1) != 0
    {
        log(format_args!(
            "bad VID header ({vid_hdr_offset}) or data offsets ({leb_start})"
        ));
        return Err(UbiError::Invalid);
    }
    let max_erroneous = ((peb_count / 10) as i32).max(16);
    let mut ro_mode = false;
    if vid_hdr_offset as usize + UBI_VID_HDR_SIZE <= hdrs_min_io_size as usize {
        narf_console::klog!("ubi{} warning: EC and VID headers are in the same minimal I/O unit, switch to read-only mode", ubi_num);
        ro_mode = true;
    }
    if mtd.flags() & MTD_WRITEABLE == 0 {
        narf_console::klog!(
            "ubi{}: MTD device {} is write-protected, attach in read-only mode",
            ubi_num,
            mtd.index()
        );
        ro_mode = true;
    }
    Ok(Ubi {
        mtd: mtd.clone(),
        ubi_num,
        peb_size,
        peb_count,
        flash_size: mtd.size(),
        bad_allowed,
        bad_peb_limit,
        nor_flash: mtd.mtd_type() == MtdType::NorFlash,
        min_io_size,
        hdrs_min_io_size,
        max_write_size,
        ec_hdr_alsize,
        vid_hdr_alsize,
        vid_hdr_offset,
        vid_hdr_aloffset,
        vid_hdr_shift,
        leb_start,
        leb_size: peb_size - leb_start,
        max_erroneous,
        ro_mode,
        image_seq: 0,
        bad_peb_count: 0,
        good_peb_count: 0,
        corr_peb_count: 0,
        erroneous_peb_count: 0,
        max_ec: 0,
        mean_ec: 0,
        avail_pebs: 0,
        rsvd_pebs: 0,
        beb_rsvd_pebs: 0,
        beb_rsvd_level: 0,
        autoresize_vol_id: -1,
        vtbl_slots: 0,
        vtbl_size: 0,
        vtbl: Vec::new(),
        volumes: Vec::new(),
        vol_count: 0,
        global_sqnum: 0,
        ltree: Vec::new(),
        wl: wl::WlState::default(),
        wl_threshold,
        wl_free_max_diff: wl_threshold * 2,
        peb_buf: vec![0xFF; peb_size as usize],
    })
}

/// `ubi_attach_mtd_dev()`: attach `mtd` as UBI device `ubi_num` (or
/// the first free number for [`UBI_DEV_NUM_AUTO`]). `vid_hdr_offset`
/// 0 picks the default; `max_beb_per1024` 0 picks
/// [`CONFIG_MTD_UBI_BEB_LIMIT`] and `wl_threshold` 0 picks
/// [`CONFIG_MTD_UBI_WL_THRESHOLD`]. Returns the device number.
pub fn attach_mtd_dev(
    mtd: &Arc<MtdInfo>,
    ubi_num: i32,
    vid_hdr_offset: u32,
    max_beb_per1024: i32,
    wl_threshold: i32,
) -> Result<u32, UbiError> {
    if !(0..=MAX_MTD_UBI_BEB_LIMIT).contains(&max_beb_per1024) {
        return Err(UbiError::Invalid);
    }
    let max_beb_per1024 = if max_beb_per1024 == 0 {
        CONFIG_MTD_UBI_BEB_LIMIT
    } else {
        max_beb_per1024
    };
    let wl_threshold = if wl_threshold == 0 {
        CONFIG_MTD_UBI_WL_THRESHOLD
    } else {
        wl_threshold
    };
    if !(2..=65536).contains(&wl_threshold) {
        narf_console::klog!("ubi: bad wear-leveling threshold {}", wl_threshold);
        return Err(UbiError::Invalid);
    }
    let mtd_key = Arc::as_ptr(mtd) as usize;
    let num = {
        let mut reg = UBI_DEVICES.lock();
        if let Some(i) = (0..UBI_MAX_DEVICES).find(|&i| {
            reg.devs[i]
                .as_ref()
                .is_some_and(|d| Arc::ptr_eq(&d.mtd, mtd))
                || reg.attaching[i] == Some(mtd_key)
        }) {
            narf_console::klog!("ubi: mtd{} is already attached to ubi{}", mtd.index(), i);
            return Err(UbiError::Exists);
        }
        if mtd.mtd_type() == MtdType::UbiVolume {
            narf_console::klog!(
                "ubi: refuse attaching mtd{} - it is already emulated on top of UBI",
                mtd.index()
            );
            return Err(UbiError::Invalid);
        }
        if mtd.mtd_type() == MtdType::MlcNandFlash {
            narf_console::klog!(
                "ubi: refuse attaching mtd{} - MLC NAND is not supported",
                mtd.index()
            );
            return Err(UbiError::Invalid);
        }
        if mtd.erasesize() == 0 {
            narf_console::klog!(
                "ubi: refuse attaching mtd{} - zero erasesize flash is not supported",
                mtd.index()
            );
            return Err(UbiError::Invalid);
        }
        let num = if ubi_num == UBI_DEV_NUM_AUTO {
            match (0..UBI_MAX_DEVICES)
                .find(|&i| reg.devs[i].is_none() && reg.attaching[i].is_none())
            {
                Some(n) => n as u32,
                None => {
                    narf_console::klog!("ubi: only {} UBI devices may be created", UBI_MAX_DEVICES);
                    return Err(UbiError::TooMany);
                }
            }
        } else {
            if ubi_num < 0 || ubi_num as usize >= UBI_MAX_DEVICES {
                return Err(UbiError::Invalid);
            }
            if reg.devs[ubi_num as usize].is_some() || reg.attaching[ubi_num as usize].is_some() {
                narf_console::klog!("ubi: ubi{} already exists", ubi_num);
                return Err(UbiError::Exists);
            }
            ubi_num as u32
        };
        reg.attaching[num as usize] = Some(mtd_key);
        num
    };
    let _reservation = Reservation(num as usize);
    narf_console::klog!("ubi{}: attaching mtd{}", num, mtd.index());
    let mut ubi = io_init(mtd, num, vid_hdr_offset, max_beb_per1024, wl_threshold)?;
    if let Err(e) = ubi.attach() {
        ubi.err(format_args!(
            "failed to attach mtd{}, error {}",
            mtd.index(),
            -e.errno()
        ));
        return Err(e);
    }
    if ubi.autoresize_vol_id != -1 {
        let id = ubi.autoresize_vol_id as u32;
        if let Err(e) = ubi.autoresize(id) {
            ubi.wl_close();
            return Err(e);
        }
    }
    ubi.run_works();
    ubi.msg(format_args!(
        "attached mtd{} (name \"{}\", size {} MiB)",
        mtd.index(),
        mtd.name(),
        ubi.flash_size >> 20
    ));
    ubi.msg(format_args!(
        "PEB size: {} bytes ({} KiB), LEB size: {} bytes",
        ubi.peb_size,
        ubi.peb_size >> 10,
        ubi.leb_size
    ));
    ubi.msg(format_args!(
        "min./max. I/O unit sizes: {}/{}, sub-page size {}",
        ubi.min_io_size, ubi.max_write_size, ubi.hdrs_min_io_size
    ));
    ubi.msg(format_args!(
        "VID header offset: {} (aligned {}), data offset: {}",
        ubi.vid_hdr_offset, ubi.vid_hdr_aloffset, ubi.leb_start
    ));
    ubi.msg(format_args!(
        "good PEBs: {}, bad PEBs: {}, corrupted PEBs: {}",
        ubi.good_peb_count, ubi.bad_peb_count, ubi.corr_peb_count
    ));
    ubi.msg(format_args!(
        "user volume: {}, internal volumes: {}, max. volumes count: {}",
        ubi.vol_count - UBI_INT_VOL_COUNT as i32,
        UBI_INT_VOL_COUNT,
        ubi.vtbl_slots
    ));
    ubi.msg(format_args!(
        "max/mean erase counter: {}/{}, WL threshold: {}, image sequence number: {}",
        ubi.max_ec, ubi.mean_ec, ubi.wl_threshold, ubi.image_seq
    ));
    ubi.msg(format_args!(
        "available PEBs: {}, total reserved PEBs: {}, PEBs reserved for bad PEB handling: {}",
        ubi.avail_pebs, ubi.rsvd_pebs, ubi.beb_rsvd_pebs
    ));
    let dev = narf_lib::sync::shared_arc(UbiDevice {
        ubi_num: num,
        mtd: mtd.clone(),
        lock: DevLock {
            busy: AtomicBool::new(false),
            state: UnsafeCell::new(ubi),
        },
        open: IrqSafeSpinLock::new(0),
        gone: AtomicBool::new(false),
    });
    UBI_DEVICES.lock().devs[num as usize] = Some(dev);
    Ok(num)
}

/// `ubi_detach_mtd_dev()`: detach device `ubi_num`. With volumes
/// open it fails with [`UbiError::Busy`] unless `anyway`.
pub fn detach_mtd_dev(ubi_num: u32, anyway: bool) -> Result<(), UbiError> {
    if ubi_num as usize >= UBI_MAX_DEVICES {
        return Err(UbiError::Invalid);
    }
    let dev = {
        let mut reg = UBI_DEVICES.lock();
        let Some(dev) = reg.devs[ubi_num as usize].clone() else {
            return Err(UbiError::Invalid);
        };
        let open = *dev.open.lock();
        if open != 0 {
            if !anyway {
                return Err(UbiError::Busy);
            }
            narf_console::klog!(
                "ubi{} error: ubi{} reference count {}, destroy anyway",
                ubi_num,
                ubi_num,
                open
            );
        }
        reg.devs[ubi_num as usize] = None;
        dev
    };
    let mut g = dev.lock.lock();
    dev.gone.store(true, Ordering::Release);
    g.msg(format_args!("detaching mtd{}", g.mtd.index()));
    g.wl_close();
    g.msg(format_args!("mtd{} is detached", g.mtd.index()));
    Ok(())
}

/// Test-only: detach every device.
#[doc(hidden)]
pub fn __reset_for_test() {
    for i in 0..UBI_MAX_DEVICES as u32 {
        let _ = detach_mtd_dev(i, true);
    }
}

impl Ubi {
    /// `autoresize()`.
    fn autoresize(&mut self, vol_id: u32) -> Result<(), UbiError> {
        if self.ro_mode {
            self.warn(format_args!("skip auto-resize because of R/O mode"));
            return Ok(());
        }
        let idx = vol_id as usize;
        let old = self.vol(idx).reserved_pebs;
        let flags = self.vtbl[idx].flags() & !UBI_VTBL_AUTORESIZE_FLG;
        self.vtbl[idx].set_flags(flags);
        let r = if self.avail_pebs == 0 {
            let rec = self.vtbl[idx];
            let r = self.change_vtbl_record(idx, Some(rec));
            if r.is_err() {
                self.err(format_args!(
                    "cannot clean auto-resize flag for volume {vol_id}"
                ));
            }
            r
        } else {
            let r = self.resize_volume(idx, old + self.avail_pebs);
            if r.is_err() {
                self.err(format_args!("cannot auto-resize volume {vol_id}"));
            }
            r
        };
        r?;
        let v = self.vol(idx);
        self.msg(format_args!(
            "volume {} (\"{}\") re-sized from {} to {} LEBs",
            vol_id, v.name, old, v.reserved_pebs
        ));
        Ok(())
    }
}
