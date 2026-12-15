// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) International Business Machines Corp., 2006
// Linux sources for portions of this file:
// - drivers/mtd/ubi/kapi.c, drivers/mtd/ubi/misc.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/ubi/kapi.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/ubi/misc.c
// - drivers/mtd/ubi/cdev.c (GPL-2.0-or-later): the request checks
//   and the update and LEB-change flow of the volume character device
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/ubi/cdev.c
//   Original author: Artem Bityutskiy
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! The in-kernel UBI API (`kapi.c`), plus the volume requests and the
//! update flow that Linux reaches through the character devices
//! (`cdev.c`).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::media::{UBI_INT_VOL_COUNT, UBI_VOL_NAME_MAX};
use super::{
    get_device, Ubi, UbiDevice, UbiError, UBI_DYNAMIC_VOLUME, UBI_MAX_DEVICES, UBI_STATIC_VOLUME,
    UBI_VOL_NUM_AUTO, UBI_VOL_SKIP_CRC_CHECK_FLG, UBI_VOL_VALID_FLGS,
};

/// `UBI_MAX_RNVOL`: most volumes one rename request may name.
pub const UBI_MAX_RNVOL: usize = 32;

/// How a volume is opened (`UBI_READONLY` ... `UBI_METAONLY`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VolumeMode {
    /// Any number of readers.
    ReadOnly,
    /// One writer, any number of readers.
    ReadWrite,
    /// No other user at all.
    Exclusive,
    /// Changes the volume's metadata only (renames); coexists with
    /// readers and a writer.
    MetaOnly,
}

/// `struct ubi_device_info`, plus the counters Linux shows in sysfs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UbiDeviceInfo {
    pub ubi_num: u32,
    /// Logical eraseblock size.
    pub leb_size: u32,
    /// Offset of the LEB data in a PEB.
    pub leb_start: u32,
    pub min_io_size: u32,
    pub max_write_size: u32,
    pub ro_mode: bool,
    /// `total_eraseblocks`: good PEBs.
    pub good_peb_count: i32,
    /// `avail_eraseblocks`: PEBs free for new or larger volumes.
    pub avail_pebs: i32,
    /// `reserved_for_bad`.
    pub beb_rsvd_pebs: i32,
    /// `bad_peb_count`.
    pub bad_peb_count: i32,
    /// `volumes_count`: user volumes.
    pub vol_count: i32,
    /// `max_vol_count`.
    pub max_vol_count: u32,
    /// `max_ec`.
    pub max_ec: i32,
    /// `mean_ec`.
    pub mean_ec: i32,
}

/// `struct ubi_volume_info`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UbiVolumeInfo {
    pub ubi_num: u32,
    pub vol_id: u32,
    /// Reserved LEBs.
    pub size: i32,
    /// Bytes of data: all usable bytes for a dynamic volume, the
    /// updated size for a static one.
    pub used_bytes: i64,
    /// LEBs holding data.
    pub used_ebs: i32,
    /// [`UBI_DYNAMIC_VOLUME`] or [`UBI_STATIC_VOLUME`].
    pub vol_type: u8,
    /// A static volume failed its CRC check.
    pub corrupted: bool,
    /// An update was started and not finished.
    pub upd_marker: bool,
    pub alignment: i32,
    pub usable_leb_size: i32,
    pub name: String,
}

/// `struct ubi_mkvol_req`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UbiMkvolReq {
    /// Volume ID, or [`UBI_VOL_NUM_AUTO`].
    pub vol_id: i32,
    /// LEB alignment: 1, or a multiple of the minimal I/O unit.
    pub alignment: i32,
    /// Volume size in bytes, rounded up to whole LEBs.
    pub bytes: i64,
    /// [`UBI_DYNAMIC_VOLUME`] or [`UBI_STATIC_VOLUME`].
    pub vol_type: u8,
    /// [`UBI_VOL_SKIP_CRC_CHECK_FLG`] (static volumes only).
    pub flags: u8,
    pub name: String,
}

impl UbiMkvolReq {
    /// A request for a volume with LEB alignment 1 and no flags.
    pub fn new(vol_id: i32, name: &str, bytes: i64, vol_type: u8) -> Self {
        Self {
            vol_id,
            alignment: 1,
            bytes,
            vol_type,
            flags: 0,
            name: String::from(name),
        }
    }
}

impl Ubi {
    fn device_info(&self) -> UbiDeviceInfo {
        UbiDeviceInfo {
            ubi_num: self.ubi_num,
            leb_size: self.leb_size,
            leb_start: self.leb_start,
            min_io_size: self.min_io_size,
            max_write_size: self.max_write_size,
            ro_mode: self.ro_mode,
            good_peb_count: self.good_peb_count,
            avail_pebs: self.avail_pebs,
            beb_rsvd_pebs: self.beb_rsvd_pebs,
            bad_peb_count: self.bad_peb_count,
            vol_count: self.vol_count - UBI_INT_VOL_COUNT as i32,
            max_vol_count: self.vtbl_slots,
            max_ec: self.max_ec,
            mean_ec: self.mean_ec,
        }
    }

    /// `ubi_do_get_volume_info()`.
    fn volume_info(&self, idx: usize) -> UbiVolumeInfo {
        let v = self.vol(idx);
        UbiVolumeInfo {
            ubi_num: self.ubi_num,
            vol_id: v.vol_id,
            size: v.reserved_pebs,
            used_bytes: v.used_bytes,
            used_ebs: v.used_ebs,
            vol_type: v.vol_type,
            corrupted: v.corrupted,
            upd_marker: v.upd_marker,
            alignment: v.alignment,
            usable_leb_size: v.usable_leb_size,
            name: v.name.clone(),
        }
    }

    /// `ubi_check_volume()`: read a static volume with CRC checks.
    /// `Ok(true)` means it is corrupted.
    fn check_volume(&mut self, idx: usize) -> Result<bool, UbiError> {
        let v = self.vol(idx);
        if v.vol_type != UBI_STATIC_VOLUME {
            return Ok(false);
        }
        let (used_ebs, usable, last) = (v.used_ebs, v.usable_leb_size, v.last_eb_bytes);
        let mut buf = alloc::vec![0u8; usable as usize];
        for lnum in 0..used_ebs {
            let size = if lnum == used_ebs - 1 { last } else { usable } as usize;
            match self.eba_read_leb(idx, lnum, &mut buf[..size], 0, true) {
                Ok(()) => {}
                Err(UbiError::BadMsg) => return Ok(true),
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    /// `verify_mkvol_req()`.
    fn verify_mkvol_req(&self, req: &UbiMkvolReq) -> Result<(), UbiError> {
        let r = (|| {
            if req.bytes < 0 || req.alignment < 0 {
                return Err(UbiError::Invalid);
            }
            if (req.vol_id < 0 || req.vol_id >= self.vtbl_slots as i32)
                && req.vol_id != UBI_VOL_NUM_AUTO
            {
                return Err(UbiError::Invalid);
            }
            if req.alignment == 0 || req.bytes == 0 {
                return Err(UbiError::Invalid);
            }
            if req.vol_type != UBI_DYNAMIC_VOLUME && req.vol_type != UBI_STATIC_VOLUME {
                return Err(UbiError::Invalid);
            }
            if req.flags & !UBI_VOL_VALID_FLGS != 0 {
                return Err(UbiError::Invalid);
            }
            if req.flags & UBI_VOL_SKIP_CRC_CHECK_FLG != 0 && req.vol_type != UBI_STATIC_VOLUME {
                return Err(UbiError::Invalid);
            }
            if req.alignment as u32 > self.leb_size {
                return Err(UbiError::Invalid);
            }
            if req.alignment != 1 && req.alignment as u32 & (self.min_io_size - 1) != 0 {
                return Err(UbiError::Invalid);
            }
            if req.name.is_empty() || req.name.as_bytes().contains(&0) {
                return Err(UbiError::Invalid);
            }
            if req.name.len() > UBI_VOL_NAME_MAX {
                return Err(UbiError::NameTooLong);
            }
            Ok(())
        })();
        if r.is_err() {
            self.err(format_args!("bad volume creation request"));
        }
        r
    }

    /// The opening half of `ubi_open_volume()`: count the new user of
    /// the volume in slot `idx` in `mode`.
    fn get_volume(&mut self, idx: usize, mode: VolumeMode) -> Result<(), UbiError> {
        let v = self.volumes[idx].as_mut().ok_or(UbiError::NoDevice)?;
        match mode {
            VolumeMode::ReadOnly => {
                if v.exclusive {
                    return Err(UbiError::Busy);
                }
                v.readers += 1;
            }
            VolumeMode::ReadWrite => {
                if v.exclusive || v.writers > 0 {
                    return Err(UbiError::Busy);
                }
                v.writers += 1;
            }
            VolumeMode::Exclusive => {
                if v.exclusive || v.writers != 0 || v.readers != 0 || v.metaonly {
                    return Err(UbiError::Busy);
                }
                v.exclusive = true;
            }
            VolumeMode::MetaOnly => {
                if v.metaonly || v.exclusive {
                    return Err(UbiError::Busy);
                }
                v.metaonly = true;
            }
        }
        v.ref_count += 1;
        Ok(())
    }

    /// `ubi_close_volume()`, with the clean-up of an unfinished update
    /// that `vol_cdev_release()` does.
    fn put_volume(&mut self, idx: usize, mode: VolumeMode) {
        let ubi_num = self.ubi_num;
        let Some(v) = self.volumes[idx].as_mut() else {
            return;
        };
        match mode {
            VolumeMode::ReadOnly => v.readers -= 1,
            VolumeMode::ReadWrite => v.writers -= 1,
            VolumeMode::Exclusive => v.exclusive = false,
            VolumeMode::MetaOnly => v.metaonly = false,
        }
        v.ref_count -= 1;
        if v.updating {
            narf_console::klog!(
                "ubi{} warning: update of volume {} not finished, volume is damaged",
                ubi_num,
                v.vol_id
            );
            v.updating = false;
            v.upd_buf = Vec::new();
        } else if v.changing_leb {
            narf_console::klog!(
                "ubi{} warning: LEB change of volume {} (LEB {}) not finished",
                ubi_num,
                v.vol_id,
                v.ch_lnum
            );
            v.changing_leb = false;
            v.upd_buf = Vec::new();
        }
    }

    /// The checking half of `ubi_open_volume()`.
    fn check_on_open(&mut self, idx: usize) -> Result<(), UbiError> {
        let v = self.vol(idx);
        if v.checked || v.skip_check {
            return Ok(());
        }
        if self.check_volume(idx)? {
            self.warn(format_args!(
                "volume {} on UBI device {} is corrupted",
                self.vol(idx).vol_id,
                self.ubi_num
            ));
            self.vol_mut(idx).corrupted = true;
        }
        self.vol_mut(idx).checked = true;
        Ok(())
    }

    /// `get_exclusive()`: make the only user of the volume exclusive.
    fn get_exclusive(&mut self, idx: usize) -> Result<(), UbiError> {
        let v = self.vol_mut(idx);
        let users = v.readers + v.writers + v.exclusive as i32 + v.metaonly as i32;
        if users > 1 {
            let vol_id = v.vol_id;
            self.err(format_args!("{users} users for volume {vol_id}"));
            return Err(UbiError::Busy);
        }
        v.readers = 0;
        v.writers = 0;
        v.metaonly = false;
        v.exclusive = true;
        Ok(())
    }

    /// `revoke_exclusive(desc, UBI_READWRITE)`.
    fn revoke_exclusive(&mut self, idx: usize) {
        let v = self.vol_mut(idx);
        v.exclusive = false;
        v.writers = 1;
    }
}

/// `ubi_get_device_info()`.
pub fn get_device_info(ubi_num: u32) -> Result<UbiDeviceInfo, UbiError> {
    if ubi_num as usize >= UBI_MAX_DEVICES {
        return Err(UbiError::Invalid);
    }
    Ok(get_device(ubi_num).ok_or(UbiError::NoDevice)?.info())
}

/// `ubi_open_volume()`.
pub fn open_volume(ubi_num: u32, vol_id: u32, mode: VolumeMode) -> Result<UbiVolumeDesc, UbiError> {
    if ubi_num as usize >= UBI_MAX_DEVICES {
        return Err(UbiError::Invalid);
    }
    get_device(ubi_num)
        .ok_or(UbiError::NoDevice)?
        .open_volume(vol_id, mode)
}

/// `ubi_open_volume_nm()`.
pub fn open_volume_nm(
    ubi_num: u32,
    name: &str,
    mode: VolumeMode,
) -> Result<UbiVolumeDesc, UbiError> {
    if ubi_num as usize >= UBI_MAX_DEVICES {
        return Err(UbiError::Invalid);
    }
    get_device(ubi_num)
        .ok_or(UbiError::NoDevice)?
        .open_volume_nm(name, mode)
}

impl UbiDevice {
    /// `ubi_get_device_info()`.
    pub fn info(&self) -> UbiDeviceInfo {
        self.peek(|ubi| ubi.device_info())
    }

    /// The user volumes, by ID.
    pub fn volumes(&self) -> Vec<UbiVolumeInfo> {
        self.peek(|ubi| {
            (0..ubi.vtbl_slots as usize)
                .filter(|&i| ubi.volumes[i].is_some())
                .map(|i| ubi.volume_info(i))
                .collect()
        })
    }

    /// `ubi_open_volume()` on this device.
    pub fn open_volume(
        self: &Arc<Self>,
        vol_id: u32,
        mode: VolumeMode,
    ) -> Result<UbiVolumeDesc, UbiError> {
        let r = self.with(|ubi| {
            if vol_id >= ubi.vtbl_slots {
                return Err(UbiError::Invalid);
            }
            let idx = vol_id as usize;
            ubi.get_volume(idx, mode)?;
            if let Err(e) = ubi.check_on_open(idx) {
                ubi.put_volume(idx, mode);
                return Err(e);
            }
            Ok(())
        });
        if let Err(e) = r {
            if e != UbiError::Busy && e != UbiError::NoDevice && e != UbiError::Invalid {
                narf_console::klog!(
                    "ubi{} error: cannot open device {}, volume {}, error {}",
                    self.num(),
                    self.num(),
                    vol_id,
                    -e.errno()
                );
            }
            return Err(e);
        }
        *self.open.lock() += 1;
        Ok(UbiVolumeDesc {
            dev: self.clone(),
            vol_id,
            mode,
            live: true,
        })
    }

    /// `ubi_open_volume_nm()` on this device.
    pub fn open_volume_nm(
        self: &Arc<Self>,
        name: &str,
        mode: VolumeMode,
    ) -> Result<UbiVolumeDesc, UbiError> {
        if name.len() > UBI_VOL_NAME_MAX {
            return Err(UbiError::Invalid);
        }
        let vol_id = self.with(|ubi| {
            (0..ubi.vtbl_slots as usize)
                .find(|&i| ubi.volumes[i].as_ref().is_some_and(|v| v.name == name))
                .map(|i| i as u32)
                .ok_or(UbiError::NoDevice)
        })?;
        self.open_volume(vol_id, mode)
    }

    /// `UBI_IOCMKVOL`: check `req` and create the volume. Returns the
    /// new volume's ID.
    pub fn create_volume(&self, req: &UbiMkvolReq) -> Result<u32, UbiError> {
        self.with(|ubi| {
            ubi.verify_mkvol_req(req)?;
            ubi.create_volume(req)
        })
    }

    /// `UBI_IOCRMVOL`: remove volume `vol_id`, which nobody may have
    /// open.
    pub fn remove_volume(self: &Arc<Self>, vol_id: u32) -> Result<(), UbiError> {
        self.open_volume(vol_id, VolumeMode::Exclusive)?.remove()
    }

    /// `UBI_IOCRSVOL`: re-size volume `vol_id` to `bytes`, rounded up
    /// to whole LEBs. Nobody else may have it open.
    pub fn resize_volume(self: &Arc<Self>, vol_id: u32, bytes: i64) -> Result<(), UbiError> {
        if bytes <= 0 {
            return Err(UbiError::Invalid);
        }
        self.open_volume(vol_id, VolumeMode::Exclusive)?
            .resize(bytes)
    }

    /// `UBI_IOCRNVOL`: give each volume in `list` its new name in one
    /// volume table update. A volume that already has a new name is
    /// removed, so names can be swapped and a volume can replace
    /// another atomically.
    pub fn rename_volumes(&self, list: &[(u32, &str)]) -> Result<(), UbiError> {
        if list.len() > UBI_MAX_RNVOL {
            return Err(UbiError::Invalid);
        }
        if list.is_empty() {
            return Ok(());
        }
        self.with(|ubi| {
            for &(vol_id, name) in list {
                if vol_id >= ubi.vtbl_slots {
                    return Err(UbiError::Invalid);
                }
                if name.len() > UBI_VOL_NAME_MAX {
                    return Err(UbiError::NameTooLong);
                }
                if name.as_bytes().contains(&0) {
                    return Err(UbiError::Invalid);
                }
            }
            for (i, &(id1, n1)) in list.iter().enumerate() {
                for &(id2, n2) in &list[i + 1..] {
                    if id1 == id2 {
                        ubi.err(format_args!("duplicated volume id {id1}"));
                        return Err(UbiError::Invalid);
                    }
                    if n1 == n2 {
                        ubi.err(format_args!("duplicated volume name \"{n1}\""));
                        return Err(UbiError::Invalid);
                    }
                }
            }
            // Each renamed volume is opened `UBI_METAONLY`.
            let mut renames: Vec<(usize, Option<String>)> = Vec::new();
            for &(vol_id, name) in list {
                let v = ubi.volumes[vol_id as usize].as_ref().ok_or_else(|| {
                    ubi.err(format_args!(
                        "cannot open volume {vol_id}, error {}",
                        -UbiError::NoDevice.errno()
                    ));
                    UbiError::NoDevice
                })?;
                if v.metaonly || v.exclusive {
                    return Err(UbiError::Busy);
                }
                if v.name != name {
                    renames.push((vol_id as usize, Some(String::from(name))));
                }
            }
            if renames.is_empty() {
                return Ok(());
            }
            // A volume that holds one of the new names and is not itself
            // renamed is removed; it is opened `UBI_EXCLUSIVE`.
            let mut removes = Vec::new();
            for (_, new) in &renames {
                let new = new.as_deref().expect("renames carry names");
                if renames.iter().any(|(i, _)| ubi.vol(*i).name == new) {
                    continue;
                }
                let found = (0..ubi.vtbl_slots as usize)
                    .find(|&i| ubi.volumes[i].as_ref().is_some_and(|v| v.name == new));
                let Some(i) = found else {
                    continue;
                };
                let v = ubi.vol(i);
                if v.exclusive || v.writers != 0 || v.readers != 0 || v.metaonly {
                    ubi.err(format_args!(
                        "cannot open volume \"{new}\", error {}",
                        -UbiError::Busy.errno()
                    ));
                    return Err(UbiError::Busy);
                }
                removes.push((i, None));
            }
            removes.extend(renames);
            ubi.rename_volumes(&removes)
        })
    }
}

/// An open UBI volume (`struct ubi_volume_desc`); dropping it closes
/// the volume (`ubi_close_volume()`).
#[derive(Debug)]
pub struct UbiVolumeDesc {
    dev: Arc<UbiDevice>,
    vol_id: u32,
    mode: VolumeMode,
    live: bool,
}

impl Drop for UbiVolumeDesc {
    fn drop(&mut self) {
        if !self.live {
            return;
        }
        let (vol_id, mode) = (self.vol_id, self.mode);
        self.dev.peek(|ubi| ubi.put_volume(vol_id as usize, mode));
        *self.dev.open.lock() -= 1;
    }
}

impl UbiVolumeDesc {
    /// The device the volume is on.
    pub fn device(&self) -> &Arc<UbiDevice> {
        &self.dev
    }

    /// The volume ID.
    pub fn vol_id(&self) -> u32 {
        self.vol_id
    }

    /// The mode the volume is open in.
    pub fn mode(&self) -> VolumeMode {
        self.mode
    }

    fn idx(&self) -> usize {
        self.vol_id as usize
    }

    /// `ubi_get_volume_info()`.
    pub fn info(&self) -> UbiVolumeInfo {
        let idx = self.idx();
        self.dev.peek(|ubi| ubi.volume_info(idx))
    }

    /// `ubi_leb_read()`: read `buf.len()` bytes at `offset` of LEB
    /// `lnum`. With `check`, a static volume's data CRC is verified,
    /// which needs the whole LEB read.
    pub fn read(
        &self,
        lnum: i32,
        offset: i32,
        buf: &mut [u8],
        check: bool,
    ) -> Result<(), UbiError> {
        let idx = self.idx();
        self.dev.with(|ubi| {
            let v = ubi.vol(idx);
            let len = buf.len() as i64;
            if lnum < 0
                || lnum >= v.used_ebs
                || offset < 0
                || offset as i64 + len > v.usable_leb_size as i64
            {
                return Err(UbiError::Invalid);
            }
            if v.vol_type == UBI_STATIC_VOLUME
                && lnum == v.used_ebs - 1
                && offset as i64 + len > v.last_eb_bytes as i64
            {
                return Err(UbiError::Invalid);
            }
            if v.upd_marker {
                return Err(UbiError::BadFd);
            }
            if buf.is_empty() {
                return Ok(());
            }
            let r = ubi.eba_read_leb(idx, lnum, buf, offset as u32, check);
            if r == Err(UbiError::BadMsg) && ubi.vol(idx).vol_type == UBI_STATIC_VOLUME {
                ubi.warn(format_args!(
                    "mark volume {} as corrupted",
                    ubi.vol(idx).vol_id
                ));
                ubi.vol_mut(idx).corrupted = true;
            }
            r
        })
    }

    /// Read the volume's data at byte `pos` (`vol_cdev_read()`):
    /// returns the bytes read, 0 at the end of the data.
    pub fn read_at(&self, pos: i64, buf: &mut [u8]) -> Result<usize, UbiError> {
        let idx = self.idx();
        self.dev.with(|ubi| {
            let v = ubi.vol(idx);
            if v.updating {
                ubi.err(format_args!("updating"));
                return Err(UbiError::Busy);
            }
            if v.upd_marker {
                ubi.err(format_args!("damaged volume, update marker is set"));
                return Err(UbiError::BadFd);
            }
            if pos < 0 || pos > v.used_bytes {
                return Err(UbiError::Invalid);
            }
            if pos == v.used_bytes || buf.is_empty() {
                return Ok(0);
            }
            if v.corrupted {
                ubi.warn(format_args!("read from corrupted volume {}", v.vol_id));
            }
            let usable = v.usable_leb_size as i64;
            let count = (buf.len() as i64).min(v.used_bytes - pos) as usize;
            let mut lnum = (pos / usable) as i32;
            let mut off = (pos % usable) as usize;
            let mut done = 0;
            while done < count {
                let len = (count - done).min(usable as usize - off);
                ubi.eba_read_leb(idx, lnum, &mut buf[done..done + len], off as u32, false)?;
                done += len;
                off += len;
                if off == usable as usize {
                    lnum += 1;
                    off = 0;
                }
            }
            Ok(count)
        })
    }

    fn check_writable(ubi: &Ubi, idx: usize, mode: VolumeMode, lnum: i32) -> Result<(), UbiError> {
        let v = ubi.vol(idx);
        if mode == VolumeMode::ReadOnly || v.vol_type == UBI_STATIC_VOLUME {
            return Err(UbiError::ReadOnly);
        }
        if !v.leb_valid(lnum) {
            return Err(UbiError::Invalid);
        }
        if v.upd_marker {
            return Err(UbiError::BadFd);
        }
        Ok(())
    }

    /// `ubi_leb_write()`: write `buf` at `offset` of LEB `lnum` of a
    /// dynamic volume; both must be aligned to the minimal I/O unit.
    pub fn write(&self, lnum: i32, offset: i32, buf: &[u8]) -> Result<(), UbiError> {
        let (idx, mode) = (self.idx(), self.mode);
        self.dev.with(|ubi| {
            let v = ubi.vol(idx);
            if mode == VolumeMode::ReadOnly || v.vol_type == UBI_STATIC_VOLUME {
                return Err(UbiError::ReadOnly);
            }
            let min_io = ubi.min_io_size as i64;
            let len = buf.len() as i64;
            if !v.leb_valid(lnum)
                || offset < 0
                || offset as i64 + len > v.usable_leb_size as i64
                || offset as i64 & (min_io - 1) != 0
                || len & (min_io - 1) != 0
            {
                return Err(UbiError::Invalid);
            }
            if v.upd_marker {
                return Err(UbiError::BadFd);
            }
            if buf.is_empty() {
                return Ok(());
            }
            ubi.eba_write_leb(idx, lnum, buf, offset as u32)
        })
    }

    /// `ubi_leb_change()`: replace LEB `lnum` of a dynamic volume with
    /// `buf` so that a power cut leaves the old or the new data.
    pub fn change(&self, lnum: i32, buf: &[u8]) -> Result<(), UbiError> {
        let (idx, mode) = (self.idx(), self.mode);
        self.dev.with(|ubi| {
            let v = ubi.vol(idx);
            if mode == VolumeMode::ReadOnly || v.vol_type == UBI_STATIC_VOLUME {
                return Err(UbiError::ReadOnly);
            }
            let len = buf.len() as i64;
            if !v.leb_valid(lnum)
                || len > v.usable_leb_size as i64
                || len & (ubi.min_io_size as i64 - 1) != 0
            {
                return Err(UbiError::Invalid);
            }
            if v.upd_marker {
                return Err(UbiError::BadFd);
            }
            if buf.is_empty() {
                return Ok(());
            }
            ubi.eba_atomic_leb_change(idx, lnum, buf)
        })
    }

    /// `ubi_leb_erase()`: unmap LEB `lnum` and wait until its PEB is
    /// erased.
    pub fn erase(&self, lnum: i32) -> Result<(), UbiError> {
        let (idx, mode) = (self.idx(), self.mode);
        self.dev.with(|ubi| {
            Self::check_writable(ubi, idx, mode, lnum)?;
            ubi.eba_unmap_leb(idx, lnum)?;
            let vol_id = ubi.vol(idx).vol_id as i32;
            ubi.wl_flush(Some(vol_id), Some(lnum))
        })
    }

    /// `ubi_leb_unmap()`: unmap LEB `lnum`; its PEB is erased later.
    pub fn unmap(&self, lnum: i32) -> Result<(), UbiError> {
        let (idx, mode) = (self.idx(), self.mode);
        self.dev.with(|ubi| {
            Self::check_writable(ubi, idx, mode, lnum)?;
            ubi.eba_unmap_leb(idx, lnum)
        })
    }

    /// `ubi_leb_map()`: map an empty PEB to the unmapped LEB `lnum`.
    pub fn map(&self, lnum: i32) -> Result<(), UbiError> {
        let (idx, mode) = (self.idx(), self.mode);
        self.dev.with(|ubi| {
            Self::check_writable(ubi, idx, mode, lnum)?;
            if ubi.eba_is_mapped(idx, lnum) {
                return Err(UbiError::BadMsg);
            }
            ubi.eba_write_leb(idx, lnum, &[], 0)
        })
    }

    /// `ubi_is_mapped()`.
    pub fn is_mapped(&self, lnum: i32) -> Result<bool, UbiError> {
        let idx = self.idx();
        self.dev.with(|ubi| {
            let v = ubi.vol(idx);
            if !v.leb_valid(lnum) {
                return Err(UbiError::Invalid);
            }
            if v.upd_marker {
                return Err(UbiError::BadFd);
            }
            Ok(ubi.eba_is_mapped(idx, lnum))
        })
    }

    /// `UBI_IOCVOLUP`: start replacing the whole volume with `bytes`
    /// of data, fed with [`Self::write_update`]. The descriptor is
    /// exclusive until the update completes; 0 bytes just wipes the
    /// volume.
    pub fn start_update(&mut self, bytes: i64) -> Result<(), UbiError> {
        if self.mode == VolumeMode::ReadOnly {
            return Err(UbiError::ReadOnly);
        }
        let idx = self.idx();
        // `Some(still_exclusive)` once `get_exclusive()` succeeded.
        let mut excl = None;
        let r = self.dev.with(|ubi| {
            let v = ubi.vol(idx);
            if v.updating || v.changing_leb {
                return Err(UbiError::Busy);
            }
            let rsvd_bytes = v.reserved_pebs as i64 * v.usable_leb_size as i64;
            if bytes < 0 || bytes > rsvd_bytes {
                return Err(UbiError::Invalid);
            }
            ubi.get_exclusive(idx)?;
            excl = Some(true);
            let r = ubi.start_update(idx, bytes);
            if bytes == 0 {
                ubi.revoke_exclusive(idx);
                excl = Some(false);
            }
            r
        });
        self.set_mode_after(excl);
        r
    }

    fn set_mode_after(&mut self, excl: Option<bool>) {
        match excl {
            Some(true) => self.mode = VolumeMode::Exclusive,
            Some(false) => self.mode = VolumeMode::ReadWrite,
            None => {}
        }
    }

    /// `UBI_IOCEBCH`: start an atomic change of LEB `lnum` of a
    /// dynamic volume to `bytes` of data, fed with
    /// [`Self::write_update`]. 0 bytes unmaps the LEB at once.
    pub fn start_leb_change(&mut self, lnum: i32, bytes: i32) -> Result<(), UbiError> {
        let (idx, mode) = (self.idx(), self.mode);
        let mut excl = None;
        let r = self.dev.with(|ubi| {
            let v = ubi.vol(idx);
            if mode == VolumeMode::ReadOnly || v.vol_type == UBI_STATIC_VOLUME {
                return Err(UbiError::ReadOnly);
            }
            if !v.leb_valid(lnum) || bytes < 0 || bytes > v.usable_leb_size {
                return Err(UbiError::Invalid);
            }
            if v.updating || v.changing_leb {
                return Err(UbiError::Busy);
            }
            ubi.get_exclusive(idx)?;
            excl = Some(true);
            let r = ubi.start_leb_change(idx, lnum, bytes);
            if bytes == 0 {
                ubi.revoke_exclusive(idx);
                excl = Some(false);
            }
            r
        });
        self.set_mode_after(excl);
        r
    }

    /// Feed the next piece of the update or LEB change started on
    /// this descriptor (`vol_cdev_write()`). Returns the bytes taken;
    /// once the last byte is in, the volume is checked and the
    /// descriptor goes back to read-write.
    pub fn write_update(&mut self, data: &[u8]) -> Result<usize, UbiError> {
        let idx = self.idx();
        let r = self.dev.with(|ubi| {
            let (updating, changing) = (ubi.vol(idx).updating, ubi.vol(idx).changing_leb);
            if !updating && !changing {
                return Err(UbiError::Invalid);
            }
            let n = if updating {
                ubi.more_update_data(idx, data)
            } else {
                ubi.more_leb_change_data(idx, data)
            };
            let n = match n {
                Ok(n) => n,
                Err(e) => {
                    ubi.err(format_args!(
                        "cannot accept more {} bytes of data, error {}",
                        data.len(),
                        -e.errno()
                    ));
                    return Err(e);
                }
            };
            if n == 0 {
                return Ok((data.len(), false));
            }
            if changing {
                ubi.revoke_exclusive(idx);
                return Ok((n, true));
            }
            if ubi.check_volume(idx)? {
                ubi.warn(format_args!(
                    "volume {} on UBI device {} is corrupted",
                    ubi.vol(idx).vol_id,
                    ubi.ubi_num
                ));
                ubi.vol_mut(idx).corrupted = true;
            }
            ubi.vol_mut(idx).checked = true;
            ubi.revoke_exclusive(idx);
            Ok((n, true))
        });
        let (n, done) = r?;
        if done {
            self.mode = VolumeMode::ReadWrite;
        }
        Ok(n)
    }

    /// `ubi_remove_volume()` through `UBI_IOCRMVOL`: remove the volume,
    /// which must be open [`VolumeMode::Exclusive`]. The descriptor is
    /// closed either way.
    pub fn remove(mut self) -> Result<(), UbiError> {
        if self.mode != VolumeMode::Exclusive {
            return Err(UbiError::Invalid);
        }
        let idx = self.idx();
        self.dev.with(|ubi| ubi.remove_volume(idx, false))?;
        self.live = false;
        *self.dev.open.lock() -= 1;
        Ok(())
    }

    /// `ubi_resize_volume()`: re-size the volume to `bytes`, rounded
    /// up to whole LEBs. Nobody else may have it open.
    pub fn resize(&self, bytes: i64) -> Result<(), UbiError> {
        let idx = self.idx();
        self.dev.with(|ubi| {
            let usable = ubi.vol(idx).usable_leb_size as i64;
            if bytes <= 0 {
                return Err(UbiError::Invalid);
            }
            let pebs = ((bytes + usable - 1) / usable) as i32;
            ubi.resize_volume(idx, pebs)
        })
    }
}
