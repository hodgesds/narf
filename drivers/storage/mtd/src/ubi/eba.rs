// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) International Business Machines Corp., 2006
// Linux sources for portions of this file:
// - drivers/mtd/ubi/eba.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/ubi/eba.c
//   Original author: Artem Bityutskiy
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! The eraseblock association sub-system (`eba.c`): the LEB → PEB
//! tables of the volumes, LEB reads and writes, atomic LEB changes,
//! recovery from write errors, and the LEB copy wear-leveling uses.
//!
//! A LEB is never rewritten in place: a write to an unmapped LEB
//! takes a fresh PEB from wear-leveling and writes a VID header with
//! a new sequence number, and an atomic change writes a whole new
//! copy (with `copy_flag` and a data CRC) before the old PEB is
//! released, so a power cut leaves either copy readable and the scan
//! picks the newer valid one.

use alloc::vec;
use alloc::vec::Vec;

use super::attach::AttachInfo;
use super::io::HdrStatus;
use super::media::*;
use super::{
    align, Ubi, UbiError, EBA_RESERVED_PEBS, UBI_DYNAMIC_VOLUME, UBI_IO_RETRIES, UBI_LEB_UNMAPPED,
    UBI_STATIC_VOLUME,
};

/// Outcome of [`Ubi::eba_copy_leb`] (`MOVE_*`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum MoveResult {
    /// The data was moved and the EBA table points at the target.
    Done,
    /// The LEB was unmapped or remapped meanwhile (`MOVE_CANCEL_RACE`).
    CancelRace,
    /// The source could not be read (`MOVE_SOURCE_RD_ERR`).
    SourceRdErr,
    /// The target's VID header did not read back (`MOVE_TARGET_RD_ERR`).
    TargetRdErr,
    /// Writing the target failed (`MOVE_TARGET_WR_ERR`).
    TargetWrErr,
    /// The target's VID header read back with bitflips
    /// (`MOVE_TARGET_BITFLIPS`).
    TargetBitflips,
    /// The LEB is locked by an EBA operation (`MOVE_RETRY`).
    Retry,
}

/// `ubi_get_compat()`.
fn get_compat(vol_id: u32) -> u8 {
    if vol_id == UBI_LAYOUT_VOLUME_ID {
        UBI_LAYOUT_VOLUME_COMPAT
    } else {
        0
    }
}

impl Ubi {
    /// `leb_write_lock()`.
    fn leb_lock(&mut self, vol_id: u32, lnum: i32) {
        self.ltree.push((vol_id, lnum as u32));
    }

    /// `leb_write_unlock()`.
    fn leb_unlock(&mut self, vol_id: u32, lnum: i32) {
        if let Some(i) = self.ltree.iter().position(|&e| e == (vol_id, lnum as u32)) {
            self.ltree.swap_remove(i);
        }
    }

    /// `ubi_eba_is_mapped()`.
    pub(crate) fn eba_is_mapped(&self, idx: usize, lnum: i32) -> bool {
        self.vol(idx).eba[lnum as usize] >= 0
    }

    /// `ubi_eba_unmap_leb()`.
    pub(crate) fn eba_unmap_leb(&mut self, idx: usize, lnum: i32) -> Result<(), UbiError> {
        if self.ro_mode {
            return Err(UbiError::ReadOnly);
        }
        let vol_id = self.vol(idx).vol_id;
        self.leb_lock(vol_id, lnum);
        let pnum = self.vol(idx).eba[lnum as usize];
        let r = if pnum < 0 {
            Ok(())
        } else {
            self.vol_mut(idx).eba[lnum as usize] = UBI_LEB_UNMAPPED;
            self.wl_put_peb(vol_id as i32, lnum, pnum as u32, false)
        };
        self.leb_unlock(vol_id, lnum);
        r
    }

    /// `ubi_eba_read_leb()`: read `buf.len()` bytes at `offset` of
    /// LEB `lnum`. With `check` on a static volume the data CRC of
    /// the whole LEB is verified (`offset` 0, `buf` the whole data).
    pub(crate) fn eba_read_leb(
        &mut self,
        idx: usize,
        lnum: i32,
        buf: &mut [u8],
        offset: u32,
        mut check: bool,
    ) -> Result<(), UbiError> {
        let (vol_id, vol_type) = (self.vol(idx).vol_id, self.vol(idx).vol_type);
        let pnum = self.vol(idx).eba[lnum as usize];
        if pnum == UBI_LEB_UNMAPPED {
            debug_assert!(vol_type != UBI_STATIC_VOLUME);
            buf.fill(0xFF);
            return Ok(());
        }
        let pnum = pnum as u32;
        if vol_type == UBI_DYNAMIC_VOLUME {
            check = false;
        }
        let mut scrub = false;
        let mut crc = 0;
        loop {
            if check {
                match self.io_read_vid_hdr(pnum, true) {
                    Ok((HdrStatus::Ok, vid)) => crc = vid.data_crc,
                    Ok((HdrStatus::Bitflips, vid)) => {
                        scrub = true;
                        crc = vid.data_crc;
                    }
                    Ok((HdrStatus::BadHdr | HdrStatus::BadHdrEbadmsg, _)) => {
                        self.warn(format_args!(
                            "corrupted VID header at PEB {pnum}, LEB {vol_id}:{lnum}"
                        ));
                        return Err(UbiError::BadMsg);
                    }
                    Ok((HdrStatus::Ff | HdrStatus::FfBitflips, _)) => {
                        self.ro_mode();
                        return Err(UbiError::Invalid);
                    }
                    Err(e) => return Err(e),
                }
            }
            match self.io_read_data(buf, pnum, offset) {
                Ok(false) => {}
                Ok(true) => scrub = true,
                Err(UbiError::BadMsg) => {
                    if vol_type == UBI_DYNAMIC_VOLUME {
                        return Err(UbiError::BadMsg);
                    }
                    scrub = true;
                    if !check {
                        self.msg(format_args!("force data checking"));
                        check = true;
                        continue;
                    }
                }
                Err(e) => return Err(e),
            }
            break;
        }
        if check {
            let crc1 = crc32(UBI_CRC32_INIT, buf);
            if crc1 != crc {
                self.warn(format_args!(
                    "CRC error: calculated {crc1:#08x}, must be {crc:#08x}"
                ));
                return Err(UbiError::BadMsg);
            }
        }
        if scrub {
            self.wl_scrub_peb(pnum)?;
        }
        Ok(())
    }

    /// `try_recover_peb()`: after a write error on PEB `pnum`, move
    /// what it holds plus the new data to a fresh PEB. The flag says
    /// whether another try could help.
    fn try_recover_peb(
        &mut self,
        idx: usize,
        pnum: u32,
        lnum: i32,
        buf: &[u8],
        offset: u32,
    ) -> (Result<(), UbiError>, bool) {
        let vol_id = self.vol(idx).vol_id as i32;
        let new_pnum = match self.wl_get_peb() {
            Ok(p) => p,
            Err(e) => return (Err(e), false),
        };
        self.msg(format_args!(
            "recover PEB {pnum}, move data to PEB {new_pnum}"
        ));
        let mut retry = false;
        let r = (|| {
            let mut vid = match self.io_read_vid_hdr(pnum, true)? {
                (HdrStatus::Ok | HdrStatus::Bitflips, vid) => vid,
                _ => return Err(UbiError::Io),
            };
            let (offset, len) = (offset as usize, buf.len());
            let mut pbuf = core::mem::take(&mut self.peb_buf);
            pbuf[offset..offset + len].fill(0xFF);
            if offset > 0 {
                if let Err(e) = self.io_read_data(&mut pbuf[..offset], pnum, 0) {
                    self.peb_buf = pbuf;
                    return Err(e);
                }
            }
            retry = true;
            pbuf[offset..offset + len].copy_from_slice(buf);
            let data_size = offset + len;
            vid.sqnum = self.next_sqnum();
            vid.copy_flag = 1;
            vid.data_size = data_size as u32;
            vid.data_crc = crc32(UBI_CRC32_INIT, &pbuf[..data_size]);
            let r = self
                .io_write_vid_hdr(new_pnum, &vid)
                .and_then(|()| self.io_write_data(&pbuf[..data_size], new_pnum, 0));
            self.peb_buf = pbuf;
            r
        })();
        match r {
            Ok(()) => {
                self.vol_mut(idx).eba[lnum as usize] = new_pnum as i32;
                let _ = self.wl_put_peb(vol_id, lnum, pnum, true);
                self.msg(format_args!("data was successfully recovered"));
            }
            Err(_) => {
                let _ = self.wl_put_peb(vol_id, lnum, new_pnum, true);
                self.warn(format_args!("failed to write to PEB {new_pnum}"));
            }
        }
        (r, retry)
    }

    /// `recover_peb()`.
    fn recover_peb(
        &mut self,
        idx: usize,
        pnum: u32,
        lnum: i32,
        buf: &[u8],
        offset: u32,
    ) -> Result<(), UbiError> {
        let mut r = Ok(());
        for _ in 0..=UBI_IO_RETRIES {
            let (res, retry) = self.try_recover_peb(idx, pnum, lnum, buf, offset);
            r = res;
            if r.is_ok() || !retry {
                break;
            }
            self.msg(format_args!("try again"));
        }
        r
    }

    /// `try_write_vid_and_data()`: write `vid` and the data to a
    /// fresh PEB, map the LEB to it and release the old PEB.
    fn try_write_vid_and_data(
        &mut self,
        idx: usize,
        lnum: i32,
        vid: &VidHdr,
        buf: &[u8],
        offset: u32,
    ) -> Result<(), UbiError> {
        let vol_id = self.vol(idx).vol_id;
        let pnum = self.wl_get_peb()?;
        let opnum = self.vol(idx).eba[lnum as usize];
        let mut r = self.io_write_vid_hdr(pnum, vid);
        if r.is_err() {
            self.warn(format_args!(
                "failed to write VID header to LEB {vol_id}:{lnum}, PEB {pnum}"
            ));
        } else if !buf.is_empty() {
            r = self.io_write_data(buf, pnum, offset);
            if r.is_err() {
                self.warn(format_args!(
                    "failed to write {} bytes at offset {} of LEB {}:{}, PEB {}",
                    buf.len(),
                    offset,
                    vol_id,
                    lnum,
                    pnum
                ));
            }
        }
        if r.is_ok() {
            self.vol_mut(idx).eba[lnum as usize] = pnum as i32;
        }
        let (put, torture) = match r {
            Err(_) => (Some(pnum), true),
            Ok(()) if opnum >= 0 => (Some(opnum as u32), false),
            Ok(()) => (None, false),
        };
        if let Some(p) = put {
            if let Err(e) = self.wl_put_peb(vol_id as i32, lnum, p, torture) {
                self.warn(format_args!(
                    "failed to return physical eraseblock {}, error {}",
                    p,
                    -e.errno()
                ));
            }
        }
        r
    }

    /// The retry loop shared by the three writers.
    fn write_new_peb(
        &mut self,
        idx: usize,
        lnum: i32,
        vid: &mut VidHdr,
        buf: &[u8],
        offset: u32,
    ) -> Result<(), UbiError> {
        let mut r = Ok(());
        for _ in 0..=UBI_IO_RETRIES {
            r = self.try_write_vid_and_data(idx, lnum, vid, buf, offset);
            if r != Err(UbiError::Io) || !self.bad_allowed {
                break;
            }
            vid.sqnum = self.next_sqnum();
            self.msg(format_args!("try another PEB"));
        }
        r
    }

    /// `ubi_eba_write_leb()`: write `buf` at `offset` of LEB `lnum` of
    /// a dynamic volume.
    pub(crate) fn eba_write_leb(
        &mut self,
        idx: usize,
        lnum: i32,
        buf: &[u8],
        offset: u32,
    ) -> Result<(), UbiError> {
        if self.ro_mode {
            return Err(UbiError::ReadOnly);
        }
        let (vol_id, data_pad) = (self.vol(idx).vol_id, self.vol(idx).data_pad);
        self.leb_lock(vol_id, lnum);
        let pnum = self.vol(idx).eba[lnum as usize];
        let r = if pnum >= 0 {
            let pnum = pnum as u32;
            match self.io_write_data(buf, pnum, offset) {
                Err(e) => {
                    self.warn(format_args!("failed to write data to PEB {pnum}"));
                    if e == UbiError::Io && self.bad_allowed {
                        self.recover_peb(idx, pnum, lnum, buf, offset)
                    } else {
                        Err(e)
                    }
                }
                ok => ok,
            }
        } else {
            let mut vid = VidHdr {
                vol_type: UBI_VID_DYNAMIC,
                sqnum: self.next_sqnum(),
                vol_id,
                lnum: lnum as u32,
                compat: get_compat(vol_id),
                data_pad: data_pad as u32,
                ..VidHdr::default()
            };
            self.write_new_peb(idx, lnum, &mut vid, buf, offset)
        };
        if r.is_err() {
            self.ro_mode();
        }
        self.leb_unlock(vol_id, lnum);
        r
    }

    /// `ubi_eba_write_leb_st()`: write LEB `lnum` of a static volume
    /// of `used_ebs` LEBs; `buf` is the LEB's whole data.
    pub(crate) fn eba_write_leb_st(
        &mut self,
        idx: usize,
        lnum: i32,
        buf: &[u8],
        used_ebs: i32,
    ) -> Result<(), UbiError> {
        if self.ro_mode {
            return Err(UbiError::ReadOnly);
        }
        let data_size = buf.len();
        let len = if lnum == used_ebs - 1 {
            align(data_size, self.min_io_size as usize)
        } else {
            debug_assert!(data_size % self.min_io_size as usize == 0);
            data_size
        };
        let mut padded = vec![0u8; len];
        padded[..data_size].copy_from_slice(buf);
        let (vol_id, data_pad) = (self.vol(idx).vol_id, self.vol(idx).data_pad);
        self.leb_lock(vol_id, lnum);
        let mut vid = VidHdr {
            sqnum: self.next_sqnum(),
            vol_id,
            lnum: lnum as u32,
            compat: get_compat(vol_id),
            data_pad: data_pad as u32,
            vol_type: UBI_VID_STATIC,
            data_size: data_size as u32,
            used_ebs: used_ebs as u32,
            data_crc: crc32(UBI_CRC32_INIT, buf),
            ..VidHdr::default()
        };
        let r = self.write_new_peb(idx, lnum, &mut vid, &padded, 0);
        if r.is_err() {
            self.ro_mode();
        }
        self.leb_unlock(vol_id, lnum);
        r
    }

    /// `ubi_eba_atomic_leb_change()`: replace the contents of LEB
    /// `lnum` with `buf` so that a power cut leaves either the old or
    /// the new contents.
    pub(crate) fn eba_atomic_leb_change(
        &mut self,
        idx: usize,
        lnum: i32,
        buf: &[u8],
    ) -> Result<(), UbiError> {
        if self.ro_mode {
            return Err(UbiError::ReadOnly);
        }
        if buf.is_empty() {
            self.eba_unmap_leb(idx, lnum)?;
            return self.eba_write_leb(idx, lnum, &[], 0);
        }
        let (vol_id, data_pad) = (self.vol(idx).vol_id, self.vol(idx).data_pad);
        self.leb_lock(vol_id, lnum);
        let mut vid = VidHdr {
            sqnum: self.next_sqnum(),
            vol_id,
            lnum: lnum as u32,
            compat: get_compat(vol_id),
            data_pad: data_pad as u32,
            vol_type: UBI_VID_DYNAMIC,
            data_size: buf.len() as u32,
            copy_flag: 1,
            data_crc: crc32(UBI_CRC32_INIT, buf),
            ..VidHdr::default()
        };
        let r = self.write_new_peb(idx, lnum, &mut vid, buf, 0);
        if r.is_err() {
            self.ro_mode();
        }
        self.leb_unlock(vol_id, lnum);
        r
    }

    /// `ubi_eba_copy_leb()`: copy the LEB in PEB `from` (VID header
    /// `vid`) to PEB `to` for wear-leveling and remap it.
    pub(crate) fn eba_copy_leb(
        &mut self,
        from: u32,
        to: u32,
        mut vid: VidHdr,
    ) -> Result<MoveResult, UbiError> {
        let vol_id = vid.vol_id;
        let lnum = vid.lnum as i32;
        let (mut data_size, mut aldata_size) = if vid.vol_type == UBI_VID_STATIC {
            let ds = vid.data_size as usize;
            (ds, align(ds, self.min_io_size as usize))
        } else {
            let ds = self.leb_size as usize - vid.data_pad as usize;
            (ds, ds)
        };
        let idx = self.vol_id2idx(vol_id);
        match self.volumes.get(idx) {
            Some(Some(v)) if v.leb_valid(lnum) => {}
            _ => return Ok(MoveResult::CancelRace),
        }
        if self.ltree.contains(&(vol_id, lnum as u32)) {
            return Ok(MoveResult::Retry);
        }
        if self.vol(idx).eba[lnum as usize] != from as i32 {
            return Ok(MoveResult::CancelRace);
        }
        self.leb_lock(vol_id, lnum);
        let mut pbuf = core::mem::take(&mut self.peb_buf);
        let r = (|| {
            match self.io_read_data(&mut pbuf[..aldata_size], from, 0) {
                Ok(_) => {}
                Err(e) => {
                    self.warn(format_args!(
                        "error {} while reading data from PEB {}",
                        -e.errno(),
                        from
                    ));
                    return Ok(MoveResult::SourceRdErr);
                }
            }
            if vid.vol_type == UBI_VID_DYNAMIC {
                data_size = self.calc_data_len(&pbuf[..data_size]);
                aldata_size = data_size;
            }
            let crc = crc32(UBI_CRC32_INIT, &pbuf[..data_size]);
            if data_size > 0 {
                vid.copy_flag = 1;
                vid.data_size = data_size as u32;
                vid.data_crc = crc;
            }
            vid.sqnum = self.next_sqnum();
            match self.io_write_vid_hdr(to, &vid) {
                Ok(()) => {}
                Err(UbiError::Io) => return Ok(MoveResult::TargetWrErr),
                Err(e) => return Err(e),
            }
            match self.io_read_vid_hdr(to, true) {
                Ok((HdrStatus::Ok, _)) => {}
                Ok((HdrStatus::Bitflips, _)) => return Ok(MoveResult::TargetBitflips),
                // `is_error_sane()`: UBI_IO_BAD_HDR_EBADMSG shares
                // its value with MOVE_TARGET_WR_ERR in Linux.
                Ok((HdrStatus::BadHdrEbadmsg, _)) => return Ok(MoveResult::TargetWrErr),
                Ok((st, _)) => {
                    self.warn(format_args!(
                        "error {st:?} while reading VID header back from PEB {to}"
                    ));
                    return Ok(MoveResult::TargetRdErr);
                }
                Err(UbiError::Io) => return Err(UbiError::Io),
                Err(e) => {
                    self.warn(format_args!(
                        "error {} while reading VID header back from PEB {}",
                        -e.errno(),
                        to
                    ));
                    return Ok(MoveResult::TargetRdErr);
                }
            }
            if data_size > 0 {
                match self.io_write_data(&pbuf[..aldata_size], to, 0) {
                    Ok(()) => {}
                    Err(UbiError::Io) => return Ok(MoveResult::TargetWrErr),
                    Err(e) => return Err(e),
                }
            }
            Ok(MoveResult::Done)
        })();
        self.peb_buf = pbuf;
        if r == Ok(MoveResult::Done) {
            self.vol_mut(idx).eba[lnum as usize] = to as i32;
        }
        self.leb_unlock(vol_id, lnum);
        r
    }

    /// `ubi_eba_init()`: build the EBA tables from the scan and
    /// reserve PEBs for EBA and bad-PEB handling.
    pub(crate) fn eba_init(&mut self, ai: &AttachInfo) -> Result<(), UbiError> {
        self.global_sqnum = ai.max_sqnum + 1;
        for i in 0..self.volumes.len() {
            let vol_id = self.idx2vol_id(i);
            let Some(vol) = self.volumes[i].as_mut() else {
                continue;
            };
            let mut eba: Vec<i32> = vec![UBI_LEB_UNMAPPED; vol.reserved_pebs.max(0) as usize];
            if let Some(av) = ai.volumes.get(&vol_id) {
                for aeb in av.root.values() {
                    if aeb.lnum < vol.reserved_pebs {
                        eba[aeb.lnum as usize] = aeb.pnum as i32;
                    }
                }
            }
            vol.eba = eba;
        }
        if self.avail_pebs < EBA_RESERVED_PEBS {
            self.err(format_args!(
                "no enough physical eraseblocks ({}, need {})",
                self.avail_pebs, EBA_RESERVED_PEBS
            ));
            if self.corr_peb_count != 0 {
                self.err(format_args!(
                    "{} PEBs are corrupted and not used",
                    self.corr_peb_count
                ));
            }
            return Err(UbiError::NoSpace);
        }
        self.avail_pebs -= EBA_RESERVED_PEBS;
        self.rsvd_pebs += EBA_RESERVED_PEBS;
        if self.bad_allowed {
            self.calculate_reserved();
            if self.avail_pebs < self.beb_rsvd_level {
                self.beb_rsvd_pebs = self.avail_pebs;
                if ai.max_sqnum <= 1 << 18
                    || self.beb_rsvd_pebs <= (self.beb_rsvd_level / 10).max(1)
                {
                    self.warn(format_args!(
                        "cannot reserve enough PEBs for bad PEB handling, reserved {}, need {}",
                        self.beb_rsvd_pebs, self.beb_rsvd_level
                    ));
                }
            } else {
                self.beb_rsvd_pebs = self.beb_rsvd_level;
            }
            self.avail_pebs -= self.beb_rsvd_pebs;
            self.rsvd_pebs += self.beb_rsvd_pebs;
        }
        Ok(())
    }
}
