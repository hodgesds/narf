// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) International Business Machines Corp., 2006
// Copyright (c) Nokia Corporation, 2006, 2007
// Linux sources for portions of this file:
// - drivers/mtd/ubi/vtbl.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/ubi/vtbl.c
//   Original author: Artem Bityutskiy
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! The volume table (`vtbl.c`): one record per user volume, kept in
//! two copies in the two LEBs of the internal layout volume.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::attach::{AttachInfo, List};
use super::media::*;
use super::{align, Ubi, UbiError, Volume, UBI_DYNAMIC_VOLUME, UBI_STATIC_VOLUME};

impl Ubi {
    /// The volume table as written to flash: the records, then zero
    /// padding up to `vtbl_size`.
    pub(crate) fn vtbl_bytes(&self) -> Vec<u8> {
        let mut buf = vec![0u8; self.vtbl_size as usize];
        for (i, r) in self.vtbl.iter().enumerate() {
            buf[i * UBI_VTBL_RECORD_SIZE..(i + 1) * UBI_VTBL_RECORD_SIZE].copy_from_slice(&r.0);
        }
        buf
    }

    /// `ubi_update_layout_vol()`.
    fn update_layout_vol(&mut self) -> Result<(), UbiError> {
        let buf = self.vtbl_bytes();
        let idx = self.vol_id2idx(UBI_LAYOUT_VOLUME_ID);
        for lnum in 0..UBI_LAYOUT_VOLUME_EBS {
            self.eba_atomic_leb_change(idx, lnum as i32, &buf)?;
        }
        Ok(())
    }

    /// `ubi_change_vtbl_record()`: replace record `idx` (`None`
    /// empties it) and rewrite both copies of the table.
    pub(crate) fn change_vtbl_record(
        &mut self,
        idx: usize,
        rec: Option<VtblRecord>,
    ) -> Result<(), UbiError> {
        debug_assert!(idx < self.vtbl_slots as usize);
        let rec = match rec {
            None => VtblRecord::empty(),
            Some(mut r) => {
                r.update_crc();
                r
            }
        };
        self.vtbl[idx] = rec;
        self.update_layout_vol()
    }

    /// `ubi_vtbl_rename_volumes()`: apply renames and removals in
    /// one table update.
    pub(crate) fn vtbl_rename_volumes(
        &mut self,
        renames: &[(usize, Option<String>)],
    ) -> Result<(), UbiError> {
        for (idx, name) in renames {
            let rec = &mut self.vtbl[*idx];
            match name {
                None => *rec = VtblRecord::empty(),
                Some(n) => {
                    rec.set_name(n.as_bytes());
                    rec.update_crc();
                }
            }
        }
        self.update_layout_vol()
    }

    /// `vtbl_check()`: `Ok(true)` is a CRC failure (the copy is
    /// corrupted), `Err` a record that is well-formed but invalid.
    fn vtbl_check(&self, vtbl: &[VtblRecord]) -> Result<bool, UbiError> {
        for (i, r) in vtbl.iter().enumerate() {
            let crc = r.calc_crc();
            if r.crc() != crc {
                self.err(format_args!(
                    "bad CRC at record {}: {:#08x}, not {:#08x}",
                    i,
                    crc,
                    r.crc()
                ));
                return Ok(true);
            }
            let reserved_pebs = r.reserved_pebs();
            let alignment = r.alignment();
            let data_pad = r.data_pad();
            let name_len = r.name_len() as i32;
            let leb_size = self.leb_size as i32;
            let err = if reserved_pebs == 0 {
                if *r != VtblRecord::empty() {
                    2
                } else {
                    continue;
                }
            } else if reserved_pebs < 0 || alignment < 0 || data_pad < 0 || name_len < 0 {
                3
            } else if alignment > leb_size || alignment == 0 {
                4
            } else if alignment != 1 && alignment & (self.min_io_size as i32 - 1) != 0 {
                5
            } else if data_pad != leb_size % alignment {
                self.err(format_args!(
                    "bad data_pad, has to be {}",
                    leb_size % alignment
                ));
                6
            } else if r.vol_type() != UBI_VID_DYNAMIC && r.vol_type() != UBI_VID_STATIC {
                7
            } else if r.upd_marker() > 1 {
                8
            } else if reserved_pebs > self.good_peb_count {
                self.err(format_args!(
                    "too large reserved_pebs {}, good PEBs {}",
                    reserved_pebs, self.good_peb_count
                ));
                9
            } else if name_len > UBI_VOL_NAME_MAX as i32 {
                10
            } else if r.name_field()[0] == 0 {
                11
            } else if r.name_field()[..=name_len as usize]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_len as usize + 1)
                != name_len as usize
            {
                12
            } else {
                continue;
            };
            self.err(format_args!(
                "volume table check failed: record {i}, error {err}"
            ));
            return Err(UbiError::Invalid);
        }
        for i in 0..vtbl.len() {
            for n in i + 1..vtbl.len() {
                let len1 = vtbl[i].name_len() as i32;
                let len2 = vtbl[n].name_len() as i32;
                if len1 > 0
                    && len1 == len2
                    && strncmp_eq(vtbl[i].name_field(), vtbl[n].name_field(), len1 as usize)
                {
                    self.err(format_args!(
                        "volumes {} and {} have the same name \"{}\"",
                        i,
                        n,
                        vtbl[i].name()
                    ));
                    return Err(UbiError::Invalid);
                }
            }
        }
        Ok(false)
    }

    /// Decode `vtbl_slots` records from a table read off flash.
    fn parse_vtbl(&self, buf: &[u8]) -> Vec<VtblRecord> {
        (0..self.vtbl_slots as usize)
            .map(|i| {
                let mut r = VtblRecord::zeroed();
                r.0.copy_from_slice(&buf[i * UBI_VTBL_RECORD_SIZE..(i + 1) * UBI_VTBL_RECORD_SIZE]);
                r
            })
            .collect()
    }

    /// `create_vtbl()`: write copy `copy` of the table to a fresh
    /// PEB.
    fn create_vtbl(&mut self, ai: &mut AttachInfo, copy: u32, vtbl: &[u8]) -> Result<(), UbiError> {
        let mut tries = 0;
        loop {
            let aeb = self.early_get_peb(ai)?;
            ai.max_sqnum += 1;
            let vid = VidHdr {
                vol_type: UBI_LAYOUT_VOLUME_TYPE,
                vol_id: UBI_LAYOUT_VOLUME_ID,
                compat: UBI_LAYOUT_VOLUME_COMPAT,
                lnum: copy,
                sqnum: ai.max_sqnum,
                ..VidHdr::default()
            };
            let r = self
                .io_write_vid_hdr(aeb.pnum, &vid)
                .and_then(|()| self.io_write_data(vtbl, aeb.pnum, 0));
            match r {
                Ok(()) => return self.add_to_av(ai, aeb.pnum, aeb.ec, &vid, false),
                Err(UbiError::Io) if tries < 5 => {
                    tries += 1;
                    ai.add_to_list(aeb, true, List::Erase);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// `process_lvol()`: read both copies of the table, check them,
    /// and restore a bad copy from the good one.
    fn process_lvol(&mut self, ai: &mut AttachInfo) -> Result<Vec<u8>, UbiError> {
        let mut leb: [Option<Vec<u8>>; 2] = [None, None];
        let pebs: Vec<(i32, u32)> = ai.volumes[&UBI_LAYOUT_VOLUME_ID]
            .root
            .values()
            .map(|a| (a.lnum, a.pnum))
            .collect();
        for (lnum, pnum) in pebs {
            if !(0..UBI_LAYOUT_VOLUME_EBS as i32).contains(&lnum) {
                self.err(format_args!("bad layout volume LEB {lnum}"));
                return Err(UbiError::Invalid);
            }
            let mut buf = vec![0u8; self.vtbl_size as usize];
            match self.io_read_data(&mut buf, pnum, 0) {
                Ok(true) | Err(UbiError::BadMsg) => {
                    let av = ai
                        .volumes
                        .get_mut(&UBI_LAYOUT_VOLUME_ID)
                        .expect("layout volume");
                    av.root.get_mut(&lnum).expect("layout LEB").scrub = true;
                }
                Ok(false) => {}
                Err(e) => return Err(e),
            }
            leb[lnum as usize] = Some(buf);
        }
        let mut corrupted = [true, true];
        if let Some(l0) = &leb[0] {
            corrupted[0] = self.vtbl_check(&self.parse_vtbl(l0))?;
        }
        if !corrupted[0] {
            let l0 = leb[0].take().expect("copy 0 present");
            if let Some(l1) = &leb[1] {
                corrupted[1] = *l1 != l0;
            }
            if corrupted[1] {
                self.warn(format_args!("volume table copy #2 is corrupted"));
                self.create_vtbl(ai, 1, &l0)?;
                self.msg(format_args!("volume table was restored"));
            }
            Ok(l0)
        } else {
            if let Some(l1) = &leb[1] {
                corrupted[1] = self.vtbl_check(&self.parse_vtbl(l1))?;
            }
            if corrupted[1] {
                self.err(format_args!("both volume tables are corrupted"));
                return Err(UbiError::Invalid);
            }
            self.warn(format_args!("volume table copy #1 is corrupted"));
            let l1 = leb[1].take().expect("copy 1 present");
            self.create_vtbl(ai, 0, &l1)?;
            self.msg(format_args!("volume table was restored"));
            Ok(l1)
        }
    }

    /// `create_empty_lvol()`.
    fn create_empty_lvol(&mut self, ai: &mut AttachInfo) -> Result<Vec<u8>, UbiError> {
        self.vtbl = vec![VtblRecord::empty(); self.vtbl_slots as usize];
        let buf = self.vtbl_bytes();
        for copy in 0..UBI_LAYOUT_VOLUME_EBS {
            self.create_vtbl(ai, copy, &buf)?;
        }
        Ok(buf)
    }

    /// `init_volumes()`.
    fn init_volumes(&mut self, ai: &AttachInfo) -> Result<(), UbiError> {
        let mut reserved_pebs = 0;
        for i in 0..self.vtbl_slots as usize {
            let r = self.vtbl[i];
            if r.reserved_pebs() == 0 {
                continue;
            }
            let mut vol = Volume::new(i as u32);
            vol.reserved_pebs = r.reserved_pebs();
            vol.alignment = r.alignment();
            vol.data_pad = r.data_pad();
            vol.upd_marker = r.upd_marker() != 0;
            vol.vol_type = if r.vol_type() == UBI_VID_DYNAMIC {
                UBI_DYNAMIC_VOLUME
            } else {
                UBI_STATIC_VOLUME
            };
            vol.usable_leb_size = self.leb_size as i32 - vol.data_pad;
            vol.name = r.name();
            if r.flags() & UBI_VTBL_SKIP_CRC_CHECK_FLG != 0 {
                vol.skip_check = true;
            }
            if r.flags() & UBI_VTBL_AUTORESIZE_FLG != 0 {
                if self.autoresize_vol_id != -1 {
                    self.err(format_args!(
                        "more than one auto-resize volume ({} and {})",
                        self.autoresize_vol_id, i
                    ));
                    return Err(UbiError::Invalid);
                }
                self.autoresize_vol_id = i as i32;
            }
            reserved_pebs += vol.reserved_pebs;
            self.vol_count += 1;
            if vol.vol_type == UBI_DYNAMIC_VOLUME {
                vol.used_ebs = vol.reserved_pebs;
                vol.last_eb_bytes = vol.usable_leb_size;
                vol.used_bytes = vol.used_ebs as i64 * vol.usable_leb_size as i64;
            } else if let Some(av) = ai.volumes.get(&(i as u32)).filter(|av| av.leb_count != 0) {
                if av.leb_count != av.used_ebs {
                    self.warn(format_args!(
                        "static volume {} misses {} LEBs - corrupted",
                        av.vol_id,
                        av.used_ebs - av.leb_count
                    ));
                    vol.corrupted = true;
                } else {
                    vol.used_ebs = av.used_ebs;
                    vol.used_bytes = (vol.used_ebs - 1) as i64 * vol.usable_leb_size as i64
                        + av.last_data_size as i64;
                    vol.last_eb_bytes = av.last_data_size;
                }
            }
            self.volumes[i] = Some(vol);
        }

        let mut vol = Volume::new(UBI_LAYOUT_VOLUME_ID);
        vol.reserved_pebs = UBI_LAYOUT_VOLUME_EBS as i32;
        vol.alignment = UBI_LAYOUT_VOLUME_ALIGN as i32;
        vol.vol_type = UBI_DYNAMIC_VOLUME;
        vol.name = String::from(UBI_LAYOUT_VOLUME_NAME);
        vol.usable_leb_size = self.leb_size as i32;
        vol.used_ebs = vol.reserved_pebs;
        vol.last_eb_bytes = vol.reserved_pebs;
        vol.used_bytes = vol.used_ebs as i64 * self.leb_size as i64;
        vol.ref_count = 1;
        reserved_pebs += vol.reserved_pebs;
        let idx = self.vol_id2idx(UBI_LAYOUT_VOLUME_ID);
        self.volumes[idx] = Some(vol);
        self.vol_count += 1;

        if reserved_pebs > self.avail_pebs {
            self.err(format_args!(
                "not enough PEBs, required {}, available {}",
                reserved_pebs, self.avail_pebs
            ));
            if self.corr_peb_count != 0 {
                self.err(format_args!(
                    "{} PEBs are corrupted and not used",
                    self.corr_peb_count
                ));
            }
            return Err(UbiError::NoSpace);
        }
        self.rsvd_pebs += reserved_pebs;
        self.avail_pebs -= reserved_pebs;
        Ok(())
    }

    /// `check_attaching_info()` with `check_av()`.
    fn check_attaching_info(&self, ai: &mut AttachInfo) -> Result<(), UbiError> {
        let slots = self.vtbl_slots as i32;
        if ai.vols_found > UBI_INT_VOL_COUNT as i32 + slots {
            self.err(format_args!(
                "found {} volumes while attaching, maximum is {} + {}",
                ai.vols_found, UBI_INT_VOL_COUNT, slots
            ));
            return Err(UbiError::Invalid);
        }
        if ai.highest_vol_id >= slots + UBI_INT_VOL_COUNT as i32
            && ai.highest_vol_id < UBI_INTERNAL_VOL_START as i32
        {
            self.err(format_args!(
                "too large volume ID {} found",
                ai.highest_vol_id
            ));
            return Err(UbiError::Invalid);
        }
        for i in 0..(slots as usize + UBI_INT_VOL_COUNT) {
            let has_av = ai.volumes.contains_key(&(i as u32));
            let Some(vol) = &self.volumes[i] else {
                if has_av {
                    ai.remove_av(i as u32);
                }
                continue;
            };
            if vol.reserved_pebs == 0 {
                if has_av {
                    self.msg(format_args!("finish volume {i} removal"));
                    ai.remove_av(i as u32);
                }
            } else if let Some(av) = ai.volumes.get(&(i as u32)) {
                let err = if av.highest_lnum >= vol.reserved_pebs {
                    1
                } else if av.leb_count > vol.reserved_pebs {
                    2
                } else if av.vol_type != vol.vol_type {
                    3
                } else if av.used_ebs > vol.reserved_pebs {
                    4
                } else if av.data_pad != vol.data_pad {
                    5
                } else {
                    0
                };
                if err != 0 {
                    self.err(format_args!("bad attaching information, error {err}"));
                    return Err(UbiError::Invalid);
                }
            }
        }
        Ok(())
    }

    /// `ubi_read_volume_table()`.
    pub(crate) fn read_volume_table(&mut self, ai: &mut AttachInfo) -> Result<(), UbiError> {
        if (self.leb_size as usize) < UBI_VTBL_RECORD_SIZE {
            self.err(format_args!("LEB size too small for a volume record"));
            return Err(UbiError::Invalid);
        }
        self.vtbl_slots = (self.leb_size / UBI_VTBL_RECORD_SIZE as u32).min(UBI_MAX_VOLUMES);
        self.vtbl_size = align(
            self.vtbl_slots as usize * UBI_VTBL_RECORD_SIZE,
            self.min_io_size as usize,
        ) as u32;
        self.volumes = (0..self.vtbl_slots as usize + UBI_INT_VOL_COUNT)
            .map(|_| None)
            .collect();
        match ai.volumes.get(&UBI_LAYOUT_VOLUME_ID) {
            None => {
                if ai.is_empty {
                    self.create_empty_lvol(ai)?;
                } else {
                    self.err(format_args!("the layout volume was not found"));
                    return Err(UbiError::Invalid);
                }
            }
            Some(av) => {
                if av.leb_count > UBI_LAYOUT_VOLUME_EBS as i32 {
                    self.err(format_args!(
                        "too many LEBs ({}) in layout volume",
                        av.leb_count
                    ));
                    return Err(UbiError::Invalid);
                }
                let buf = self.process_lvol(ai)?;
                self.vtbl = self.parse_vtbl(&buf);
            }
        }
        self.avail_pebs = self.good_peb_count - self.corr_peb_count;
        let r = self
            .init_volumes(ai)
            .and_then(|()| self.check_attaching_info(ai));
        if r.is_err() {
            self.vtbl.clear();
            self.volumes.iter_mut().for_each(|v| *v = None);
        }
        r
    }
}

/// `!strncmp(a, b, n)` on NUL-padded name fields.
fn strncmp_eq(a: &[u8], b: &[u8], n: usize) -> bool {
    for i in 0..n.min(a.len()).min(b.len()) {
        if a[i] != b[i] {
            return false;
        }
        if a[i] == 0 {
            return true;
        }
    }
    true
}
