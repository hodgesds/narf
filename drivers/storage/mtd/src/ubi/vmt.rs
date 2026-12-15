// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) International Business Machines Corp., 2006
// Linux sources for portions of this file:
// - drivers/mtd/ubi/vmt.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/ubi/vmt.c
//   Original author: Artem Bityutskiy
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! Volume management (`vmt.c`): creating, removing, re-sizing and
//! renaming volumes.

use alloc::string::String;
use alloc::vec;

use super::kapi::UbiMkvolReq;
use super::media::*;
use super::{
    Ubi, UbiError, Volume, UBI_DYNAMIC_VOLUME, UBI_LEB_UNMAPPED, UBI_VOL_NUM_AUTO,
    UBI_VOL_SKIP_CRC_CHECK_FLG,
};

impl Ubi {
    /// `ubi_create_volume()`: create the volume `req` describes, which
    /// the caller has checked (`verify_mkvol_req()`). Returns the
    /// volume ID, picked here for [`UBI_VOL_NUM_AUTO`].
    pub(crate) fn create_volume(&mut self, req: &UbiMkvolReq) -> Result<u32, UbiError> {
        if self.ro_mode {
            return Err(UbiError::ReadOnly);
        }
        let r = self.do_create_volume(req);
        if let Err(e) = r {
            self.err(format_args!(
                "cannot create volume {}, error {}",
                req.vol_id,
                -e.errno()
            ));
        }
        r
    }

    fn do_create_volume(&mut self, req: &UbiMkvolReq) -> Result<u32, UbiError> {
        let vol_id = if req.vol_id == UBI_VOL_NUM_AUTO {
            match (0..self.vtbl_slots as usize).find(|&i| self.volumes[i].is_none()) {
                Some(i) => i as u32,
                None => {
                    self.err(format_args!("out of volume IDs"));
                    return Err(UbiError::TooMany);
                }
            }
        } else {
            req.vol_id as u32
        };
        if self.volumes[vol_id as usize].is_some() {
            self.err(format_args!("volume {vol_id} already exists"));
            return Err(UbiError::Exists);
        }
        if let Some(i) = (0..self.vtbl_slots as usize)
            .find(|&i| self.volumes[i].as_ref().is_some_and(|v| v.name == req.name))
        {
            self.err(format_args!("volume \"{}\" exists (ID {})", req.name, i));
            return Err(UbiError::Exists);
        }
        let mut vol = Volume::new(vol_id);
        vol.skip_check = req.flags & UBI_VOL_SKIP_CRC_CHECK_FLG != 0;
        vol.usable_leb_size = self.leb_size as i32 - self.leb_size as i32 % req.alignment;
        let usable = vol.usable_leb_size as i64;
        vol.reserved_pebs = ((req.bytes + usable - 1) / usable) as i32;
        if vol.reserved_pebs > self.avail_pebs {
            self.err(format_args!(
                "not enough PEBs, only {} available",
                self.avail_pebs
            ));
            if self.corr_peb_count != 0 {
                self.err(format_args!(
                    "{} PEBs are corrupted and not used",
                    self.corr_peb_count
                ));
            }
            return Err(UbiError::NoSpace);
        }
        let reserved = vol.reserved_pebs;
        self.avail_pebs -= reserved;
        self.rsvd_pebs += reserved;
        vol.alignment = req.alignment;
        vol.data_pad = self.leb_size as i32 % req.alignment;
        vol.vol_type = req.vol_type;
        vol.name = req.name.clone();

        let undo_acc = |ubi: &mut Ubi| {
            ubi.rsvd_pebs -= reserved;
            ubi.avail_pebs += reserved;
        };
        if let Err(e) = self.wl_flush(Some(vol_id as i32), None) {
            undo_acc(self);
            return Err(e);
        }
        vol.eba = vec![UBI_LEB_UNMAPPED; reserved as usize];
        if vol.vol_type == UBI_DYNAMIC_VOLUME {
            vol.used_ebs = reserved;
            vol.last_eb_bytes = vol.usable_leb_size;
            vol.used_bytes = vol.used_ebs as i64 * vol.usable_leb_size as i64;
        } else {
            vol.used_ebs = 0;
            vol.last_eb_bytes = vol.usable_leb_size;
            vol.used_bytes = 0;
        }

        let mut rec = VtblRecord::zeroed();
        rec.set_reserved_pebs(reserved as u32);
        rec.set_alignment(vol.alignment as u32);
        rec.set_data_pad(vol.data_pad as u32);
        rec.set_vol_type(if vol.vol_type == UBI_DYNAMIC_VOLUME {
            UBI_VID_DYNAMIC
        } else {
            UBI_VID_STATIC
        });
        if vol.skip_check {
            rec.set_flags(UBI_VTBL_SKIP_CRC_CHECK_FLG);
        }
        rec.set_name(vol.name.as_bytes());

        self.volumes[vol_id as usize] = Some(vol);
        self.vol_count += 1;
        if let Err(e) = self.change_vtbl_record(vol_id as usize, Some(rec)) {
            self.volumes[vol_id as usize] = None;
            self.vol_count -= 1;
            undo_acc(self);
            return Err(e);
        }
        Ok(vol_id)
    }

    /// `ubi_remove_volume()`: remove the volume in slot `idx`; with
    /// `no_vtbl` the volume table is left alone (a rename already
    /// rewrote it).
    pub(crate) fn remove_volume(&mut self, idx: usize, no_vtbl: bool) -> Result<(), UbiError> {
        if self.ro_mode {
            return Err(UbiError::ReadOnly);
        }
        if self.vol(idx).ref_count > 1 {
            return Err(UbiError::Busy);
        }
        let vol_id = self.vol(idx).vol_id;
        let r = (|| -> Result<(), UbiError> {
            if !no_vtbl {
                self.change_vtbl_record(idx, None)?;
            }
            for lnum in 0..self.vol(idx).reserved_pebs {
                self.eba_unmap_leb(idx, lnum)?;
            }
            Ok(())
        })();
        if let Err(e) = r {
            self.err(format_args!(
                "cannot remove volume {vol_id}, error {}",
                -e.errno()
            ));
            return Err(e);
        }
        let reserved = self.vol(idx).reserved_pebs;
        self.volumes[idx] = None;
        self.rsvd_pebs -= reserved;
        self.avail_pebs += reserved;
        self.update_reserved();
        self.vol_count -= 1;
        Ok(())
    }

    /// `ubi_resize_volume()`: give the volume in slot `idx`
    /// `reserved_pebs` eraseblocks.
    pub(crate) fn resize_volume(&mut self, idx: usize, reserved_pebs: i32) -> Result<(), UbiError> {
        if self.ro_mode {
            return Err(UbiError::ReadOnly);
        }
        let (vol_id, vol_type, used_ebs, old) = {
            let v = self.vol(idx);
            (v.vol_id, v.vol_type, v.used_ebs, v.reserved_pebs)
        };
        if vol_type != UBI_DYNAMIC_VOLUME && reserved_pebs < used_ebs {
            self.err(format_args!(
                "too small size {reserved_pebs}, {used_ebs} LEBs contain data"
            ));
            return Err(UbiError::Invalid);
        }
        if reserved_pebs == old {
            return Ok(());
        }
        if self.vol(idx).ref_count > 1 {
            return Err(UbiError::Busy);
        }
        let pebs = reserved_pebs - old;
        if pebs > 0 {
            if pebs > self.avail_pebs {
                self.err(format_args!(
                    "not enough PEBs: requested {}, available {}",
                    pebs, self.avail_pebs
                ));
                if self.corr_peb_count != 0 {
                    self.err(format_args!(
                        "{} PEBs are corrupted and not used",
                        self.corr_peb_count
                    ));
                }
                return Err(UbiError::NoSpace);
            }
            self.avail_pebs -= pebs;
            self.rsvd_pebs += pebs;
            let v = self.vol_mut(idx);
            v.eba.resize(reserved_pebs as usize, UBI_LEB_UNMAPPED);
            v.reserved_pebs = reserved_pebs;
        } else {
            for lnum in reserved_pebs..old {
                self.eba_unmap_leb(idx, lnum)?;
            }
            self.rsvd_pebs += pebs;
            self.avail_pebs -= pebs;
            self.update_reserved();
            let v = self.vol_mut(idx);
            v.eba.truncate(reserved_pebs as usize);
            v.reserved_pebs = reserved_pebs;
        }
        let r = (|| -> Result<(), UbiError> {
            if pebs < 0 {
                self.wl_flush(Some(vol_id as i32), None)?;
            }
            let mut rec = self.vtbl[idx];
            rec.set_reserved_pebs(reserved_pebs as u32);
            self.change_vtbl_record(idx, Some(rec))
        })();
        if let Err(e) = r {
            // `out_acc`: give the eraseblocks back. On a shrink the
            // dropped LEBs were already unmapped.
            self.rsvd_pebs -= pebs;
            self.avail_pebs += pebs;
            let v = self.vol_mut(idx);
            v.eba.resize(old as usize, UBI_LEB_UNMAPPED);
            v.reserved_pebs = old;
            return Err(e);
        }
        let v = self.vol_mut(idx);
        if v.vol_type == UBI_DYNAMIC_VOLUME {
            v.used_ebs = reserved_pebs;
            v.last_eb_bytes = v.usable_leb_size;
            v.used_bytes = v.used_ebs as i64 * v.usable_leb_size as i64;
        }
        Ok(())
    }

    /// `ubi_rename_volumes()`: rename the volumes named with a new
    /// name and remove those named with `None`, in one table update.
    pub(crate) fn rename_volumes(
        &mut self,
        list: &[(usize, Option<String>)],
    ) -> Result<(), UbiError> {
        self.vtbl_rename_volumes(list)?;
        for (idx, name) in list {
            match name {
                None => self.remove_volume(*idx, true)?,
                Some(n) => self.vol_mut(*idx).name = n.clone(),
            }
        }
        Ok(())
    }
}
