// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) International Business Machines Corp., 2006
// Copyright (c) Nokia Corporation, 2006
// Linux sources for portions of this file:
// - drivers/mtd/ubi/upd.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/ubi/upd.c
//   Original authors: Artem Bityutskiy, Jan Kara
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! Volume updates (`upd.c`): replacing a whole volume's contents
//! under the update marker, and the atomic change of one LEB fed in
//! pieces.
//!
//! The update marker is set in the volume table before the old data
//! is dropped and cleared only once all new data is on flash, so a
//! volume whose update was cut short stays marked and unreadable.

use alloc::vec;
use alloc::vec::Vec;

use super::{align, Ubi, UbiError, UBI_DYNAMIC_VOLUME};

impl Ubi {
    /// `set_update_marker()`.
    fn set_update_marker(&mut self, idx: usize) -> Result<(), UbiError> {
        if self.vol(idx).upd_marker {
            debug_assert!(self.vtbl[idx].upd_marker() != 0);
            return Ok(());
        }
        let mut rec = self.vtbl[idx];
        rec.set_upd_marker(1);
        let r = self.change_vtbl_record(idx, Some(rec));
        self.vol_mut(idx).upd_marker = true;
        r
    }

    /// `clear_update_marker()`: `bytes` is the new data size.
    fn clear_update_marker(&mut self, idx: usize, bytes: i64) -> Result<(), UbiError> {
        let mut rec = self.vtbl[idx];
        debug_assert!(self.vol(idx).upd_marker && rec.upd_marker() != 0);
        rec.set_upd_marker(0);
        let v = self.vol_mut(idx);
        if v.vol_type != UBI_DYNAMIC_VOLUME {
            v.corrupted = false;
            v.used_bytes = bytes;
            let usable = v.usable_leb_size as i64;
            v.used_ebs = (bytes / usable) as i32;
            v.last_eb_bytes = (bytes % usable) as i32;
            if v.last_eb_bytes != 0 {
                v.used_ebs += 1;
            } else {
                v.last_eb_bytes = v.usable_leb_size;
            }
        }
        let r = self.change_vtbl_record(idx, Some(rec));
        self.vol_mut(idx).upd_marker = false;
        r
    }

    /// `ubi_start_update()`: drop the contents of the volume in slot
    /// `idx` and expect `bytes` of new data.
    pub(crate) fn start_update(&mut self, idx: usize, bytes: i64) -> Result<(), UbiError> {
        debug_assert!(!self.vol(idx).updating && !self.vol(idx).changing_leb);
        let leb_size = self.leb_size as usize;
        {
            let v = self.vol_mut(idx);
            v.updating = true;
            v.upd_buf = vec![0; leb_size];
        }
        self.set_update_marker(idx)?;
        for lnum in 0..self.vol(idx).reserved_pebs {
            self.eba_unmap_leb(idx, lnum)?;
        }
        self.wl_flush(None, None)?;
        if bytes == 0 {
            self.clear_update_marker(idx, 0)?;
            let v = self.vol_mut(idx);
            v.upd_buf = Vec::new();
            v.updating = false;
            return Ok(());
        }
        let v = self.vol_mut(idx);
        let usable = v.usable_leb_size as i64;
        v.upd_ebs = ((bytes + usable - 1) / usable) as i32;
        v.upd_bytes = bytes;
        v.upd_received = 0;
        Ok(())
    }

    /// `ubi_start_leb_change()`: expect `bytes` of new data for LEB
    /// `lnum`; 0 bytes unmaps it at once.
    pub(crate) fn start_leb_change(
        &mut self,
        idx: usize,
        lnum: i32,
        bytes: i32,
    ) -> Result<(), UbiError> {
        debug_assert!(!self.vol(idx).updating && !self.vol(idx).changing_leb);
        if bytes == 0 {
            return self.eba_atomic_leb_change(idx, lnum, &[]);
        }
        let len = align(bytes as usize, self.min_io_size as usize);
        let v = self.vol_mut(idx);
        v.upd_bytes = bytes as i64;
        v.upd_received = 0;
        v.changing_leb = true;
        v.ch_lnum = lnum;
        v.upd_buf = vec![0; len];
        Ok(())
    }

    /// `write_leb()`: write `len` bytes of `vol.upd_buf` to LEB `lnum`
    /// during an update.
    fn upd_write_leb(
        &mut self,
        idx: usize,
        lnum: i32,
        len: usize,
        used_ebs: i32,
    ) -> Result<(), UbiError> {
        let mut buf = core::mem::take(&mut self.vol_mut(idx).upd_buf);
        let r = if self.vol(idx).vol_type == UBI_DYNAMIC_VOLUME {
            let l = align(len, self.min_io_size as usize);
            buf[len..l].fill(0xFF);
            let len = self.calc_data_len(&buf[..l]);
            if len == 0 {
                // All 0xFF: leave the LEB unmapped.
                Ok(())
            } else {
                self.eba_write_leb(idx, lnum, &buf[..len], 0)
            }
        } else {
            self.eba_write_leb_st(idx, lnum, &buf[..len], used_ebs)
        };
        self.vol_mut(idx).upd_buf = buf;
        r
    }

    /// `ubi_more_update_data()`: take the next piece of an update.
    /// Returns `Ok(0)` while more is expected and the bytes taken of
    /// the last piece once the update is complete.
    pub(crate) fn more_update_data(&mut self, idx: usize, data: &[u8]) -> Result<usize, UbiError> {
        if self.ro_mode {
            return Err(UbiError::ReadOnly);
        }
        let (usable, upd_bytes, upd_received, upd_ebs) = {
            let v = self.vol(idx);
            (
                v.usable_leb_size as i64,
                v.upd_bytes,
                v.upd_received,
                v.upd_ebs,
            )
        };
        let mut lnum = (upd_received / usable) as i32;
        let offs = (upd_received % usable) as usize;
        let mut count = data.len().min((upd_bytes - upd_received) as usize);
        let to_write = count;
        let mut data = &data[..count];
        if offs != 0 {
            let len = (usable as usize - offs).min(count);
            self.vol_mut(idx).upd_buf[offs..offs + len].copy_from_slice(&data[..len]);
            let received = self.vol(idx).upd_received;
            if offs + len == usable as usize || received + len as i64 == upd_bytes {
                self.upd_write_leb(idx, lnum, offs + len, upd_ebs)?;
            }
            self.vol_mut(idx).upd_received += len as i64;
            count -= len;
            data = &data[len..];
            lnum += 1;
        }
        let mut err = Ok(());
        while count != 0 {
            let len = count.min(usable as usize);
            self.vol_mut(idx).upd_buf[..len].copy_from_slice(&data[..len]);
            let received = self.vol(idx).upd_received;
            if len == usable as usize || received + len as i64 == upd_bytes {
                err = self.upd_write_leb(idx, lnum, len, upd_ebs);
                if err.is_err() {
                    break;
                }
            }
            self.vol_mut(idx).upd_received += len as i64;
            count -= len;
            data = &data[len..];
            lnum += 1;
        }
        err?;
        debug_assert!(self.vol(idx).upd_received <= upd_bytes);
        if self.vol(idx).upd_received == upd_bytes {
            self.wl_flush(None, None)?;
            self.clear_update_marker(idx, upd_bytes)?;
            let v = self.vol_mut(idx);
            v.updating = false;
            v.upd_buf = Vec::new();
            return Ok(to_write);
        }
        Ok(0)
    }

    /// `ubi_more_leb_change_data()`: take the next piece of an atomic
    /// LEB change. Returns `Ok(0)` while more is expected and the
    /// bytes taken of the last piece once the LEB is changed.
    pub(crate) fn more_leb_change_data(
        &mut self,
        idx: usize,
        data: &[u8],
    ) -> Result<usize, UbiError> {
        if self.ro_mode {
            return Err(UbiError::ReadOnly);
        }
        let (upd_bytes, upd_received, ch_lnum) = {
            let v = self.vol(idx);
            (v.upd_bytes, v.upd_received, v.ch_lnum)
        };
        let count = data.len().min((upd_bytes - upd_received) as usize);
        let at = upd_received as usize;
        self.vol_mut(idx).upd_buf[at..at + count].copy_from_slice(&data[..count]);
        self.vol_mut(idx).upd_received += count as i64;
        if self.vol(idx).upd_received == upd_bytes {
            let mut buf = core::mem::take(&mut self.vol_mut(idx).upd_buf);
            let len = align(upd_bytes as usize, self.min_io_size as usize);
            buf[upd_bytes as usize..len].fill(0xFF);
            let len = self.calc_data_len(&buf[..len]);
            let r = self.eba_atomic_leb_change(idx, ch_lnum, &buf[..len]);
            self.vol_mut(idx).upd_buf = buf;
            r?;
            let v = self.vol_mut(idx);
            v.changing_leb = false;
            v.upd_buf = Vec::new();
            return Ok(count);
        }
        Ok(0)
    }
}
