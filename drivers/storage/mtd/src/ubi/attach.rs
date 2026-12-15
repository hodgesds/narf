// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) International Business Machines Corp., 2006
// Linux sources for portions of this file:
// - drivers/mtd/ubi/attach.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/ubi/attach.c
//   Original author: Artem Bityutskiy
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! UBI attaching sub-system (`attach.c`): scan every PEB, sort them
//! into volumes and the free, erase, corrupted and alien lists, and
//! pick the newest copy of each LEB. Only the full scan is ported;
//! there is no fastmap.

use alloc::collections::{BTreeMap, VecDeque};

use super::io::HdrStatus;
use super::media::*;
use super::{check_pattern, Ubi, UbiError, UBI_DYNAMIC_VOLUME, UBI_STATIC_VOLUME, UBI_UNKNOWN};

/// `struct ubi_ainf_peb`: one PEB found by the scan.
#[derive(Clone, Debug)]
pub(crate) struct Aeb {
    pub pnum: u32,
    pub vol_id: i32,
    pub lnum: i32,
    /// Erase counter, or [`UBI_UNKNOWN`].
    pub ec: i32,
    pub scrub: bool,
    pub copy_flag: bool,
    pub sqnum: u64,
}

impl Aeb {
    fn new(pnum: u32, vol_id: i32, lnum: i32, ec: i32) -> Self {
        Self {
            pnum,
            vol_id,
            lnum,
            ec,
            scrub: false,
            copy_flag: false,
            sqnum: 0,
        }
    }
}

/// `struct ubi_ainf_volume`: one volume found by the scan.
#[derive(Debug)]
pub(crate) struct Av {
    pub vol_id: u32,
    pub highest_lnum: i32,
    pub leb_count: i32,
    /// [`UBI_DYNAMIC_VOLUME`] or [`UBI_STATIC_VOLUME`].
    pub vol_type: u8,
    pub used_ebs: i32,
    pub last_data_size: i32,
    pub data_pad: i32,
    /// LEB number → PEB (`av->root`).
    pub root: BTreeMap<i32, Aeb>,
}

/// `struct ubi_attach_info`.
#[derive(Debug, Default)]
pub(crate) struct AttachInfo {
    pub volumes: BTreeMap<u32, Av>,
    pub corr: VecDeque<Aeb>,
    pub free: VecDeque<Aeb>,
    pub erase: VecDeque<Aeb>,
    pub alien: VecDeque<Aeb>,
    pub corr_peb_count: i32,
    pub empty_peb_count: i32,
    pub alien_peb_count: i32,
    pub bad_peb_count: i32,
    pub maybe_bad_peb_count: i32,
    pub vols_found: i32,
    pub highest_vol_id: i32,
    pub is_empty: bool,
    pub max_ec: i32,
    pub max_sqnum: u64,
    pub mean_ec: i32,
    pub ec_sum: u64,
    pub ec_count: i32,
}

/// Which list `add_to_list()` puts a PEB on.
#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) enum List {
    Free,
    Erase,
    Alien,
}

impl AttachInfo {
    /// `add_to_list()`.
    pub fn add_to_list(&mut self, aeb: Aeb, to_head: bool, list: List) {
        let l = match list {
            List::Free => &mut self.free,
            List::Erase => &mut self.erase,
            List::Alien => {
                self.alien_peb_count += 1;
                &mut self.alien
            }
        };
        if to_head {
            l.push_front(aeb);
        } else {
            l.push_back(aeb);
        }
    }

    /// `add_corrupted()`.
    fn add_corrupted(&mut self, pnum: u32, ec: i32) {
        self.corr_peb_count += 1;
        self.corr
            .push_front(Aeb::new(pnum, UBI_UNKNOWN, UBI_UNKNOWN, ec));
    }

    /// `ubi_find_or_add_av()` / `add_volume()`.
    fn add_volume(&mut self, vol_id: u32, vid: &VidHdr) -> &mut Av {
        if !self.volumes.contains_key(&vol_id) {
            if vol_id as i32 > self.highest_vol_id {
                self.highest_vol_id = vol_id as i32;
            }
            self.vols_found += 1;
            self.volumes.insert(
                vol_id,
                Av {
                    vol_id,
                    highest_lnum: 0,
                    leb_count: 0,
                    vol_type: if vid.vol_type == UBI_VID_DYNAMIC {
                        UBI_DYNAMIC_VOLUME
                    } else {
                        UBI_STATIC_VOLUME
                    },
                    used_ebs: vid.used_ebs as i32,
                    last_data_size: 0,
                    data_pad: vid.data_pad as i32,
                    root: BTreeMap::new(),
                },
            );
        }
        self.volumes.get_mut(&vol_id).expect("volume just added")
    }

    /// `ubi_remove_av()`: drop a volume, moving its PEBs to the
    /// erase list.
    pub fn remove_av(&mut self, vol_id: u32) {
        if let Some(av) = self.volumes.remove(&vol_id) {
            self.erase.extend(av.root.into_values());
            self.vols_found -= 1;
        }
    }
}

/// `validate_vid_hdr()` of `attach.c`: the header must agree with
/// what earlier PEBs of the same volume said.
fn validate_vid_hdr_av(ubi: &Ubi, vid: &VidHdr, av: &Av, pnum: u32) -> Result<(), UbiError> {
    if av.leb_count != 0 {
        let av_vol_type = if av.vol_type == UBI_STATIC_VOLUME {
            UBI_VID_STATIC
        } else {
            UBI_VID_DYNAMIC
        };
        let why = if vid.vol_id != av.vol_id {
            Some("inconsistent vol_id")
        } else if vid.vol_type != av_vol_type {
            Some("inconsistent vol_type")
        } else if vid.used_ebs as i32 != av.used_ebs {
            Some("inconsistent used_ebs")
        } else if vid.data_pad as i32 != av.data_pad {
            Some("inconsistent data_pad")
        } else {
            None
        };
        if let Some(why) = why {
            ubi.err(format_args!("{why}"));
            ubi.err(format_args!("inconsistent VID header at PEB {pnum}"));
            return Err(UbiError::Invalid);
        }
    }
    Ok(())
}

/// `vol_ignored()`: internal volumes the scan itself handles.
fn vol_ignored(vol_id: u32) -> bool {
    vol_id == UBI_LAYOUT_VOLUME_ID
        || vol_id == UBI_FM_SB_VOLUME_ID
        || vol_id == UBI_FM_DATA_VOLUME_ID
}

impl Ubi {
    /// `ubi_compare_lebs()`: which of two copies of a LEB to keep.
    /// Bit 0: the second (`pnum`, `vid`) is newer; bit 1: the kept
    /// copy had bitflips; bit 2: the older one is corrupted.
    pub(crate) fn compare_lebs(
        &mut self,
        aeb: &Aeb,
        pnum: u32,
        vid: &VidHdr,
    ) -> Result<u32, UbiError> {
        let sqnum2 = vid.sqnum;
        if sqnum2 == aeb.sqnum {
            self.err(format_args!("unsupported on-flash UBI format"));
            return Err(UbiError::Invalid);
        }
        let mut second_is_newer = sqnum2 > aeb.sqnum;
        let mut bitflips = false;
        let (pnum, vid) = if second_is_newer {
            if vid.copy_flag == 0 {
                return Ok(1);
            }
            (pnum, *vid)
        } else {
            if !aeb.copy_flag {
                return Ok(0);
            }
            let pnum = aeb.pnum;
            let h = match self.io_read_vid_hdr(pnum, false) {
                Ok((HdrStatus::Ok, h)) => h,
                Ok((HdrStatus::Bitflips, h)) => {
                    bitflips = true;
                    h
                }
                Ok((st, _)) => {
                    self.err(format_args!(
                        "VID of PEB {pnum} header is bad, but it was OK earlier, err {st:?}"
                    ));
                    return Err(UbiError::Io);
                }
                Err(e) => {
                    self.err(format_args!(
                        "VID of PEB {} header is bad, but it was OK earlier, err {}",
                        pnum,
                        -e.errno()
                    ));
                    return Err(e);
                }
            };
            (pnum, h)
        };
        let len = vid.data_size as usize;
        let mut buf = core::mem::take(&mut self.peb_buf);
        let r = self.io_read_data(&mut buf[..len], pnum, 0);
        let crc = crc32(UBI_CRC32_INIT, &buf[..len]);
        self.peb_buf = buf;
        let read_err = match r {
            Ok(b) => b,
            Err(UbiError::BadMsg) => true,
            Err(e) => return Err(e),
        };
        let mut corrupted = false;
        if crc != vid.data_crc {
            corrupted = true;
            bitflips = false;
            second_is_newer = !second_is_newer;
        } else {
            bitflips |= read_err;
        }
        Ok(second_is_newer as u32 | (bitflips as u32) << 1 | (corrupted as u32) << 2)
    }

    /// `ubi_add_to_av()`: file PEB `pnum`, whose VID header is `vid`,
    /// under its volume, keeping the newer copy of a LEB.
    pub(crate) fn add_to_av(
        &mut self,
        ai: &mut AttachInfo,
        pnum: u32,
        ec: i32,
        vid: &VidHdr,
        bitflips: bool,
    ) -> Result<(), UbiError> {
        let vol_id = vid.vol_id;
        let lnum = vid.lnum as i32;
        let sqnum = vid.sqnum;
        ai.add_volume(vol_id, vid);
        if ai.max_sqnum < sqnum {
            ai.max_sqnum = sqnum;
        }
        let existing = ai.volumes[&vol_id].root.get(&lnum).cloned();
        if let Some(old) = existing {
            if old.sqnum == sqnum && sqnum != 0 {
                self.err(format_args!("two LEBs with same sequence number {sqnum}"));
                return Err(UbiError::Invalid);
            }
            let cmp = self.compare_lebs(&old, pnum, vid)?;
            if cmp & 1 != 0 {
                validate_vid_hdr_av(self, vid, &ai.volumes[&vol_id], pnum)?;
                ai.add_to_list(old.clone(), cmp & 4 != 0, List::Erase);
                let av = ai.volumes.get_mut(&vol_id).expect("volume exists");
                let aeb = av.root.get_mut(&lnum).expect("LEB exists");
                aeb.ec = ec;
                aeb.pnum = pnum;
                aeb.vol_id = vol_id as i32;
                aeb.lnum = lnum;
                aeb.scrub = cmp & 2 != 0 || bitflips;
                aeb.copy_flag = vid.copy_flag != 0;
                aeb.sqnum = sqnum;
                if av.highest_lnum == lnum {
                    av.last_data_size = vid.data_size as i32;
                }
            } else {
                ai.add_to_list(
                    Aeb::new(pnum, vol_id as i32, lnum, ec),
                    cmp & 4 != 0,
                    List::Erase,
                );
            }
            return Ok(());
        }
        validate_vid_hdr_av(self, vid, &ai.volumes[&vol_id], pnum)?;
        let av = ai.volumes.get_mut(&vol_id).expect("volume exists");
        let mut aeb = Aeb::new(pnum, vol_id as i32, lnum, ec);
        aeb.scrub = bitflips;
        aeb.copy_flag = vid.copy_flag != 0;
        aeb.sqnum = sqnum;
        if av.highest_lnum <= lnum {
            av.highest_lnum = lnum;
            av.last_data_size = vid.data_size as i32;
        }
        av.leb_count += 1;
        av.root.insert(lnum, aeb);
        Ok(())
    }

    /// `early_erase_peb()`.
    fn early_erase_peb(&mut self, pnum: u32, ec: i32) -> Result<(), UbiError> {
        if ec as i64 >= UBI_MAX_ERASECOUNTER {
            self.err(format_args!(
                "erase counter overflow at PEB {pnum}, EC {ec}"
            ));
            return Err(UbiError::Invalid);
        }
        self.io_sync_erase(pnum, false)?;
        self.io_write_ec_hdr(pnum, ec as u64)
    }

    /// `ubi_early_get_peb()`: a PEB for the volume table before the
    /// wear-leveling sub-system is up.
    pub(crate) fn early_get_peb(&mut self, ai: &mut AttachInfo) -> Result<Aeb, UbiError> {
        if let Some(aeb) = ai.free.pop_front() {
            return Ok(aeb);
        }
        let mut i = 0;
        while i < ai.erase.len() {
            if ai.erase[i].ec == UBI_UNKNOWN {
                ai.erase[i].ec = ai.mean_ec;
            }
            let (pnum, ec) = (ai.erase[i].pnum, ai.erase[i].ec);
            if self.early_erase_peb(pnum, ec + 1).is_err() {
                i += 1;
                continue;
            }
            let mut aeb = ai.erase.remove(i).expect("index in range");
            aeb.ec += 1;
            return Ok(aeb);
        }
        self.err(format_args!("no free eraseblocks"));
        Err(UbiError::NoSpace)
    }

    /// `check_corruption()`: a PEB whose VID header is bad but whose
    /// EC header is fine was either being written at a power cut
    /// (data area empty or unreadable: `Ok(false)`, erase it) or
    /// holds something UBI did not write (`Ok(true)`, keep it).
    fn check_corruption(&mut self, pnum: u32) -> Result<bool, UbiError> {
        let mut buf = core::mem::take(&mut self.peb_buf);
        let n = self.leb_size as usize;
        buf[..n].fill(0);
        let r = self.io_read(&mut buf[..n], pnum, self.leb_start);
        let ff = check_pattern(&buf[..n], 0xFF);
        self.peb_buf = buf;
        match r {
            Ok(true) | Err(UbiError::BadMsg) => return Ok(false),
            Err(e) => return Err(e),
            Ok(false) => {}
        }
        if ff {
            return Ok(false);
        }
        self.err(format_args!(
            "PEB {pnum} contains corrupted VID header, and the data does not contain all 0xFF"
        ));
        self.err(format_args!(
            "this may be a non-UBI PEB or a severe VID header corruption which requires manual inspection"
        ));
        Ok(true)
    }

    /// `scan_peb()`.
    fn scan_peb(&mut self, ai: &mut AttachInfo, pnum: u32) -> Result<(), UbiError> {
        if self.io_is_bad(pnum)? {
            ai.bad_peb_count += 1;
            return Ok(());
        }
        let mut bitflips = false;
        let mut ec_err = None;
        let mut ec = UBI_UNKNOWN;
        let (st, ech) = self.io_read_ec_hdr(pnum, false)?;
        match st {
            HdrStatus::Ok => {}
            HdrStatus::Bitflips => bitflips = true,
            HdrStatus::Ff => {
                ai.empty_peb_count += 1;
                ai.add_to_list(
                    Aeb::new(pnum, UBI_UNKNOWN, UBI_UNKNOWN, UBI_UNKNOWN),
                    false,
                    List::Erase,
                );
                return Ok(());
            }
            HdrStatus::FfBitflips => {
                ai.empty_peb_count += 1;
                ai.add_to_list(
                    Aeb::new(pnum, UBI_UNKNOWN, UBI_UNKNOWN, UBI_UNKNOWN),
                    true,
                    List::Erase,
                );
                return Ok(());
            }
            HdrStatus::BadHdrEbadmsg | HdrStatus::BadHdr => {
                ec_err = Some(st);
                bitflips = true;
            }
        }
        if ec_err.is_none() {
            if ech.version != UBI_VERSION {
                self.err(format_args!(
                    "this UBI version is {}, image version is {}",
                    UBI_VERSION, ech.version
                ));
                return Err(UbiError::Invalid);
            }
            if ech.ec as i64 > UBI_MAX_ERASECOUNTER {
                self.err(format_args!(
                    "erase counter overflow, max is {UBI_MAX_ERASECOUNTER}"
                ));
                return Err(UbiError::Invalid);
            }
            ec = ech.ec as i32;
            if self.image_seq == 0 {
                self.image_seq = ech.image_seq;
            }
            if ech.image_seq != 0 && self.image_seq != ech.image_seq {
                self.err(format_args!(
                    "bad image sequence number {} in PEB {}, expected {}",
                    ech.image_seq, pnum, self.image_seq
                ));
                return Err(UbiError::Invalid);
            }
        }

        let (st, vidh) = self.io_read_vid_hdr(pnum, false)?;
        let empty = |ec| Aeb::new(pnum, UBI_UNKNOWN, UBI_UNKNOWN, ec);
        match st {
            HdrStatus::Ok => {}
            HdrStatus::Bitflips => bitflips = true,
            HdrStatus::BadHdrEbadmsg | HdrStatus::BadHdr => {
                if st == HdrStatus::BadHdrEbadmsg && ec_err == Some(HdrStatus::BadHdrEbadmsg) {
                    ai.maybe_bad_peb_count += 1;
                }
                let corrupted = if ec_err.is_some() {
                    false
                } else {
                    self.check_corruption(pnum)?
                };
                if corrupted {
                    ai.add_corrupted(pnum, ec);
                } else {
                    ai.add_to_list(empty(ec), true, List::Erase);
                }
                adjust_mean_ec(ai, ec, ec_err.is_some());
                return Ok(());
            }
            HdrStatus::FfBitflips => {
                ai.add_to_list(empty(ec), true, List::Erase);
                adjust_mean_ec(ai, ec, ec_err.is_some());
                return Ok(());
            }
            HdrStatus::Ff => {
                if ec_err.is_some() || bitflips {
                    ai.add_to_list(empty(ec), true, List::Erase);
                } else {
                    ai.add_to_list(empty(ec), false, List::Free);
                }
                adjust_mean_ec(ai, ec, ec_err.is_some());
                return Ok(());
            }
        }

        let vol_id = vidh.vol_id;
        if vol_id > UBI_MAX_VOLUMES && !vol_ignored(vol_id) {
            let lnum = vidh.lnum as i32;
            match vidh.compat {
                UBI_COMPAT_DELETE => {
                    self.msg(format_args!(
                        "\"delete\" compatible internal volume {vol_id}:{lnum} found, will remove it"
                    ));
                    ai.add_to_list(Aeb::new(pnum, vol_id as i32, lnum, ec), true, List::Erase);
                    return Ok(());
                }
                UBI_COMPAT_RO => {
                    self.msg(format_args!(
                        "read-only compatible internal volume {vol_id}:{lnum} found, switch to read-only mode"
                    ));
                    self.ro_mode = true;
                }
                UBI_COMPAT_PRESERVE => {
                    self.msg(format_args!(
                        "\"preserve\" compatible internal volume {vol_id}:{lnum} found"
                    ));
                    ai.add_to_list(Aeb::new(pnum, vol_id as i32, lnum, ec), false, List::Alien);
                    return Ok(());
                }
                UBI_COMPAT_REJECT => {
                    self.err(format_args!(
                        "incompatible internal volume {vol_id}:{lnum} found"
                    ));
                    return Err(UbiError::Invalid);
                }
                _ => {}
            }
        }
        if ec_err.is_some() {
            self.warn(format_args!(
                "valid VID header but corrupted EC header at PEB {pnum}"
            ));
        } else {
            self.add_to_av(ai, pnum, ec, &vidh, bitflips)?;
        }
        adjust_mean_ec(ai, ec, ec_err.is_some());
        Ok(())
    }

    /// `late_analysis()`.
    fn late_analysis(&mut self, ai: &mut AttachInfo) -> Result<(), UbiError> {
        let peb_count = self.peb_count as i32 - ai.bad_peb_count - ai.alien_peb_count;
        let max_corr = match peb_count / 20 {
            0 => 8,
            n => n,
        };
        if ai.corr_peb_count != 0 {
            self.err(format_args!(
                "{} PEBs are corrupted and preserved",
                ai.corr_peb_count
            ));
            if ai.corr_peb_count >= max_corr {
                self.err(format_args!("too many corrupted PEBs, refusing"));
                return Err(UbiError::Invalid);
            }
        }
        if ai.empty_peb_count + ai.maybe_bad_peb_count == peb_count {
            if ai.maybe_bad_peb_count <= 2 {
                ai.is_empty = true;
                self.msg(format_args!("empty MTD device detected"));
                self.image_seq = random_u32();
            } else {
                self.err(format_args!(
                    "MTD device is not UBI-formatted and possibly contains non-UBI data - refusing it"
                ));
                return Err(UbiError::Invalid);
            }
        }
        Ok(())
    }

    /// `scan_all()`.
    fn scan_all(&mut self, ai: &mut AttachInfo) -> Result<(), UbiError> {
        for pnum in 0..self.peb_count {
            self.scan_peb(ai, pnum)?;
        }
        self.msg(format_args!("scanning is finished"));
        if ai.ec_count != 0 {
            ai.mean_ec = (ai.ec_sum / ai.ec_count as u64) as i32;
        }
        self.late_analysis(ai)?;
        let mean = ai.mean_ec;
        let fix = |aeb: &mut Aeb| {
            if aeb.ec == UBI_UNKNOWN {
                aeb.ec = mean;
            }
        };
        ai.volumes
            .values_mut()
            .flat_map(|av| av.root.values_mut())
            .for_each(fix);
        ai.free.iter_mut().for_each(fix);
        ai.corr.iter_mut().for_each(fix);
        ai.erase.iter_mut().for_each(fix);
        Ok(())
    }

    /// `ubi_attach()`: scan the device, then bring up the volume
    /// table, wear-leveling and EBA sub-systems.
    pub(crate) fn attach(&mut self) -> Result<(), UbiError> {
        let mut ai = AttachInfo::default();
        self.scan_all(&mut ai)?;
        self.bad_peb_count = ai.bad_peb_count;
        self.good_peb_count = self.peb_count as i32 - self.bad_peb_count;
        self.corr_peb_count = ai.corr_peb_count;
        self.max_ec = ai.max_ec;
        self.mean_ec = ai.mean_ec;
        self.read_volume_table(&mut ai)?;
        self.wl_init(&mut ai)?;
        if let Err(e) = self.eba_init(&ai) {
            self.wl_close();
            return Err(e);
        }
        Ok(())
    }
}

/// The `adjust_mean_ec` tail of `scan_peb()`.
fn adjust_mean_ec(ai: &mut AttachInfo, ec: i32, ec_err: bool) {
    if !ec_err {
        ai.ec_sum += ec as u64;
        ai.ec_count += 1;
        if ec > ai.max_ec {
            ai.max_ec = ec;
        }
    }
}

/// `get_random_bytes()` for the image sequence number of a freshly
/// formatted device: the cycle counter run through splitmix64.
fn random_u32() -> u32 {
    let mut z = narf_time::now_cycles().wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (z ^ (z >> 31)) as u32
}
