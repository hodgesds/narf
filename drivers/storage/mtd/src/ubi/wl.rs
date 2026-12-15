// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (c) International Business Machines Corp., 2006
// Linux sources for portions of this file:
// - drivers/mtd/ubi/wl.c, drivers/mtd/ubi/wl.h (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/ubi/wl.c
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/ubi/wl.h
//   Original authors: Artem Bityutskiy, Thomas Gleixner
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! UBI wear-leveling sub-system (`wl.c`, without fastmap).
//!
//! Every good PEB that UBI owns is in exactly one place: the `free`
//! tree, the `used` tree, the `scrub` tree (bitflips seen, move the
//! data), the `erroneous` tree (data could not be read), the
//! protection queue (recently handed out, not yet eligible for
//! moving), or a pending erase work. The trees are ordered by erase
//! counter then PEB number, as Linux's red-black trees are.
//!
//! Linux runs the works on the `ubi_bgt%dd` thread; here
//! [`Ubi::run_works`] runs them when the public call that queued
//! them finishes, and [`Ubi::wl_get_peb`] runs them early when it
//! needs a free PEB (`produce_free_peb()`).

use alloc::collections::{BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;

use super::eba::MoveResult;
use super::io::HdrStatus;
use super::media::*;
use super::{Ubi, UbiError};

/// `UBI_PROT_QUEUE_LEN`.
pub(crate) const UBI_PROT_QUEUE_LEN: usize = 10;
/// `WL_RESERVED_PEBS`.
pub(crate) const WL_RESERVED_PEBS: i32 = 1;

type Tree = BTreeSet<(i32, u32)>;

/// `struct ubi_work`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Work {
    /// `erase_worker()`.
    Erase {
        pnum: u32,
        vol_id: i32,
        lnum: i32,
        torture: bool,
    },
    /// `wear_leveling_worker()`.
    WearLevel,
}

/// The wear-leveling half of `struct ubi_device`.
#[derive(Debug, Default)]
pub(crate) struct WlState {
    pub free: Tree,
    pub used: Tree,
    pub scrub: Tree,
    pub erroneous: Tree,
    /// `lookuptbl`: the erase counter of each PEB UBI tracks.
    pub lookup: Vec<Option<i32>>,
    pub pq: [Vec<u32>; UBI_PROT_QUEUE_LEN],
    pub pq_head: usize,
    pub works: VecDeque<Work>,
    pub wl_scheduled: bool,
}

/// `find_wl_entry()`: the entry with the largest erase counter below
/// the smallest one plus `diff`, or the smallest one.
fn find_wl_entry(root: &Tree, diff: i32) -> Option<(i32, u32)> {
    let first = *root.first()?;
    let max = first.0.saturating_add(diff);
    Some(root.range(..(max, 0)).next_back().copied().unwrap_or(first))
}

impl Ubi {
    fn ec_of(&self, pnum: u32) -> Option<i32> {
        self.wl.lookup.get(pnum as usize).copied().flatten()
    }

    /// The erase counter of PEB `pnum`, if wear-leveling tracks it.
    pub(crate) fn wl_ec(&self, pnum: u32) -> Option<i32> {
        self.ec_of(pnum)
    }

    /// `find_mean_wl_entry()`: a free PEB of medium wear, or, when
    /// the free PEBs' wear spreads widely, one of lower wear.
    fn find_mean_wl_entry(&self) -> Option<(i32, u32)> {
        let root = &self.wl.free;
        let first = *root.first()?;
        let last = *root.last()?;
        if last.0 - first.0 < self.wl_free_max_diff {
            // Linux takes the red-black tree's root, about the median.
            root.iter().nth(root.len() / 2).copied()
        } else {
            find_wl_entry(root, self.wl_free_max_diff / 2)
        }
    }

    /// `prot_queue_add()`.
    fn prot_queue_add(&mut self, pnum: u32) {
        let tail = (self.wl.pq_head + UBI_PROT_QUEUE_LEN - 1) % UBI_PROT_QUEUE_LEN;
        self.wl.pq[tail].push(pnum);
    }

    /// `prot_queue_del()`.
    fn prot_queue_del(&mut self, pnum: u32) -> bool {
        for q in self.wl.pq.iter_mut() {
            if let Some(i) = q.iter().position(|&p| p == pnum) {
                q.remove(i);
                return true;
            }
        }
        false
    }

    /// `serve_prot_queue()`: the oldest protection slot's PEBs become
    /// eligible for wear-leveling.
    fn serve_prot_queue(&mut self) {
        let head = self.wl.pq_head;
        for pnum in core::mem::take(&mut self.wl.pq[head]) {
            if let Some(ec) = self.ec_of(pnum) {
                self.wl.used.insert((ec, pnum));
            }
        }
        self.wl.pq_head = (head + 1) % UBI_PROT_QUEUE_LEN;
    }

    /// `ubi_sync_erase()`: erase a PEB and write its new erase
    /// counter.
    fn wl_sync_erase(&mut self, pnum: u32, torture: bool) -> Result<(), UbiError> {
        let ec = self.ec_of(pnum).ok_or(UbiError::Invalid)? as i64;
        let ec = ec + self.io_sync_erase(pnum, torture)? as i64;
        if ec > UBI_MAX_ERASECOUNTER {
            self.err(format_args!(
                "erase counter overflow at PEB {pnum}, EC {ec}"
            ));
            return Err(UbiError::Invalid);
        }
        self.io_write_ec_hdr(pnum, ec as u64)?;
        self.wl.lookup[pnum as usize] = Some(ec as i32);
        if ec as i32 > self.max_ec {
            self.max_ec = ec as i32;
        }
        Ok(())
    }

    fn schedule(&mut self, w: Work) {
        self.wl.works.push_back(w);
    }

    /// `schedule_erase()`.
    fn schedule_erase(&mut self, pnum: u32, vol_id: i32, lnum: i32, torture: bool) {
        self.schedule(Work::Erase {
            pnum,
            vol_id,
            lnum,
            torture,
        });
    }

    /// `ensure_wear_leveling()`: queue a wear-leveling work if there
    /// is something to scrub or the erase counters drifted apart.
    fn ensure_wear_leveling(&mut self) {
        if self.wl.wl_scheduled {
            return;
        }
        if self.wl.scrub.is_empty() {
            let (Some(&e1), Some(e2)) = (
                self.wl.used.first(),
                find_wl_entry(&self.wl.free, self.wl_free_max_diff),
            ) else {
                return;
            };
            if e2.0 - e1.0 < self.wl_threshold {
                return;
            }
        }
        self.wl.wl_scheduled = true;
        self.schedule(Work::WearLevel);
    }

    /// `__erase_worker()`.
    fn erase_worker(
        &mut self,
        pnum: u32,
        vol_id: i32,
        lnum: i32,
        torture: bool,
    ) -> Result<(), UbiError> {
        let _ = (vol_id, lnum);
        let err = match self.wl_sync_erase(pnum, torture) {
            Ok(()) => {
                let ec = self.ec_of(pnum).expect("erased PEB is tracked");
                self.wl.free.insert((ec, pnum));
                self.serve_prot_queue();
                self.ensure_wear_leveling();
                return Ok(());
            }
            Err(e) => e,
        };
        self.err(format_args!(
            "failed to erase PEB {}, error {}",
            pnum,
            -err.errno()
        ));
        self.wl.lookup[pnum as usize] = None;
        if err != UbiError::Io {
            self.ro_mode();
            return Err(err);
        }
        if !self.bad_allowed {
            self.err(format_args!("bad physical eraseblock {pnum} detected"));
            self.ro_mode();
            return Err(err);
        }
        let mut available_consumed = false;
        if self.beb_rsvd_pebs == 0 {
            if self.avail_pebs == 0 {
                self.err(format_args!("no reserved/available physical eraseblocks"));
                self.ro_mode();
                return Err(err);
            }
            self.avail_pebs -= 1;
            available_consumed = true;
        }
        self.msg(format_args!("mark PEB {pnum} as bad"));
        if let Err(e) = self.io_mark_bad(pnum) {
            if available_consumed {
                self.avail_pebs += 1;
            }
            self.ro_mode();
            return Err(e);
        }
        if self.beb_rsvd_pebs > 0 {
            if available_consumed {
                self.avail_pebs += 1;
                available_consumed = false;
            }
            self.beb_rsvd_pebs -= 1;
        }
        self.bad_peb_count += 1;
        self.good_peb_count -= 1;
        self.calculate_reserved();
        if available_consumed {
            self.warn(format_args!(
                "no PEBs in the reserved pool, used an available PEB"
            ));
        } else if self.beb_rsvd_pebs != 0 {
            self.msg(format_args!(
                "{} PEBs left in the reserve",
                self.beb_rsvd_pebs
            ));
        } else {
            self.warn(format_args!("last PEB from the reserve was used"));
        }
        Ok(())
    }

    /// `get_peb_for_wl()`.
    fn get_peb_for_wl(&mut self) -> Option<(i32, u32)> {
        let e = find_wl_entry(&self.wl.free, self.wl_free_max_diff)?;
        self.wl.free.remove(&e);
        Some(e)
    }

    /// `wear_leveling_worker()`: move the data of a scrub PEB, or of
    /// the least worn used PEB, to a more worn free PEB.
    fn wear_leveling_worker(&mut self) -> Result<(), UbiError> {
        let mut scrubbing = false;
        if self.wl.free.is_empty() || (self.wl.used.is_empty() && self.wl.scrub.is_empty()) {
            self.wl.wl_scheduled = false;
            return Ok(());
        }
        let (e1, e2) = if self.wl.scrub.is_empty() {
            let e1 = *self.wl.used.first().expect("used is not empty");
            let Some(e2) = self.get_peb_for_wl() else {
                self.wl.wl_scheduled = false;
                return Ok(());
            };
            if e2.0 - e1.0 < self.wl_threshold {
                self.wl.free.insert(e2);
                self.wl.wl_scheduled = false;
                return Ok(());
            }
            self.wl.used.remove(&e1);
            (e1, e2)
        } else {
            scrubbing = true;
            let e1 = *self.wl.scrub.first().expect("scrub is not empty");
            let Some(e2) = self.get_peb_for_wl() else {
                self.wl.wl_scheduled = false;
                return Ok(());
            };
            self.wl.scrub.remove(&e1);
            (e1, e2)
        };
        let (from, to) = (e1.1, e2.1);

        let mut protect = false;
        let mut erroneous = false;
        let mut keep = false;
        let mut torture = false;
        let mut dst_leb_clean = false;
        let (mut vol_id, mut lnum) = (-1, -1);

        // `out_error`: lose track of both PEBs and go read-only.
        let out_error = |ubi: &mut Ubi, err: UbiError| {
            ubi.err(format_args!(
                "error {} while moving PEB {} to PEB {}",
                -err.errno(),
                from,
                to
            ));
            ubi.wl.wl_scheduled = false;
            ubi.wl.lookup[from as usize] = None;
            ubi.wl.lookup[to as usize] = None;
            ubi.ro_mode();
            Err(err)
        };

        let vid = match self.io_read_vid_hdr(from, false) {
            Ok((HdrStatus::Ok | HdrStatus::Bitflips, vid)) => Some(vid),
            Ok((HdrStatus::Ff, _)) => {
                // A PEB handed out but not written yet.
                dst_leb_clean = true;
                protect = true;
                None
            }
            Ok((HdrStatus::FfBitflips, _)) => {
                dst_leb_clean = true;
                scrubbing = true;
                None
            }
            Ok((st, _)) => {
                self.err(format_args!(
                    "error {st:?} while reading VID header from PEB {from}"
                ));
                return out_error(self, UbiError::Io);
            }
            Err(e) => {
                self.err(format_args!(
                    "error {} while reading VID header from PEB {}",
                    -e.errno(),
                    from
                ));
                return out_error(self, e);
            }
        };

        if let Some(vid) = vid {
            vol_id = vid.vol_id as i32;
            lnum = vid.lnum as i32;
            match self.eba_copy_leb(from, to, vid) {
                Ok(MoveResult::Done) => {
                    if scrubbing {
                        self.msg(format_args!(
                            "scrubbed PEB {from} (LEB {vol_id}:{lnum}), data moved to PEB {to}"
                        ));
                    }
                    self.wl.used.insert(e2);
                    self.wl.wl_scheduled = false;
                    if let Err(e) = self.erase_worker(from, vol_id, lnum, false) {
                        self.ro_mode();
                        return Err(e);
                    }
                    return Ok(());
                }
                Ok(MoveResult::CancelRace) => {
                    protect = true;
                    dst_leb_clean = true;
                }
                Ok(MoveResult::Retry) => {
                    keep = true;
                    dst_leb_clean = true;
                }
                Ok(
                    MoveResult::TargetBitflips | MoveResult::TargetWrErr | MoveResult::TargetRdErr,
                ) => {
                    torture = true;
                    keep = true;
                }
                Ok(MoveResult::SourceRdErr) => {
                    if self.erroneous_peb_count > self.max_erroneous {
                        self.err(format_args!(
                            "too many erroneous eraseblocks ({})",
                            self.erroneous_peb_count
                        ));
                        return out_error(self, UbiError::Io);
                    }
                    dst_leb_clean = true;
                    erroneous = true;
                }
                Err(e) => return out_error(self, e),
            }
        }

        // `out_not_moved`.
        if protect {
            self.prot_queue_add(from);
        } else if erroneous {
            self.wl.erroneous.insert(e1);
            self.erroneous_peb_count += 1;
        } else if scrubbing {
            self.wl.scrub.insert(e1);
        } else if keep {
            self.wl.used.insert(e1);
        }
        if dst_leb_clean {
            self.wl.free.insert(e2);
        }
        self.wl.wl_scheduled = false;
        if dst_leb_clean {
            self.ensure_wear_leveling();
        } else if let Err(e) = self.erase_worker(to, vol_id, lnum, torture) {
            self.ro_mode();
            return Err(e);
        }
        Ok(())
    }

    /// `do_work()`: run the oldest pending work.
    fn do_work(&mut self) -> Result<bool, UbiError> {
        let Some(w) = self.wl.works.pop_front() else {
            return Ok(false);
        };
        let r = match w {
            Work::Erase {
                pnum,
                vol_id,
                lnum,
                torture,
            } => self.erase_worker(pnum, vol_id, lnum, torture),
            Work::WearLevel => self.wear_leveling_worker(),
        };
        if let Err(e) = r {
            self.err(format_args!("work failed with error code {}", -e.errno()));
            return Err(e);
        }
        Ok(true)
    }

    /// What the background thread does: run every pending work.
    /// Errors are logged; the worker has already switched the device
    /// to read-only mode where Linux would.
    pub(crate) fn run_works(&mut self) {
        let mut failures = 0;
        while !self.wl.works.is_empty() {
            if self.do_work().is_err() {
                failures += 1;
                // `ubi_thread()`: WL_MAX_FAILURES.
                if failures > 32 {
                    self.err(format_args!("{failures} consecutive failures"));
                    self.ro_mode();
                    break;
                }
            } else {
                failures = 0;
            }
        }
    }

    /// `ubi_wl_get_peb()`: a free PEB to write to, put on the
    /// protection queue.
    pub(crate) fn wl_get_peb(&mut self) -> Result<u32, UbiError> {
        while self.wl.free.is_empty() {
            if self.wl.works.is_empty() {
                self.err(format_args!("no free eraseblocks"));
                return Err(UbiError::NoSpace);
            }
            // `produce_free_peb()`.
            self.do_work()?;
        }
        let Some(e) = self.find_mean_wl_entry() else {
            self.err(format_args!("no free eraseblocks"));
            return Err(UbiError::NoSpace);
        };
        self.wl.free.remove(&e);
        self.prot_queue_add(e.1);
        Ok(e.1)
    }

    /// `ubi_wl_put_peb()`: PEB `pnum` no longer holds data; schedule
    /// it for erasure.
    pub(crate) fn wl_put_peb(
        &mut self,
        vol_id: i32,
        lnum: i32,
        pnum: u32,
        mut torture: bool,
    ) -> Result<(), UbiError> {
        let Some(ec) = self.ec_of(pnum) else {
            return Ok(());
        };
        let e = (ec, pnum);
        if !self.wl.used.remove(&e) && !self.wl.scrub.remove(&e) {
            if self.wl.erroneous.remove(&e) {
                self.erroneous_peb_count -= 1;
                torture = true;
            } else if !self.prot_queue_del(pnum) {
                self.err(format_args!("PEB {pnum} not found"));
                self.ro_mode();
                return Err(UbiError::NoDevice);
            }
        }
        self.schedule_erase(pnum, vol_id, lnum, torture);
        Ok(())
    }

    /// `ubi_wl_scrub_peb()`: move the data off PEB `pnum`, which
    /// showed bitflips.
    pub(crate) fn wl_scrub_peb(&mut self, pnum: u32) -> Result<(), UbiError> {
        self.msg(format_args!("schedule PEB {pnum} for scrubbing"));
        let Some(ec) = self.ec_of(pnum) else {
            return Ok(());
        };
        let e = (ec, pnum);
        if self.wl.scrub.contains(&e) || self.wl.erroneous.contains(&e) {
            return Ok(());
        }
        if !self.wl.used.remove(&e) && !self.prot_queue_del(pnum) {
            self.err(format_args!("PEB {pnum} not found"));
            self.ro_mode();
            return Err(UbiError::NoDevice);
        }
        self.wl.scrub.insert(e);
        self.ensure_wear_leveling();
        Ok(())
    }

    /// `ubi_wl_flush()`: run the pending works for LEB
    /// `vol_id:lnum` (`None` matches all).
    pub(crate) fn wl_flush(
        &mut self,
        vol_id: Option<i32>,
        lnum: Option<i32>,
    ) -> Result<(), UbiError> {
        loop {
            let pos = self.wl.works.iter().position(|w| match *w {
                Work::Erase {
                    vol_id: v, lnum: l, ..
                } => vol_id.is_none_or(|x| x == v) && lnum.is_none_or(|x| x == l),
                Work::WearLevel => vol_id.is_none() && lnum.is_none(),
            });
            let Some(pos) = pos else {
                return Ok(());
            };
            let w = self.wl.works.remove(pos).expect("index in range");
            match w {
                Work::Erase {
                    pnum,
                    vol_id,
                    lnum,
                    torture,
                } => self.erase_worker(pnum, vol_id, lnum, torture)?,
                Work::WearLevel => self.wear_leveling_worker()?,
            }
        }
    }

    /// `ubi_wl_init()`.
    pub(crate) fn wl_init(&mut self, ai: &mut super::attach::AttachInfo) -> Result<(), UbiError> {
        self.wl = WlState::default();
        self.wl.lookup = vec![None; self.peb_count as usize];
        self.max_ec = ai.max_ec;
        for aeb in ai.erase.drain(..) {
            self.wl.lookup[aeb.pnum as usize] = Some(aeb.ec);
            self.wl.works.push_back(Work::Erase {
                pnum: aeb.pnum,
                vol_id: aeb.vol_id,
                lnum: aeb.lnum,
                torture: false,
            });
        }
        for aeb in ai.free.iter() {
            self.wl.free.insert((aeb.ec, aeb.pnum));
            self.wl.lookup[aeb.pnum as usize] = Some(aeb.ec);
        }
        for aeb in ai.volumes.values().flat_map(|av| av.root.values()) {
            self.wl.lookup[aeb.pnum as usize] = Some(aeb.ec);
            if aeb.scrub {
                self.wl.scrub.insert((aeb.ec, aeb.pnum));
            } else {
                self.wl.used.insert((aeb.ec, aeb.pnum));
            }
        }
        if self.avail_pebs < WL_RESERVED_PEBS {
            self.err(format_args!(
                "no enough physical eraseblocks ({}, need {})",
                self.avail_pebs, WL_RESERVED_PEBS
            ));
            if self.corr_peb_count != 0 {
                self.err(format_args!(
                    "{} PEBs are corrupted and not used",
                    self.corr_peb_count
                ));
            }
            self.wl_close();
            return Err(UbiError::NoSpace);
        }
        self.avail_pebs -= WL_RESERVED_PEBS;
        self.rsvd_pebs += WL_RESERVED_PEBS;
        self.ensure_wear_leveling();
        Ok(())
    }

    /// `ubi_wl_close()`: drop all wear-leveling state (pending works
    /// are cancelled, as `shutdown_work()` does).
    pub(crate) fn wl_close(&mut self) {
        self.wl = WlState::default();
    }

    /// Counts for tests and the device info: free, used, scrub,
    /// erroneous, protected PEBs and pending works.
    pub(crate) fn wl_counts(&self) -> [usize; 6] {
        [
            self.wl.free.len(),
            self.wl.used.len(),
            self.wl.scrub.len(),
            self.wl.erroneous.len(),
            self.wl.pq.iter().map(Vec::len).sum(),
            self.wl.works.len(),
        ]
    }
}
