// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Carved `narf_rootfs` proposal validation (#5687 remainder).
//!
//! The lean D2 posture: NARF's one writable partition is a new
//! `narf_rootfs` carved from GPT free space — never carved out of
//! `super` (rewriting Android's logical-partition metadata) and
//! never a repurposed `userdata` (read-only guard in
//! [`crate::policy`], lifting it is Daniel's explicit decision).
//! This module validates a *proposal* against the enumerated
//! table before any GPT write is even contemplated: exact name,
//! alignment, GPT head/tail reservation, capacity, and overlap
//! against every existing partition, with `super`/`userdata`
//! overlaps named distinctly so a refusal says which guard fired.
//! It performs no I/O and writes no GPT; a validated
//! [`CarvePlan`] is fed back through [`Table::build`] with its
//! designation, so the table/policy path remains the only
//! authority that can make the extent writable.

use alloc::vec::Vec;

use crate::enumerate::{PartitionEntry, Table};
use crate::policy::{self, Access, Designation};

/// The only name a carved rootfs may carry. No slot suffix: a
/// carved partition is not an A/B Android partition, and the
/// exact-match designation rule in [`crate::policy`] must not
/// be diluted by `narf_rootfs_a` lookalikes.
pub const ROOTFS_NAME: &str = "narf_rootfs";

/// A proposed carve, with the geometry facts the caller read
/// from the GPT/LUN. All values are caller-supplied; nothing
/// panther-specific is assumed here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarveProposal {
    /// Proposed partition name; must be exactly [`ROOTFS_NAME`].
    pub name: &'static str,
    /// First LBA (inclusive), device-relative.
    pub first_lba: u64,
    /// Last LBA (inclusive), device-relative.
    pub last_lba: u64,
    /// Required start/end alignment in LBAs (e.g. 2048 at
    /// 512-byte LBAs for 1 MiB). Must be non-zero.
    pub alignment_lbas: u64,
    /// LBAs reserved at the head for protective MBR + primary
    /// GPT header/entries.
    pub gpt_head_lbas: u64,
    /// LBAs reserved at the tail for backup GPT entries/header.
    pub gpt_tail_lbas: u64,
    /// Smallest rootfs the caller will accept, in LBAs.
    pub min_lbas: u64,
}

/// Why a carve proposal was refused. First match wins, in the
/// order checked by [`validate_carve`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CarveError {
    /// Name is not exactly `narf_rootfs` (slot suffixes and
    /// lookalikes included).
    WrongName,
    /// A `narf_rootfs` partition already exists; designate it
    /// through the policy path instead of carving a second one.
    AlreadyExists,
    /// Empty/inverted extent, or zero alignment.
    EmptyExtent,
    /// Extent smaller than the caller's minimum.
    TooSmall,
    /// Start or end+1 not aligned to `alignment_lbas`.
    Unaligned,
    /// Extent escapes the LUN capacity.
    PastCapacity,
    /// Extent intrudes on the primary/backup GPT reservation.
    OverlapsGpt,
    /// Extent overlaps a never-write partition (`super`
    /// included): carving out of it is refused, not trimmed.
    OverlapsNeverWrite,
    /// Extent overlaps guarded `userdata`.
    OverlapsUserdata,
    /// Extent overlaps any other existing partition.
    OverlapsExisting,
}

/// A validated carve: the designation plus the extent, ready
/// to be rebuilt into a [`Table`] via [`CarvePlan::entry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarvePlan {
    designation: Designation,
    first_lba: u64,
    last_lba: u64,
}

impl CarvePlan {
    /// The designation the rebuilt table must be built with.
    pub fn designation(&self) -> &Designation {
        &self.designation
    }

    /// The validated extent `(first_lba, last_lba)` inclusive.
    pub fn extent(&self) -> (u64, u64) {
        (self.first_lba, self.last_lba)
    }

    /// The GPT entry to append when rebuilding the table. The
    /// rebuild re-validates overlap/duplicate/capacity, so a
    /// plan cannot smuggle an extent past enumeration.
    pub fn entry(&self) -> PartitionEntry {
        PartitionEntry {
            name: alloc::string::String::from(ROOTFS_NAME),
            first_lba: self.first_lba,
            last_lba: self.last_lba,
        }
    }
}

/// Free-space gaps in `table` outside the GPT reservations, as
/// inclusive `(first, last)` LBA ranges in ascending order.
/// Gaps are where a carve may be proposed; this helper only
/// reports them, it does not pick one.
pub fn free_gaps(
    table: &Table,
    capacity_lbas: u64,
    gpt_head_lbas: u64,
    gpt_tail_lbas: u64,
) -> Vec<(u64, u64)> {
    let mut occupied: Vec<(u64, u64)> = table
        .partitions()
        .iter()
        .map(|p| (p.entry.first_lba, p.entry.last_lba))
        .collect();
    occupied.sort_unstable();
    let usable_end = capacity_lbas.saturating_sub(gpt_tail_lbas);
    let mut gaps = Vec::new();
    let mut cursor = gpt_head_lbas;
    for (first, last) in occupied {
        if first > cursor && cursor < usable_end {
            gaps.push((cursor, (first - 1).min(usable_end - 1)));
        }
        cursor = cursor.max(last.saturating_add(1));
    }
    if cursor < usable_end {
        gaps.push((cursor, usable_end - 1));
    }
    gaps
}

/// Validate `proposal` against the enumerated `table` for a
/// LUN of `capacity_lbas`. Refusal is whole: a proposal that
/// overlaps `super`/`userdata` by one LBA is refused, never
/// silently shrunk to fit.
pub fn validate_carve(
    table: &Table,
    capacity_lbas: u64,
    proposal: &CarveProposal,
) -> Result<CarvePlan, CarveError> {
    if proposal.name != ROOTFS_NAME {
        return Err(CarveError::WrongName);
    }
    if table.by_name(ROOTFS_NAME).is_some() {
        return Err(CarveError::AlreadyExists);
    }
    if proposal.alignment_lbas == 0 || proposal.last_lba < proposal.first_lba {
        return Err(CarveError::EmptyExtent);
    }
    let lbas = proposal.last_lba - proposal.first_lba + 1;
    if lbas < proposal.min_lbas {
        return Err(CarveError::TooSmall);
    }
    let end = proposal
        .last_lba
        .checked_add(1)
        .ok_or(CarveError::PastCapacity)?;
    if proposal.first_lba % proposal.alignment_lbas != 0 || end % proposal.alignment_lbas != 0 {
        return Err(CarveError::Unaligned);
    }
    if end > capacity_lbas {
        return Err(CarveError::PastCapacity);
    }
    if proposal.first_lba < proposal.gpt_head_lbas
        || end > capacity_lbas.saturating_sub(proposal.gpt_tail_lbas)
    {
        return Err(CarveError::OverlapsGpt);
    }
    for part in table.partitions() {
        let e = &part.entry;
        if proposal.first_lba <= e.last_lba && e.first_lba <= proposal.last_lba {
            return Err(match policy::classify(&e.name, None) {
                Access::NeverWrite => CarveError::OverlapsNeverWrite,
                Access::UserdataGuarded => CarveError::OverlapsUserdata,
                _ => CarveError::OverlapsExisting,
            });
        }
    }
    // ROOTFS_NAME passes Designation::new by construction (not
    // never-write, not userdata, non-empty); map defensively.
    let designation = Designation::new(ROOTFS_NAME).map_err(|_| CarveError::WrongName)?;
    Ok(CarvePlan {
        designation,
        first_lba: proposal.first_lba,
        last_lba: proposal.last_lba,
    })
}
