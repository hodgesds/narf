// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Read-only enumeration model (#5687): LUN geometry + GPT partition
//! entries in, a classified partition table out.
//!
//! Enumeration is the first thing the datapath does on silicon and
//! the only thing it does until the SysMMU lane attaches and a
//! rootfs is designated: reads of the GPT (via the block layer's
//! existing parser) feed [`PartitionEntry`] values here, and the
//! resulting [`Table`] is the single source the policy authorizers
//! consult. Malformed tables — overlaps, empty extents, extents past
//! the LUN, duplicate names, a designation that resolves to zero or
//! several partitions — are refused whole, never partially trusted.

use alloc::string::String;
use alloc::vec::Vec;

use crate::policy::{self, Access, Designation};

/// One GPT partition entry, as decoded by the block layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionEntry {
    /// GPT partition name (UTF-16 decoded by the parser).
    pub name: String,
    /// First LBA (inclusive), device-relative.
    pub first_lba: u64,
    /// Last LBA (inclusive), device-relative.
    pub last_lba: u64,
}

impl PartitionEntry {
    /// Extent length in LBAs (0 when malformed).
    pub const fn lbas(&self) -> u64 {
        if self.last_lba >= self.first_lba {
            self.last_lba - self.first_lba + 1
        } else {
            0
        }
    }
}

/// A classified partition in the enumerated table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classified {
    /// The GPT entry.
    pub entry: PartitionEntry,
    /// Its policy access class.
    pub access: Access,
}

/// Why enumeration refused the table.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum EnumError {
    /// An entry has an empty/inverted extent.
    EmptyExtent,
    /// An entry extends past the LUN capacity.
    PastCapacity,
    /// Two entries overlap.
    Overlap,
    /// Two entries share a name (designation would be ambiguous).
    DuplicateName,
    /// A designation was supplied but no partition carries that name.
    DesignatedMissing,
}

/// The classified partition table for one LUN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    partitions: Vec<Classified>,
    designated: Option<(u64, u64)>,
}

impl Table {
    /// Validate and classify `entries` for a LUN of `capacity_lbas`,
    /// under an optional rootfs designation.
    pub fn build(
        entries: Vec<PartitionEntry>,
        capacity_lbas: u64,
        designation: Option<&Designation>,
    ) -> Result<Self, EnumError> {
        for e in &entries {
            if e.lbas() == 0 {
                return Err(EnumError::EmptyExtent);
            }
            if e.last_lba >= capacity_lbas {
                return Err(EnumError::PastCapacity);
            }
        }
        for (i, a) in entries.iter().enumerate() {
            for b in &entries[i + 1..] {
                if a.name == b.name {
                    return Err(EnumError::DuplicateName);
                }
                if a.first_lba <= b.last_lba && b.first_lba <= a.last_lba {
                    return Err(EnumError::Overlap);
                }
            }
        }
        let mut designated = None;
        let partitions = entries
            .into_iter()
            .map(|entry| {
                let access = policy::classify(&entry.name, designation);
                if access == Access::DesignatedRootfs {
                    designated = Some((entry.first_lba, entry.last_lba));
                }
                Classified { entry, access }
            })
            .collect();
        if designation.is_some() && designated.is_none() {
            return Err(EnumError::DesignatedMissing);
        }
        Ok(Self {
            partitions,
            designated,
        })
    }

    /// All classified partitions, in GPT order.
    pub fn partitions(&self) -> &[Classified] {
        &self.partitions
    }

    /// The designated rootfs extent `(first_lba, last_lba)`, if a
    /// designation resolved. Feeds [`policy::authorize_raw`].
    pub fn designated_extent(&self) -> Option<(u64, u64)> {
        self.designated
    }

    /// Look a partition up by full name.
    pub fn by_name(&self, name: &str) -> Option<&Classified> {
        self.partitions.iter().find(|p| p.entry.name == name)
    }
}
