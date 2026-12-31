// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Rootfs partition policy for the panther UFS device (#5687).
//!
//! The phone's UFS LUN carries the whole Android boot chain. NARF's
//! persistent-desktop tier (D2) needs exactly one writable partition —
//! a designated, sacrificial rootfs — and must be structurally unable
//! to write anywhere else, however the block layer above it is
//! (mis)configured. This module is that structural guard; every write
//! the UFS datapath ever issues is authorized here first, at both
//! partition granularity ([`authorize`]) and raw-LBA granularity
//! ([`authorize_raw`], which also covers the GPT headers and any
//! unpartitioned space).
//!
//! Policy, in precedence order (first match wins, fail-closed):
//!
//! 1. **Never-write** ([`NEVER_WRITE`]): boot chain, verified-boot
//!    metadata, modem/EFS identity, persist, encryption metadata,
//!    `super`, `misc`, … Writes are refused unconditionally. A
//!    rootfs designation naming one of these is rejected at
//!    designation time and never overrides the list.
//! 2. **`userdata`**: read-only guard. No writes (or discards, or
//!    flushes) until Daniel makes an explicit decision to repurpose
//!    it; there is deliberately no flag in this module that lifts
//!    the guard — lifting it is a code change with his name on it.
//!    Reads are permitted for enumeration, but the contents are
//!    FBE ciphertext whose keys live behind the inline-crypto
//!    boundary (see `crypto_boundary`); plaintext is not available.
//! 3. **Designated rootfs**: the one partition named by an explicit
//!    [`Designation`]. The only writable target on the device.
//! 4. **Everything else** (unknown names): read-only. An unrecognised
//!    partition is never assumed sacrificial.
//!
//! A/B slot suffixes (`_a`/`_b`) are stripped before classification,
//! so `boot_a` and `boot_b` are both never-write; designation, by
//! contrast, must match the full partition name exactly, so designating
//! `narf_rootfs` cannot accidentally authorize `narf_rootfs_a`.

/// Base names (slot suffix stripped) that must never be written by
/// NARF, on any slot, under any designation. Grouped: boot chain,
/// verified boot, identity/persist, encryption metadata, Android
/// system container, bootloader communication.
pub const NEVER_WRITE: &[&str] = &[
    // Boot chain / firmware stages.
    "abl",
    "bl1",
    "bl2",
    "bl31",
    "boot",
    "bootloader",
    "dtbo",
    "gsa",
    "init_boot",
    "ldfw",
    "logo",
    "pbl",
    "tee",
    "tkv",
    "tzsw",
    "vendor_boot",
    "xbl",
    "xbl_config",
    // Verified-boot metadata.
    "vbmeta",
    "vbmeta_system",
    "vbmeta_vendor",
    // Device identity / calibration / persist — per-device state that
    // cannot be regenerated.
    "devinfo",
    "efs",
    "frp",
    "modem",
    "modemst1",
    "modemst2",
    "nvcfg",
    "nvdata",
    "oem",
    "persist",
    "proinfo",
    "protect_f",
    "protect_s",
    "sec1",
    "seccfg",
    // Encryption metadata (FBE/metadata-encryption keys) and the
    // dynamic-partition container. Carving the rootfs out of `super`
    // would rewrite Android's logical-partition metadata; that needs
    // an explicit Daniel decision, so `super` stays never-write.
    "metadata",
    "super",
    // Bootloader communication / scratch Android owns.
    "cache",
    "misc",
    "tranfs",
];

/// The guarded userdata partition base name.
pub const USERDATA: &str = "userdata";

/// Access class of a partition under this policy.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Access {
    /// On the never-write list. Reads allowed, writes refused always.
    NeverWrite,
    /// `userdata`: read-only guard until an explicit Daniel decision.
    UserdataGuarded,
    /// The designated sacrificial rootfs: the only writable target.
    DesignatedRootfs,
    /// Anything unrecognised: read-only, fail-closed.
    UnknownReadOnly,
}

impl Access {
    /// Whether write-class operations may target this partition.
    pub const fn writable(self) -> bool {
        matches!(self, Access::DesignatedRootfs)
    }
}

/// Strip a trailing A/B slot suffix (`_a`/`_b`) for classification.
pub fn base_name(name: &str) -> &str {
    match name.strip_suffix("_a").or_else(|| name.strip_suffix("_b")) {
        Some(base) if !base.is_empty() => base,
        _ => name,
    }
}

/// Whether `name` (any slot) is on the never-write list.
pub fn is_never_write(name: &str) -> bool {
    NEVER_WRITE.contains(&base_name(name))
}

/// An explicit designation of the one sacrificial rootfs partition.
///
/// Constructed only through [`Designation::new`], which rejects
/// never-write names, `userdata`, and empty names — so a designation
/// value in hand is proof the target passed the guard, and the
/// datapath never re-derives that judgement from a raw string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Designation {
    name: alloc::string::String,
}

/// Why a designation was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DesignationError {
    /// Empty partition name.
    Empty,
    /// The name is on the never-write list; designation cannot
    /// override it.
    NeverWrite,
    /// `userdata` cannot be designated until Daniel explicitly
    /// decides to repurpose it.
    UserdataGuarded,
}

impl Designation {
    /// Designate `name` (full partition name, slot suffix included if
    /// the partition carries one) as the sacrificial rootfs.
    pub fn new(name: &str) -> Result<Self, DesignationError> {
        if name.is_empty() {
            return Err(DesignationError::Empty);
        }
        if is_never_write(name) {
            return Err(DesignationError::NeverWrite);
        }
        if base_name(name) == USERDATA {
            return Err(DesignationError::UserdataGuarded);
        }
        Ok(Self {
            name: alloc::string::String::from(name),
        })
    }

    /// The designated partition's full name.
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Classify `name` under an optional rootfs designation.
pub fn classify(name: &str, designation: Option<&Designation>) -> Access {
    if is_never_write(name) {
        return Access::NeverWrite;
    }
    if base_name(name) == USERDATA {
        return Access::UserdataGuarded;
    }
    match designation {
        Some(d) if d.name() == name => Access::DesignatedRootfs,
        _ => Access::UnknownReadOnly,
    }
}

/// A block operation class for authorization.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// Read. Allowed on every partition (enumeration); contents may
    /// still be ciphertext (userdata).
    Read,
    /// Write. Designated rootfs only.
    Write,
    /// Discard/trim. Destroys data: write-class.
    Discard,
    /// Flush/FUA barrier. Write-class: a flush is only meaningful
    /// after writes, and issuing one at a guarded partition would
    /// still be a device-visible mutation of its write cache state.
    Flush,
}

impl Op {
    /// Whether this operation mutates device state.
    pub const fn is_write_class(self) -> bool {
        !matches!(self, Op::Read)
    }
}

/// Why an operation was refused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Denied {
    /// Write-class op against a never-write partition.
    NeverWrite,
    /// Write-class op against guarded `userdata`.
    UserdataGuarded,
    /// Write-class op against a partition that is not the designated
    /// rootfs (including: no designation exists at all).
    NotDesignated,
    /// The LBA range escapes the partition extent (or overflows).
    OutOfBounds,
    /// Raw-LBA write outside the designated rootfs extent — GPT
    /// headers, unpartitioned space, other partitions.
    OutsideDesignated,
}

/// Authorize `op` on `count` LBAs at partition-relative `offset_lba`
/// within a partition of `partition_lbas` LBAs classified as `access`.
pub fn authorize(
    access: Access,
    op: Op,
    offset_lba: u64,
    count: u64,
    partition_lbas: u64,
) -> Result<(), Denied> {
    let end = offset_lba.checked_add(count).ok_or(Denied::OutOfBounds)?;
    if count == 0 || end > partition_lbas {
        return Err(Denied::OutOfBounds);
    }
    if !op.is_write_class() {
        return Ok(());
    }
    match access {
        Access::DesignatedRootfs => Ok(()),
        Access::NeverWrite => Err(Denied::NeverWrite),
        Access::UserdataGuarded => Err(Denied::UserdataGuarded),
        Access::UnknownReadOnly => Err(Denied::NotDesignated),
    }
}

/// Authorize a raw device-LBA operation against the designated rootfs
/// extent (`designated` = `(first_lba, last_lba)` inclusive, or `None`
/// when nothing is designated). Reads are unrestricted (enumeration
/// must see the GPT); every write-class op must lie wholly inside the
/// designated extent. This is the guard that keeps GPT headers,
/// alignment gaps, and every other partition unwritable even if a
/// caller bypasses partition-relative addressing.
pub fn authorize_raw(
    designated: Option<(u64, u64)>,
    op: Op,
    first_lba: u64,
    count: u64,
) -> Result<(), Denied> {
    let end = first_lba.checked_add(count).ok_or(Denied::OutOfBounds)?;
    if count == 0 {
        return Err(Denied::OutOfBounds);
    }
    if !op.is_write_class() {
        return Ok(());
    }
    match designated {
        Some((lo, hi)) if first_lba >= lo && end - 1 <= hi && lo <= hi => Ok(()),
        _ => Err(Denied::OutsideDesignated),
    }
}
