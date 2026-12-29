// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright © 2000 Nicolas Pitre <nico@fluxnic.net>
// Copyright © 2002 Thomas Gleixner <gleixner@linutronix.de>
// Copyright © 2000-2010 David Woodhouse <dwmw2@infradead.org>
// Linux sources for portions of this file:
// - drivers/mtd/mtdpart.c (GPL-2.0-or-later): allocate_partition,
//   add_mtd_partitions, del_mtd_partitions, parse_mtd_partitions.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/mtdpart.c
//   Original authors: Nicolas Pitre, Thomas Gleixner, David Woodhouse
// - drivers/mtd/mtdcore.c (GPL-2.0-or-later): mtd_device_parse_register.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/mtdcore.c
// - include/linux/mtd/partitions.h: struct mtd_partition and the
//   MTDPART_OFS_* / MTDPART_SIZ_FULL markers.
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! Partitions: `mtdpart.c` and `mtd_device_parse_register()`.
//!
//! A partition is a full MTD device of its own — its own index,
//! `/dev/mtdN`, flags and size — that forwards I/O to the master at
//! an offset. [`allocate_partition`] applies Linux's sanity rules
//! verbatim in behaviour: append / next-block / retain offsets,
//! truncation at the end of the parent, out-of-reach partitions kept
//! (size 0) so numbering stays stable, the largest overlapped erase
//! region's block size, and **forced read-only** when the partition
//! does not start and end on an erase (or, for `MTD_NO_ERASE`
//! devices, write) boundary — a misaligned writeable partition would
//! let an erase reach into its neighbour.
//!
//! [`device_parse_register`] is how a flash driver publishes a
//! master: run the partition parsers (`cmdlinepart`, then `ofpart`,
//! the Linux default order); the first one that finds partitions
//! wins; otherwise the driver's own fallback table; otherwise the
//! master itself is registered. As with Linux's default
//! `CONFIG_MTD_PARTITIONED_MASTER=n`, a partitioned master is not
//! registered as a device of its own.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::registry;
use crate::{MtdError, MtdInfo, MtdType, MTD_NO_ERASE, MTD_SLC_ON_MLC_EMULATION, MTD_WRITEABLE};

/// `MTDPART_OFS_APPEND`: start right after the previous partition.
pub const MTDPART_OFS_APPEND: u64 = u64::MAX;
/// `MTDPART_OFS_NXTBLK`: start at the next erase-block boundary after
/// the previous partition.
pub const MTDPART_OFS_NXTBLK: u64 = u64::MAX - 1;
/// `MTDPART_OFS_RETAIN`: start after the previous partition and leave
/// `size` bytes free at the end of the parent.
pub const MTDPART_OFS_RETAIN: u64 = u64::MAX - 2;
/// `MTDPART_SIZ_FULL`: extend to the end of the parent.
pub const MTDPART_SIZ_FULL: u64 = 0;

/// One partition definition (`struct mtd_partition`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtdPartition {
    /// Partition name (`/proc/mtd` name).
    pub name: String,
    /// Byte offset in the parent, or one of the `MTDPART_OFS_*`
    /// markers.
    pub offset: u64,
    /// Byte size, or [`MTDPART_SIZ_FULL`].
    pub size: u64,
    /// Flags to clear from the parent's (`MTD_WRITEABLE` for a
    /// read-only partition, `MTD_POWERUP_LOCK` for `lk` / `lock`).
    pub mask_flags: u32,
    /// Flags to add (`MTD_SLC_ON_MLC_EMULATION`).
    pub add_flags: u32,
}

impl MtdPartition {
    /// A writeable partition at a fixed offset.
    pub fn new(name: &str, offset: u64, size: u64) -> Self {
        Self {
            name: String::from(name),
            offset,
            size,
            mask_flags: 0,
            add_flags: 0,
        }
    }

    /// The same partition with `MTD_WRITEABLE` masked off.
    pub fn read_only(mut self) -> Self {
        self.mask_flags |= MTD_WRITEABLE;
        self
    }
}

/// `allocate_partition()`: build (but do not register) the child
/// record for `part`, the `partno`-th partition of `parent`, with
/// `cur_offset` the end of the previous partition. Rejects
/// [`MTD_SLC_ON_MLC_EMULATION`] (no MLC NAND pairing support), which
/// `add_mtd_device()` refuses on every master that is not an MLC NAND
/// with a pairing scheme.
pub fn allocate_partition(
    parent: &Arc<MtdInfo>,
    part: &MtdPartition,
    partno: usize,
    cur_offset: u64,
) -> Result<MtdInfo, MtdError> {
    if part.add_flags & MTD_SLC_ON_MLC_EMULATION != 0 && parent.mtd_type() != MtdType::MlcNandFlash
    {
        return Err(MtdError::Invalid);
    }
    if part.add_flags & MTD_SLC_ON_MLC_EMULATION != 0 {
        // MLC pairing schemes are not modelled yet.
        return Err(MtdError::NotSupported);
    }
    let mut master = parent.as_ref();
    while let Some(p) = master.parent() {
        master = p;
    }
    let no_erase = parent.flags() & MTD_NO_ERASE != 0;
    let mut wr_alignment = if no_erase {
        master.writesize() as u64
    } else {
        master.erasesize() as u64
    };
    let parent_size = parent.size();
    let mut flags = (parent.flags() & !part.mask_flags) | part.add_flags;
    let mut offset = part.offset;
    let mut size = part.size;

    if offset == MTDPART_OFS_APPEND {
        offset = cur_offset;
    }
    if offset == MTDPART_OFS_NXTBLK {
        offset = cur_offset;
        let rem = cur_offset % wr_alignment.max(1);
        if rem != 0 {
            offset += wr_alignment - rem;
            narf_console::klog!(
                "mtd: moving partition {}: {:#014x} -> {:#014x}",
                partno,
                cur_offset,
                offset
            );
        }
    }
    let disabled_erasesize = parent.erasesize();
    if offset == MTDPART_OFS_RETAIN {
        offset = cur_offset;
        if parent_size.saturating_sub(offset) >= size && offset <= parent_size {
            size = parent_size - offset - size;
        } else {
            narf_console::klog!(
                "mtd: partition \"{}\" doesn't have enough space: {:#x} < {:#x}, disabled",
                part.name,
                parent_size.saturating_sub(offset),
                size
            );
            // Registered anyway to preserve ordering.
            return Ok(MtdInfo::new_child(
                parent,
                part.name.clone(),
                flags,
                0,
                0,
                disabled_erasesize,
            ));
        }
    }
    if size == MTDPART_SIZ_FULL {
        size = parent_size.saturating_sub(offset);
    }

    if offset >= parent_size {
        narf_console::klog!(
            "mtd: partition \"{}\" is out of reach -- disabled",
            part.name
        );
        return Ok(MtdInfo::new_child(
            parent,
            part.name.clone(),
            flags,
            0,
            0,
            disabled_erasesize,
        ));
    }
    if size > parent_size - offset {
        size = parent_size - offset;
        narf_console::klog!(
            "mtd: partition \"{}\" extends beyond the end of device \"{}\" -- size truncated to {:#x}",
            part.name,
            parent.name(),
            size
        );
    }

    // Erase size: the largest erase block of any master region the
    // partition overlaps, else the master's single erase size.
    let master_start = parent.master_offset() + offset;
    let master_end = master_start + size;
    let regions = master.erase_regions();
    let erasesize = if regions.len() > 1 {
        regions
            .iter()
            .filter(|r| r.end() > master_start && r.offset < master_end.max(master_start + 1))
            .map(|r| r.erasesize)
            .max()
            .unwrap_or(master.erasesize())
    } else {
        master.erasesize()
    };
    if flags & MTD_NO_ERASE == 0 {
        wr_alignment = erasesize as u64;
    }

    if flags & MTD_WRITEABLE != 0 && wr_alignment != 0 && master_start % wr_alignment != 0 {
        flags &= !MTD_WRITEABLE;
        narf_console::klog!(
            "mtd: partition \"{}\" doesn't start on an erase/write block boundary -- force read-only",
            part.name
        );
    }
    if flags & MTD_WRITEABLE != 0 && wr_alignment != 0 && master_end % wr_alignment != 0 {
        flags &= !MTD_WRITEABLE;
        narf_console::klog!(
            "mtd: partition \"{}\" doesn't end on an erase/write block -- force read-only",
            part.name
        );
    }

    let child = MtdInfo::new_child(parent, part.name.clone(), flags, offset, size, erasesize);
    child.scan_bad_blocks();
    Ok(child)
}

/// `add_mtd_partitions()`: allocate and register every partition of
/// `parent`, in order. On failure every partition this call
/// registered is removed again and the error returned.
pub fn add_partitions(
    parent: &Arc<MtdInfo>,
    parts: &[MtdPartition],
) -> Result<Vec<Arc<MtdInfo>>, MtdError> {
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    narf_console::klog!(
        "mtd: creating {} MTD partitions on \"{}\":",
        parts.len(),
        parent.name()
    );
    let mut added: Vec<Arc<MtdInfo>> = Vec::new();
    let mut cur_offset = 0u64;
    for (i, part) in parts.iter().enumerate() {
        let child = match allocate_partition(parent, part, i, cur_offset) {
            Ok(c) => narf_lib::sync::shared_arc(c),
            Err(e) => {
                rollback(&added);
                return Err(e);
            }
        };
        narf_console::klog!(
            "mtd: {:#014x}-{:#014x} : \"{}\"",
            child.offset_in_parent(),
            child.offset_in_parent() + child.size(),
            child.name()
        );
        if let Err(e) = registry::add_device(&child) {
            rollback(&added);
            return Err(e);
        }
        cur_offset = child.offset_in_parent() + child.size();
        added.push(child);
    }
    Ok(added)
}

fn rollback(added: &[Arc<MtdInfo>]) {
    for c in added.iter().rev() {
        let _ = registry::del_device(c);
    }
}

/// `del_mtd_partitions()`: unregister every registered partition of
/// `parent` (and, depth first, their own partitions). Returns how
/// many were removed.
pub fn del_partitions(parent: &Arc<MtdInfo>) -> usize {
    let children: Vec<Arc<MtdInfo>> = registry::list()
        .into_iter()
        .filter(|d| d.parent().is_some_and(|p| Arc::ptr_eq(p, parent)))
        .collect();
    let mut n = 0;
    for c in children.iter().rev() {
        n += del_partitions(c);
        if registry::del_device(c).is_ok() {
            n += 1;
        }
    }
    n
}

/// Where the partition parsers look besides the kernel command line.
#[derive(Copy, Clone, Debug, Default)]
pub struct ParserData<'a> {
    /// The flash device's DT node, for `ofpart`: the blob and the
    /// node's full path.
    pub of_node: Option<(&'a [u8], &'a str)>,
    /// `mtdparts=` text to use instead of the kernel command line's
    /// (the `cmdlinepart.mtdparts` module parameter's role).
    pub mtdparts: Option<&'a str>,
}

/// The parser order Linux uses when a driver passes no list
/// (`default_mtd_part_types`).
pub const DEFAULT_PART_TYPES: &[&str] = &["cmdlinepart", "ofpart"];

/// `parse_mtd_partitions()` minus the registration: run the named
/// parsers in order and return the first non-empty result, with the
/// parser's name. `Ok(None)` when no parser found partitions. A
/// parser error stops the walk only if no later parser succeeds,
/// as in Linux.
pub fn parse_partitions(
    master: &MtdInfo,
    types: &[&str],
    data: &ParserData<'_>,
) -> Result<Option<(&'static str, Vec<MtdPartition>)>, MtdError> {
    let mut err = None;
    for t in types {
        let res = match *t {
            "cmdlinepart" => crate::cmdlinepart::parse_for(master, data.mtdparts),
            "ofpart" | "fixed-partitions" => match data.of_node {
                Some((blob, path)) => crate::ofpart::parse(blob, path),
                None => Ok(Vec::new()),
            },
            _ => continue,
        };
        match res {
            Ok(parts) if !parts.is_empty() => {
                let name = if *t == "cmdlinepart" {
                    "cmdlinepart"
                } else {
                    "ofpart"
                };
                return Ok(Some((name, parts)));
            }
            Ok(_) => {}
            Err(e) => err = Some(e),
        }
    }
    match err {
        Some(e) => Err(e),
        None => Ok(None),
    }
}

/// `mtd_device_parse_register()`: publish `master` with its
/// partitions. Parsers run in `types` order ([`DEFAULT_PART_TYPES`]
/// when `None`); with no parsed partitions `fallback` (the driver's
/// static table) is used; with neither, `master` itself is
/// registered. Returns the registered devices.
pub fn device_parse_register(
    master: &Arc<MtdInfo>,
    types: Option<&[&str]>,
    data: &ParserData<'_>,
    fallback: &[MtdPartition],
) -> Result<Vec<Arc<MtdInfo>>, MtdError> {
    // mtd_otp_nvmem_add() comes first, on the master.
    crate::nvmem::mtd_otp_nvmem_add(master)?;
    let r = parse_and_add(master, types, data, fallback);
    if r.is_err() {
        crate::nvmem::mtd_otp_nvmem_remove(master);
    }
    r
}

/// The partition and device half of [`device_parse_register`].
fn parse_and_add(
    master: &Arc<MtdInfo>,
    types: Option<&[&str]>,
    data: &ParserData<'_>,
    fallback: &[MtdPartition],
) -> Result<Vec<Arc<MtdInfo>>, MtdError> {
    let types = types.unwrap_or(DEFAULT_PART_TYPES);
    let parsed = match parse_partitions(master, types, data) {
        Ok(p) => p,
        Err(e) => {
            narf_console::klog!(
                "mtd: {}: partition parse failed (errno {}), using the fallback layout",
                master.name(),
                e.errno()
            );
            None
        }
    };
    if let Some((parser, parts)) = parsed {
        narf_console::klog!(
            "mtd: {} {} partitions found on MTD device {}",
            parts.len(),
            parser,
            master.name()
        );
        return add_partitions(master, &parts);
    }
    if !fallback.is_empty() {
        return add_partitions(master, fallback);
    }
    registry::add_device(master)?;
    Ok(alloc::vec![master.clone()])
}

/// `mtd_device_unregister()`: remove `master`'s partitions, then the
/// master itself if it was registered.
pub fn device_unregister(master: &Arc<MtdInfo>) -> Result<(), MtdError> {
    crate::nvmem::mtd_otp_nvmem_remove(master);
    del_partitions(master);
    if master.index() >= 0 {
        registry::del_device(master)?;
    }
    Ok(())
}

/// `"<offset>-<end> : "name""`, the line `allocate_partition()`
/// prints; exposed for diagnostics and tests.
pub fn describe(child: &MtdInfo) -> String {
    format!(
        "{:#014x}-{:#014x} : \"{}\"",
        child.offset_in_parent(),
        child.offset_in_parent() + child.size(),
        child.name()
    )
}
