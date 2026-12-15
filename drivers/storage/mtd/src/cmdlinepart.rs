// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright © 2002 SYSGO Real-Time Solutions GmbH
// Copyright © 2002-2010 David Woodhouse <dwmw2@infradead.org>
// Linux sources for portions of this file:
// - drivers/mtd/parsers/cmdlinepart.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/parsers/cmdlinepart.c
//   Original authors: SYSGO Real-Time Solutions GmbH, David Woodhouse
// - lib/cmdline.c memparse() (GPL-2.0-only): the size-suffix grammar.
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! `cmdlinepart`: partition tables from the `mtdparts=` boot
//! parameter.
//!
//! ```text
//! mtdparts=<mtddef>[;<mtddef>]
//! <mtddef>  := <mtd-id>:<partdef>[,<partdef>]
//! <partdef> := <size>[@<offset>][<name>][ro][lk][slc]
//! <mtd-id>  := the master device's name (mtd->name)
//! <size>    := memsize (K/M/G/T/P/E suffixes) or "-" for the rest
//! <offset>  := memsize; omitted means "right after the previous one"
//! <name>    := '(' NAME ')'
//! ```
//!
//! Example: `mtdparts=edb7312-nor:256k(ARMboot)ro,-(root);edb7312-nand:-(home)`.
//!
//! Behaviour follows `cmdlinepart.c`: the last `:` before any `(`
//! separates the id (ids may contain `:`), a zero size is an error, a
//! fill-up (`-`) partition must be last, unnamed partitions are
//! `Partition_NNN`, a partition running past the device is truncated
//! and a zero-sized result is skipped, and when an id is defined twice
//! the later definition wins.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::partitions::MtdPartition;
use crate::{MtdError, MtdInfo, MTD_POWERUP_LOCK, MTD_SLC_ON_MLC_EMULATION, MTD_WRITEABLE};

/// `SIZE_REMAINING`: the `-` size.
pub const SIZE_REMAINING: u64 = u64::MAX;
/// `OFFSET_CONTINUOUS`: no `@offset` given.
pub const OFFSET_CONTINUOUS: u64 = u64::MAX;

/// One parsed `<partdef>` before it is fitted to a device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CmdlinePart {
    /// Name (`Partition_NNN` when none was given).
    pub name: String,
    /// Size, or [`SIZE_REMAINING`].
    pub size: u64,
    /// Offset, or [`OFFSET_CONTINUOUS`].
    pub offset: u64,
    /// `MTD_WRITEABLE` (`ro`) and `MTD_POWERUP_LOCK` (`lk`).
    pub mask_flags: u32,
    /// `MTD_SLC_ON_MLC_EMULATION` (`slc`).
    pub add_flags: u32,
}

/// One parsed `<mtddef>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CmdlineMtd {
    /// The master device name the definition applies to.
    pub mtd_id: String,
    /// Its partitions, in command-line order.
    pub parts: Vec<CmdlinePart>,
}

/// Why a `mtdparts=` string was refused (`-EINVAL` in Linux, with
/// the `pr_err` text as the variant).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CmdlineError {
    /// `no mtd-id`.
    NoMtdId,
    /// `partition has size 0`.
    ZeroSize,
    /// `no closing ) found in partition name`.
    UnclosedName,
    /// `no partitions allowed after a fill-up partition`.
    PartAfterFillUp,
    /// `bad character after partition`.
    BadCharacter,
}

/// `memparse()`: a number in C notation (`0x` hex, leading-`0`
/// octal, else decimal) with an optional K/M/G/T/P/E suffix (either
/// case). Returns the value and the unparsed rest; no digits yields
/// `0` and the input unchanged, like `simple_strtoull`.
pub fn memparse(s: &str) -> (u64, &str) {
    let b = s.as_bytes();
    let (radix, mut i) = if b.len() >= 2
        && b[0] == b'0'
        && (b[1] | 0x20) == b'x'
        && b.len() > 2
        && b[2].is_ascii_hexdigit()
    {
        (16u64, 2usize)
    } else if !b.is_empty() && b[0] == b'0' {
        (8, 0)
    } else {
        (10, 0)
    };
    let mut v: u64 = 0;
    while i < b.len() {
        let d = match b[i] {
            c @ b'0'..=b'9' => (c - b'0') as u64,
            c @ b'a'..=b'f' => (c - b'a' + 10) as u64,
            c @ b'A'..=b'F' => (c - b'A' + 10) as u64,
            _ => break,
        };
        if d >= radix {
            break;
        }
        v = v.wrapping_mul(radix).wrapping_add(d);
        i += 1;
    }
    let shift = match b.get(i).map(|c| c | 0x20) {
        Some(b'e') => 60,
        Some(b'p') => 50,
        Some(b't') => 40,
        Some(b'g') => 30,
        Some(b'm') => 20,
        Some(b'k') => 10,
        _ => 0,
    };
    if shift != 0 {
        v = v.wrapping_shl(shift);
        i += 1;
    }
    (v, &s[i..])
}

/// `newpart()` for one `<mtddef>`'s partition list. Returns the parts
/// and the rest of the string after the last one.
fn parse_parts(mut s: &str) -> Result<(Vec<CmdlinePart>, &str), CmdlineError> {
    let mut parts = Vec::new();
    loop {
        let size = if let Some(rest) = s.strip_prefix('-') {
            s = rest;
            SIZE_REMAINING
        } else {
            let (v, rest) = memparse(s);
            if v == 0 {
                return Err(CmdlineError::ZeroSize);
            }
            s = rest;
            v
        };
        let mut offset = OFFSET_CONTINUOUS;
        if let Some(rest) = s.strip_prefix('@') {
            let (v, rest) = memparse(rest);
            offset = v;
            s = rest;
        }
        let name = if let Some(rest) = s.strip_prefix('(') {
            let close = rest.find(')').ok_or(CmdlineError::UnclosedName)?;
            let name = String::from(&rest[..close]);
            s = &rest[close + 1..];
            name
        } else {
            format!("Partition_{:03}", parts.len())
        };
        let (mut mask_flags, mut add_flags) = (0, 0);
        if let Some(rest) = s.strip_prefix("ro") {
            mask_flags |= MTD_WRITEABLE;
            s = rest;
        }
        if let Some(rest) = s.strip_prefix("lk") {
            mask_flags |= MTD_POWERUP_LOCK;
            s = rest;
        }
        if let Some(rest) = s.strip_prefix("slc") {
            add_flags |= MTD_SLC_ON_MLC_EMULATION;
            s = rest;
        }
        parts.push(CmdlinePart {
            name,
            size,
            offset,
            mask_flags,
            add_flags,
        });
        match s.strip_prefix(',') {
            Some(rest) => {
                if size == SIZE_REMAINING {
                    return Err(CmdlineError::PartAfterFillUp);
                }
                s = rest;
            }
            None => return Ok((parts, s)),
        }
    }
}

/// `mtdpart_setup_real()`: parse a whole `mtdparts=` value.
pub fn parse(mut s: &str) -> Result<Vec<CmdlineMtd>, CmdlineError> {
    let mut out = Vec::new();
    loop {
        // The id ends at the last ':' of this definition, not counting
        // anything inside a partition name.
        let seg_end = s.find(';').unwrap_or(s.len());
        let id_scope_end = s[..seg_end].find('(').unwrap_or(seg_end);
        let colon = s[..id_scope_end].rfind(':').ok_or(CmdlineError::NoMtdId)?;
        let mtd_id = String::from(&s[..colon]);
        let (parts, rest) = parse_parts(&s[colon + 1..])?;
        out.push(CmdlineMtd { mtd_id, parts });
        if rest.is_empty() {
            return Ok(out);
        }
        s = rest.strip_prefix(';').ok_or(CmdlineError::BadCharacter)?;
    }
}

/// `parse_cmdline_partitions()`: fit the definition for `mtd_id` to a
/// device of `master_size` bytes. Continuous offsets follow the
/// previous partition, `-` takes the rest, partitions past the end
/// are truncated and zero-sized ones dropped. `None` when no
/// definition names `mtd_id`.
pub fn resolve(defs: &[CmdlineMtd], mtd_id: &str, master_size: u64) -> Option<Vec<MtdPartition>> {
    // Linux keeps definitions on a list it pushes to the front of, so
    // a repeated id resolves to the last one given.
    let def = defs.iter().rev().find(|d| d.mtd_id == mtd_id)?;
    let mut out = Vec::new();
    let mut offset = 0u64;
    for p in &def.parts {
        if p.offset != OFFSET_CONTINUOUS {
            offset = p.offset;
        }
        let mut size = if p.size == SIZE_REMAINING {
            master_size.saturating_sub(offset)
        } else {
            p.size
        };
        if offset.saturating_add(size) > master_size {
            narf_console::klog!(
                "mtd: {}: partitioning exceeds flash size, truncating",
                def.mtd_id
            );
            size = master_size.saturating_sub(offset);
        }
        let start = offset;
        offset = offset.saturating_add(size);
        if size == 0 {
            narf_console::klog!("mtd: {}: skipping zero sized partition", def.mtd_id);
            continue;
        }
        out.push(MtdPartition {
            name: p.name.clone(),
            offset: start,
            size,
            mask_flags: p.mask_flags,
            add_flags: p.add_flags,
        });
    }
    Some(out)
}

/// The `cmdlinepart` parser for `master`: `mtdparts` when given, else
/// the kernel command line's `mtdparts=` value. `Ok(empty)` when there
/// is no definition for this device.
pub fn parse_for(master: &MtdInfo, mtdparts: Option<&str>) -> Result<Vec<MtdPartition>, MtdError> {
    let text = match mtdparts {
        Some(t) => t,
        None => match narf_boot::args().value("mtdparts") {
            Some(t) => t,
            None => return Ok(Vec::new()),
        },
    };
    let defs = parse(text).map_err(|e| {
        narf_console::klog!("mtd: invalid mtdparts= ({:?})", e);
        MtdError::Invalid
    })?;
    Ok(resolve(&defs, master.name(), master.size()).unwrap_or_default())
}
