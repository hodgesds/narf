// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright © 2006 MontaVista Software Inc.
// Copyright © 2007 David Gibson, IBM Corporation.
// Linux sources for portions of this file:
// - drivers/mtd/parsers/ofpart_core.c (GPL-2.0-or-later):
//   parse_fixed_partitions.
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/parsers/ofpart_core.c
//   Original authors: Vitaly Wool (MontaVista), David Gibson (IBM)
// - Documentation/devicetree/bindings/mtd/partitions/fixed-partitions.yaml
// Modified for NARF (Rust rewrite over narf-firmware-fdt). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! `ofpart`: partitions described in the devicetree.
//!
//! Two layouts, as `parse_fixed_partitions()` reads them:
//!
//! - **Dedicated** (the current binding): a `partitions` child of the
//!   flash node with `compatible = "fixed-partitions"`, whose children
//!   are the partitions. A `partitions` node with another compatible
//!   belongs to some other parser and yields nothing here. A child
//!   without `reg` fails the whole table.
//! - **Legacy**: no `partitions` child; partitions are the flash
//!   node's direct children that have no `compatible`. Children
//!   without `reg` are skipped, and a parent with `#size-cells = <0>`
//!   is read as `<1>` (the old U-Boot-fixup workaround).
//!
//! Each partition takes `reg = <offset size>` in its parent's cells,
//! its name from `label` or else the node name without its unit
//! address, `read-only` → mask `MTD_WRITEABLE`, `lock` → mask
//! `MTD_POWERUP_LOCK`, `slc-mode` → add `MTD_SLC_ON_MLC_EMULATION`.

use alloc::string::String;
use alloc::vec::Vec;

use narf_firmware_fdt::{Cells, Path};

use crate::partitions::MtdPartition;
use crate::{MtdError, MTD_POWERUP_LOCK, MTD_SLC_ON_MLC_EMULATION, MTD_WRITEABLE};

/// `compatible` values of a dedicated `partitions` node this parser
/// owns (`parse_ofpart_match_table`, without the vendor quirk tables).
pub const FIXED_PARTITIONS_COMPATIBLE: &[&str] = &["fixed-partitions"];

fn path_string(path: &Path<'_>) -> String {
    let mut p = String::new();
    for i in 0..path.depth() as usize {
        p.push('/');
        p.push_str(path.segment(i).unwrap_or(""));
    }
    if p.is_empty() {
        p.push('/');
    }
    p
}

fn is_under(path: &str, parent: &str) -> bool {
    let parent = parent.trim_end_matches('/');
    path.len() > parent.len() + 1
        && path.starts_with(parent)
        && path.as_bytes()[parent.len()] == b'/'
        && !path[parent.len() + 1..].contains('/')
}

#[derive(Debug)]
struct Child {
    name: String,
    reg: Option<Vec<u8>>,
    cells: Cells,
    label: Option<String>,
    has_compatible: bool,
    read_only: bool,
    lock: bool,
    slc: bool,
}

/// Partitions for the flash node at `node_path` in `blob`. `Ok(empty)`
/// when the node has none this parser understands; `Err(Invalid)` for
/// a malformed dedicated table.
pub fn parse(blob: &[u8], node_path: &str) -> Result<Vec<MtdPartition>, MtdError> {
    let node_path = node_path.trim_end_matches('/');
    let parts_path = alloc::format!("{node_path}/partitions");
    let mut node_found = false;
    let mut dedicated: Option<bool> = None; // Some(compatible matched)
    let mut direct: Vec<Child> = Vec::new();
    let mut in_parts: Vec<Child> = Vec::new();

    narf_firmware_fdt::walk_with_cells(blob, |path, props, cells| {
        let p = path_string(path);
        if p == node_path {
            node_found = true;
            return;
        }
        if p == parts_path {
            let mut matched = false;
            for (name, value) in props {
                if name == "compatible" {
                    narf_firmware_fdt::for_each_compatible_string(value, |c| {
                        matched |= FIXED_PARTITIONS_COMPATIBLE.contains(&c);
                    });
                }
            }
            dedicated = Some(matched);
            return;
        }
        let target = if is_under(&p, &parts_path) {
            &mut in_parts
        } else if is_under(&p, node_path) {
            &mut direct
        } else {
            return;
        };
        let seg = path.last_segment();
        let mut child = Child {
            name: String::from(seg.split('@').next().unwrap_or(seg)),
            reg: None,
            cells,
            label: None,
            has_compatible: false,
            read_only: false,
            lock: false,
            slc: false,
        };
        for (name, value) in props {
            match name {
                "reg" => child.reg = Some(Vec::from(value)),
                "label" => {
                    let end = value.iter().position(|&b| b == 0).unwrap_or(value.len());
                    if let Ok(s) = core::str::from_utf8(&value[..end]) {
                        child.label = Some(String::from(s));
                    }
                }
                "compatible" => child.has_compatible = true,
                "read-only" => child.read_only = true,
                "lock" => child.lock = true,
                "slc-mode" => child.slc = true,
                _ => {}
            }
        }
        target.push(child);
    });

    if !node_found {
        return Ok(Vec::new());
    }
    let (is_dedicated, children) = match dedicated {
        Some(true) => (true, in_parts),
        // A `partitions` node for another parser.
        Some(false) => return Ok(Vec::new()),
        None => (false, direct),
    };

    let mut out = Vec::new();
    for c in children {
        if !is_dedicated && c.has_compatible {
            continue;
        }
        let Some(reg) = c.reg else {
            if is_dedicated {
                narf_console::klog!(
                    "mtd: ofpart partition {}/{} missing reg property",
                    node_path,
                    c.name
                );
                return Err(MtdError::Invalid);
            }
            continue;
        };
        let mut cells = c.cells;
        if !is_dedicated && cells.size == 0 {
            narf_console::klog!(
                "mtd: ofpart partition {} #size-cells is wrongly set to <0>, assuming <1>",
                c.name
            );
            cells.size = 1;
        }
        if reg.len() != cells.entry_bytes() || cells.address > 2 || cells.size > 2 {
            narf_console::klog!(
                "mtd: ofpart partition {}/{}: error parsing reg property",
                node_path,
                c.name
            );
            return Err(MtdError::Invalid);
        }
        let Some((offset, size)) = cells.read_one_reg(&reg, 0) else {
            return Err(MtdError::Invalid);
        };
        let mut part = MtdPartition::new(c.label.as_deref().unwrap_or(&c.name), offset, size);
        if c.read_only {
            part.mask_flags |= MTD_WRITEABLE;
        }
        if c.lock {
            part.mask_flags |= MTD_POWERUP_LOCK;
        }
        if c.slc {
            part.add_flags |= MTD_SLC_ON_MLC_EMULATION;
        }
        out.push(part);
    }
    Ok(out)
}
