// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2001-2010 David Woodhouse <dwmw2@infradead.org>
// Copyright (C) 2006 MontaVista Software Inc.
// Linux sources for portions of this file:
// - drivers/mtd/maps/physmap-core.c (GPL-2.0)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/drivers/mtd/maps/physmap-core.c
//   Original authors: David Woodhouse, Vitaly Wool, MontaVista Software
// - Documentation/devicetree/bindings/mtd/mtd-physmap.yaml
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/Documentation/devicetree/bindings/mtd/mtd-physmap.yaml
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! `physmap`: memory-mapped NOR flash described in the device tree.
//!
//! The `cfi-flash` binding (`mtd-physmap.yaml`) gives one `reg` entry
//! per bank, a required `bank-width` and an optional
//! `linux,mtd-name`. `physmap_flash_probe()` maps each bank, probes it
//! with `cfi_probe`, joins several banks with `mtd_concat_create()`,
//! and publishes the result with `mtd_device_parse_register()`, so
//! `mtdparts=` or a `fixed-partitions` child can split it.
//!
//! Each bank is named `linux,mtd-name` or, without it, the platform
//! device name `<address>.<node name>` (`of_device_make_bus_id()`);
//! the concatenation always takes the platform device name. On QEMU's
//! aarch64 `virt` board that gives one 128 MiB device, `0.flash`, from
//! two 64 MiB banks of two interleaved x16 chips each, as on Linux.
//!
//! The DT match registers when the storage facade is composed, not as
//! an initcall; the bus's DT walk binds the node.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_firmware_fdt as fdt;

use crate::cfi::{self, CfiMap};
use crate::partitions::{self, ParserData};
use crate::{MtdError, MtdInfo};

/// The compatibles this driver binds (`of_flash_match`, CFI entries).
pub const COMPATIBLE: &[&str] = &["cfi-flash"];

/// The DT match name.
pub const DRIVER_NAME: &str = "physmap-flash";

/// What `physmap_flash_of_init()` reads from a flash node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhysmapNode {
    /// `(physical address, size)` of each `reg` bank, translated.
    pub banks: Vec<(u64, u64)>,
    /// `bank-width` in bytes.
    pub bankwidth: u32,
    /// `linux,mtd-name`, when present.
    pub mtd_name: Option<String>,
    /// The platform device name, `<address>.<node name>`.
    pub dev_name: String,
}

impl PhysmapNode {
    /// `info->maps[i].size`: the bank's window rounded down to a power
    /// of two (`BIT(fls64(resource_size) - 1)`).
    pub fn map_size(bank_size: u64) -> u64 {
        if bank_size == 0 {
            0
        } else {
            1u64 << (63 - bank_size.leading_zeros())
        }
    }
}

fn full_path(path: &fdt::Path<'_>) -> String {
    let mut full = String::new();
    for i in 0..path.depth() as usize {
        full.push('/');
        full.push_str(path.segment(i).unwrap_or(""));
    }
    if full.is_empty() {
        full.push('/');
    }
    full
}

/// Parse the `cfi-flash` node at `path`. `Invalid` when it has no
/// `reg` or no usable `bank-width` (Linux: "Can't get bank width from
/// device tree", `-EINVAL`), `NoDevice` when there is no such node.
pub fn parse_node(blob: &[u8], path: &str) -> Result<PhysmapNode, MtdError> {
    let mut found: Option<Result<PhysmapNode, MtdError>> = None;
    fdt::walk_with_translation(blob, |node_path, props, cells, translator| {
        if found.is_some() || full_path(node_path) != path {
            return;
        }
        let mut banks = Vec::new();
        if let Some((_, reg)) = props.into_iter().find(|(n, _)| *n == "reg") {
            let mut i = 0;
            while let Some(bank) = translator.translate_reg(cells, reg, i) {
                banks.push(bank);
                i += 1;
            }
        }
        let bankwidth = fdt::prop_u32(props, "bank-width");
        let mtd_name = fdt::prop_str(props, "linux,mtd-name").map(String::from);
        let node_name = path.rsplit('/').next().unwrap_or("");
        let node_name = node_name.split('@').next().unwrap_or(node_name);
        found = Some(match (banks.first(), bankwidth) {
            (Some(&(addr, _)), Some(bw)) if matches!(bw, 1 | 2 | 4 | 8) => Ok(PhysmapNode {
                dev_name: format!("{addr:x}.{node_name}"),
                banks,
                bankwidth: bw,
                mtd_name,
            }),
            _ => Err(MtdError::Invalid),
        });
    });
    found.unwrap_or(Err(MtdError::NoDevice))
}

/// The part of `physmap_flash_probe()` after mapping: probe each bank
/// in `maps` (one per `node.banks` entry), concatenate several, and
/// register the result with its partitions. Returns the registered
/// devices.
pub fn build(
    node: &PhysmapNode,
    maps: Vec<Arc<dyn CfiMap>>,
    of_node: Option<(&[u8], &str)>,
) -> Result<Vec<Arc<MtdInfo>>, MtdError> {
    if maps.is_empty() || maps.len() != node.banks.len() {
        return Err(MtdError::Invalid);
    }
    let bank_name = node.mtd_name.as_deref().unwrap_or(&node.dev_name);
    let mut mtds = Vec::with_capacity(maps.len());
    for map in maps {
        let mtd = cfi::new_device(bank_name, map).inspect_err(|_| {
            narf_console::klog!("physmap-flash {}: map_probe failed", node.dev_name);
        })?;
        mtds.push(mtd);
    }
    let master = if mtds.len() == 1 {
        mtds.pop().ok_or(MtdError::Invalid)?
    } else {
        crate::concat::create(mtds, &node.dev_name)?
    };
    master.set_dev_parent(&format!("platform/{}", node.dev_name));
    let data = ParserData {
        of_node,
        mtdparts: None,
    };
    partitions::device_parse_register(&master, None, &data, &[])
}

/// The DT probe: map every bank and [`build`] the device.
fn probe_dt(blob: &'static [u8], path: &str) -> Result<(), narf_bus::ProbeError> {
    use narf_bus::ProbeError;

    let node = parse_node(blob, path).map_err(|_| ProbeError::BadDevice)?;
    let mut maps: Vec<Arc<dyn CfiMap>> = Vec::with_capacity(node.banks.len());
    let mut claims = Vec::with_capacity(node.banks.len());
    for &(phys, len) in &node.banks {
        narf_console::klog!(
            "physmap-flash {}: physmap platform flash device: [mem {:#010x}-{:#010x}]",
            node.dev_name,
            phys,
            phys + len.saturating_sub(1)
        );
        let size = PhysmapNode::map_size(len);
        // SAFETY: `[phys, phys + len)` is the flash node's own `reg`
        // window. The mapping is never torn down: the device it backs
        // stays registered for the life of the kernel, like the devm
        // mapping of a bound platform device.
        let claim = unsafe { narf_bus::claim_mmio(phys, size, &node.dev_name) }
            .map_err(|_| ProbeError::Other("physmap-flash: ioremap failed"))?;
        // SAFETY: the mapping covers `size` bytes from `virt` and is
        // kept for good; the bank width was checked by `parse_node`.
        let map = unsafe { cfi::MmioMap::new(claim.region().virt, size, node.bankwidth) };
        maps.push(Arc::new(map));
        claims.push(claim);
    }
    build(&node, maps, Some((blob, path))).map_err(|e| match e {
        MtdError::NoDevice => ProbeError::Other("physmap-flash: no CFI chip found"),
        _ => ProbeError::BadDevice,
    })?;
    for claim in claims {
        claim.keep();
    }
    Ok(())
}

/// Register the `cfi-flash` DT match. Called from the storage facade
/// when it is composed: bus-registry state, not an initcall.
pub fn register_dt_driver() {
    narf_bus::register_dt_driver(narf_bus::DtMatch {
        name: DRIVER_NAME,
        compatible: COMPATIBLE,
        probe: probe_dt,
    });
}
