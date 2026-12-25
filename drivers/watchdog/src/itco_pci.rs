// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// SPDX-FileCopyrightText: Copyright (c) 2011 Extreme Engineering Solution, Inc.
// Derived work from Linux: https://github.com/torvalds/linux/blob/v6.8/drivers/mfd/lpc_ich.c
// and https://github.com/torvalds/linux/blob/v6.8/drivers/i2c/busses/i2c-i801.c
// Modified 2026-12-22: rewritten in Rust; only what locates NO_REBOOT.
// Linux kernel credits: see LICENSES.md.

//! Which chipset the TCO timer sits in, and so where its NO_REBOOT bit is.

use narf_bus::{BusDevice, BusDeviceCap, MmioRegion};
use narf_capabilities::{Cap, Write};
use narf_memory::ioremap::{ioremap, MmioAttrs};

use crate::itco::NoReboot;

/// LPC bridges with TCO version 2, as inclusive ranges: the 215 ids that
/// `lpc_ich_ids` maps to a chipset with `iTCO_version = 2` (ICH6 to the
/// 9 series and their server parts).
const LPC_V2: [(u16, u16); 37] = [
    (0x1C41, 0x1C5F),
    (0x1D40, 0x1D41),
    (0x1E40, 0x1E5F),
    (0x2310, 0x2310),
    (0x2390, 0x2390),
    (0x2640, 0x2642),
    (0x2670, 0x267F),
    (0x27B0, 0x27B0),
    (0x27B8, 0x27B9),
    (0x27BC, 0x27BD),
    (0x2810, 0x2812),
    (0x2814, 0x2815),
    (0x2912, 0x2912),
    (0x2914, 0x2914),
    (0x2916, 0x2919),
    (0x3A14, 0x3A14),
    (0x3A16, 0x3A16),
    (0x3A18, 0x3A18),
    (0x3A1A, 0x3A1A),
    (0x3B00, 0x3B03),
    (0x3B06, 0x3B0B),
    (0x3B0D, 0x3B0D),
    (0x3B0F, 0x3B0F),
    (0x3B12, 0x3B12),
    (0x3B14, 0x3B14),
    (0x3B16, 0x3B16),
    (0x5031, 0x5031),
    (0x8C40, 0x8C5F),
    (0x8CC1, 0x8CC4),
    (0x8CC6, 0x8CC6),
    (0x8D40, 0x8D5F),
    (0x9C40, 0x9C47),
    (0x9CC1, 0x9CC3),
    (0x9CC5, 0x9CC7),
    (0x9CC9, 0x9CC9),
    (0xA1C1, 0xA1C7),
    (0xA242, 0xA243),
];

/// SMBus functions with TCO version 6: `FEATURE_TCO_CNL` of `i801_ids`
/// (Cannon Lake and later).
const SMBUS_V6: [u16; 20] = [
    0x02A3, 0x06A3, 0x18DF, 0x1BC9, 0x34A3, 0x38A3, 0x43A3, 0x4B23, 0x4DA3, 0x51A3, 0x54A3, 0x5796,
    0x7A23, 0x7AA3, 0x7E22, 0x7F23, 0x9DA3, 0xA0A3, 0xA323, 0xAE22,
];

/// LPC configuration: Root Complex Base Address, bit 0 = enabled.
const RCBA: u16 = 0xF0;
/// General Control and Status, in the chipset configuration registers.
const GCS: u64 = 0x3410;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Version {
    V2,
    V6,
}

pub(crate) fn version(vendor: u16, device: u16) -> Option<Version> {
    if vendor != 0x8086 {
        None
    } else if SMBUS_V6.contains(&device) {
        Some(Version::V6)
    } else if LPC_V2.iter().any(|&(a, z)| (a..=z).contains(&device)) {
        Some(Version::V2)
    } else {
        None
    }
}

/// The NO_REBOOT bit of this machine's chipset, or `None` for one whose bit
/// this driver cannot reach.
pub(crate) fn no_reboot() -> Option<NoReboot> {
    narf_bus::devices()
        .iter()
        .find_map(|d| Some((version(d.id.vendor, d.id.device)?, d)))
        .and_then(|(v, d)| match v {
            Version::V6 => Some(NoReboot::Control),
            Version::V2 => gcs(d).map(NoReboot::Gcs),
        })
}

/// `lpc_ich_init_wdt`, the version 2 part.
fn gcs(lpc: &BusDevice) -> Option<MmioRegion> {
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let rcba = narf_bus::pci::read_config32(&cap, lpc, RCBA).ok()?;
    if rcba & 1 == 0 || rcba == u32::MAX {
        return None;
    }
    let phys = u64::from(rcba & 0xFFFF_C000) + GCS;
    // SAFETY: the chipset decodes its own registers here while the enable
    // bit is set; nothing else in the kernel writes GCS.
    let map = unsafe { ioremap(phys, 4, MmioAttrs::Device) }.ok()?;
    Some(MmioRegion {
        phys: narf_memory::PhysAddr::new(phys),
        virt: map.va(),
        len: 4,
        kind: narf_bus::BarKind::Mmio32 {
            prefetchable: false,
        },
    })
}
