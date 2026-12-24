// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The platform half of `amdgpu_device_get_pcie_info` (`amdgpu_device.c`)
//! and what `smu_smc_hw_setup` makes of it: the CAIL platform link-speed
//! and link-width masks, reduced to the `pcie_gen` / `pcie_width` arguments
//! of `smu_update_pcie_parameters`, and whether `PP_PCIE_DPM_MASK` survives
//! `amdgpu_device_pcie_dynamic_switching_supported`.
//!
//! The partner is the first upstream bridge that is not part of the GPU's
//! own switch (vendor ATI, `amdgpu_device_partner_bandwidth`) when dynamic
//! switching is supported, else the narrowest negotiated link up to the
//! root (`pcie_bandwidth_available`). A GPU on a root bus gets
//! `AMDGPU_DEFAULT_PCIE_GEN_MASK` / `AMDGPU_DEFAULT_PCIE_MLW_MASK`.
//! `amdgpu.pcie_gen_cap` / `amdgpu.pcie_lane_cap` are not implemented: the
//! masks always come from the platform.
use narf_bus::{pci_link, BusDevice};

/// `PCI_VENDOR_ID_ATI`: the GPU's own upstream/downstream switch ports.
const ATI: u16 = 0x1002; // linux: PCI_VENDOR_ID_ATI

// amd_pcie.h platform (chipset) bits.
pub const LINK_SPEED_GEN1: u32 = 0x0001_0000; // linux: CAIL_PCIE_LINK_SPEED_SUPPORT_GEN1
pub const LINK_SPEED_GEN2: u32 = 0x0002_0000; // linux: CAIL_PCIE_LINK_SPEED_SUPPORT_GEN2
pub const LINK_SPEED_GEN3: u32 = 0x0004_0000; // linux: CAIL_PCIE_LINK_SPEED_SUPPORT_GEN3
pub const LINK_SPEED_GEN4: u32 = 0x0008_0000; // linux: CAIL_PCIE_LINK_SPEED_SUPPORT_GEN4
pub const LINK_SPEED_GEN5: u32 = 0x0010_0000; // linux: CAIL_PCIE_LINK_SPEED_SUPPORT_GEN5
pub const LINK_WIDTH_X1: u32 = 0x0001_0000; // linux: CAIL_PCIE_LINK_WIDTH_SUPPORT_X1
pub const LINK_WIDTH_X2: u32 = 0x0002_0000; // linux: CAIL_PCIE_LINK_WIDTH_SUPPORT_X2
pub const LINK_WIDTH_X4: u32 = 0x0004_0000; // linux: CAIL_PCIE_LINK_WIDTH_SUPPORT_X4
pub const LINK_WIDTH_X8: u32 = 0x0008_0000; // linux: CAIL_PCIE_LINK_WIDTH_SUPPORT_X8
pub const LINK_WIDTH_X12: u32 = 0x0010_0000; // linux: CAIL_PCIE_LINK_WIDTH_SUPPORT_X12
pub const LINK_WIDTH_X16: u32 = 0x0020_0000; // linux: CAIL_PCIE_LINK_WIDTH_SUPPORT_X16
pub const LINK_WIDTH_X32: u32 = 0x0040_0000; // linux: CAIL_PCIE_LINK_WIDTH_SUPPORT_X32
/// The platform bits of `AMDGPU_DEFAULT_PCIE_GEN_MASK` (chipset Gen1/2).
pub const DEFAULT_GEN_MASK: u32 = LINK_SPEED_GEN1 | LINK_SPEED_GEN2;
/// `AMDGPU_DEFAULT_PCIE_MLW_MASK`: x1/x2/x4/x8/x16.
pub const DEFAULT_MLW_MASK: u32 =
    LINK_WIDTH_X1 | LINK_WIDTH_X2 | LINK_WIDTH_X4 | LINK_WIDTH_X8 | LINK_WIDTH_X16;

/// What the SMU init takes from the platform's PCIe link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    /// `smu_smc_hw_setup`'s `pcie_gen` (0..=4 for Gen1..Gen5).
    pub gen: u8,
    /// `pcie_width` (1..=7 for x1..x32; 0 when no width bit is set).
    pub width: u8,
    /// `adev->pm.pp_feature & PP_PCIE_DPM_MASK` (default mask, then
    /// cleared without dynamic switching): link DPM is allowed.
    pub dpm: bool,
}

/// `amdgpu_device_pcie_dynamic_switching_supported`: an eGPU always may
/// switch; otherwise not on an Intel host (`CONFIG_X86` only).
pub const fn dynamic_switching_supported(removable: bool, intel_host: bool) -> bool {
    removable || !intel_host
}

/// `amdgpu_device_get_pcie_info`'s platform speed bits for the partner's
/// `enum pci_bus_speed`.
pub const fn platform_gen_mask(speed: u8) -> u32 {
    match speed {
        pci_link::PCI_SPEED_UNKNOWN => LINK_SPEED_GEN1 | LINK_SPEED_GEN2,
        pci_link::PCIE_SPEED_32_0GT => {
            LINK_SPEED_GEN1 | LINK_SPEED_GEN2 | LINK_SPEED_GEN3 | LINK_SPEED_GEN4 | LINK_SPEED_GEN5
        }
        pci_link::PCIE_SPEED_16_0GT => {
            LINK_SPEED_GEN1 | LINK_SPEED_GEN2 | LINK_SPEED_GEN3 | LINK_SPEED_GEN4
        }
        pci_link::PCIE_SPEED_8_0GT => LINK_SPEED_GEN1 | LINK_SPEED_GEN2 | LINK_SPEED_GEN3,
        pci_link::PCIE_SPEED_5_0GT => LINK_SPEED_GEN1 | LINK_SPEED_GEN2,
        _ => LINK_SPEED_GEN1,
    }
}

/// `amdgpu_device_get_pcie_info`'s platform width bits for the partner's
/// `enum pcie_link_width`; a width outside the table sets none.
pub const fn platform_mlw_mask(width: u8) -> u32 {
    let x16_down = LINK_WIDTH_X16 | LINK_WIDTH_X12 | LINK_WIDTH_X8 | LINK_WIDTH_X4;
    match width {
        pci_link::PCIE_LNK_WIDTH_UNKNOWN => DEFAULT_MLW_MASK,
        32 => LINK_WIDTH_X32 | x16_down | LINK_WIDTH_X2 | LINK_WIDTH_X1,
        16 => x16_down | LINK_WIDTH_X2 | LINK_WIDTH_X1,
        12 => LINK_WIDTH_X12 | LINK_WIDTH_X8 | LINK_WIDTH_X4 | LINK_WIDTH_X2 | LINK_WIDTH_X1,
        8 => LINK_WIDTH_X8 | LINK_WIDTH_X4 | LINK_WIDTH_X2 | LINK_WIDTH_X1,
        4 => LINK_WIDTH_X4 | LINK_WIDTH_X2 | LINK_WIDTH_X1,
        2 => LINK_WIDTH_X2 | LINK_WIDTH_X1,
        1 => LINK_WIDTH_X1,
        _ => 0,
    }
}

/// `smu_smc_hw_setup`: the highest platform speed bit as `pcie_gen`.
pub const fn smu_gen(gen_mask: u32) -> u8 {
    if gen_mask & LINK_SPEED_GEN5 != 0 {
        4
    } else if gen_mask & LINK_SPEED_GEN4 != 0 {
        3
    } else if gen_mask & LINK_SPEED_GEN3 != 0 {
        2
    } else if gen_mask & LINK_SPEED_GEN2 != 0 {
        1
    } else {
        0
    }
}

/// `smu_smc_hw_setup`: the widest platform width bit as `pcie_width`.
pub const fn smu_width(mlw_mask: u32) -> u8 {
    if mlw_mask & LINK_WIDTH_X32 != 0 {
        7
    } else if mlw_mask & LINK_WIDTH_X16 != 0 {
        6
    } else if mlw_mask & LINK_WIDTH_X12 != 0 {
        5
    } else if mlw_mask & LINK_WIDTH_X8 != 0 {
        4
    } else if mlw_mask & LINK_WIDTH_X4 != 0 {
        3
    } else if mlw_mask & LINK_WIDTH_X2 != 0 {
        2
    } else if mlw_mask & LINK_WIDTH_X1 != 0 {
        1
    } else {
        0
    }
}

/// `amdgpu_device_partner_bandwidth` with dynamic switching: the speed and
/// width caps of the first upstream bridge (nearest first: vendor, speed
/// cap, width cap) outside the GPU's own switch; unknown when none.
pub fn switching_partner(bridges: impl IntoIterator<Item = (u16, u8, u8)>) -> (u8, u8) {
    bridges
        .into_iter()
        .find(|(vendor, _, _)| *vendor != ATI)
        .map_or(
            (
                pci_link::PCI_SPEED_UNKNOWN,
                pci_link::PCIE_LNK_WIDTH_UNKNOWN,
            ),
            |(_, speed, width)| (speed, width),
        )
}

/// The SMU's PCIe inputs from the platform facts: `root_bus`
/// (`pci_is_root_bus`, never passthrough here), `dynamic` switching and the
/// partner's speed and width.
pub const fn caps(root_bus: bool, dynamic: bool, partner: (u8, u8)) -> Caps {
    let (gen, mlw) = if root_bus {
        (DEFAULT_GEN_MASK, DEFAULT_MLW_MASK)
    } else {
        (platform_gen_mask(partner.0), platform_mlw_mask(partner.1))
    };
    Caps {
        gen: smu_gen(gen),
        width: smu_width(mlw),
        dpm: dynamic,
    }
}

#[cfg(target_arch = "x86_64")]
fn intel_host() -> bool {
    use narf_arch::x86_64::microcode::{vendor, Vendor};
    vendor() == Vendor::Intel
}
/// `amdgpu_device_pcie_dynamic_switching_supported` is `CONFIG_X86` only.
#[cfg(not(target_arch = "x86_64"))]
fn intel_host() -> bool {
    false
}

/// [`caps`] for `device`. NARF marks no PCI device removable (no
/// Thunderbolt/USB4 PCIe tunnels) and detects no passthrough.
pub fn for_device(device: &BusDevice) -> Caps {
    // linux: n/a (dev_is_removable: NARF marks no PCI device removable)
    let dynamic = dynamic_switching_supported(false, intel_host());
    let Some(parent) = narf_bus::pci::upstream_bridge(device) else {
        return caps(true, dynamic, (0, 0));
    };
    let partner = if dynamic {
        let mut bridges = alloc::vec::Vec::new();
        let mut next = Some(parent);
        // A bus number bounds the depth.
        for _ in 0..256 {
            let Some(bridge) = next else { break };
            bridges.push((
                bridge.id.vendor,
                pci_link::speed_cap(&bridge),
                pci_link::width_cap(&bridge),
            ));
            if bridge.id.vendor != ATI {
                break;
            }
            next = narf_bus::pci::upstream_bridge(&bridge);
        }
        switching_partner(bridges)
    } else {
        pci_link::bandwidth_available(device)
    };
    caps(false, dynamic, partner)
}

/// [`for_device`] for the bound GPU; the root-bus defaults when none is.
pub fn current() -> Caps {
    match crate::amdgpu::pci_device() {
        Some(device) => for_device(&device),
        None => caps(
            true,
            dynamic_switching_supported(false, intel_host()),
            (0, 0),
        ),
    }
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// The CAIL masks and SMU arguments for every partner `amdgpu_device_
    /// get_pcie_info` distinguishes; the RX 6750 XT host (Gen4 x16 Ryzen
    /// root port above the GPU's own ATI switch) gives Gen4 (3), x16 (6).
    fn pcie_info_platform_caps_follow_amdgpu_device_get_pcie_info() -> TestResult {
        use pci_link::*;
        let gen = |speed| smu_gen(platform_gen_mask(speed));
        if gen(PCI_SPEED_UNKNOWN) != 1
            || gen(PCIE_SPEED_64_0GT) != 0
            || gen(PCIE_SPEED_32_0GT) != 4
            || gen(PCIE_SPEED_16_0GT) != 3
            || gen(PCIE_SPEED_8_0GT) != 2
            || gen(PCIE_SPEED_5_0GT) != 1
            || gen(PCIE_SPEED_2_5GT) != 0
        {
            return TestResult::Fail("platform speed to pcie_gen");
        }
        let width = |lanes| smu_width(platform_mlw_mask(lanes));
        if width(PCIE_LNK_WIDTH_UNKNOWN) != 6
            || width(32) != 7
            || width(16) != 6
            || width(12) != 5
            || width(8) != 4
            || width(4) != 3
            || width(2) != 2
            || width(1) != 1
            || width(3) != 0
        {
            return TestResult::Fail("platform width to pcie_width");
        }
        // Dynamic switching: skip the GPU's own switch ports.
        let host = switching_partner([
            (0x1002, PCIE_SPEED_16_0GT, 16),
            (0x1002, PCIE_SPEED_16_0GT, 16),
            (0x1022, PCIE_SPEED_16_0GT, 16),
        ]);
        if caps(false, true, host)
            != (Caps {
                gen: 3,
                width: 6,
                dpm: true,
            })
            || switching_partner([(0x1002, PCIE_SPEED_16_0GT, 16)])
                != (PCI_SPEED_UNKNOWN, PCIE_LNK_WIDTH_UNKNOWN)
            || caps(false, true, (PCI_SPEED_UNKNOWN, PCIE_LNK_WIDTH_UNKNOWN))
                != (Caps {
                    gen: 1,
                    width: 6,
                    dpm: true,
                })
        {
            return TestResult::Fail("amdgpu_device_partner_bandwidth");
        }
        // Root bus (an APU or a GPU without a bridge): the default masks.
        if caps(true, true, (PCIE_SPEED_32_0GT, 32))
            != (Caps {
                gen: 1,
                width: 6,
                dpm: true,
            })
        {
            return TestResult::Fail("root bus defaults");
        }
        // An Intel host (not removable) clears PP_PCIE_DPM_MASK.
        if dynamic_switching_supported(false, true)
            || !dynamic_switching_supported(true, true)
            || !dynamic_switching_supported(false, false)
        {
            return TestResult::Fail("amdgpu_device_pcie_dynamic_switching_supported");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/navi22-power",
        pcie_info_platform_caps_follow_amdgpu_device_get_pcie_info
    );
}
