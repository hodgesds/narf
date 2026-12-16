// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! SMU14 link DPM (FEATURE_DPM_LINK) driver cooperation: the platform PCIe
//! caps Linux derives at probe (`amdgpu_device_get_pcie_info`,
//! drivers/gpu/drm/amd/amdgpu/amdgpu_device.c) and the per-level
//! `PPSMC_MSG_OverridePcieParameters` that `smu_smc_hw_setup`
//! (pm/swsmu/amdgpu_smu.c) sends through `smu_v14_0_2_update_pcie_parameters`
//! (pm/swsmu/smu14/smu_v14_0_2_ppt.c) after the allowed mask and before
//! EnableAllSmuFeatures, so PMFW never trains the link past what the slot
//! offers. Model-tested only: no Navi48 hardware has run this.
use super::*;
use narf_bus::pci_link::{
    PCIE_LNK_WIDTH_UNKNOWN, PCIE_SPEED_16_0GT, PCIE_SPEED_2_5GT, PCIE_SPEED_32_0GT,
    PCIE_SPEED_5_0GT, PCIE_SPEED_64_0GT, PCIE_SPEED_8_0GT, PCI_SPEED_UNKNOWN,
};
use narf_bus::BusDevice;

/// smu_v14_0_2_ppsmc.h `PPSMC_MSG_OverridePcieParameters`.
const MSG_OVERRIDE_PCIE: u32 = 0x20;
/// smu14_driver_if_v14_0.h `NUM_LINK_LEVELS`.
const LINK_LEVELS: usize = 3;
/// `SkuTable_t::PcieGenSpeed`, `PcieLaneCount` and `LclkFreq`: offsets 1136,
/// 1139 and 1142 of `PPTable_t` (checked against the C headers), absolute
/// in the combo table after its 1344-byte header.
const PCIE_GEN_SPEED: usize = DRIVER_BYTES + 1136;
const PCIE_LANE_COUNT: usize = DRIVER_BYTES + 1139;
const LCLK_FREQ: usize = DRIVER_BYTES + 1142;
/// `PCI_VENDOR_ID_ATI`: the switches inside an AMD dGPU.
const VENDOR_ATI: u16 = 0x1002;
/// The PCI Express capability ID.
const CAP_EXP: u8 = 0x10;

/// What `smu_smc_hw_setup` hands `update_pcie_parameters`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcieCaps {
    /// `pcie_gen`: the highest platform (`CAIL_PCIE_LINK_SPEED_SUPPORT_*`)
    /// generation, 0 = Gen1 through 4 = Gen5.
    pub gen: u8,
    /// `pcie_width`: the widest platform (`CAIL_PCIE_LINK_WIDTH_SUPPORT_*`)
    /// width, 1 = x1, 2 = x2, 3 = x4, 4 = x8, 5 = x12, 6 = x16, 7 = x32;
    /// 0 when the partner reports a width outside that set.
    pub width: u8,
    /// `adev->pm.pp_feature & PP_PCIE_DPM_MASK`: set by default
    /// (`amdgpu_pp_feature_mask`), cleared where
    /// `amdgpu_device_pcie_dynamic_switching_supported` is false.
    pub dynamic: bool,
}

/// One function of the device's upstream chain, as Linux reads it: its
/// vendor, Link Capabilities, Link Capabilities 2 (0 below capability
/// version 2, as `pcie_capability_read_dword` reports) and Link Status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    pub vendor: u16,
    pub lnkcap: u32,
    pub lnkcap2: u32,
    pub lnksta: u16,
}
impl Link {
    /// `pcie_get_speed_cap`: `PCIE_LNKCAP2_SLS2SPEED(dev->supported_speeds)`.
    fn speed_cap(self) -> u8 {
        narf_bus::pci_link::sls_to_speed(narf_bus::pci_link::supported_speeds(
            self.lnkcap,
            self.lnkcap2,
        ))
    }
    /// `pcie_get_width_cap`: LNKCAP's Maximum Link Width, or unknown when
    /// LNKCAP reads 0.
    fn width_cap(self) -> u8 {
        if self.lnkcap != 0 {
            ((self.lnkcap >> 4) & 0x3f) as u8
        } else {
            PCIE_LNK_WIDTH_UNKNOWN
        }
    }
}

/// The platform-speed half of `amdgpu_device_get_pcie_info`'s
/// `pcie_gen_mask`, reduced to `pcie_gen` as `smu_smc_hw_setup` does: an
/// unknown partner speed gives GEN1|GEN2, and a speed the ladder does not
/// name (2.5 GT/s, and 64 GT/s, which it predates) GEN1 alone.
pub const fn gen_cap(speed: u8) -> u8 {
    match speed {
        PCI_SPEED_UNKNOWN => 1,
        PCIE_SPEED_32_0GT => 4,
        PCIE_SPEED_16_0GT => 3,
        PCIE_SPEED_8_0GT => 2,
        PCIE_SPEED_5_0GT => 1,
        _ => 0,
    }
}

/// The platform-width half of `pcie_mlw_mask`, reduced to `pcie_width`: an
/// unknown partner width gives `AMDGPU_DEFAULT_PCIE_MLW_MASK` (x1..x16), a
/// width outside the `enum pcie_link_width` ladder no bit at all.
pub const fn width_cap(width: u8) -> u8 {
    match width {
        PCIE_LNK_WIDTH_UNKNOWN => 6,
        32 => 7,
        16 => 6,
        12 => 5,
        8 => 4,
        4 => 3,
        2 => 2,
        1 => 1,
        _ => 0,
    }
}

/// `PCIE_SPEED2MBS_ENC` (drivers/pci/pci.h).
const fn speed_mbs(speed: u8) -> u32 {
    match speed {
        PCIE_SPEED_64_0GT => 64000,
        PCIE_SPEED_32_0GT => 32000 * 128 / 130,
        PCIE_SPEED_16_0GT => 16000 * 128 / 130,
        PCIE_SPEED_8_0GT => 8000 * 128 / 130,
        PCIE_SPEED_5_0GT => 5000 * 8 / 10,
        PCIE_SPEED_2_5GT => 2500 * 8 / 10,
        _ => 0,
    }
}

/// `pcie_bandwidth_available` from the device up: the negotiated speed and
/// width (Link Status) of the narrowest link, a later link winning a tie,
/// and any zero-bandwidth link replacing the running minimum.
fn bandwidth_available(chain: &[Link]) -> (u8, u8) {
    let mut found = (PCI_SPEED_UNKNOWN, PCIE_LNK_WIDTH_UNKNOWN);
    let mut bw = 0;
    for link in chain {
        let speed = narf_bus::pci_link::link_speed(u32::from(link.lnksta));
        let width = ((link.lnksta >> 4) & 0x3f) as u8;
        let next = u32::from(width) * speed_mbs(speed);
        if bw == 0 || next <= bw {
            bw = next;
            found = (speed, width);
        }
    }
    found
}

/// `amdgpu_device_get_pcie_info` followed by `smu_smc_hw_setup`'s
/// reduction, for `chain`: the GPU function first, then each
/// `pci_upstream_bridge` in turn. With no upstream bridge (a root bus) the
/// default masks apply (GEN1|GEN2, x1..x16). Otherwise, with dynamic
/// switching (`amdgpu_device_partner_bandwidth`) the first bridge outside
/// the dGPU's own switches gives its capabilities; without it, the
/// currently negotiated narrowest link of the whole chain does.
pub fn platform_caps(chain: &[Link], dynamic: bool) -> PcieCaps {
    let (speed, width) = match chain {
        [] | [_] => {
            return PcieCaps {
                gen: 1,
                width: 6,
                dynamic,
            }
        }
        [_, upstream @ ..] if dynamic => upstream
            .iter()
            .find(|l| l.vendor != VENDOR_ATI)
            .map_or((PCI_SPEED_UNKNOWN, PCIE_LNK_WIDTH_UNKNOWN), |l| {
                (l.speed_cap(), l.width_cap())
            }),
        _ => bandwidth_available(chain),
    };
    PcieCaps {
        gen: gen_cap(speed),
        width: width_cap(width),
        dynamic,
    }
}

/// `amdgpu_device_pcie_dynamic_switching_supported`: Intel hosts do not
/// change link speed dynamically. Linux exempts removable (eGPU) devices;
/// narf detects none (as runtime PM's `Platform::external`).
#[cfg(target_arch = "x86_64")]
pub fn dynamic_switching_supported() -> bool {
    use narf_arch::x86_64::microcode::{vendor, Vendor};
    vendor() != Vendor::Intel
}
/// The Intel check is `CONFIG_X86` only.
#[cfg(not(target_arch = "x86_64"))]
pub fn dynamic_switching_supported() -> bool {
    true
}

/// Read `device`'s chain for [`platform_caps`]: the function itself, then
/// each registered upstream bridge (`pci_upstream_bridge`), bounded by the
/// bus depth. Config reads that fail count as zero, as
/// `pcie_capability_read_*` reports them.
pub(super) fn read_chain(device: &BusDevice, authority: &Cap<BusDeviceCap, Write>) -> Vec<Link> {
    let read = |dev: &BusDevice, offset: u64| -> u32 {
        u16::try_from(offset)
            .ok()
            .and_then(|offset| narf_bus::pci::read_config32(authority, dev, offset).ok())
            .unwrap_or(0)
    };
    let mut chain = Vec::new();
    let mut next = Some(*device);
    while let Some(dev) = next.take() {
        if chain.len() > 256 {
            break;
        }
        // SAFETY: `dev` is this GPU's own function or a registry-discovered
        // bridge above it; the walker does aligned config reads only.
        let link = match unsafe { narf_bus::pci_cap::find_cap(&dev, CAP_EXP) } {
            Ok(Some(cap)) => {
                let version = (read(&dev, cap) >> 16) & 0xf;
                Link {
                    vendor: dev.id.vendor,
                    lnkcap: read(&dev, cap + 0xc),
                    lnkcap2: if version >= 2 {
                        read(&dev, cap + 0x2c)
                    } else {
                        0
                    },
                    lnksta: (read(&dev, cap + 0x10) >> 16) as u16,
                }
            }
            _ => Link {
                vendor: dev.id.vendor,
                lnkcap: 0,
                lnkcap2: 0,
                lnksta: 0,
            },
        };
        chain.push(link);
        next = narf_bus::pci::upstream_bridge(&dev);
    }
    chain
}

impl<I: Io> Engine<I> {
    /// `smu_v14_0_2_update_pcie_parameters(pcie_gen, pcie_width)`: the
    /// board's link levels (an all-zero level is skipped), then, without
    /// dynamic switching, every level forced to the lower of the caps and
    /// the top level, or else each level above a cap lowered to it; one
    /// OverridePcieParameters (`level << 16 | gen << 8 | lanes`) per level
    /// changed. A refusal fails hw_init, as in Linux.
    pub(super) async fn update_pcie_parameters(&mut self) -> Result<(), Error> {
        let mut table = [(0u8, 0u8); LINK_LEVELS];
        let mut levels = 0;
        for level in 0..LINK_LEVELS {
            let gen = self.board[PCIE_GEN_SPEED + level];
            let lanes = self.board[PCIE_LANE_COUNT + level];
            if gen == 0 && lanes == 0 && u16_at(&self.board, LCLK_FREQ + 2 * level) == 0 {
                continue;
            }
            table[levels] = (gen, lanes);
            levels += 1;
        }
        if levels == 0 {
            return Ok(());
        }
        let PcieCaps {
            mut gen,
            mut width,
            dynamic,
        } = self.pcie;
        if !dynamic {
            let (top_gen, top_lanes) = table[levels - 1];
            gen = gen.min(top_gen);
            width = width.min(top_lanes);
        }
        for (level, &(level_gen, level_lanes)) in table[..levels].iter().enumerate() {
            if dynamic && level_gen <= gen && level_lanes <= width {
                continue;
            }
            let (gen, lanes) = if dynamic {
                (level_gen.min(gen), level_lanes.min(width))
            } else {
                (gen, width)
            };
            let argument = (level as u32) << 16 | u32::from(gen) << 8 | u32::from(lanes);
            self.command(MSG_OVERRIDE_PCIE, argument).await?;
        }
        Ok(())
    }
}
