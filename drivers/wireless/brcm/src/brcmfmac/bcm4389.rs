// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/broadcom/brcm80211/. See LICENSES.md.

//! BCM4389 (Pixel 7 `panther`, GS201 PCIe) guarded profile (#5690).
//!
//! The chip facts (ChipCommon id 0x4389, PCI id 14e4:4441 WCC+seed,
//! RAM base 0x200000, `brcmfmac4389c1-pcie` firmware with external CLM)
//! are in `chip_profile`, sourced from the Omamobile mainline-based
//! kernel that runs this chip on panther/cheetah silicon; upstream
//! Linux has no BCM4389 row. The chip is deliberately not in
//! `chip_profile`'s covered set and its PCI id is not in
//! `pcie_ids::ALL_DEV_IDS`: generic matching must not discover or power
//! the function before [`guarded_start`] passes, and the retained
//! loader has none of the multi-backplane start sequence yet (srpwr
//! power domains, FLR, TCM window past the 4 MiB BAR — RAM is ~2.6 MiB
//! at 0x200000). The GS201 PCIe host controller (#5689) supplies
//! enumeration/link generically; this module binds only the generic
//! PCI identity, never a host-controller register.
//!
//! Firmware is extracted per device from the owner's vendor image and
//! never committed: [`extraction_plan`] is the exact rename map into
//! board-suffixed registry keys, and `load_assets` (built-in) is the loading
//! seam over the signed firmware registry (NVRAM and CLM must carry a
//! verified signer, as NBSP roles 2/3 require). The station MAC comes
//! from the bootloader's `/chosen/config/wlan_mac1`
//! ([`parse_chosen_mac`]); without it the chip would come up with a
//! random address, so it is a start gate, not a fallback.
//!
//! Sleep: the device is unloaded around sleep by default
//! ([`UNLOAD_AROUND_SLEEP`]), as on the Omamobile panther port; WoWL /
//! D3 mailbox retention is not claimed for this chip.
//!
//! Association/DHCP on silicon is unrun; this is the host/fixture
//! slice. A passing [`guarded_start`] is a plan, not a started radio.

use super::chip_profile;
use alloc::string::String;

pub const CHIP: u16 = chip_profile::BRCM_CC_4389;
pub const PCI_VENDOR: u16 = 0x14e4;
pub const PCI_DEVICE: u16 = super::pcie_ids::BRCM_PCIE_4389_DEVICE_ID;
/// DT root compatible first string; the firmware board suffix.
pub const BOARD: &str = "google,gs201-panther";
pub const FIRMWARE_BASE: &str = "brcmfmac4389c1-pcie";
/// Bootloader-written station MAC (ASCII, NUL-terminated).
pub const MAC_CHOSEN_PATH: &str = "/chosen/config/wlan_mac1";
/// Reserved-memory node the interim restricted DMA pool uses. Named
/// here so the guard can refuse it explicitly: NARF's mandatory-IOMMU
/// posture admits only a SysMMU domain (#5680), not a pool.
pub const DMA_POOL_NODE: &str = "wifi-dma-pool";
/// Unload the function around sleep by default (see module docs).
pub const UNLOAD_AROUND_SLEEP: bool = true;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssetRole {
    Firmware,
    Nvram,
    Clm,
}

/// One per-device extraction step: copy `vendor_path` out of the
/// owner's vendor image to the registry key. The bytes themselves are
/// proprietary and are never committed to this repository.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Extraction {
    pub role: AssetRole,
    pub vendor_path: &'static str,
    pub registry_key: String,
}

/// The extraction map for a board suffix. Board-suffixed keys only: a
/// generic `brcm/<base>.<ext>` file must never shadow (or be shadowed
/// by) this device's own calibration/regulatory data. `None` for a
/// board string that cannot be a single registry path component.
pub fn extraction_plan(board: &str) -> Option<[Extraction; 3]> {
    if board.is_empty()
        || board.len() > 64
        || !board.as_bytes()[0].is_ascii_alphanumeric()
        || !board
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b',' | b'-' | b'_' | b'.'))
    {
        return None;
    }
    let key = |ext: &str| alloc::format!("brcm/{FIRMWARE_BASE}.{board}.{ext}");
    Some([
        Extraction {
            role: AssetRole::Firmware,
            vendor_path: "vendor/firmware/fw_bcmdhd.bin",
            registry_key: key("bin"),
        },
        Extraction {
            role: AssetRole::Nvram,
            vendor_path: "vendor/firmware/bcmdhd.cal",
            registry_key: key("txt"),
        },
        Extraction {
            role: AssetRole::Clm,
            vendor_path: "vendor/firmware/bcmdhd_clm.blob",
            registry_key: key("clm_blob"),
        },
    ])
}

/// Parse `/chosen/config/wlan_mac1`: ASCII `xx:xx:xx:xx:xx:xx` with an
/// optional trailing NUL. Only a unicast, globally administered
/// address is admitted (first octet `& 3 == 0`, Google's check); the
/// all-zero address is refused too. Anything else is `None` — the
/// caller must not invent or randomize a substitute.
pub fn parse_chosen_mac(bytes: &[u8]) -> Option<[u8; 6]> {
    let text = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    if text.len() != 17 {
        return None;
    }
    let hex = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let mut mac = [0u8; 6];
    for (i, octet) in mac.iter_mut().enumerate() {
        if i > 0 && text[i * 3 - 1] != b':' {
            return None;
        }
        *octet = hex(text[i * 3])? << 4 | hex(text[i * 3 + 1])?;
    }
    (mac[0] & 3 == 0 && mac != [0; 6]).then_some(mac)
}

/// `chip.c::brcmf_chip_sysmem_ramsize` bank counts. The BCM4389
/// SYSMEM coreinfo layout differs from the classic SOCRAM one: RAM
/// banks in bits 4:0, ROM banks in bits 9:5, ROM banks first in the
/// bank index space; core revision 12 moved both counts up (RAM
/// 23:16, ROM 31:24). Returns `(rom_banks, ram_banks)`; other chips
/// keep the classic `SRCI_SRNB` decode with no ROM prefix.
pub fn sysmem_banks(chip: u16, core_revision: u8, coreinfo: u32) -> (u32, u32) {
    if chip != CHIP {
        return (0, (coreinfo & 0xf0) >> 4);
    }
    if core_revision >= 12 {
        ((coreinfo >> 24) & 0xff, (coreinfo >> 16) & 0xff)
    } else {
        ((coreinfo >> 5) & 0x1f, coreinfo & 0x1f)
    }
}

/// What DMA confinement the platform actually provides this function.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DmaDomain {
    /// No domain at all (identity/passthrough): refused.
    None,
    /// Interim restricted DMA pool (`wifi-dma-pool`): bounds driver
    /// bugs, is not a firewall against chip firmware, and does not
    /// meet NARF's mandatory-IOMMU posture: refused (#5680 decides).
    RestrictedPool,
    /// A Samsung SysMMU domain bound to this function's stream id.
    SysMmu,
}

/// Every fact the guarded start checks, gathered without touching the
/// device. Lengths are of the loaded registry assets (0 = absent).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartFacts {
    pub chip: u16,
    pub pci_vendor: u16,
    pub pci_device: u16,
    /// PCI class register value; Linux binds `0x0280xx` under 0xffff00.
    pub pci_class: u32,
    pub firmware_len: usize,
    pub nvram_len: usize,
    pub clm_len: usize,
    pub mac: Option<[u8; 6]>,
    pub dma: DmaDomain,
    /// GS201 PCIe host (#5689) enumerated and trained the link.
    pub pcie_host_ready: bool,
    /// Multi-backplane start sequence available (srpwr domains, FLR,
    /// TCM window past the BAR). Not yet in the retained loader.
    pub backplane_ready: bool,
    /// A previous bring-up attempt never finished (hang guard): the
    /// next boot stays off until an operator retries explicitly.
    pub previous_attempt_incomplete: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    PreviousAttemptIncomplete,
    WrongChip,
    WrongPciIdentity,
    MissingFirmware,
    MissingNvram,
    MissingClm,
    MissingMac,
    NoSysMmuDomain,
    PcieHostNotReady,
    BackplaneNotReady,
}

/// A start that passed every guard. Still only a plan: the loader
/// that consumes it lands with the backplane sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartPlan {
    pub rambase: u32,
    pub firmware_base: &'static str,
    /// WCC random-seed footer precedes NVRAM (PCI-id keyed).
    pub seed: bool,
    pub mac: [u8; 6],
    pub unload_around_sleep: bool,
}

/// Fail-closed start gate. Check order is deliberate: the hang guard
/// first (never re-touch a function that hung the last boot), then
/// identity, then the extracted assets, MAC, DMA confinement, and
/// finally platform readiness. No partial start exists.
pub fn guarded_start(facts: &StartFacts) -> Result<StartPlan, Refusal> {
    if facts.previous_attempt_incomplete {
        return Err(Refusal::PreviousAttemptIncomplete);
    }
    if facts.chip != CHIP {
        return Err(Refusal::WrongChip);
    }
    let row = chip_profile::pci_row(facts.pci_vendor, facts.pci_device, (0, 0));
    if facts.pci_vendor != PCI_VENDOR
        || facts.pci_device != PCI_DEVICE
        || facts.pci_class & 0xffff00 != 0x028000
        || !row.is_some_and(chip_profile::implemented)
    {
        return Err(Refusal::WrongPciIdentity);
    }
    if facts.firmware_len < 4 {
        return Err(Refusal::MissingFirmware);
    }
    if facts.nvram_len == 0 || facts.nvram_len > super::firmware::NVRAM_MAX_SIZE {
        return Err(Refusal::MissingNvram);
    }
    if facts.clm_len == 0 {
        return Err(Refusal::MissingClm);
    }
    let mac = facts.mac.ok_or(Refusal::MissingMac)?;
    if facts.dma != DmaDomain::SysMmu {
        return Err(Refusal::NoSysMmuDomain);
    }
    if !facts.pcie_host_ready {
        return Err(Refusal::PcieHostNotReady);
    }
    if !facts.backplane_ready {
        return Err(Refusal::BackplaneNotReady);
    }
    Ok(StartPlan {
        rambase: chip_profile::tcm_rambase(CHIP, 0).unwrap_or(0),
        firmware_base: FIRMWARE_BASE,
        seed: row.is_some_and(|row| row.seed),
        mac,
        unload_around_sleep: UNLOAD_AROUND_SLEEP,
    })
}

/// Loading seam: the three extracted assets from the signed firmware
/// registry under their board-suffixed keys. Missing/unsigned NVRAM
/// or CLM fails closed; no generic-name fallback is tried.
#[cfg(feature = "builtin")]
pub fn load_assets(board: &str) -> Result<super::provision::Assets, super::provision::Error> {
    let plan = extraction_plan(board).ok_or(super::provision::Error::Invalid)?;
    super::provision::load_extracted(
        &plan[0].registry_key,
        &plan[1].registry_key,
        &plan[2].registry_key,
    )
}

#[cfg(feature = "kernel-test")]
#[path = "bcm4389_tests.rs"]
mod tests;
