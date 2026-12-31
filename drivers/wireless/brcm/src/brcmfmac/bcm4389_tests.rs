// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/broadcom/brcm80211/. See LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

/// One guarded-start refusal case: corrupt one fact, expect its refusal.
type RefusalCase = (fn(&mut StartFacts), Refusal);

fn ready() -> StartFacts {
    StartFacts {
        chip: CHIP,
        pci_vendor: PCI_VENDOR,
        pci_device: PCI_DEVICE,
        pci_class: 0x028000,
        firmware_len: 1024,
        nvram_len: 512,
        clm_len: 256,
        mac: parse_chosen_mac(b"00:11:22:33:44:55\0"),
        dma: DmaDomain::SysMmu,
        pcie_host_ready: true,
        backplane_ready: true,
        previous_attempt_incomplete: false,
    }
}

/// Profile facts, extraction map and the chosen-MAC parser.
fn smoke_brcmf_bcm4389_profile_extraction_and_mac() -> TestResult {
    // Table facts agree with the guarded profile; the chip stays out
    // of the covered set and out of generic PCI matching.
    let row = chip_profile::firmware(CHIP, 0);
    if chip_profile::tcm_rambase(CHIP, 0) != Some(0x200000)
        || row.map(|r| (r.base, r.clm)) != Some((FIRMWARE_BASE, true))
        || chip_profile::covered(CHIP).is_some()
        || super::super::pcie_ids::ALL_DEV_IDS.contains(&PCI_DEVICE)
        || super::super::pcie_ids::name_for(PCI_DEVICE) != "brcmfmac-4389"
    {
        return TestResult::Fail("BCM4389 profile facts or guarded admission differ");
    }
    let pci = chip_profile::pci_row(PCI_VENDOR, PCI_DEVICE, (0, 0));
    if pci.map(|r| (r.vendor, r.seed)) != Some((chip_profile::FwVendor::Wcc, true)) {
        return TestResult::Fail("BCM4389 PCI row is not WCC+seed");
    }
    let plan = match extraction_plan(BOARD) {
        Some(plan) => plan,
        None => return TestResult::Fail("panther extraction plan refused"),
    };
    let expect = [
        (
            AssetRole::Firmware,
            "vendor/firmware/fw_bcmdhd.bin",
            "brcm/brcmfmac4389c1-pcie.google,gs201-panther.bin",
        ),
        (
            AssetRole::Nvram,
            "vendor/firmware/bcmdhd.cal",
            "brcm/brcmfmac4389c1-pcie.google,gs201-panther.txt",
        ),
        (
            AssetRole::Clm,
            "vendor/firmware/bcmdhd_clm.blob",
            "brcm/brcmfmac4389c1-pcie.google,gs201-panther.clm_blob",
        ),
    ];
    for (got, want) in plan.iter().zip(expect) {
        if (got.role, got.vendor_path, got.registry_key.as_str()) != want {
            return TestResult::Fail("extraction map differs from the vendor layout");
        }
    }
    if extraction_plan("").is_some()
        || extraction_plan("a/b").is_some()
        || extraction_plan("..").is_some()
    {
        return TestResult::Fail("unsafe board suffix accepted");
    }
    // Chosen MAC: exact ASCII form only, unicast + globally
    // administered, no invented substitute.
    if parse_chosen_mac(b"00:11:22:33:44:55") != Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
        || parse_chosen_mac(b"00:11:22:33:44:55\0").is_none()
        || parse_chosen_mac(b"02:11:22:33:44:55").is_some()
        || parse_chosen_mac(b"01:11:22:33:44:55").is_some()
        || parse_chosen_mac(b"00:00:00:00:00:00").is_some()
        || parse_chosen_mac(b"001122334455").is_some()
        || parse_chosen_mac(b"").is_some()
        || parse_chosen_mac(b"00:11:22:33:44:5g").is_some()
    {
        return TestResult::Fail("chosen MAC parser admits a bad address");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/brcmfmac/chips",
    smoke_brcmf_bcm4389_profile_extraction_and_mac
);

/// Every guard refuses on its own; only the full fact set plans.
fn smoke_brcmf_bcm4389_guarded_start_refusals() -> TestResult {
    let plan = match guarded_start(&ready()) {
        Ok(plan) => plan,
        Err(_) => return TestResult::Fail("complete fact set refused"),
    };
    if plan.rambase != 0x200000
        || plan.firmware_base != FIRMWARE_BASE
        || !plan.seed
        || !plan.unload_around_sleep
        || plan.mac != [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]
    {
        return TestResult::Fail("start plan differs from the profile");
    }
    let cases: [RefusalCase; 11] = [
        (
            |f| f.previous_attempt_incomplete = true,
            Refusal::PreviousAttemptIncomplete,
        ),
        (|f| f.chip = chip_profile::BRCM_CC_4387, Refusal::WrongChip),
        (|f| f.pci_device = 0x4433, Refusal::WrongPciIdentity),
        (|f| f.pci_class = 0x020000, Refusal::WrongPciIdentity),
        (|f| f.firmware_len = 0, Refusal::MissingFirmware),
        (|f| f.nvram_len = 0, Refusal::MissingNvram),
        (|f| f.clm_len = 0, Refusal::MissingClm),
        (|f| f.mac = None, Refusal::MissingMac),
        (|f| f.dma = DmaDomain::None, Refusal::NoSysMmuDomain),
        (
            |f| f.dma = DmaDomain::RestrictedPool,
            Refusal::NoSysMmuDomain,
        ),
        (|f| f.pcie_host_ready = false, Refusal::PcieHostNotReady),
    ];
    for (mutate, want) in cases {
        let mut facts = ready();
        mutate(&mut facts);
        if guarded_start(&facts) != Err(want) {
            return TestResult::Fail("guarded start admitted an incomplete fact set");
        }
    }
    let mut facts = ready();
    facts.backplane_ready = false;
    if guarded_start(&facts) != Err(Refusal::BackplaneNotReady) {
        return TestResult::Fail("missing backplane sequence admitted");
    }
    // No staged assets in the test registry: loading fails closed.
    if load_assets(BOARD).is_ok() {
        return TestResult::Fail("extracted assets loaded without provisioning");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/brcmfmac/chips",
    smoke_brcmf_bcm4389_guarded_start_refusals
);

/// SYSMEM bank decode: classic layout unchanged, BCM4389 ROM-first.
fn smoke_brcmf_bcm4389_sysmem_banks() -> TestResult {
    // Classic: SRCI_SRNB bits 7:4, no ROM prefix, any revision.
    if sysmem_banks(chip_profile::BRCM_CC_4366, 8, 0x50) != (0, 5) {
        return TestResult::Fail("classic SYSMEM decode changed");
    }
    // BCM4389 pre-rev12: RAM bits 4:0, ROM bits 9:5.
    if sysmem_banks(CHIP, 8, (3 << 5) | 9) != (3, 9) {
        return TestResult::Fail("BCM4389 SYSMEM decode differs");
    }
    // Rev 12+: RAM bits 23:16, ROM bits 31:24.
    if sysmem_banks(CHIP, 12, (2 << 24) | (11 << 16)) != (2, 11) {
        return TestResult::Fail("BCM4389 rev12 SYSMEM decode differs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/brcmfmac/chips",
    smoke_brcmf_bcm4389_sysmem_banks
);
