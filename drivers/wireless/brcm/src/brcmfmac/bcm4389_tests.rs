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
    // Chosen MAC: exact ASCII form only, optional single trailing
    // NUL (bootloader /chosen form), unicast + globally
    // administered, no invented substitute.
    if parse_chosen_mac(b"00:11:22:33:44:55") != Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
        || parse_chosen_mac(b"00:11:22:33:44:55\0") != Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
        || parse_chosen_mac(b"00:11:22:33:44:55\0\0").is_some()
        || parse_chosen_mac(b"00:11:22:33:44:55\n").is_some()
        || parse_chosen_mac(b"02:11:22:33:44:55").is_some()
        || parse_chosen_mac(b"01:11:22:33:44:55").is_some()
        || parse_chosen_mac(b"00:00:00:00:00:00").is_some()
        || parse_chosen_mac(b"001122334455").is_some()
        || parse_chosen_mac(b"").is_some()
        || parse_chosen_mac(b"00:11:22:33:44:5g").is_some()
    {
        return TestResult::Fail("chosen MAC parser admits a bad address");
    }
    // The station-MAC rule the guard re-checks agrees with the
    // parser on every shape above.
    if !valid_station_mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
        || valid_station_mac([0x01, 0x11, 0x22, 0x33, 0x44, 0x55])
        || valid_station_mac([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
        || valid_station_mac([0xff; 6])
        || valid_station_mac([0; 6])
    {
        return TestResult::Fail("station MAC rule differs from parser");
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
    let cases: [RefusalCase; 16] = [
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
        // MACs supplied directly, bypassing `parse_chosen_mac`:
        // multicast, locally administered, both bits, broadcast,
        // and zero all refuse at the guard itself.
        (
            |f| f.mac = Some([0x01, 0x11, 0x22, 0x33, 0x44, 0x55]),
            Refusal::InvalidMac,
        ),
        (
            |f| f.mac = Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
            Refusal::InvalidMac,
        ),
        (
            |f| f.mac = Some([0x03, 0x11, 0x22, 0x33, 0x44, 0x55]),
            Refusal::InvalidMac,
        ),
        (|f| f.mac = Some([0xff; 6]), Refusal::InvalidMac),
        (|f| f.mac = Some([0; 6]), Refusal::InvalidMac),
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

/// Names-only extraction audit: exact board-suffixed set or refuse.
fn smoke_brcmf_bcm4389_extraction_names_audit() -> TestResult {
    let plan = extraction_plan(BOARD).unwrap();
    let names: [&str; 3] = [
        plan[0].registry_key.as_str(),
        plan[1].registry_key.as_str(),
        plan[2].registry_key.as_str(),
    ];
    if audit_extraction_names(BOARD, &names) != ExtractionAudit::Complete
        || audit_extraction_names(BOARD, &[names[2], names[0], names[1]])
            != ExtractionAudit::Complete
    {
        return TestResult::Fail("complete extraction names refused");
    }
    // Generic fallback name, other board, duplicate, foreign name:
    // each refuses the whole audit.
    for staged in [
        ["brcm/brcmfmac4389c1-pcie.bin", names[1], names[2]],
        [
            "brcm/brcmfmac4389c1-pcie.google,gs201-cheetah.bin",
            names[1],
            names[2],
        ],
        [names[0], names[0], names[2]],
        [
            names[0],
            names[1],
            "brcm/brcmfmac4389c1-pcie.google,gs201-panther.clm",
        ],
    ] {
        if audit_extraction_names(BOARD, &staged) != ExtractionAudit::UnexpectedName {
            return TestResult::Fail("unexpected extraction name admitted");
        }
    }
    if audit_extraction_names(BOARD, &[names[0]])
        != (ExtractionAudit::Missing {
            firmware: false,
            nvram: true,
            clm: true,
        })
        || audit_extraction_names(BOARD, &[])
            != (ExtractionAudit::Missing {
                firmware: true,
                nvram: true,
                clm: true,
            })
        || audit_extraction_names("../panther", &names) != ExtractionAudit::BadBoard
    {
        return TestResult::Fail("extraction audit missing/bad-board differs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/brcmfmac/chips",
    smoke_brcmf_bcm4389_extraction_names_audit
);

/// Start machine: guard once, steps in order, failures latch.
fn smoke_brcmf_bcm4389_start_machine() -> TestResult {
    let mut machine = StartMachine::new();
    // No step or sleep-unload before the guard.
    if machine.step(StartStep::SrpwrDomains, true) != Err(TransitionError::OutOfOrder)
        || machine.unload_for_sleep() != Err(TransitionError::OutOfOrder)
    {
        return TestResult::Fail("start machine moved before guard");
    }
    // A refused guard latches; only operator reset clears it.
    let mut facts = ready();
    facts.dma = DmaDomain::RestrictedPool;
    if machine.begin(&facts) != Err(TransitionError::Guard(Refusal::NoSysMmuDomain))
        || machine.begin(&ready()) != Err(TransitionError::Latched)
        || machine.step(StartStep::SrpwrDomains, true) != Err(TransitionError::Latched)
    {
        return TestResult::Fail("refused guard did not latch");
    }
    machine.operator_reset();
    if machine.begin(&ready()).is_err() || machine.begin(&ready()).is_ok() {
        return TestResult::Fail("guard did not run exactly once");
    }
    // Out-of-order and repeated steps refuse without moving state.
    if machine.step(StartStep::Flr, true) != Err(TransitionError::OutOfOrder)
        || machine.step(StartStep::SrpwrDomains, true).is_err()
        || machine.step(StartStep::SrpwrDomains, true) != Err(TransitionError::OutOfOrder)
        || machine.unload_for_sleep() != Err(TransitionError::OutOfOrder)
    {
        return TestResult::Fail("start sequence order not enforced");
    }
    // A failed step latches Incomplete (the hang-guard state).
    if machine.step(StartStep::Flr, false)
        != Ok(StartState::Incomplete {
            failed: StartStep::Flr,
        })
        || !machine.attempt_incomplete()
        || machine.begin(&ready()) != Err(TransitionError::Latched)
    {
        return TestResult::Fail("failed step did not latch incomplete");
    }
    machine.operator_reset();
    // Full ordered sequence reaches Ready; sleep unloads to Idle.
    if machine.begin(&ready()).is_err() {
        return TestResult::Fail("reset machine refused guard");
    }
    for step in StartStep::ORDER {
        if machine.step(step, true).is_err() {
            return TestResult::Fail("ordered start step refused");
        }
    }
    if !matches!(machine.state(), StartState::Ready(_))
        || machine.step(StartStep::ClmLoad, true) != Err(TransitionError::OutOfOrder)
        || machine.unload_for_sleep() != Ok(StartState::Idle)
    {
        return TestResult::Fail("ready/sleep-unload transition differs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/brcmfmac/chips",
    smoke_brcmf_bcm4389_start_machine
);

/// Detailed names-only audit depth: unexpected kinds named.
fn smoke_brcmf_bcm4389_extraction_audit_detailed() -> TestResult {
    let plan = extraction_plan(BOARD).unwrap();
    let names: [&str; 3] = [
        plan[0].registry_key.as_str(),
        plan[1].registry_key.as_str(),
        plan[2].registry_key.as_str(),
    ];
    let full = audit_extraction_names_detailed(BOARD, &names);
    if !full.is_complete() || full.unexpected.is_some() {
        return TestResult::Fail("detailed audit refused complete set");
    }
    let cases: [(&[&str], UnexpectedKind); 6] = [
        (
            &["brcm/brcmfmac4389c1-pcie.bin"],
            UnexpectedKind::GenericName,
        ),
        (
            &["brcm/brcmfmac4389c1-pcie.google,gs201-cheetah.txt"],
            UnexpectedKind::OtherBoard,
        ),
        (&[names[0], names[0]], UnexpectedKind::Duplicate),
        (&["../brcmfmac4389c1-pcie.bin"], UnexpectedKind::UnsafePath),
        (
            &["/brcm/brcmfmac4389c1-pcie.bin"],
            UnexpectedKind::UnsafePath,
        ),
        (
            &["brcm/brcmfmac4389c1-pcie.google,gs201-panther.clm"],
            UnexpectedKind::Foreign,
        ),
    ];
    for (staged, kind) in cases {
        let audit = audit_extraction_names_detailed(BOARD, staged);
        if audit.unexpected != Some(kind) || audit.is_complete() {
            return TestResult::Fail("detailed audit kind differs");
        }
        // Coarse audit agrees: every detailed refusal refuses whole.
        if audit_extraction_names(BOARD, staged) != ExtractionAudit::UnexpectedName {
            return TestResult::Fail("coarse/detailed audit disagree");
        }
    }
    // Presence before the first unexpected name is retained for
    // the operator; a bad board reports bad_board, nothing else.
    let partial = audit_extraction_names_detailed(BOARD, &[names[0], names[2], "junk"]);
    if !partial.firmware || partial.nvram || !partial.clm {
        return TestResult::Fail("detailed audit presence differs");
    }
    let bad = audit_extraction_names_detailed("../panther", &names);
    if !bad.bad_board || bad.is_complete() || bad.unexpected.is_some() {
        return TestResult::Fail("detailed audit bad-board differs");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/wireless/brcmfmac/chips",
    smoke_brcmf_bcm4389_extraction_audit_detailed
);
