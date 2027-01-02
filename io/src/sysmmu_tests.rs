// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Fixture tests for the GS201 SysMMU policy/domain model
//! (`io/sysmmu`, #5735): inventory, translation table, attach
//! ordering, fault fail-closed, and the mandatory consumer lines.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::iommu::IommuPerms;
use crate::sysmmu::*;
use crate::RestrictedPoolGrant;

/// Recording fixture ops: every step succeeds, order is kept.
#[derive(Debug, Default)]
struct FixtureOps {
    log: Vec<(&'static str, u64)>,
    fail_at: Option<&'static str>,
}

impl FixtureOps {
    fn step(&mut self, name: &'static str, unit: &UnitDesc) -> Result<(), Error> {
        self.log.push((name, unit.base));
        if self.fail_at == Some(name) {
            return Err(Error::HwStepFailed);
        }
        Ok(())
    }
}

impl SysMmuHwOps for FixtureOps {
    fn block(&mut self, unit: &UnitDesc) -> Result<(), Error> {
        self.step("block", unit)
    }
    fn program_root(&mut self, unit: &UnitDesc, _root: u64) -> Result<(), Error> {
        self.step("root", unit)
    }
    fn invalidate(&mut self, unit: &UnitDesc) -> Result<(), Error> {
        self.step("invalidate", unit)
    }
    fn enable(&mut self, unit: &UnitDesc) -> Result<(), Error> {
        self.step("enable", unit)
    }
    fn disable_to_blocked(&mut self, unit: &UnitDesc) -> Result<(), Error> {
        self.step("disable", unit)
    }
}

fn attached_dpu() -> Result<(Domain, FixtureOps), &'static str> {
    let mut domain = Domain::for_group(GroupId::Dpu, 40).map_err(|_| "dpu domain")?;
    let mut ops = FixtureOps::default();
    domain
        .attach(&mut ops, PowerState::OnVerified, 0x8000_0000)
        .map_err(|_| "attach")?;
    Ok((domain, ops))
}

fn inventory_matches_dt() -> TestResult {
    match inventory_matches_dt_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn inventory_matches_dt_inner() -> Result<(), &'static str> {
    if UNITS.len() != 31 {
        return Err("29 v8 + 2 pcie units");
    }
    // The VOTF consumer names 15 units. PDP and G3AA also use the
    // G3AA unit, bringing the ISP group's union to 16 (#5680 §2).
    if group_units(GroupId::Dpu).count() != 3
        || group_units(GroupId::Isp).count() != 16
        || !group_units(GroupId::Isp).any(|u| u.base == 0x1A88_0000)
    {
        return Err("dpu/isp group sizes");
    }
    let ch1 = pcie_unit(1).ok_or("pcie ch1")?;
    if ch1.base != 0x145C_0000 || pcie_unit(2).is_some() {
        return Err("pcie channel pairing");
    }
    // No duplicate bases, every v8 unit grouped.
    for (i, a) in UNITS.iter().enumerate() {
        if UNITS[i + 1..].iter().any(|b| b.base == a.base) {
            return Err("duplicate unit base");
        }
        if a.pcie_channel.is_none() && a.group.is_none() {
            return Err("ungrouped v8 unit");
        }
    }
    if GroupId::from_dt_name("dpu") != Some(GroupId::Dpu)
        || GroupId::from_dt_name("bogus").is_some()
    {
        return Err("group name parsing");
    }
    Ok(())
}
kernel_test_in!("io/sysmmu", inventory_matches_dt);

fn dt_validation_fails_closed() -> TestResult {
    match dt_validation_fails_closed_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn dt_validation_fails_closed_inner() -> Result<(), &'static str> {
    let good = DtUnitDesc {
        compatible: "samsung,sysmmu-v8",
        base: 0x1C10_0000,
        size: UNIT_WINDOW_SIZE,
        iommu_cells: 0,
        spi_count: 2,
    };
    if validate_dt_unit(&good).is_err() {
        return Err("good v8 unit refused");
    }
    for bad in [
        DtUnitDesc {
            compatible: "samsung,exynos-sysmmu",
            ..good
        },
        DtUnitDesc {
            iommu_cells: 1,
            ..good
        },
        DtUnitDesc {
            size: 0x1000,
            ..good
        },
        DtUnitDesc {
            spi_count: 1,
            ..good
        },
    ] {
        if validate_dt_unit(&bad).is_ok() {
            return Err("bad unit accepted");
        }
    }
    Ok(())
}
kernel_test_in!("io/sysmmu", dt_validation_fails_closed);

fn table_permissions_and_strict_unmap() -> TestResult {
    match table_permissions_and_strict_unmap_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn table_permissions_and_strict_unmap_inner() -> Result<(), &'static str> {
    let mut table = TranslationTable::new(40).map_err(|_| "table")?;
    table
        .map(0x1_0000, 0x8000_0000, 0x2000, IommuPerms::READ)
        .map_err(|_| "map")?;
    if table.translate(0x1_1000, Access::Read) != Ok(0x8000_1000) {
        return Err("read translate");
    }
    if table.translate(0x1_1000, Access::Write) != Err(Error::PermissionDenied) {
        return Err("write must be denied");
    }
    if table.translate(0x8000_0000, Access::Read) != Err(Error::NotMapped) {
        return Err("identity address must not translate");
    }
    if table.map(0x1_1000, 0x9000_0000, 0x1000, IommuPerms::READ) != Err(Error::BadRange)
        && table.map(0x1_0000, 0x9000_0000, 0x1000, IommuPerms::READ) != Err(Error::Overlap)
    {
        return Err("overlap accepted");
    }
    table.unmap(0x1_0000, 0x2000).map_err(|_| "unmap")?;
    if table.map(0x1_0000, 0x9000_0000, 0x2000, IommuPerms::READ) != Err(Error::InvalidationPending)
    {
        return Err("iova reused before invalidation completed");
    }
    table.complete_invalidation();
    table
        .map(0x1_0000, 0x9000_0000, 0x2000, IommuPerms::READ_WRITE)
        .map_err(|_| "remap after invalidation")?;
    if TranslationTable::new(8).is_ok() || TranslationTable::new(49).is_ok() {
        return Err("bad iova width accepted");
    }
    Ok(())
}
kernel_test_in!("io/sysmmu", table_permissions_and_strict_unmap);

fn attach_ordering_and_power_gate() -> TestResult {
    match attach_ordering_and_power_gate_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn attach_ordering_and_power_gate_inner() -> Result<(), &'static str> {
    let mut domain = Domain::for_group(GroupId::Dpu, 40).map_err(|_| "domain")?;
    let mut ops = FixtureOps::default();
    // Power unproven: no register step may run.
    if domain.attach(&mut ops, PowerState::Unknown, 0) != Err(Error::PowerDomainUnproven)
        || !ops.log.is_empty()
        || domain.translating()
    {
        return Err("attach without power proof");
    }
    // Unprovided seam refuses; domain stays blocked.
    if domain
        .attach(&mut UnprovidedOps, PowerState::OnVerified, 0)
        .is_ok()
        || domain.translating()
    {
        return Err("unprovided ops attached");
    }
    domain
        .attach(&mut ops, PowerState::OnVerified, 0x8000_0000)
        .map_err(|_| "attach")?;
    // Per unit: block -> root -> invalidate -> enable, all 3 units.
    let names: Vec<&str> = ops.log.iter().map(|(n, _)| *n).collect();
    if names
        != [
            "block",
            "root",
            "invalidate",
            "enable",
            "block",
            "root",
            "invalidate",
            "enable",
            "block",
            "root",
            "invalidate",
            "enable",
        ]
    {
        return Err("attach step order");
    }
    domain.detach(&mut ops).map_err(|_| "detach")?;
    if domain.translating() || domain.translate(0, Access::Read) != Err(Error::Blocked) {
        return Err("detached domain translates");
    }
    Ok(())
}
kernel_test_in!("io/sysmmu", attach_ordering_and_power_gate);

fn partial_attach_rolls_back_blocked() -> TestResult {
    match partial_attach_rolls_back_blocked_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn partial_attach_rolls_back_blocked_inner() -> Result<(), &'static str> {
    let mut domain = Domain::for_group(GroupId::Dpu, 40).map_err(|_| "domain")?;
    let mut ops = FixtureOps {
        fail_at: Some("enable"),
        ..FixtureOps::default()
    };
    if domain.attach(&mut ops, PowerState::OnVerified, 0).is_ok() || domain.translating() {
        return Err("partial attach exposed as translating");
    }
    if !ops.log.iter().any(|(n, _)| *n == "disable") {
        return Err("failed unit not returned to blocked");
    }
    Ok(())
}
kernel_test_in!("io/sysmmu", partial_attach_rolls_back_blocked);

fn fault_blocks_without_identity_retry() -> TestResult {
    match fault_blocks_without_identity_retry_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn fault_blocks_without_identity_retry_inner() -> Result<(), &'static str> {
    let (mut domain, mut ops) = attached_dpu()?;
    domain
        .map(0x2_0000, 0x8000_0000, 0x1000, IommuPerms::READ_WRITE)
        .map_err(|_| "map")?;
    let action = domain.handle_fault(
        &mut ops,
        &FaultRecord {
            unit_base: 0x1C10_0000,
            iova: 0xdead_0000,
            access: Access::Write,
            kind: FaultKind::Unmapped,
        },
    );
    if action != FaultAction::BlockedNoRetry
        || domain.state() != DomainState::Faulted
        || domain.translate(0x2_0000, Access::Read) != Err(Error::Faulted)
        || domain.fault_count() != 1
    {
        return Err("fault did not block closed");
    }
    // No silent recovery: attach refuses until explicit reset, and
    // reset drops mappings.
    if domain.attach(&mut ops, PowerState::OnVerified, 0) != Err(Error::Faulted) {
        return Err("faulted domain re-attached directly");
    }
    domain.reset_after_fault().map_err(|_| "reset")?;
    domain
        .attach(&mut ops, PowerState::OnVerified, 0)
        .map_err(|_| "re-attach")?;
    if domain.translate(0x2_0000, Access::Read) != Err(Error::NotMapped) {
        return Err("stale mapping survived fault reset");
    }
    Ok(())
}
kernel_test_in!("io/sysmmu", fault_blocks_without_identity_retry);

fn registry_blocks_every_unit() -> TestResult {
    match registry_blocks_every_unit_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn registry_blocks_every_unit_inner() -> Result<(), &'static str> {
    let mut registry = Registry::new();
    registry.register_gs201().map_err(|_| "register")?;
    if registry.unit_count() != 31 || registry.register(&UNITS[0]) != Err(Error::DuplicateUnit) {
        return Err("registry inventory/duplicates");
    }
    let mut ops = FixtureOps::default();
    if registry.block_unattached(&mut ops, PowerState::Unknown) != Err(Error::PowerDomainUnproven) {
        return Err("block without power proof");
    }
    registry
        .block_unattached(&mut ops, PowerState::OnVerified)
        .map_err(|_| "block all")?;
    if !registry.blocked_all() || ops.log.len() != 31 {
        return Err("not every unit blocked");
    }
    Ok(())
}
kernel_test_in!("io/sysmmu", registry_blocks_every_unit);

fn mandatory_consumers_have_no_identity_path() -> TestResult {
    match mandatory_consumers_have_no_identity_path_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn mandatory_consumers_have_no_identity_path_inner() -> Result<(), &'static str> {
    let grant = RestrictedPoolGrant::new("D2 exit review").ok_or("grant")?;
    let pool = DmaPolicy::RestrictedPool(grant);
    // Default policy denies everything.
    if DmaPolicy::default() != DmaPolicy::Deny
        || authorize_consumer(Consumer::Gpu, Tier::D3, DmaPolicy::default(), None, None).is_ok()
    {
        return Err("default policy authorised DMA");
    }
    // UFS: pool exception and uncited evidence both refuse, even
    // for reads; cited evidence still needs an attached domain.
    for write in [false, true] {
        if authorize_consumer(Consumer::Ufs { write }, Tier::D2, pool, None, None)
            != Err(Error::UfsPathUnproven)
        {
            return Err("ufs pool exception accepted");
        }
    }
    let evidence = UfsTranslationEvidence::new("vendor source citation").ok_or("evidence")?;
    if UfsTranslationEvidence::new("  ").is_some()
        || authorize_consumer(
            Consumer::Ufs { write: true },
            Tier::D2,
            DmaPolicy::Translated,
            None,
            Some(evidence),
        )
        .is_ok()
    {
        return Err("ufs without attached domain authorised");
    }
    // PCIe/Wi-Fi: wrong channel domain and pool policy refuse;
    // channel-matched attached domain authorises.
    let mut wifi = Domain::for_pcie_channel(1, 40).map_err(|_| "wifi domain")?;
    let mut ops = FixtureOps::default();
    if authorize_consumer(
        Consumer::PcieWifi { channel: 1 },
        Tier::D2,
        DmaPolicy::Translated,
        Some(&wifi),
        None,
    )
    .is_ok()
    {
        return Err("wifi authorised before attach");
    }
    wifi.attach(&mut ops, PowerState::Unknown, 0)
        .map_err(|_| "wifi attach (no PD in DT)")?;
    if authorize_consumer(
        Consumer::PcieWifi { channel: 1 },
        Tier::D2,
        pool,
        Some(&wifi),
        None,
    )
    .is_ok()
        || authorize_consumer(
            Consumer::PcieWifi { channel: 0 },
            Tier::D2,
            DmaPolicy::Translated,
            Some(&wifi),
            None,
        )
        .is_ok()
    {
        return Err("wifi pool/wrong-channel accepted");
    }
    let auth = authorize_consumer(
        Consumer::PcieWifi { channel: 1 },
        Tier::D2,
        DmaPolicy::Translated,
        Some(&wifi),
        None,
    )
    .map_err(|_| "wifi authorised")?;
    if auth.untranslated_bypass_risk {
        return Err("translated wifi labelled bypass");
    }
    // GPU: a SysMMU domain is not a GPU-MMU domain.
    let (dpu, _ops) = attached_dpu()?;
    if authorize_consumer(
        Consumer::Gpu,
        Tier::D3,
        DmaPolicy::Translated,
        Some(&dpu),
        None,
    )
    .is_ok()
    {
        return Err("gpu authorised by sysmmu domain");
    }
    // DECON KMS with the DPU group authorises; simplefb carveout
    // does not substitute for it.
    if authorize_consumer(
        Consumer::DeconKms,
        Tier::D2,
        DmaPolicy::PinnedCarveout {
            sunset: "decon kms",
        },
        Some(&dpu),
        None,
    )
    .is_ok()
        || authorize_consumer(
            Consumer::DeconKms,
            Tier::D2,
            DmaPolicy::Translated,
            Some(&dpu),
            None,
        )
        .is_err()
    {
        return Err("decon kms policy");
    }
    Ok(())
}
kernel_test_in!("io/sysmmu", mandatory_consumers_have_no_identity_path);

fn dwc3_pool_exception_sunsets() -> TestResult {
    match dwc3_pool_exception_sunsets_inner() {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

fn dwc3_pool_exception_sunsets_inner() -> Result<(), &'static str> {
    let grant = RestrictedPoolGrant::new("D2 exit review re-approval").ok_or("grant")?;
    let pool = DmaPolicy::RestrictedPool(grant);
    for tier in [Tier::D0, Tier::D1] {
        let auth = authorize_consumer(Consumer::Dwc3Gadget, tier, pool, None, None)
            .map_err(|_| "gadget pool D0/D1")?;
        if !auth.untranslated_bypass_risk || auth.policy.sunset().is_none() {
            return Err("gadget exception not labelled/sunsetted");
        }
    }
    // Sunset: D2+ and host mode are not covered, ever, by this grant.
    if authorize_consumer(Consumer::Dwc3Gadget, Tier::D2, pool, None, None)
        != Err(Error::ExceptionNotCovered)
        || authorize_consumer(
            Consumer::Dwc3Host { evidence: None },
            Tier::D1,
            pool,
            None,
            None,
        )
        .is_ok()
    {
        return Err("dwc3 exception outlived its sunset/scope");
    }
    // Host mode (#5682 remainder): pool and uncited evidence
    // refuse by name; cited evidence still needs Translated +
    // an attached proven-host domain; a gadget/pool or wrong
    // domain never substitutes. No identity path exists.
    if Dwc3TranslationEvidence::new("  ").is_some()
        || authorize_consumer(
            Consumer::Dwc3Host { evidence: None },
            Tier::D2,
            DmaPolicy::Translated,
            None,
            None,
        ) != Err(Error::Dwc3PathUnproven)
    {
        return Err("dwc3 host uncited evidence accepted");
    }
    let evidence =
        Dwc3TranslationEvidence::new("silicon-proven dwc3 translation citation").ok_or("ev")?;
    let host = Consumer::Dwc3Host {
        evidence: Some(evidence),
    };
    if authorize_consumer(host, Tier::D2, pool, None, None).is_ok()
        || authorize_consumer(host, Tier::D2, DmaPolicy::Translated, None, None).is_ok()
        || authorize_consumer(host, Tier::D2, DmaPolicy::Deny, None, None).is_ok()
    {
        return Err("dwc3 host pool/unattached authorised");
    }
    let mut domain =
        Domain::new(RequesterKey::Dwc3HostProven, Vec::new(), 40).map_err(|_| "host domain")?;
    if authorize_consumer(host, Tier::D2, DmaPolicy::Translated, Some(&domain), None).is_ok() {
        return Err("dwc3 host authorised before attach");
    }
    let mut ops = FixtureOps::default();
    domain
        .attach(&mut ops, PowerState::OnVerified, 0x8000_0000)
        .map_err(|_| "host attach")?;
    let auth = authorize_consumer(host, Tier::D2, DmaPolicy::Translated, Some(&domain), None)
        .map_err(|_| "dwc3 host translated authorised")?;
    if auth.untranslated_bypass_risk {
        return Err("translated dwc3 host labelled bypass");
    }
    let (dpu, _ops) = attached_dpu()?;
    if authorize_consumer(host, Tier::D2, DmaPolicy::Translated, Some(&dpu), None).is_ok() {
        return Err("dwc3 host authorised by wrong domain");
    }
    // Simplefb carveout likewise ends at D1 and needs a sunset.
    if authorize_consumer(
        Consumer::Simplefb,
        Tier::D2,
        DmaPolicy::PinnedCarveout { sunset: "kms" },
        None,
        None,
    ) != Err(Error::ExceptionNotCovered)
        || authorize_consumer(
            Consumer::Simplefb,
            Tier::D1,
            DmaPolicy::PinnedCarveout { sunset: "" },
            None,
            None,
        ) != Err(Error::MissingSunset)
    {
        return Err("simplefb carveout sunset");
    }
    // D4 accelerators denied outright in this slice.
    if authorize_consumer(
        Consumer::Accelerator(GroupId::Mfc),
        Tier::D4,
        DmaPolicy::Translated,
        None,
        None,
    )
    .is_ok()
    {
        return Err("accelerator authorised without domain");
    }
    Ok(())
}
kernel_test_in!("io/sysmmu", dwc3_pool_exception_sunsets);
