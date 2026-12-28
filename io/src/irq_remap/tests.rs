// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): drivers/iommu/intel/irq_remapping.c,
//   drivers/iommu/intel/dmar.c, drivers/iommu/amd/iommu.c.

//! Interrupt remapping: entry and message encodings against the Linux
//! layouts, DMAR scope resolution, the `intremap=` switch, and the VT-d
//! enable sequence, invalidation queue and entry life cycle against a
//! register model.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_interrupts::x86_64::remap::{IrChip, IrError, IrSource, IrTarget};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::vtd::*;

fn target(vector: u8, dest: u32, level: bool) -> IrTarget {
    IrTarget {
        vector,
        dest,
        level,
    }
}

/// VT-d IRTE, MSI, IOAPIC and QI encodings (Linux `struct irte`,
/// `fill_msi_msg`, `struct IR_IO_APIC_route_entry`, `qi_flush_iec`).
fn vtd_encodings_match_linux() -> TestResult {
    // x2APIC destination 0x1234, level, exact SID 00:1f.0.
    let e = irte(&target(0x41, 0x1234, true), true, Sid::Exact(0x00f8));
    if e != [
        1 | (1 << 4) | (0x41 << 16) | (0x1234 << 32),
        0x00f8 | (1 << 18),
    ] {
        return TestResult::Fail("x2APIC IRTE layout");
    }
    // xAPIC destination in bits 47:40; bus-range SID [2, 2].
    let e = irte(&target(0x30, 0x05, false), false, Sid::Buses(2, 2));
    if e != [1 | (0x30 << 16) | (0x05 << 40), 0x0202 | (2 << 18)] {
        return TestResult::Fail("xAPIC IRTE layout");
    }
    if irte(&target(0x30, 0, false), true, Sid::None)[1] != 0 {
        return TestResult::Fail("SVT none");
    }
    if msi_message(0) != (0xFEE0_0018, 0) {
        return TestResult::Fail("MSI address for handle 0");
    }
    if msi_message(0x8005) != (0xFEE0_0018 | (5 << 5) | (1 << 2), 0) {
        return TestResult::Fail("MSI handle bit 15 goes to address bit 2");
    }
    let flags = (1 << 13) | (1 << 15) | (1 << 16);
    if ioapic_rte(0x8003, 0x31, flags) != (0x31 | (1 << 11) | flags, (1 << 16) | (3 << 17)) {
        return TestResult::Fail("remappable IOAPIC RTE");
    }
    if qi_iec(5, 2) != [4 | (1 << 4) | (2 << 27) | (5 << 32), 0] || qi_iec_global() != [4, 0] {
        return TestResult::Fail("IEC descriptors");
    }
    if qi_wait(0x1000, 7) != [5 | (1 << 5) | (1 << 6) | (7 << 32), 0x1000] {
        return TestResult::Fail("invalidation wait descriptor");
    }
    if cap_fault_reg_offset(0x22 << 24) != 0x220 || cap_num_fault_regs(3 << 40) != 4 {
        return TestResult::Fail("CAP fault-register fields");
    }
    TestResult::Pass
}
kernel_test_in!("io/irq_remap", vtd_encodings_match_linux);

/// AMD-Vi entry and message encodings (Linux `union irte`, `struct
/// irte_ga`, `fill_msi_msg`).
fn amd_encodings_match_linux() -> TestResult {
    use super::amd::*;
    if irte_legacy(&target(0x41, 0x07, false)) != 1 | (0x07 << 8) | (0x41 << 16) {
        return TestResult::Fail("legacy IRTE layout");
    }
    let ga = irte_ga(&target(0x41, 0x1234_5678, false));
    let (lo, hi) = (ga as u64, (ga >> 64) as u64);
    if lo != 1 | (0x34_5678 << 8) || hi != 0x41 | (0x12 << 56) {
        return TestResult::Fail("128-bit IRTE layout");
    }
    if msi_message(0x1ff) != (0xFEE0_0000, 0x1ff) {
        return TestResult::Fail("MSI data is the index");
    }
    let flags = (1 << 13) | (1 << 15) | (1 << 16);
    if ioapic_rte(0x31, flags | (1 << 8)) != (0x31 | flags, 0) {
        return TestResult::Fail(
            "IOAPIC RTE: vector field = index, only polarity/trigger/mask kept",
        );
    }
    TestResult::Pass
}
kernel_test_in!("io/irq_remap", amd_encodings_match_linux);

fn cmdline_switch() -> TestResult {
    let cases = [
        ("", false),
        ("intremap=on", false),
        ("intremap=off", true),
        ("quiet intremap=nosid,off", true),
        ("intremap=nosid", false),
        ("nointremap", true),
        ("intremap=on intremap=off", true),
    ];
    for (cmdline, off) in cases {
        if super::disabled_in(cmdline) != off {
            return TestResult::Fail("intremap= parsing");
        }
    }
    TestResult::Pass
}
kernel_test_in!("io/irq_remap", cmdline_switch);

/// Configuration space of a bridge 00:1c.0 → bus 3..=5, and 03:00.0 →
/// bus 4.
struct Bridges;

impl ConfigRead for Bridges {
    fn read8(&self, bus: u8, devfn: u8, off: u8) -> u8 {
        match (bus, devfn, off) {
            (0, 0xe0, 0x19) => 3,
            (0, 0xe0, 0x1a) => 5,
            (3, 0x00, 0x19) => 4,
            (3, 0x00, 0x1a) => 4,
            _ => 0xff,
        }
    }
}

fn scope(drhd: u8, kind: u8, id: u8, start_bus: u8, path: &[(u8, u8)]) -> narf_acpi::DmarScope {
    let mut s = narf_acpi::DmarScope {
        drhd,
        kind,
        enumeration_id: id,
        start_bus,
        path_len: path.len() as u8,
        ..Default::default()
    };
    s.path[..path.len()].copy_from_slice(path);
    s
}

/// Scope paths resolve through bridges; scopes map to IOAPIC, HPET,
/// endpoint and bridge-bus entries of the right unit.
fn scopes_resolve_through_bridges() -> TestResult {
    if resolve_path(&Bridges, 0, &[(0x1c, 0), (0, 0)]) != Some((3, 0)) {
        return TestResult::Fail("two-hop path");
    }
    if resolve_path(&Bridges, 0, &[(0x1c, 0), (0, 0), (2, 1)]) != Some((4, 0x11)) {
        return TestResult::Fail("three-hop path");
    }
    if resolve_path(&Bridges, 0, &[(0x1d, 0), (0, 0)]).is_some() {
        return TestResult::Fail("hop through a missing bridge");
    }
    let scopes = [
        scope(1, narf_acpi::DMAR_SCOPE_IOAPIC, 8, 0xf0, &[(0x1f, 0)]),
        scope(1, narf_acpi::DMAR_SCOPE_HPET, 0, 0, &[(0x1f, 7)]),
        scope(0, narf_acpi::DMAR_SCOPE_ENDPOINT, 0, 0, &[(2, 0)]),
        scope(1, narf_acpi::DMAR_SCOPE_BRIDGE, 0, 0, &[(0x1c, 0)]),
        scope(7, narf_acpi::DMAR_SCOPE_ENDPOINT, 0, 0, &[(3, 0)]),
    ];
    let m = resolve_scopes(
        &scopes,
        &|d| (d < 2).then_some(u32::from(d)),
        &|_| 0,
        &Bridges,
    );
    if m.ioapics != [(8, 1, 0xf0f8)] || m.hpets != [(0, 1, 0x00ff)] {
        return TestResult::Fail("IOAPIC / HPET scopes");
    }
    if m.pci != [(0, 0, PciScope::Rid(0x0010)), (1, 0, PciScope::Buses(3, 5))] {
        return TestResult::Fail("endpoint / bridge scopes (and a scope of no unit dropped)");
    }
    TestResult::Pass
}
kernel_test_in!("io/irq_remap", scopes_resolve_through_bridges);

// ── VT-d register model ────────────────────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Ev {
    Gcmd(u32),
    Irta(u64),
    /// A descriptor the queue consumed.
    Desc([u64; 2]),
}

struct VtdState {
    regs: IrqSafeSpinLock<alloc::collections::BTreeMap<u64, u64>>,
    log: IrqSafeSpinLock<Vec<Ev>>,
}

/// Executes `GCMD` into `GSTS` and the invalidation queue on every tail
/// write while `QIES` is set.
#[derive(Clone)]
struct VtdModel(Arc<VtdState>);

const ECAP_ALL: u64 = ECAP_QIS | ECAP_IR | ECAP_EIM;

impl VtdModel {
    fn new(ecap: u64, gsts: u32) -> Self {
        let mut m = alloc::collections::BTreeMap::new();
        m.insert(DMAR_ECAP_REG, ecap);
        // One fault register at 0x200.
        m.insert(DMAR_CAP_REG, 0x20 << 24);
        m.insert(DMAR_GSTS_REG, u64::from(gsts));
        Self(Arc::new(VtdState {
            regs: IrqSafeSpinLock::new(m),
            log: IrqSafeSpinLock::new(Vec::new()),
        }))
    }
    fn get(&self, off: u64) -> u64 {
        self.0.regs.lock().get(&off).copied().unwrap_or(0)
    }
    fn set(&self, off: u64, v: u64) {
        self.0.regs.lock().insert(off, v);
    }
    fn log(&self) -> Vec<Ev> {
        self.0.log.lock().clone()
    }
    fn process_queue(&self) {
        if self.get(DMAR_GSTS_REG) as u32 & DMA_GSTS_QIES == 0 {
            return;
        }
        let base = self.get(DMAR_IQA_REG) & !0xfff;
        let tail = self.get(DMAR_IQT_REG) >> 4;
        let mut head = self.get(DMAR_IQH_REG) >> 4;
        while head != tail {
            let p = narf_memory::PhysAddr::new(base + head * 16).kernel_ptr::<u64>();
            // SAFETY: the backend's queue page, in the direct map.
            let d = unsafe {
                [
                    core::ptr::read_volatile(p),
                    core::ptr::read_volatile(p.add(1)),
                ]
            };
            self.0.log.lock().push(Ev::Desc(d));
            if d[0] & 0xf == QI_IWD_TYPE && d[0] & QI_IWD_STATUS_WRITE != 0 {
                let s = narf_memory::PhysAddr::new(d[1]).kernel_mut_ptr::<u32>();
                // SAFETY: the backend's status page.
                unsafe { core::ptr::write_volatile(s, (d[0] >> 32) as u32) };
            }
            head = (head + 1) % u64::from(QI_LENGTH);
        }
        self.set(DMAR_IQH_REG, head << 4);
    }
}

impl VtdRegs for VtdModel {
    fn read32(&self, off: u64) -> u32 {
        self.get(off) as u32
    }
    fn write32(&self, off: u64, val: u32) {
        match off {
            DMAR_GCMD_REG => {
                self.0.log.lock().push(Ev::Gcmd(val));
                let mut sts = self.get(DMAR_GSTS_REG) as u32;
                for bit in [DMA_GCMD_TE, DMA_GCMD_QIE, DMA_GCMD_IRE, DMA_GCMD_CFI] {
                    sts = if val & bit != 0 {
                        sts | bit
                    } else {
                        sts & !bit
                    };
                }
                if val & DMA_GCMD_SIRTP != 0 {
                    sts |= DMA_GSTS_IRTPS;
                }
                if val & DMA_GCMD_QIE == 0 {
                    // Disabling the queue resets its head.
                    self.set(DMAR_IQH_REG, 0);
                }
                self.set(DMAR_GSTS_REG, u64::from(sts));
            }
            // Write-1-to-clear: fault status, and F of the one fault
            // record.
            DMAR_FSTS_REG | FAULT_RECORD_HI => {
                let s = self.get(off) as u32 & !val;
                self.set(off, u64::from(s));
            }
            _ => self.set(off, u64::from(val)),
        }
    }
    fn read64(&self, off: u64) -> u64 {
        self.get(off)
    }
    fn write64(&self, off: u64, val: u64) {
        if off == DMAR_IRTA_REG {
            self.0.log.lock().push(Ev::Irta(val));
        }
        self.set(off, val);
        if off == DMAR_IQT_REG {
            self.process_queue();
        }
    }
}

/// High dword of the model's one fault record (at 0x200).
const FAULT_RECORD_HI: u64 = 0x20c;

const IOAPIC_RID: u16 = 0xf0f8;
const HPET_RID: u16 = 0x00ff;

fn model_scopes() -> ScopeMap {
    let mut ioapics = narf_lib::tcb_arena::TcbVec::new();
    ioapics.push((8, 0, IOAPIC_RID));
    let mut hpets = narf_lib::tcb_arena::TcbVec::new();
    hpets.push((0, 0, HPET_RID));
    ScopeMap {
        ioapics,
        hpets,
        pci: narf_lib::tcb_arena::TcbVec::new(),
    }
}

fn model_unit(model: &VtdModel) -> UnitDesc {
    UnitDesc {
        phys: 0xfed9_0000,
        segment: 0,
        include_all: true,
        regs: Box::new(model.clone()),
    }
}

/// Bring a unit up against the model; `Err(Skip)` without the frame
/// allocator.
fn bring_up_model(model: &VtdModel, eim: bool) -> Result<VtdIr, TestResult> {
    match VtdIr::bring_up(alloc::vec![model_unit(model)], model_scopes(), eim, &[8]) {
        Ok(ir) => Ok(ir),
        Err(VtdError::NoMemory) => Err(TestResult::Skip("frame allocator unavailable")),
        Err(_) => Err(TestResult::Fail("bring_up failed against the model")),
    }
}

/// Linux `intel_enable_irq_remapping` order: firmware-left remapping off
/// first, queue on, `IRTA` (EIME, 64K entries), `SIRTP`, global IEC flush,
/// `IRE`, then `CFI` cleared; translation (`TE`) untouched.
fn vtd_enable_sequence_against_model() -> TestResult {
    let model = VtdModel::new(ECAP_ALL, DMA_GSTS_TES | DMA_GSTS_IRES | DMA_GSTS_CFIS);
    let ir = match bring_up_model(&model, true) {
        Ok(ir) => ir,
        Err(r) => return r,
    };
    let sts = model.get(DMAR_GSTS_REG) as u32;
    if sts & (DMA_GSTS_IRES | DMA_GSTS_QIES | DMA_GSTS_IRTPS)
        != DMA_GSTS_IRES | DMA_GSTS_QIES | DMA_GSTS_IRTPS
    {
        return TestResult::Fail("final GSTS lacks IRES / QIES / IRTPS");
    }
    if sts & DMA_GSTS_CFIS != 0 {
        return TestResult::Fail("compatibility-format interrupts still allowed");
    }
    if sts & DMA_GSTS_TES == 0 {
        return TestResult::Fail("DMA translation state changed");
    }
    let Some(table) = ir.table_phys(0) else {
        return TestResult::Fail("no table");
    };
    if model.get(DMAR_IRTA_REG) != table | IRTA_EIME | IRTA_SIZE {
        return TestResult::Fail("IRTA: table | EIME | 64K entries");
    }
    let log = model.log();
    let pos = |f: &dyn Fn(&Ev) -> bool| log.iter().position(f);
    let ire_off = pos(&|e| matches!(e, Ev::Gcmd(v) if v & DMA_GCMD_IRE == 0));
    let irta = pos(&|e| matches!(e, Ev::Irta(_)));
    let sirtp = pos(&|e| matches!(e, Ev::Gcmd(v) if v & DMA_GCMD_SIRTP != 0));
    let global = pos(&|e| *e == Ev::Desc(qi_iec_global()));
    let ire_on = pos(&|e| matches!(e, Ev::Gcmd(v) if v & DMA_GCMD_IRE != 0));
    match (ire_off, irta, sirtp, global, ire_on) {
        (Some(a), Some(b), Some(c), Some(d), Some(e)) if a < b && b < c && c < d && d < e => {}
        _ => return TestResult::Fail("enable order: IRE off, IRTA, SIRTP, global IEC, IRE on"),
    }
    if log
        .iter()
        .any(|e| matches!(e, Ev::Gcmd(v) if v & DMA_GCMD_TE == 0))
    {
        return TestResult::Fail("a GCMD write dropped TE");
    }
    TestResult::Pass
}
kernel_test_in!("io/irq_remap", vtd_enable_sequence_against_model);

/// Entries for IOAPIC, HPET and PCI sources: source validation, the
/// selective IEC flush per write, aligned multi-message blocks, clearing on
/// free, and the 8-bit limit without EIM.
fn vtd_entries_against_model() -> TestResult {
    let model = VtdModel::new(ECAP_ALL, 0);
    let ir = match bring_up_model(&model, true) {
        Ok(ir) => ir,
        Err(r) => return r,
    };
    let pin = IrSource::Ioapic(8);
    let Ok(at) = ir.alloc(pin, 1, None) else {
        return TestResult::Fail("IOAPIC alloc");
    };
    let t = target(0x40, 0x300, true);
    if ir.write(pin, at, &t).is_err() {
        return TestResult::Fail("IOAPIC write");
    }
    if ir.read_irte(0, at.index) != Some(irte(&t, true, Sid::Exact(IOAPIC_RID))) {
        return TestResult::Fail("IOAPIC entry or its SID");
    }
    if !model.log().contains(&Ev::Desc(qi_iec(at.index, 0))) {
        return TestResult::Fail("no selective IEC flush after the write");
    }
    // A conventional PCI function: bus-range validation, from the
    // include-all unit.
    let dev = IrSource::Pci {
        segment: 0,
        rid: 0x0510,
        exact: false,
    };
    if ir.route(dev) != Some((0, Sid::Buses(5, 5))) {
        return TestResult::Fail("include-all routing / bus SID");
    }
    if ir.route(IrSource::Hpet(0)) != Some((0, Sid::Exact(HPET_RID))) {
        return TestResult::Fail("HPET routing");
    }
    if ir.route(IrSource::Hpet(1)).is_some()
        || ir
            .route(IrSource::Pci {
                segment: 1,
                rid: 0,
                exact: true,
            })
            .is_some()
    {
        return TestResult::Fail("a source with no scope or unit routed");
    }
    let Ok(blk) = ir.alloc(dev, 4, None) else {
        return TestResult::Fail("block alloc");
    };
    if blk.index % 4 != 0 || blk.index == at.index {
        return TestResult::Fail("block not aligned or overlaps");
    }
    let _ = ir.write(dev, blk, &target(0x50, 1, false));
    ir.free(dev, blk, 4);
    if ir.read_irte(0, blk.index) != Some([0, 0]) {
        return TestResult::Fail("free left the entry present");
    }
    if !model.log().contains(&Ev::Desc(qi_iec(blk.index, 2))) {
        return TestResult::Fail("free did not flush the block");
    }
    if ir.alloc(dev, 4, None).map(|r| r.index) != Ok(blk.index) {
        return TestResult::Fail("freed block not reused");
    }
    // Without EIM a destination above 255 is refused.
    let narrow_model = VtdModel::new(ECAP_QIS | ECAP_IR, 0);
    let narrow = match bring_up_model(&narrow_model, false) {
        Ok(ir) => ir,
        Err(r) => return r,
    };
    if narrow_model.get(DMAR_IRTA_REG) & IRTA_EIME != 0 {
        return TestResult::Fail("EIME set without x2APIC mode");
    }
    let Ok(a) = narrow.alloc(pin, 1, None) else {
        return TestResult::Fail("narrow alloc");
    };
    if narrow.write(pin, a, &target(0x40, 0x100, false)) != Err(IrError::Unreachable) {
        return TestResult::Fail("8-bit unit accepted APIC ID 256");
    }
    TestResult::Pass
}
kernel_test_in!("io/irq_remap", vtd_entries_against_model);

/// Linux `dmar_set_interrupt` / `dmar_fault`: the fault-event message in
/// compatibility format (bits 31:8 of an x2APIC destination in `FEUADDR`)
/// and unmasked; the handler logs and clears a recorded fault. `disable`
/// (the restoring kernel's, before a hibernation image) masks fault events
/// and turns remapping off; `resume` brings both back.
fn vtd_fault_event_against_model() -> TestResult {
    let model = VtdModel::new(ECAP_ALL, 0);
    let ir = match bring_up_model(&model, true) {
        Ok(ir) => ir,
        Err(r) => return r,
    };
    if !ir.set_fault_interrupt(0x45, 0x1234) {
        return TestResult::Fail("fault interrupt refused");
    }
    if ir.fault_event_regs(0) != Some([0, 0x45, 0xFEE0_0000 | (0x34 << 12), 0x1200]) {
        return TestResult::Fail("fault-event message, or left masked");
    }
    // A recorded fault: entry 7 not present (reason 0x22) from 00:1f.0.
    model.set(0x200, 7 << 48);
    model.set(0x208, 0xf8);
    model.set(FAULT_RECORD_HI, u64::from(DMA_FRCD_F | 0x22));
    model.set(DMAR_FSTS_REG, u64::from(DMA_FSTS_PPF));
    let before = ir.fault_count();
    if ir.handle_fault_interrupt() != 1 || ir.fault_count() != before + 1 {
        return TestResult::Fail("the handler did not take the recorded fault");
    }
    if model.get(FAULT_RECORD_HI) as u32 & DMA_FRCD_F != 0
        || model.get(DMAR_FSTS_REG) as u32 & DMA_FSTS_PPF != 0
    {
        return TestResult::Fail("the fault was not cleared");
    }
    ir.disable();
    if model.get(DMAR_FECTL_REG) as u32 & DMA_FECTL_IM == 0
        || model.get(DMAR_GSTS_REG) as u32 & DMA_GSTS_IRES != 0
    {
        return TestResult::Fail("disable left fault events or remapping on");
    }
    if ir.resume().is_err()
        || model.get(DMAR_GSTS_REG) as u32 & DMA_GSTS_IRES == 0
        || ir.fault_event_regs(0) != Some([0, 0x45, 0xFEE0_0000 | (0x34 << 12), 0x1200])
    {
        return TestResult::Fail("resume did not bring back remapping and fault events");
    }
    // Without x2APIC destinations a wide APIC ID is refused.
    let narrow_model = VtdModel::new(ECAP_QIS | ECAP_IR, 0);
    let narrow = match bring_up_model(&narrow_model, false) {
        Ok(ir) => ir,
        Err(r) => return r,
    };
    if narrow.set_fault_interrupt(0x45, 0x100) {
        return TestResult::Fail("an 8-bit unit took fault-event destination 256");
    }
    TestResult::Pass
}
kernel_test_in!("io/irq_remap", vtd_fault_event_against_model);

/// Linux refuses remapping when a unit lacks IR or QI, or an IOAPIC is in
/// no unit's scope.
fn vtd_refusals() -> TestResult {
    let no_qi = VtdModel::new(ECAP_IR | ECAP_EIM, 0);
    if !matches!(
        VtdIr::bring_up(alloc::vec![model_unit(&no_qi)], model_scopes(), true, &[8]),
        Err(VtdError::UnitWithoutIr)
    ) {
        return TestResult::Fail("unit without queued invalidation accepted");
    }
    let model = VtdModel::new(ECAP_ALL, 0);
    if !matches!(
        VtdIr::bring_up(
            alloc::vec![model_unit(&model)],
            model_scopes(),
            true,
            &[8, 9]
        ),
        Err(VtdError::IoapicNotInScope(9))
    ) {
        return TestResult::Fail("IOAPIC outside every scope accepted");
    }
    if model.get(DMAR_GSTS_REG) as u32 & DMA_GSTS_IRES != 0 {
        return TestResult::Fail("a refused bring-up enabled remapping");
    }
    TestResult::Pass
}
kernel_test_in!("io/irq_remap", vtd_refusals);

/// The live outcome is consistent with what `narf_interrupts` sees, and
/// with remapping on, no interrupt so far hit a missing or wrong entry (a
/// source still sending compatibility-format messages would).
fn live_outcome_consistent() -> TestResult {
    let registered = narf_interrupts::x86_64::remap::enabled();
    match super::outcome() {
        super::Outcome::Vtd { x2apic, .. } | super::Outcome::AmdVi { x2apic, .. } => {
            if !registered || narf_interrupts::x86_64::remap::x2apic() != x2apic {
                return TestResult::Fail("enabled outcome but no matching chip registered");
            }
            if narf_interrupts::x86_64::remap::faults() > super::provoked_faults() {
                return TestResult::Fail(
                    "interrupt remapping faults recorded (see the irq-remap log lines)",
                );
            }
        }
        _ if registered => return TestResult::Fail("chip registered without an enabled outcome"),
        // Firmware advertises remapping, the command line allows it, and
        // it is still off: the bring-up refused (the boot log says why).
        super::Outcome::VtdFailed(_) | super::Outcome::AmdViFailed(_) => {
            return TestResult::Fail("interrupt remapping advertised but not enabled");
        }
        _ => {}
    }
    TestResult::Pass
}
kernel_test_in!("io/irq_remap", live_outcome_consistent);

/// What remapping is for: with x2APIC destinations, a CPU whose APIC ID is
/// above 255 is one the interrupt core may place device vectors on (it is
/// in their online mask), and an entry aimed at it carries its full ID in
/// the live table. (Boot a second-socket CPU with such an ID, e.g.
/// `NARF_QEMU_SMP=2,sockets=2,cores=256,maxcpus=512` plus
/// `-device max-x86_64-cpu,socket-id=1,core-id=0,thread-id=0`.)
fn live_high_apic_cpu_reachable() -> TestResult {
    use narf_interrupts::x86_64::remap;
    if !remap::x2apic() {
        return TestResult::Skip("no x2APIC-mode interrupt remapping");
    }
    let Some((cpu, apic)) = (0..narf_lib::smp::cpu_id_bound())
        .filter(|&c| narf_lib::smp::is_online(c as u32))
        .find_map(|c| {
            narf_interrupts::apic_id_of_cpu(c)
                .filter(|&a| a > 0xff)
                .map(|a| (c, a))
        })
    else {
        return TestResult::Skip("no online CPU with an APIC ID above 255");
    };
    if !narf_interrupts::affinity::irq_online_mask().contains(cpu) {
        return TestResult::Fail("a CPU with a wide APIC ID is filtered out of device interrupts");
    }
    // A scratch slot of the first IOAPIC, far above any real pin, never
    // programmed into the IOAPIC itself.
    let mut ioapics = [narf_acpi::IoApic::default(); narf_acpi::MAX_IOAPICS];
    if narf_acpi::copy_ioapics(&mut ioapics) == 0 {
        return TestResult::Skip("no IOAPIC to borrow a source from");
    }
    let source = IrSource::Ioapic(ioapics[0].id);
    const SLOT: u32 = 0x1000;
    let vector = 0xef;
    if remap::compose_msi(source, SLOT, 1, apic, vector).is_err() {
        return TestResult::Fail("no remapping entry for a wide destination");
    }
    let dest = remap::entry(source, SLOT).and_then(super::live_entry_dest);
    remap::release(source, SLOT);
    if dest != Some(apic) {
        return TestResult::Fail("the live entry does not carry the full APIC ID");
    }
    TestResult::Pass
}
kernel_test_in!("io/irq_remap", live_high_apic_cpu_reachable);

/// Without remapping an IOAPIC route to an APIC ID above 255 fails
/// instead of truncating the ID into the 8-bit destination field (which
/// would deliver to another CPU). The refusal happens before the IOAPIC
/// is touched, so any in-range GSI is safe to try.
fn ioapic_wide_dest_needs_remapping() -> TestResult {
    use narf_interrupts::x86_64::remap;
    if remap::enabled() {
        return TestResult::Skip("interrupt remapping is on");
    }
    let mut ioapics = [narf_acpi::IoApic::default(); narf_acpi::MAX_IOAPICS];
    if narf_acpi::copy_ioapics(&mut ioapics) == 0 {
        return TestResult::Skip("no IOAPIC");
    }
    let gsi = ioapics[0].gsi_base;
    // SAFETY: the 8-bit destination check refuses before any register
    // access; vector 0xef is never delivered (MASKED, and no write).
    let routed = unsafe {
        narf_acpi::ioapic::route_gsi_to_vector(gsi, 0xef, 0x100, narf_acpi::ioapic::MASKED)
    };
    if routed {
        return TestResult::Fail("a destination above 255 was routed without remapping");
    }
    TestResult::Pass
}
kernel_test_in!("io/irq_remap", ioapic_wide_dest_needs_remapping);
