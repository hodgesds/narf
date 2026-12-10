// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): drivers/iommu/irq_remapping.c.

//! The remapping registry against a model chip: entries are bound once per
//! `(source, slot)` and rewritten in place, blocks change shape by
//! releasing the old entries, and the 8-bit destination limit holds.

use super::{IrChip, IrError, IrSource, IrTarget, IrteRef, Registry};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

const ENTRIES: usize = 64;

/// A 64-entry table: which source owns each entry and what it delivers.
struct Model {
    x2apic: bool,
    /// AMD-Vi: an IOAPIC pin's entry is fixed at its pin number.
    index_is_pin: bool,
    table: IrqSafeSpinLock<[(Option<IrSource>, Option<IrTarget>); ENTRIES]>,
}

impl Model {
    fn new(x2apic: bool, index_is_pin: bool) -> Self {
        Self {
            x2apic,
            index_is_pin,
            table: IrqSafeSpinLock::new([(None, None); ENTRIES]),
        }
    }

    fn at(&self, index: u32) -> (Option<IrSource>, Option<IrTarget>) {
        self.table.lock()[index as usize]
    }

    fn owned(&self) -> usize {
        self.table.lock().iter().filter(|e| e.0.is_some()).count()
    }
}

impl IrChip for Model {
    fn name(&self) -> &'static str {
        "model"
    }
    fn x2apic(&self) -> bool {
        self.x2apic
    }
    fn ioapic_index(&self, pin: u32) -> Option<u32> {
        self.index_is_pin.then_some(pin)
    }
    fn covers(&self, _source: IrSource) -> bool {
        true
    }
    fn alloc(&self, source: IrSource, count: u32, index: Option<u32>) -> Result<IrteRef, IrError> {
        let mut t = self.table.lock();
        let free = |t: &[(Option<IrSource>, Option<IrTarget>)], at: usize| {
            at + count as usize <= ENTRIES
                && t[at..at + count as usize].iter().all(|e| e.0.is_none())
        };
        let at = match index {
            Some(i) => Some(i as usize).filter(|&i| free(&*t, i)),
            None => (0..ENTRIES).step_by(count as usize).find(|&i| free(&*t, i)),
        }
        .ok_or(IrError::NoSpace)?;
        for e in &mut t[at..at + count as usize] {
            *e = (Some(source), None);
        }
        Ok(IrteRef {
            unit: 0,
            index: at as u32,
        })
    }
    fn free(&self, _source: IrSource, first: IrteRef, count: u32) {
        let mut t = self.table.lock();
        for e in &mut t[first.index as usize..(first.index + count) as usize] {
            *e = (None, None);
        }
    }
    fn write(&self, source: IrSource, at: IrteRef, target: &IrTarget) -> Result<(), IrError> {
        let mut t = self.table.lock();
        let e = &mut t[at.index as usize];
        if e.0 != Some(source) {
            return Err(IrError::Hardware);
        }
        e.1 = Some(*target);
        Ok(())
    }
    fn msi_message(&self, first: IrteRef) -> (u64, u32) {
        (0xFEE0_0018 | (u64::from(first.index) << 5), 0)
    }
    fn ioapic_rte(&self, first: IrteRef, vector: u8, flags: u32) -> (u32, u32) {
        (u32::from(vector) | flags, (1 << 16) | (first.index << 17))
    }
    fn resume(&self) -> Result<(), IrError> {
        Ok(())
    }
    fn disable(&self) {}
    fn faults(&self) -> u64 {
        0
    }
}

const DEV: IrSource = IrSource::Pci {
    segment: 0,
    rid: 0x0100,
    exact: true,
};

fn edge(vector: u8, dest: u32) -> IrTarget {
    IrTarget {
        vector,
        dest,
        level: false,
    }
}

/// Binding a slot twice rewrites the same entry (the device's message does
/// not change); a different slot gets its own.
fn smoke_remap_rebind_rewrites_in_place() -> TestResult {
    let chip = Model::new(true, false);
    let reg = Registry::new();
    let Ok(a) = reg.bind(&chip, DEV, 3, 1, None, edge(0x40, 7)) else {
        return TestResult::Fail("first bind failed");
    };
    let Ok(b) = reg.bind(&chip, DEV, 3, 1, None, edge(0x41, 300)) else {
        return TestResult::Fail("rebind failed");
    };
    if a != b {
        return TestResult::Fail("rebinding a slot moved its entry");
    }
    if chip.at(a.index).1 != Some(edge(0x41, 300)) {
        return TestResult::Fail("rebind did not rewrite the entry");
    }
    let Ok(c) = reg.bind(&chip, DEV, 4, 1, None, edge(0x42, 0)) else {
        return TestResult::Fail("second slot bind failed");
    };
    if c == a || chip.owned() != 2 || reg.len() != 2 {
        return TestResult::Fail("second slot shares an entry");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts/remap", smoke_remap_rebind_rewrites_in_place);

/// A multi-message MSI block is aligned, delivers consecutive vectors, and
/// an MSI-X entry bound over its slots releases it first.
fn smoke_remap_block_then_overlap_releases() -> TestResult {
    let chip = Model::new(true, false);
    let reg = Registry::new();
    // Occupy entry 0 so the block must skip to an aligned start.
    let _ = reg.bind(&chip, IrSource::Hpet(0), 0, 1, None, edge(0x30, 0));
    let Ok(blk) = reg.bind(&chip, DEV, 0, 4, None, edge(0x50, 2)) else {
        return TestResult::Fail("block bind failed");
    };
    if blk.index % 4 != 0 {
        return TestResult::Fail("multi-message block not aligned to its size");
    }
    for i in 0..4 {
        if chip.at(blk.index + i).1 != Some(edge(0x50 + i as u8, 2)) {
            return TestResult::Fail("block entry does not deliver vector + i");
        }
    }
    if reg.entry(DEV, 2).map(|e| e.index) != Some(blk.index + 2) {
        return TestResult::Fail("slot inside a block not found");
    }
    // MSI-X entry 2 lands inside the MSI block: the block goes.
    if reg.bind(&chip, DEV, 2, 1, None, edge(0x60, 2)).is_err() {
        return TestResult::Fail("overlapping bind failed");
    }
    if chip.owned() != 2 || reg.len() != 2 {
        return TestResult::Fail("the overlapped block was not released");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts/remap", smoke_remap_block_then_overlap_releases);

/// Retargeting keeps the entry and its trigger mode; an 8-bit chip refuses
/// a destination above 255 both ways.
fn smoke_remap_retarget_and_dest_width() -> TestResult {
    let narrow = Model::new(false, false);
    let reg = Registry::new();
    let pin = IrSource::Ioapic(2);
    let level = IrTarget {
        vector: 0x70,
        dest: 1,
        level: true,
    };
    let Ok(e) = reg.bind(&narrow, pin, 9, 1, None, level) else {
        return TestResult::Fail("pin bind failed");
    };
    if reg.retarget(&narrow, pin, 9, 5, 0x71).is_err() {
        return TestResult::Fail("retarget failed");
    }
    let want = IrTarget {
        vector: 0x71,
        dest: 5,
        level: true,
    };
    if narrow.at(e.index).1 != Some(want) {
        return TestResult::Fail("retarget lost the trigger mode or did not move");
    }
    if reg.retarget(&narrow, pin, 9, 256, 0x71) != Err(IrError::Unreachable)
        || reg.bind(&narrow, DEV, 0, 1, None, edge(0x40, 0x100)) != Err(IrError::Unreachable)
    {
        return TestResult::Fail("an 8-bit chip accepted APIC ID 256");
    }
    if narrow.at(e.index).1 != Some(want) {
        return TestResult::Fail("a refused retarget changed the entry");
    }
    if reg.retarget(&narrow, pin, 10, 1, 0x70) != Err(IrError::NoUnit) {
        return TestResult::Fail("retarget of an unbound slot succeeded");
    }
    TestResult::Pass
}
kernel_test_in!("interrupts/remap", smoke_remap_retarget_and_dest_width);

/// With fixed IOAPIC indexes (AMD-Vi), each pin owns the entry at its pin
/// number whatever its vector, so two pins on one vector each get their
/// own entry (Linux `irq_remapping_alloc`); a re-route keeps the entry and
/// rewrites it, and release frees what it held.
fn smoke_remap_ioapic_index_is_pin_and_release() -> TestResult {
    let chip = Model::new(true, true);
    let reg = Registry::new();
    let pin = IrSource::Ioapic(0);
    let index = |p| chip.ioapic_index(p);
    let Ok(a) = reg.bind(&chip, pin, 4, 1, index(4), edge(0x21, 0)) else {
        return TestResult::Fail("bind at the pin's index failed");
    };
    if a.index != 4 {
        return TestResult::Fail("entry not at the pin");
    }
    let Ok(b) = reg.bind(&chip, pin, 4, 1, index(4), edge(0x22, 1)) else {
        return TestResult::Fail("re-route failed");
    };
    if b != a || chip.owned() != 1 || chip.at(4).1 != Some(edge(0x22, 1)) {
        return TestResult::Fail("re-route moved the entry or left it unchanged");
    }
    // Another pin on the same vector gets its own entry.
    let Ok(c) = reg.bind(&chip, pin, 5, 1, index(5), edge(0x22, 2)) else {
        return TestResult::Fail("a second pin on the vector was refused");
    };
    if c.index != 5 || chip.at(4).1 != Some(edge(0x22, 1)) || chip.at(5).1 != Some(edge(0x22, 2)) {
        return TestResult::Fail("two pins on one vector share or clobber an entry");
    }
    let _ = reg.bind(&chip, DEV, 0, 2, None, edge(0x40, 0));
    reg.release(&chip, pin, 4);
    reg.release(&chip, pin, 5);
    reg.release_source(&chip, DEV);
    if chip.owned() != 0 || !reg.is_empty() {
        return TestResult::Fail("release left entries behind");
    }
    TestResult::Pass
}
kernel_test_in!(
    "interrupts/remap",
    smoke_remap_ioapic_index_is_pin_and_release
);
