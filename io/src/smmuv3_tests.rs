// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The backend over a register model, attached to a domain the way a device's
//! is.

use super::*;
use crate::iommu::{self, DmaBlock};
use core::sync::atomic::AtomicU32;
use narf_kernel_test::{kernel_test_in, TestResult};

/// A unit with a small stream table that takes every command at once.
struct Model {
    cr0: AtomicU32,
    prod: AtomicU32,
}

impl SmmuRegs for Model {
    fn read32(&self, off: u64) -> u32 {
        match off {
            IDR0 => IDR0_S2P | (2 << IDR0_TTF_SHIFT) | IDR0_COHACC,
            // 256 commands, 256 streams.
            IDR1 => (8 << 21) | 8,
            // 48-bit addresses.
            IDR5 => IDR5_GRAN4K | 5,
            CR0 | CR0ACK => self.cr0.load(Ordering::Acquire),
            CMDQ_PROD | CMDQ_CONS => self.prod.load(Ordering::Acquire),
            _ => 0,
        }
    }
    fn write32(&self, off: u64, val: u32) {
        match off {
            CR0 => self.cr0.store(val, Ordering::Release),
            CMDQ_PROD => self.prod.store(val, Ordering::Release),
            _ => {}
        }
    }
    fn write64(&self, _off: u64, _val: u64) {}
}

/// Two requesters on a bus that no test machine has, and their streams.
const RID: u16 = 0x6b00;
const STREAM: u32 = 0x40;
const RESERVED: DirectMapping = DirectMapping {
    start: 0x7_0000_0000,
    end: 0x7_0000_2000,
    perms: IommuPerms::READ_WRITE,
};

/// Put `value` into `slot`, and give back what was there, to be dropped with
/// the lock released.
fn swap<T>(slot: &IrqSafeSpinLock<T>, value: T) -> T {
    core::mem::replace(&mut *slot.lock(), value)
}

/// What the domain of an attached stream has to translate.
fn attach_and_look(unit: &'static Smmuv3) -> Result<(), &'static str> {
    iommu::enable_per_domain(unit).map_err(|_| "enable_per_domain refused")?;
    let first = Bdf(RID);
    let domain = iommu::default_domain(first).map_err(|_| "domain")?;
    let reaches = |m: DirectMapping| domain.translate(m.start) == Some((m.start, m.perms));
    if let Some(page) = iommu::msi_page() {
        if !page.perms.mmio() || !page.perms.write() || !reaches(page) {
            return Err("an interrupt message would fault");
        }
    }
    if !reaches(RESERVED) {
        return Err("the memory that firmware reserved is not mapped");
    }
    // The next stream has a doorbell and no reserved memory.
    let other = iommu::default_domain(Bdf(RID + 1)).map_err(|_| "second domain")?;
    if other.translate(RESERVED.start).is_some() {
        return Err("a stream got the reserved memory of another");
    }
    if iommu::msi_page().is_some_and(|page| other.translate(page.start).is_none()) {
        return Err("the second stream has no doorbell");
    }
    // A reset takes the device out of its domain and puts it back.
    if iommu::block_device_dma(first) != Ok(DmaBlock::Blocked) {
        return Err("block");
    }
    iommu::restore_device_dma(first).map_err(|_| "restore")?;
    if iommu::msi_page().is_some_and(|page| !reaches(page)) {
        return Err("a restored device lost its doorbell");
    }
    Ok(())
}

/// `IOMMU_RESV_SW_MSI`: an interrupt message of a device behind the SMMU is a
/// write that the SMMU translates, so the domain has to have the page of the
/// doorbell, as registers. Without it no interrupt of the device arrives. The
/// memory that firmware reserved for a stream is there too, for that stream.
fn an_attached_stream_reaches_the_doorbell() -> TestResult {
    let model = Model {
        cr0: AtomicU32::new(0),
        prod: AtomicU32::new(0),
    };
    let Ok(unit) = bring_up(Box::new(model)) else {
        return TestResult::Fail("the model did not come up");
    };
    // A backend is for good, as the real one is.
    let unit: &'static Smmuv3 = Box::leak(Box::new(unit));
    // What firmware said of this machine's streams comes back afterwards.
    let ranges = swap(
        &SID_RANGES,
        TcbVec::from([(u32::from(RID), STREAM, 2, 0xFFFF)]),
    );
    let reserved = swap(&RESERVED_MEMORY, TcbVec::from([(STREAM, 1, RESERVED)]));
    iommu::__reset_for_test();

    let result = attach_and_look(unit);

    iommu::__reset_for_test();
    swap(&SID_RANGES, ranges);
    swap(&RESERVED_MEMORY, reserved);
    match result {
        Ok(()) => TestResult::Pass,
        Err(why) => TestResult::Fail(why),
    }
}
kernel_test_in!("io/smmuv3", an_attached_stream_reaches_the_doorbell);
