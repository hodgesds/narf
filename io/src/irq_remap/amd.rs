// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): drivers/iommu/amd/iommu.c
//   (irq_remapping_alloc, irq_remapping_prepare_irte, irte_prepare,
//   irte_ga_prepare, fill_msi_msg), drivers/iommu/amd/init.c
//   (check_ioapic_information), drivers/iommu/amd/amd_iommu_types.h
//   (union irte, struct irte_ga).
//   https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/iommu/amd/iommu.c

//! AMD-Vi interrupt remapping as an
//! [`IrChip`](narf_interrupts::x86_64::remap::IrChip) over the
//! [`crate::amd_vi`] backend.
//!
//! An interrupt's message carries the entry index as its MSI data (Linux
//! `fill_msi_msg`); the address is the plain `0xFEE0_0000`. An IOAPIC
//! sends its redirection entry's vector field as the data, so, as in
//! Linux (`irq_remapping_alloc`), pin `n`'s entry sits at index `n` and
//! the field carries `n`; the entry holds the real vector. Two pins on one
//! vector thus get their own entries. The local APIC's EOI broadcast
//! names the real vector, which no such redirection entry carries, so
//! `narf_acpi::ioapic` EOIs a level-triggered line at the IOAPIC (Linux
//! `ioapic_ir_ack_level`). IOAPICs and HPETs are found by the IVHD
//! special-device entries.

use narf_interrupts::x86_64::remap::{IrChip, IrError, IrSource, IrTarget, IrteRef};

use crate::amd_vi::ivrs::{IVHD_SPECIAL_HPET, IVHD_SPECIAL_IOAPIC};
use crate::amd_vi::{AmdVi, IrMode};

/// The 32-bit legacy entry (Linux `union irte`): remap enabled, fixed
/// delivery, physical destination (8 bits), vector.
pub const fn irte_legacy(t: &IrTarget) -> u32 {
    1 | ((t.dest & 0xff) << 8) | ((t.vector as u32) << 16)
}

/// The 128-bit entry (Linux `struct irte_ga`, remapped mode): remap
/// enabled, fixed delivery, physical destination in bits 31:8 (low 24)
/// and 127:120 (high 8), vector in bits 71:64.
pub const fn irte_ga(t: &IrTarget) -> u128 {
    let lo = 1u64 | (((t.dest & 0x00ff_ffff) as u64) << 8);
    let hi = (t.vector as u64) | (((t.dest >> 24) as u64) << 56);
    (lo as u128) | ((hi as u128) << 64)
}

/// MSI address and data selecting entry `index`.
pub const fn msi_message(index: u32) -> (u64, u32) {
    (0xFEE0_0000, index)
}

/// IOAPIC redirection entry selecting entry `index` (the pin): an
/// ordinary fixed, physical entry to destination 0 with `flags` (polarity,
/// trigger, mask), whose vector field is the entry index.
pub const fn ioapic_rte(index: u8, flags: u32) -> (u32, u32) {
    (
        index as u32 | (flags & ((1 << 13) | (1 << 15) | (1 << 16))),
        0,
    )
}

/// Why AMD-Vi remapping stayed off.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AmdIrError {
    /// No IVRS.
    NotAdvertised,
    /// The IVRS would not parse.
    Ivrs,
    /// An IOAPIC no IVHD lists as a special device (Linux
    /// "IOAPIC[n] not in IVRS table").
    IoapicNotInIvrs(u8),
    /// The units would not come up with remapping.
    BringUp(crate::amd_vi::BringUpError),
    /// The units were already up without remapping.
    AlreadyActive,
}

/// AMD-Vi remapping over the live backend.
#[derive(Debug)]
pub struct AmdIr {
    hw: &'static AmdVi,
}

impl AmdIr {
    /// Over a backend brought up with remapping (tests build one against a
    /// register model).
    pub fn new(hw: &'static AmdVi) -> Option<Self> {
        (hw.ir_mode() != IrMode::Off).then_some(Self { hw })
    }

    /// Units driven.
    pub fn unit_count(&self) -> usize {
        self.hw.unit_count()
    }

    /// The backend.
    pub fn hw(&self) -> &'static AmdVi {
        self.hw
    }

    /// The requester ID `source`'s interrupts carry.
    pub fn devid(&self, source: IrSource) -> Option<u16> {
        let id = match source {
            IrSource::Pci {
                segment: 0, rid, ..
            } => rid,
            IrSource::Pci { .. } => return None,
            IrSource::Ioapic(id) => self.hw.special_devid(IVHD_SPECIAL_IOAPIC, id)?,
            IrSource::Hpet(id) => self.hw.special_devid(IVHD_SPECIAL_HPET, id)?,
        };
        self.hw.unit_of(id).map(|_| id)
    }
}

impl IrChip for AmdIr {
    fn name(&self) -> &'static str {
        "AMD-Vi"
    }

    fn x2apic(&self) -> bool {
        self.hw.ir_mode() == IrMode::Ga { xt: true }
    }

    fn ioapic_index(&self, pin: u32) -> Option<u32> {
        Some(pin)
    }

    fn covers(&self, source: IrSource) -> bool {
        self.devid(source).is_some()
    }

    fn alloc(&self, source: IrSource, count: u32, index: Option<u32>) -> Result<IrteRef, IrError> {
        let devid = self.devid(source).ok_or(IrError::NoUnit)?;
        match self.hw.irq_alloc(devid, count, index) {
            Ok((alias, at)) => Ok(IrteRef {
                unit: u32::from(alias),
                index: at,
            }),
            Err(crate::amd_vi::IrqAllocError::NoSpace) => Err(IrError::NoSpace),
            Err(crate::amd_vi::IrqAllocError::NoUnit) => Err(IrError::NoUnit),
            Err(crate::amd_vi::IrqAllocError::Hardware) => Err(IrError::Hardware),
        }
    }

    fn free(&self, source: IrSource, first: IrteRef, count: u32) {
        if let Some(devid) = self.devid(source) {
            self.hw.irq_free(devid, first.index, count);
        }
    }

    fn write(&self, source: IrSource, at: IrteRef, target: &IrTarget) -> Result<(), IrError> {
        let devid = self.devid(source).ok_or(IrError::NoUnit)?;
        let raw = match self.hw.ir_mode() {
            IrMode::Ga { xt } => {
                if !xt && target.dest > 0xff {
                    return Err(IrError::Unreachable);
                }
                irte_ga(target)
            }
            _ => {
                if target.dest > 0xff {
                    return Err(IrError::Unreachable);
                }
                u128::from(irte_legacy(target))
            }
        };
        self.hw
            .irq_write(devid, at.index, raw)
            .map_err(|_| IrError::Hardware)
    }

    fn msi_message(&self, first: IrteRef) -> (u64, u32) {
        msi_message(first.index)
    }

    fn ioapic_rte(&self, first: IrteRef, _vector: u8, flags: u32) -> (u32, u32) {
        ioapic_rte(first.index as u8, flags)
    }

    fn resume(&self) -> Result<(), IrError> {
        self.hw.resume_units().map_err(|_| IrError::Hardware)
    }

    fn disable(&self) {
        self.hw.disable_units();
    }

    fn faults(&self) -> u64 {
        self.hw.poll_events();
        self.hw.event_count(crate::amd_vi::EVENT_TYPE_IO_FAULT)
    }
}

/// Bring the IVRS's units up with remapping (`x2apic`: the CPUs use
/// x2APIC), after checking every MADT IOAPIC is in the IVRS.
pub fn enable(x2apic: bool) -> Result<AmdIr, AmdIrError> {
    if !narf_acpi::is_ivrs_known() {
        return Err(AmdIrError::NotAdvertised);
    }
    let table = narf_acpi::ivrs_table_copy().ok_or(AmdIrError::NotAdvertised)?;
    let info = crate::amd_vi::ivrs::parse(&table).map_err(|_| AmdIrError::Ivrs)?;
    let mut ioapics = [narf_acpi::IoApic::default(); narf_acpi::MAX_IOAPICS];
    let n = narf_acpi::copy_ioapics(&mut ioapics);
    for io in &ioapics[..n] {
        let listed = info.units.iter().filter(|u| u.pci_seg == 0).any(|u| {
            u.specials
                .iter()
                .any(|s| s.kind == IVHD_SPECIAL_IOAPIC && s.handle == io.id)
        });
        if !listed {
            return Err(AmdIrError::IoapicNotInIvrs(io.id));
        }
    }
    let hw = crate::amd_vi::boot_enable_ir(Some(x2apic)).map_err(|e| match e {
        crate::amd_vi::EnableError::BringUp(b) => AmdIrError::BringUp(b),
        crate::amd_vi::EnableError::AlreadyActive => AmdIrError::AlreadyActive,
        crate::amd_vi::EnableError::NoIvrs => AmdIrError::NotAdvertised,
        crate::amd_vi::EnableError::Ivrs(_) => AmdIrError::Ivrs,
    })?;
    AmdIr::new(hw).ok_or(AmdIrError::AlreadyActive)
}
