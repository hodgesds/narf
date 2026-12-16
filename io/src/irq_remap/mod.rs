// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Daniel Hodges
// Related Linux source (v7.4-rc5): drivers/iommu/irq_remapping.c
//   (irq_remapping_prepare / irq_remapping_enable, `intremap=`),
//   drivers/iommu/intel/dmar.c (dmar_set_interrupt,
//   enable_drhd_fault_handling), arch/x86/kernel/apic/msi.c
//   (dmar_alloc_hwirq, dmar_msi_controller).
//   https://github.com/torvalds/linux/blob/v7.4-rc5/drivers/iommu/irq_remapping.c

//! Interrupt remapping bring-up: which IOMMU backend turns remapping on,
//! and when it stays off.
//!
//! The policy is Linux's: remapping comes up whenever the firmware
//! advertises it (the DMAR `INTR_REMAP` flag; an AMD-Vi IVRS), whatever the
//! DMA translation mode, unless `intremap=off` is on the command line.
//! Each backend registers an
//! [`IrChip`](narf_interrupts::x86_64::remap::IrChip) with
//! `narf_interrupts`, which composes every interrupt message from then on.

pub mod amd;
pub mod vtd;

use core::fmt::Write as _;

use narf_lib::sync::IrqSafeSpinLock;

/// Zeroed, physically contiguous, naturally aligned pages the backends
/// keep for the life of the kernel.
pub(crate) type Pages = crate::amd_vi::Block;

/// Command-line key (Linux `intremap=`).
pub const CMDLINE_KEY: &str = "intremap";

/// Whether `cmdline` turns remapping off: `intremap=off` (Linux
/// `setup_irqremap`) or the older `nointremap` (`setup_nointremap`).
pub fn disabled_in(cmdline: &str) -> bool {
    let args = narf_boot::args::KernelCmdline::new(cmdline);
    args.has_flag("nointremap")
        || args
            .values(CMDLINE_KEY)
            .any(|v| v.split(',').any(|o| o == "off"))
}

/// What [`enable`] did.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// [`enable`] has not run.
    Unknown,
    /// `intremap=off` / `nointremap`.
    DisabledByCmdline,
    /// No IOMMU advertises interrupt remapping.
    NotAdvertised,
    /// VT-d remapping on `units` DRHDs.
    Vtd { units: usize, x2apic: bool },
    /// AMD-Vi remapping on `units` IOMMUs.
    AmdVi { units: usize, x2apic: bool },
    /// The VT-d units would not come up; interrupts stay in compatibility
    /// format.
    VtdFailed(vtd::VtdError),
    /// The AMD-Vi units would not come up.
    AmdViFailed(amd::AmdIrError),
}

static OUTCOME: IrqSafeSpinLock<Outcome> = IrqSafeSpinLock::new(Outcome::Unknown);
static VTD: narf_lib::sync::OnceLock<&'static vtd::VtdIr> = narf_lib::sync::OnceLock::new();
static AMD: narf_lib::sync::OnceLock<&'static amd::AmdIr> = narf_lib::sync::OnceLock::new();

/// The live VT-d chip, when VT-d remapping is on.
pub fn vtd_chip() -> Option<&'static vtd::VtdIr> {
    VTD.get().copied()
}

/// The live AMD-Vi chip, when AMD-Vi remapping is on.
pub fn amd_chip() -> Option<&'static amd::AmdIr> {
    AMD.get().copied()
}

/// Destination APIC ID of the live entry `at` (`IrteRef` from
/// `narf_interrupts::x86_64::remap::entry`), read back from the table.
pub fn live_entry_dest(at: narf_interrupts::x86_64::remap::IrteRef) -> Option<u32> {
    if let Some(v) = vtd_chip() {
        let [low, _] = v.read_irte(at.unit, at.index)?;
        return Some(if narf_interrupts::x86_64::remap::IrChip::x2apic(v) {
            (low >> 32) as u32
        } else {
            ((low >> 40) & 0xff) as u32
        });
    }
    let a = amd_chip()?;
    // `unit` is the table's alias requester ID.
    let raw = a.hw().read_irte(at.unit as u16, at.index)?;
    Some(match a.hw().ir_mode() {
        crate::amd_vi::IrMode::Ga { .. } => {
            (((raw as u64) >> 8) & 0x00ff_ffff) as u32 | ((((raw >> 64) as u64) >> 56) as u32) << 24
        }
        _ => ((raw as u32) >> 8) & 0xff,
    })
}

/// Remapping faults kernel tests provoked on purpose.
static PROVOKED_FAULTS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// A kernel test provoked `n` remapping faults on purpose; the live
/// consistency check discounts them.
pub fn note_provoked_faults(n: u64) {
    PROVOKED_FAULTS.fetch_add(n, core::sync::atomic::Ordering::Relaxed);
}

/// Remapping faults kernel tests provoked on purpose.
pub fn provoked_faults() -> u64 {
    PROVOKED_FAULTS.load(core::sync::atomic::Ordering::Relaxed)
}

/// Name of the VT-d fault-event interrupt (Linux names it after the unit,
/// `dmar%d`).
pub const VTD_FAULT_IRQ_NAME: &str = "dmar";

/// Route the units' fault events to a vector of their own (Linux
/// `dmar_set_interrupt`, from `enable_drhd_fault_handling`), on the CPU
/// the interrupt core chooses: `dmar_alloc_hwirq` allocates an unmanaged
/// interrupt with the default affinity and the vector domain places it at
/// `request_irq`; `msi_domain_set_affinity` moves it later. Recorded
/// faults are cleared once it is live.
///
/// LINUX-GAP: Linux allocates on the unit's NUMA node (`iommu->node`, from
/// the DMAR RHSA); the units carry none here, so the descriptor has no
/// node.
fn vtd_fault_interrupt(chip: &'static vtd::VtdIr) {
    use narf_interrupts::affinity::{self, AffinityError, Retarget};
    let Ok(vector) = narf_interrupts::vector::alloc() else {
        let _ = writeln!(
            narf_console::Writer,
            "  irq-remap: no vector for VT-d fault events; faults are read when polled"
        );
        return;
    };
    narf_interrupts::dispatch::install_handler_named(vector, VTD_FAULT_IRQ_NAME, 0, vtd_fault_isr);
    let started = affinity::irq_domain_alloc_desc(vector, None, None).is_ok()
        && affinity::irq_startup(vector, &mut |cpu, _masked| {
            let dest = narf_interrupts::apic_id_of_cpu(cpu).ok_or(AffinityError::Chip)?;
            if !chip.program_fault_interrupt(vector, dest) {
                return Err(AffinityError::Chip);
            }
            Ok(Some(Retarget {
                kind: "DMAR-MSI",
                retarget: vtd_fault_retarget,
                cookie: 0,
            }))
        })
        .is_ok();
    if !started {
        narf_interrupts::dispatch::remove_handler(vector, VTD_FAULT_IRQ_NAME, 0);
        let _ = narf_interrupts::vector::free(vector);
        return;
    }
    // Clear any previous faults (`enable_drhd_fault_handling`).
    chip.handle_fault_interrupt();
}

/// [`Retarget`](narf_interrupts::affinity::Retarget) of the VT-d
/// fault-event interrupt: move every unit's to logical CPU `cpu`.
fn vtd_fault_retarget(_cookie: u64, _vector: u8, cpu: usize) -> bool {
    match (vtd_chip(), narf_interrupts::apic_id_of_cpu(cpu)) {
        (Some(chip), Some(dest)) => chip.retarget_fault_interrupt(dest),
        _ => false,
    }
}

/// Linux `dmar_fault`: log and clear the recorded faults.
fn vtd_fault_isr(_cookie: u64) -> narf_interrupts::dispatch::IrqStatus {
    if let Some(chip) = vtd_chip() {
        chip.handle_fault_interrupt();
    }
    narf_interrupts::dispatch::IrqStatus::Handled
}

/// What [`enable`] did, for diagnostics and tests.
pub fn outcome() -> Outcome {
    *OUTCOME.lock()
}

/// Bring remapping up on whichever IOMMU the firmware describes (from
/// [`crate::iommu::init`], before any driver programs an MSI). `amd`:
/// the platform's IOMMU is AMD-Vi.
pub fn enable(amd: bool) -> Outcome {
    let x2apic = narf_interrupts::x86_64::apic::x2apic_active();
    let outcome = if disabled_in(narf_boot::cmdline()) {
        Outcome::DisabledByCmdline
    } else if amd {
        match amd::enable(x2apic) {
            Ok(chip) => {
                let chip: &'static amd::AmdIr =
                    alloc::boxed::Box::leak(alloc::boxed::Box::new(chip));
                let _ = AMD.set(chip);
                let units = chip.unit_count();
                let x2apic = narf_interrupts::x86_64::remap::IrChip::x2apic(chip);
                narf_interrupts::x86_64::remap::register(chip);
                Outcome::AmdVi { units, x2apic }
            }
            Err(amd::AmdIrError::NotAdvertised) => Outcome::NotAdvertised,
            Err(e) => Outcome::AmdViFailed(e),
        }
    } else {
        match vtd::enable(x2apic) {
            Ok(chip) => {
                let chip: &'static vtd::VtdIr =
                    alloc::boxed::Box::leak(alloc::boxed::Box::new(chip));
                let _ = VTD.set(chip);
                let units = chip.unit_count();
                let x2apic = narf_interrupts::x86_64::remap::IrChip::x2apic(chip);
                narf_interrupts::x86_64::remap::register(chip);
                vtd_fault_interrupt(chip);
                Outcome::Vtd { units, x2apic }
            }
            Err(vtd::VtdError::NotAdvertised) => Outcome::NotAdvertised,
            Err(e) => Outcome::VtdFailed(e),
        }
    };
    match outcome {
        Outcome::VtdFailed(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  irq-remap: VT-d remapping not enabled: {e:?}"
            );
        }
        Outcome::AmdViFailed(e) => {
            let _ = writeln!(
                narf_console::Writer,
                "  irq-remap: AMD-Vi remapping not enabled: {e:?}"
            );
        }
        Outcome::DisabledByCmdline => {
            let _ = writeln!(
                narf_console::Writer,
                "  irq-remap: disabled on the command line"
            );
        }
        _ => {}
    }
    *OUTCOME.lock() = outcome;
    outcome
}

#[path = "tests.rs"]
mod tests;
