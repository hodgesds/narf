// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for this file, v7.4:
// - drivers/acpi/x86/lpss.c (GPL-2.0-only), Copyright (C) 2013, Intel
//   Corporation: lpss_iosf_enter_d3_state, lpss_iosf_exit_d3_state,
//   byt_i2c_setup.
//   Original authors: Mika Westerberg, Rafael J. Wysocki
// - drivers/platform/x86/pmc_atom.c (GPL-2.0-only), Copyright (c)
//   2014-2015,2017,2022 Intel Corporation: pmc_atom_read, pmc_setup_dev,
//   pmc_hw_reg_setup.
// - include/linux/platform_data/x86/pmc_atom.h (GPL-2.0-only).
// Linux kernel credits: see LICENSES.md.

//! The two DMA controllers of the LPSS in a Bay Trail or Cherry Trail.
//!
//! The firmware cannot switch them. They keep the whole LPSS powered, so they
//! sleep once every other device of it sleeps, and wake before the first one
//! does. The power management controller (PMC) knows which devices sleep. The
//! switch is behind the mailbox to the units of the chip.
//!
//! A driver of an LPSS device calls [`enter_d3_state`] after its device went to
//! sleep, and [`exit_d3_state`] before it wakes. On other chips they do nothing.

use alloc::boxed::Box;

use narf_bus::iosf_mbi::{self, Mailbox, CFG_WRITE, CR_WRITE};
use narf_lib::sync::{IrqSafeSpinLock, OnceLock};

use crate::acpi_device_pm::{acpi_target_system_state, ACPI_STATE_S0};

const INTEL: u16 = 0x8086;
/// `PCI_DEVICE_ID_VLV_PMC`, `PCI_DEVICE_ID_CHT_PMC`.
const PMC_IDS: [u16; 2] = [0x0f1c, 0x229c];
/// `PMC_BASE_ADDR_OFFSET`, `PMC_BASE_ADDR_MASK`, `PMC_MMIO_REG_LEN`.
const PMC_BASE_ADDR: u16 = 0x44;
const PMC_BASE_ADDR_MASK: u32 = 0xffff_fe00;
const PMC_LEN: u64 = 0x100;
/// `PMC_FUNC_DIS`: the devices that the firmware turned off.
const PMC_FUNC_DIS: u64 = 0x34;
/// `PMC_D3_STS_0`: the devices that sleep.
const PMC_D3_STS_0: u64 = 0xa0;
const PMC_S0IX_WAKE_EN: u64 = 0x3c;
/// `PMC_WAKE_EN_SETTING`: neither the LPC clock nor a GPIO ends S0ix.
const PMC_WAKE_EN_SETTING: u32 = !(1 << 4 | 1 << 5 | 1 << 18 | 1 << 19 | 1 << 20);

/// `pmc_atom_d3_mask`: the devices that have to sleep first.
const D3_MASK: u32 = 0xfe00_0ffe;
/// `BIT_LPSS2_F1_I2C1`.
const I2C1: u32 = 1 << 25;

/// `LPSS_IOSF_UNIT_LPIOEP`, `_LPIO1`, `_LPIO2`.
const UNIT_LPIOEP: u8 = 0xa0;
const UNIT_LPIO1: u8 = 0xab;
const UNIT_LPIO2: u8 = 0xac;
/// `LPSS_IOSF_PMCSR`, and `LPSS_PMCSR_Dx_MASK` with its two states.
const PMCSR: u32 = 0x84;
const PMCSR_MASK: u32 = 0b11;
const PMCSR_D0: u32 = 0;
const PMCSR_D3HOT: u32 = 3;
/// `LPSS_IOSF_GPIODEF0`, and `LPSS_GPIODEF0_DMA_D3_MASK | _DMA_LLP`.
const GPIODEF0: u32 = 0x154;
const GPIODEF0_DMA: u32 = 0b11 << 2 | 1 << 13;

/// The parts of the chip that this needs.
trait Chip: Send + Sync {
    /// `pmc_atom_read`. `None` if there is no PMC.
    fn pmc(&self, offset: u64) -> Option<u32>;
    /// `iosf_mbi_modify`.
    fn modify(&self, unit: u8, op: u8, offset: u32, value: u32, mask: u32);
}

struct Machine {
    mailbox: Mailbox,
    /// Where the registers of the PMC are mapped, for good.
    pmc: Option<u64>,
}

impl Chip for Machine {
    fn pmc(&self, offset: u64) -> Option<u32> {
        // SAFETY: an aligned register inside the live mapping of the PMC.
        self.pmc
            .map(|base| unsafe { narf_arch::mmio::read32(base + offset) })
    }
    fn modify(&self, unit: u8, op: u8, offset: u32, value: u32, mask: u32) {
        let _ = self.mailbox.modify(unit, op, offset, value, mask);
    }
}

/// `lpss_cpu_ids`: `LPSS_QUIRK_ALWAYS_POWER_ON`.
fn needs_switch() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        use narf_arch::x86_64::ident;
        let cpu = ident::read();
        // INTEL_ATOM_SILVERMONT, INTEL_ATOM_AIRMONT.
        matches!(cpu.vendor, ident::Vendor::Intel)
            && cpu.family == 6
            && matches!(cpu.model, 0x37 | 0x4c)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// `pmc_setup_dev`: map the registers of the PMC and set it up.
fn map_pmc() -> Option<u64> {
    let device = narf_bus::devices()
        .into_iter()
        .find(|device| device.id.vendor == INTEL && PMC_IDS.contains(&device.id.device))?;
    let authority = narf_bus::bootstrap_registry_authority();
    let (_handle, cap) = narf_bus::claim_device_cap(&authority, device.addr).ok()?;
    let base = narf_bus::pci::read_config32(&cap, &device, PMC_BASE_ADDR).ok()?;
    let base = base & PMC_BASE_ADDR_MASK;
    if matches!(base, 0 | PMC_BASE_ADDR_MASK) {
        return None;
    }
    // SAFETY: the register window of the PMC, which nobody else maps.
    let mapping = unsafe {
        narf_memory::ioremap::ioremap(
            u64::from(base),
            PMC_LEN,
            narf_memory::ioremap::MmioAttrs::Device,
        )
    }
    .ok()?;
    let base = mapping.va();
    // SAFETY: an aligned register inside the new mapping.
    unsafe { narf_arch::mmio::write32(base + PMC_S0IX_WAKE_EN, PMC_WAKE_EN_SETTING) };
    Some(base)
}

struct State {
    /// `lpss_iosf_d3_entered`.
    asleep: bool,
    /// `pmc_atom_d3_mask`.
    others: u32,
}

struct DmaControllers {
    chip: Box<dyn Chip>,
    state: IrqSafeSpinLock<State>,
}

impl DmaControllers {
    fn new(chip: Box<dyn Chip>) -> Self {
        Self {
            chip,
            state: IrqSafeSpinLock::new(State {
                asleep: true,
                others: D3_MASK,
            }),
        }
    }

    /// `lpss_iosf_enter_d3_state`. `None` if they have to stay on.
    fn enter_d3(&self) -> Option<()> {
        let absent = self.chip.pmc(PMC_FUNC_DIS)?;
        let mut state = self.state.lock();
        let sleeping = self.chip.pmc(PMC_D3_STS_0)?;
        if !(sleeping | absent) & state.others != 0 {
            return None;
        }
        for unit in [UNIT_LPIO1, UNIT_LPIO2] {
            self.chip
                .modify(unit, CFG_WRITE, PMCSR, PMCSR_D3HOT, PMCSR_MASK);
        }
        self.chip
            .modify(UNIT_LPIOEP, CR_WRITE, GPIODEF0, 0, GPIODEF0_DMA);
        state.asleep = true;
        Some(())
    }

    /// `lpss_iosf_exit_d3_state`.
    fn exit_d3(&self) {
        let mut state = self.state.lock();
        if !core::mem::replace(&mut state.asleep, false) {
            return;
        }
        self.chip
            .modify(UNIT_LPIOEP, CR_WRITE, GPIODEF0, GPIODEF0_DMA, GPIODEF0_DMA);
        for unit in [UNIT_LPIO2, UNIT_LPIO1] {
            self.chip
                .modify(unit, CFG_WRITE, PMCSR, PMCSR_D0, PMCSR_MASK);
        }
    }

    fn ignore_i2c(&self, uid: u64) {
        let bit = uid.checked_sub(1).and_then(|n| u32::try_from(n).ok());
        if let Some(bit) = bit.and_then(|n| I2C1.checked_shl(n)) {
            self.state.lock().others &= !bit;
        }
    }
}

fn dma_controllers() -> Option<&'static DmaControllers> {
    static DMA: OnceLock<Option<DmaControllers>> = OnceLock::new();
    DMA.get_or_init(|| {
        let mailbox = needs_switch().then(iosf_mbi::find)??;
        let pmc = map_pmc();
        Some(DmaControllers::new(Box::new(Machine { mailbox, pmc })))
    })
    .as_ref()
}

/// Find the hardware. For the probe of an LPSS device: this maps memory, which
/// the phases of a sleep without interrupts must not do.
pub fn init() {
    let _ = dma_controllers();
}

/// An LPSS device went to sleep: the DMA controllers follow if it was the last
/// one. Not on the way into a deeper state than S0.
pub fn enter_d3_state() {
    if acpi_target_system_state() == ACPI_STATE_S0 {
        let _ = dma_controllers().map(DmaControllers::enter_d3);
    }
}

/// An LPSS device is about to wake: the DMA controllers go first.
pub fn exit_d3_state() {
    if let Some(dma) = dma_controllers() {
        dma.exit_d3();
    }
}

/// The P-Unit uses the I2C controller with the `_UID` `uid` too, so it may never
/// sleep, and nobody waits for it (`byt_i2c_setup`).
pub fn ignore_shared_i2c(uid: u64) {
    if let Some(dma) = dma_controllers() {
        dma.ignore_i2c(uid);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU32, Ordering};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A call of [`Chip::modify`]: unit, opcode, offset, value and mask.
    type Write = (u8, u8, u32, u32, u32);

    /// A chip in memory. It keeps what goes through the mailbox.
    struct Model {
        absent: AtomicU32,
        sleeping: AtomicU32,
        writes: IrqSafeSpinLock<Vec<Write>>,
    }

    impl Chip for Arc<Model> {
        fn pmc(&self, offset: u64) -> Option<u32> {
            match offset {
                0x34 => Some(self.absent.load(Ordering::Relaxed)),
                0xa0 => Some(self.sleeping.load(Ordering::Relaxed)),
                _ => None,
            }
        }
        fn modify(&self, unit: u8, op: u8, offset: u32, value: u32, mask: u32) {
            self.writes.lock().push((unit, op, offset, value, mask));
        }
    }

    impl Model {
        fn took(&self) -> Vec<(u8, u8, u32, u32, u32)> {
            core::mem::take(&mut *self.writes.lock())
        }
    }

    /// The DMA controllers sleep after the last device of the LPSS and wake before
    /// the first one, each time once.
    fn smoke_lpss_dma_sleeps_last() -> TestResult {
        let model = Arc::new(Model {
            absent: AtomicU32::new(0),
            sleeping: AtomicU32::new(0),
            writes: IrqSafeSpinLock::new(Vec::new()),
        });
        let dma = DmaControllers::new(Box::new(model.clone()));
        dma.exit_d3();
        let on = [
            (0xa0, 0x07, 0x154, 0x200c, 0x200c),
            (0xac, 0x05, 0x84, 0, 3),
            (0xab, 0x05, 0x84, 0, 3),
        ];
        if model.took() != on {
            return TestResult::Fail("the DMA controllers do not wake as in Linux");
        }
        dma.exit_d3();
        // The firmware turned the PWMs off. The second I2C controller runs.
        model.absent.store(0b110, Ordering::Relaxed);
        model
            .sleeping
            .store(D3_MASK & !0b110 & !(1 << 26), Ordering::Relaxed);
        if dma.enter_d3().is_some() || !model.took().is_empty() {
            return TestResult::Fail("they went to sleep, or woke twice, below a device");
        }
        dma.ignore_i2c(0);
        dma.ignore_i2c(u64::MAX);
        if dma.enter_d3().is_some() {
            return TestResult::Fail("a device without a number was ignored");
        }
        dma.ignore_i2c(2);
        let off = [
            (0xab, 0x05, 0x84, 3, 3),
            (0xac, 0x05, 0x84, 3, 3),
            (0xa0, 0x07, 0x154, 0, 0x200c),
        ];
        if dma.enter_d3().is_none() || model.took() != off {
            return TestResult::Fail("they do not sleep as in Linux");
        }
        dma.exit_d3();
        if model.took() != on {
            return TestResult::Fail("they did not wake again");
        }
        TestResult::Pass
    }
    kernel_test_in!("power/lpss_iosf", smoke_lpss_dma_sleeps_last);
}
