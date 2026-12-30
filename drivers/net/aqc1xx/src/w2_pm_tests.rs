// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! Lane w2-pm: the driver's PCI power management on the PCI core
//! (`narf_bus::wakeup`, `narf_power::pci_pm`) — `aq_ethtool_set_wol`'s
//! `device_set_wakeup_enable`, `aq_pci_shutdown`'s `pci_wake_from_d3` +
//! `pci_set_power_state(D3hot)`, and `aq_pm_ops` behind `pci_bus_type.pm`.
//!
//! The PCI function is a PMCSR model; every expected PMCSR word is
//! Linux's (`drivers/pci/pci.c` `__pci_pme_active`, `pci_pme_restore`,
//! `pci_set_low_power_state`, `pci_power_up`; `pci_regs.h`: PowerState
//! bits 1:0, PME_En bit 8, PME_Status bit 15 W1C).

use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_bus::pci::PciError;
use narf_bus::{BusAddr, BusDevice, BusDeviceCap, BusKind, DeviceId, PcieAddr};
use narf_capabilities::{Cap, Write};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::cpumask::CpuMask;
use narf_lib::sync::IrqSafeSpinLock;
use narf_power::device_pm::DevicePmOps;
use narf_power::pci_pm::{PciDevPm, PciSleepIo, PciState, PciSystemPm};

use super::{a2_nic_parts, bind_iface, teardown, A2Dev, FW_LOG, REC_FW};
use crate::hw::NicError;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Op {
    Write(u16),
    Save,
    Restore,
    Delay(u64),
}

/// PMCSR with a W1C PME_Status; config save / restore logged.
struct Pmcsr {
    pmc: u16,
    reg: IrqSafeSpinLock<u16>,
    log: IrqSafeSpinLock<Vec<Op>>,
}

impl Pmcsr {
    fn taken(&self) -> Vec<Op> {
        core::mem::take(&mut *self.log.lock())
    }
}

impl PciSleepIo for Pmcsr {
    fn pmc(&self) -> Option<u16> {
        Some(self.pmc)
    }
    fn read_pmcsr(&self) -> u16 {
        *self.reg.lock()
    }
    fn write_pmcsr(&self, v: u16) {
        let mut reg = self.reg.lock();
        let status = *reg & 0x8000 & !(v & 0x8000);
        *reg = (v & !0x8000) | status;
        drop(reg);
        self.log.lock().push(Op::Write(v));
    }
    fn save_state(&self) -> Result<(), PciError> {
        self.log.lock().push(Op::Save);
        Ok(())
    }
    fn restore_state(&self) -> Result<(), PciError> {
        self.log.lock().push(Op::Restore);
        Ok(())
    }
    fn delay_us(&self, us: u64) {
        self.log.lock().push(Op::Delay(us));
    }
}

/// An AQC113 fixture NIC whose PCI function (`pdev`) has PMC `pmc`; the
/// function's config window is outside every ECAM segment, so it reads
/// as absent (`pci_device_is_present`) to the NIC paths.
struct Fixture {
    cap: Cap<BusDeviceCap, Write>,
    io: TcbArc<Pmcsr>,
    nic: narf_lib::tcb_arena::TcbArc<crate::nic::AqNic>,
    name: alloc::string::String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        teardown(&self.nic, &self.name);
        if let Some(p) = self.nic.pdev.as_ref() {
            let _ = narf_bus::wakeup::device_init_wakeup(&self.cap, &p.device, false);
        }
    }
}

fn fixture(slot: u8, pmc: u16, template: &str) -> Option<Fixture> {
    let addr = PcieAddr::new(0x7f61, 4, slot, 0);
    let device = BusDevice {
        addr: BusAddr::Pcie(addr),
        id: DeviceId {
            vendor: 0x1d6a,
            device: 0x04c0,
            class: 0x020000,
            subsystem_vendor: 0x1d6a,
            subsystem_id: 0x0001,
        },
        kind: BusKind::Pcie {
            addr,
            cfg_phys: narf_memory::PhysAddr::new(0),
        },
    };
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let io = narf_lib::tcb_arena::TcbArc::new(Pmcsr {
        pmc,
        reg: IrqSafeSpinLock::new(0),
        log: IrqSafeSpinLock::new(Vec::new()),
    });
    let model: narf_lib::tcb_arena::TcbArc<dyn PciSleepIo> = io.clone();
    let pm = PciDevPm::with_io(cap, device, model, None, true);
    let pdev = crate::pci::AqPciDev::with_pm(device, cap, pm);
    let dev = A2Dev::new();
    let nic = a2_nic_parts(&dev, Some(pdev));
    nic.aq_nic_ndev_prepare().ok()?;
    nic.lock().hw.fw_ops = Some(&REC_FW);
    let name = bind_iface(&nic, template);
    // pci_pm_init: pci_pme_active(dev, false) for a PME-capable function.
    io.taken();
    Some(Fixture { cap, io, nic, name })
}

/// PMC version 3 with PME from D0, D3hot and D3cold (`0xc803`).
const PMC_WAKE: u16 = 0xc803;
/// PMC version 3 without PME support.
const PMC_NO_PME: u16 = 0x0003;
/// `WAKE_MAGIC`.
const WAKE_MAGIC: u32 = 1 << 5;

fn smoke_aqc_w2_pm_set_wol_wakeup_enable() -> TestResult {
    // aq_ethtool_set_wol -> device_set_wakeup_enable(&pdev->dev, !!wol).
    let Some(f) = fixture(1, PMC_WAKE, "aqw2wol%d") else {
        return TestResult::Fail("fixture NIC prepare failed");
    };
    let Some(device) = f.nic.pdev.as_ref().map(|p| p.device) else {
        return TestResult::Fail("fixture NIC has no PCI function");
    };
    // pci_pm_init made the PME-capable function wakeup-capable, not enabled.
    if !narf_bus::wakeup::device_can_wakeup(&device) || narf_bus::wakeup::device_may_wakeup(&device)
    {
        return TestResult::Fail("pci_pm_init left the wrong wakeup flags");
    }
    if crate::pci::device_set_wakeup_enable(&f.nic, true).is_err()
        || !narf_bus::wakeup::device_may_wakeup(&device)
    {
        return TestResult::Fail("set_wol must enable device wakeup");
    }
    // A second enable: device_wakeup_attach's -EEXIST, as Linux returns.
    if crate::pci::device_set_wakeup_enable(&f.nic, true) != Err(NicError::Exists) {
        return TestResult::Fail("a second wakeup enable must be -EEXIST");
    }
    if crate::pci::device_set_wakeup_enable(&f.nic, false).is_err()
        || narf_bus::wakeup::device_may_wakeup(&device)
        || crate::pci::device_set_wakeup_enable(&f.nic, false).is_err()
    {
        return TestResult::Fail("wol off must disable device wakeup");
    }
    drop(f);
    // No PME support: not wakeup-capable, so enabling is -EINVAL.
    let Some(g) = fixture(2, PMC_NO_PME, "aqw2wol%d") else {
        return TestResult::Fail("fixture NIC prepare failed");
    };
    if crate::pci::device_set_wakeup_enable(&g.nic, true) != Err(NicError::Invalid)
        || crate::pci::device_set_wakeup_enable(&g.nic, false).is_err()
    {
        return TestResult::Fail("a function without PME must refuse wakeup with -EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w2_pm_set_wol_wakeup_enable);

fn smoke_aqc_w2_pm_shutdown_wakes_from_d3() -> TestResult {
    use narf_bus::SystemState;
    let Some(f) = fixture(3, PMC_WAKE, "aqw2shut%d") else {
        return TestResult::Fail("fixture NIC prepare failed");
    };
    let Some(pm) = f.nic.pdev.as_ref().map(|p| p.pm.clone()) else {
        return TestResult::Fail("fixture NIC has no PCI function");
    };
    // WoL configured and enabled: pci_wake_from_d3 targets D3cold (PME
    // from D3cold), __pci_pme_active sets PME_En and acks PME_Status
    // (0x8100); pci_set_power_state(D3hot) keeps PME_En (0x0103), 10 ms.
    f.nic.lock().hw.cfg.wol = WAKE_MAGIC;
    let _ = crate::pci::device_set_wakeup_enable(&f.nic, true);
    crate::pci::aq_pci_shutdown(&f.nic, SystemState::PowerOff);
    if f.io.taken() != [Op::Write(0x8100), Op::Write(0x0103), Op::Delay(10_000)]
        || pm.current_state() != PciState::D3Hot
        || !pm.wakeup_prepared()
    {
        return TestResult::Fail("WoL power-off must arm PME, then D3hot");
    }
    // Back to D0 for the next case (pci_power_up: PMCSR 0, 10 ms).
    if pm.pci_set_power_state(PciState::D0) != 0 || pm.pci_wake_from_d3(false) != 0 {
        return TestResult::Fail("fixture could not return to D0");
    }
    f.io.taken();
    // No WoL: pci_wake_from_d3(false) on unprepared wake is a no-op.
    f.nic.lock().hw.cfg.wol = 0;
    let _ = crate::pci::device_set_wakeup_enable(&f.nic, false);
    crate::netdev::netif_device_attach(&f.nic);
    crate::pci::aq_pci_shutdown(&f.nic, SystemState::PowerOff);
    if f.io.taken() != [Op::Write(0x0003), Op::Delay(10_000)] || pm.wakeup_prepared() {
        return TestResult::Fail("power-off without WoL must only enter D3hot");
    }
    let _ = pm.pci_set_power_state(PciState::D0);
    f.io.taken();
    // Restart: no PCI power change.
    crate::netdev::netif_device_attach(&f.nic);
    crate::pci::aq_pci_shutdown(&f.nic, SystemState::Restart);
    if !f.io.taken().is_empty() || pm.current_state() != PciState::D0 {
        return TestResult::Fail("restart must leave the function in D0");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w2_pm_shutdown_wakes_from_d3);

fn smoke_aqc_w2_pm_ops_behind_pci_bus_layer() -> TestResult {
    let Some(f) = fixture(4, PMC_WAKE, "aqw2pm%d") else {
        return TestResult::Fail("fixture NIC prepare failed");
    };
    let Some(pm) = f.nic.pdev.as_ref().map(|p| p.pm.clone()) else {
        return TestResult::Fail("fixture NIC has no PCI function");
    };
    let ops: TcbArc<dyn DevicePmOps> = TcbArc::new(crate::pci::AqPmOps(TcbArc::downgrade(&f.nic)));
    let layer = PciSystemPm::new(pm.clone(), ops);
    // The PM core's order for one device: normal, late, noirq callbacks;
    // resume noirq, early, normal (Linux dpm_suspend_start/end,
    // dpm_resume_start/end).
    let suspend = |l: &PciSystemPm| {
        l.suspend()
            .and_then(|()| l.suspend_late())
            .and_then(|()| l.suspend_noirq())
    };
    let resume = |l: &PciSystemPm| {
        l.resume_noirq()
            .and_then(|()| l.resume_early())
            .and_then(|()| l.resume())
    };
    let freeze = |l: &PciSystemPm| {
        l.freeze()
            .and_then(|()| l.freeze_late())
            .and_then(|()| l.freeze_noirq())
    };
    let thaw = |l: &PciSystemPm| {
        l.thaw_noirq()
            .and_then(|()| l.thaw_early())
            .and_then(|()| l.thaw())
    };
    // Suspend with WoL enabled: aq_pm_suspend_poweroff, then the bus
    // layer's pci_save_state + pci_prepare_to_sleep (PME on, D3hot). The
    // driver saves nothing itself.
    f.nic.lock().hw.cfg.wol = WAKE_MAGIC;
    let _ = crate::pci::device_set_wakeup_enable(&f.nic, true);
    FW_LOG.lock().clear();
    if suspend(&layer).is_err()
        || f.nic.lock().power_state != crate::hw::AQ_HW_POWER_STATE_D3
        || f.io.taken()
            != [
                Op::Save,
                Op::Write(0x8100),
                Op::Write(0x0103),
                Op::Delay(10_000),
            ]
    {
        return TestResult::Fail(
            "suspend differs from aq_pm_suspend_poweroff + pci_pm_suspend_noirq",
        );
    }
    // Resume: pci_pm_resume_noirq (PMCSR 0 + 10 ms, restore,
    // pci_pme_restore keeps PME_En: 0x0100), pci_pm_resume's
    // pci_enable_wake(D0, false) (0x8000), then atl_resume_common:
    // pci_set_power_state(D0) is a no-op and pci_restore_state runs again.
    if resume(&layer).is_err()
        || f.io.taken()
            != [
                Op::Write(0x0000),
                Op::Delay(10_000),
                Op::Restore,
                Op::Write(0x0100),
                Op::Write(0x8000),
                Op::Restore,
            ]
        || pm.current_state() != PciState::D0
        || pm.wakeup_prepared()
    {
        return TestResult::Fail("resume differs from pci_pm_resume_noirq + atl_resume_common");
    }
    // Freeze / thaw: a save, no D-state change; thaw_noirq restores, then
    // atl_resume_common restores again.
    if freeze(&layer).is_err()
        || f.io.taken() != [Op::Save]
        || thaw(&layer).is_err()
        || f.io.taken() != [Op::Restore, Op::Restore]
    {
        return TestResult::Fail("freeze/thaw differ from pci_pm_freeze_noirq / pci_pm_thaw_noirq");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/net/aqc113",
    smoke_aqc_w2_pm_ops_behind_pci_bus_layer
);

fn smoke_aqc_w2_pm_dma_mask_64() -> TestResult {
    // aq_pci_func_init: dma_set_mask_and_coherent(DMA_BIT_MASK(64)) on a
    // PCI function that starts at pci_setup_device's 32-bit masks.
    let mut dma = narf_io::DmaDevice::coherent().with_pci_default_masks();
    if dma.dma_mask() != 0xffff_ffff || dma.coherent_dma_mask() != 0xffff_ffff {
        return TestResult::Fail("a PCI function must start at DMA_BIT_MASK(32)");
    }
    if crate::pci::aq_pci_dma_set_mask(&mut dma).is_err()
        || dma.dma_mask() != u64::MAX
        || dma.coherent_dma_mask() != u64::MAX
    {
        return TestResult::Fail("aq_pci_func_init must set both masks to 64 bits");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w2_pm_dma_mask_64);

fn smoke_aqc_w2_pm_msix_affinity_hint() -> TestResult {
    use crate::pci::{aq_pci_func_alloc_irq, aq_pci_func_free_irqs, AqIrqHandler};
    use narf_interrupts::affinity::affinity_hint;
    let Some(f) = fixture(5, PMC_WAKE, "aqw2irq%d") else {
        return TestResult::Fail("fixture NIC prepare failed");
    };
    let Some(p) = f.nic.pdev.as_ref() else {
        return TestResult::Fail("fixture NIC has no PCI function");
    };
    let (Ok(v0), Ok(v1)) = (
        narf_interrupts::vector::alloc(),
        narf_interrupts::vector::alloc(),
    ) else {
        return TestResult::Skip("no free vectors");
    };
    *p.vectors.lock() = alloc::vec![v0, v1];
    *p.msix.lock() = Some(narf_bus::msix::__synth_msix_table(2));
    let r = (|| {
        // aq_nic_start: aq_pci_func_alloc_irq(self, i, ..., &aq_vec[i]->aff_mask)
        // with aff_mask = cpumask_set_cpu(i + base_cpu_number).
        for (i, mask) in [(0u32, CpuMask::single(0)), (1, CpuMask::single(1))] {
            if aq_pci_func_alloc_irq(&f.nic, i, "aqw2", AqIrqHandler::Vec(i), Some(mask)).is_err() {
                return Err("aq_pci_func_alloc_irq failed");
            }
        }
        if affinity_hint(v0) != Some(CpuMask::single(0))
            || affinity_hint(v1) != Some(CpuMask::single(1))
        {
            return Err("MSI-X vectors must carry their ring's affinity hint");
        }
        if f.nic.lock().msix_entry_mask != 0b11 {
            return Err("msix_entry_mask differs");
        }
        // aq_pci_func_free_irqs: irq_update_affinity_hint(irq, NULL).
        {
            let mut g = f.nic.lock();
            aq_pci_func_free_irqs(&f.nic, &mut g);
        }
        if affinity_hint(v0).is_some() || affinity_hint(v1).is_some() {
            return Err("freeing the IRQs must clear the hints");
        }
        // Without MSI-X (INTx here) no hint is set: `pdev->msix_enabled`.
        *p.msix.lock() = None;
        let cpu0 = Some(CpuMask::single(0));
        if aq_pci_func_alloc_irq(&f.nic, 0, "aqw2", AqIrqHandler::Vec(0), cpu0).is_err() {
            return Err("INTx aq_pci_func_alloc_irq failed");
        }
        let hinted = affinity_hint(v0).is_some();
        {
            let mut g = f.nic.lock();
            aq_pci_func_free_irqs(&f.nic, &mut g);
        }
        if hinted {
            return Err("a non-MSI-X vector got an affinity hint");
        }
        Ok(())
    })();
    *p.msix.lock() = None;
    p.vectors.lock().clear();
    let _ = narf_interrupts::vector::free(v0);
    let _ = narf_interrupts::vector::free(v1);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("drivers/net/aqc113", smoke_aqc_w2_pm_msix_affinity_hint);
