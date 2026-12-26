// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! MSI-X state across a power loss (`bus/msix`): `pci_save_state`'s MSI-X
//! snapshot and `__pci_restore_msix_state`, against a synthetic
//! configuration space and a RAM table. Expected values are Linux's
//! (`drivers/pci/msi/msi.c`, `include/uapi/linux/pci_regs.h`).

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const MSIX_CAP: usize = 0x50;

fn function(words: &mut [u32]) -> (BusDevice, PhysAddr) {
    // Status bit 4: capability list. MSI-X at 0x50, 4 entries, enabled;
    // table at BAR0 offset 0.
    words[1] = 0x0010_0000;
    words[0x34 / 4] = MSIX_CAP as u32;
    words[MSIX_CAP / 4] = 0x11 | (0x8003 << 16);
    words[MSIX_CAP / 4 + 1] = 0;
    let cfg = PhysAddr::from_kernel_ptr(words.as_ptr());
    let addr = crate::PcieAddr::new(0x7f36, 0x05, 0x00, 0x0);
    let device = BusDevice {
        addr: crate::BusAddr::Pcie(addr),
        id: crate::DeviceId {
            vendor: 0x1d6a,
            device: 0x04c0,
            class: 0x020000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr,
            cfg_phys: cfg,
        },
    };
    (device, cfg)
}

fn smoke_bus_msix_state_survives_power_loss() -> TestResult {
    let mut words = alloc::vec![0u32; 1024];
    let mut table = alloc::vec![0u32; 16];
    let (device, cfg) = function(&mut words);
    // SAFETY: the owned window outlives the scoped ECAM map.
    let _mapping =
        unsafe { crate::ecam::__test_windows(&[(cfg, words.as_mut_ptr().cast(), 4096)]) };
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let entries = [
        [0xfee0_1000, 0, 0x41, 0],
        [0xfee0_2000, 0, 0x42, 1],
        [0xfee0_1000, 0, 0x43, 0],
        [0xfee0_3000, 0, 0x44, 1],
    ];
    for (i, e) in entries.iter().enumerate() {
        table[i * 4..i * 4 + 4].copy_from_slice(e);
    }
    // No driver mapped a table yet: MSI-X on but unreachable.
    if save_msix(&cap, &device) != Err(MsixError::NotEnabled) {
        return TestResult::Fail("an unmapped live table must not be saved");
    }
    // SAFETY: the table vector outlives the registration (forgotten below).
    if unsafe { __test_register_live_table(&device, table.as_mut_ptr() as u64, 64, 0, 4) }.is_err()
    {
        return TestResult::Fail("live table registration failed");
    }
    let r = (|| {
        let saved = save_msix(&cap, &device)
            .map_err(|_| "save refused")?
            .ok_or("an enabled MSI-X function must be saved")?;
        let want: alloc::vec::Vec<SavedMsixEntry> = entries
            .iter()
            .map(|e| SavedMsixEntry {
                addr_lo: e[0],
                addr_hi: e[1],
                data: e[2],
                ctrl: e[3],
            })
            .collect();
        if saved.entries() != want.as_slice() {
            return Err("saved entries differ from the table");
        }
        // Power loss: the table and MSI-X enable are gone (Table Size stays,
        // it is read-only), INTx is no longer disabled.
        table.iter_mut().for_each(|w| *w = 0);
        words[MSIX_CAP / 4] = 0x11 | (0x0003 << 16);
        words[1] = 0x0010_0000;
        restore_msix(&cap, &device, &saved).map_err(|_| "restore refused")?;
        // __pci_restore_msix_state: INTx disabled, every message and Vector
        // Control back, MSI-X enabled with the function mask cleared.
        if words[1] & u32::from(crate::pci::cmd::INTX_DISABLE) == 0 {
            return Err("pci_intx_for_msi(dev, 0) missing");
        }
        if words[MSIX_CAP / 4] >> 16 != 0x8003 {
            return Err("Message Control must end ENABLE without MASKALL");
        }
        for (i, e) in entries.iter().enumerate() {
            if table[i * 4..i * 4 + 4] != e[..] {
                return Err("an entry's message or Vector Control was not restored");
            }
        }
        // MSI-X off: nothing to save (!dev->msix_enabled).
        words[MSIX_CAP / 4] = 0x11 | (0x0003 << 16);
        if save_msix(&cap, &device) != Ok(None) {
            return Err("a function with MSI-X off has no MSI-X state");
        }
        Ok(())
    })();
    __test_forget_live_table(&device);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("bus/msix", smoke_bus_msix_state_survives_power_loss);

/// `irq_set_affinity` on an MSI-X vector (x86_64): the chip hook rewrites
/// the entry's destination to the target CPU's APIC, masking an unmasked
/// entry around the write (`__pci_write_msi_msg`), and keeps the data
/// (the vector) and Vector Control. The vector starts on CPU 63 (never
/// online here): `assign_vector_locked` leaves a vector whose CPU is
/// already in the mask alone, so only a move off another CPU reaches the
/// chip.
#[cfg(target_arch = "x86_64")]
fn smoke_bus_msix_set_affinity_rewrites_the_destination() -> TestResult {
    use narf_interrupts::affinity::{irq_get_affinity, irq_set_affinity, set_retarget, Retarget};
    let Ok(v) = narf_interrupts::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let Some(apic0) = narf_interrupts::apic_id_of_cpu(0).filter(|a| *a <= 0xff) else {
        let _ = narf_interrupts::vector::free(v);
        return TestResult::Skip("no xAPIC ID for CPU 0");
    };
    // A stale destination; the entry is unmasked.
    let mut entry = alloc::vec![0xfee0_f000u32, 0, u32::from(v), 0];
    let va = entry.as_mut_ptr() as u64;
    set_retarget(
        v,
        Retarget {
            kind: "PCI-MSIX",
            retarget: msix_retarget,
            cookie: va,
        },
        63,
    );
    let r = irq_set_affinity(v, &narf_lib::cpumask::CpuMask::single(0));
    let words = entry.clone();
    let _ = narf_interrupts::vector::free(v);
    if r.is_err()
        || words != [0xfee0_0000 | apic0 << 12, 0, u32::from(v), 0]
        || irq_get_affinity(v) != narf_lib::cpumask::CpuMask::FULL
    {
        return TestResult::Fail("msi_set_affinity must recompose the address for CPU 0");
    }
    TestResult::Pass
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "bus/msix",
    smoke_bus_msix_set_affinity_rewrites_the_destination
);

/// `pci_alloc_irq_vectors` + `request_irq` and a `/proc/irq/N/smp_affinity`
/// write, through the core (x86_64, without interrupt remapping): the
/// MSI-X entry and the MSI capability are written for the CPU the core
/// chose (`irq_startup`), a move rewrites the destination through the chip
/// hook, and the user mask (`IRQD_AFFINITY_SET`) survives `free_irq` /
/// `request_irq` (`irq_shutdown` + activation again).
#[cfg(target_arch = "x86_64")]
fn smoke_bus_msi_activation_and_user_moves_follow_the_core() -> TestResult {
    use narf_interrupts::affinity::{
        irq_effective_cpu, irq_set_affinity, irq_shutdown, irqd_affinity_was_set,
    };
    use narf_lib::cpumask::CpuMask;
    const MSI_CAP: usize = 0x80;
    if narf_interrupts::x86_64::remap::enabled() {
        return TestResult::Skip("interrupt remapping composes remappable messages");
    }
    let Some(apic0) = narf_interrupts::apic_id_of_cpu(0).filter(|a| *a <= 0xff) else {
        return TestResult::Skip("no xAPIC ID for CPU 0");
    };
    let dest = |cpu: usize| 0xfee0_0000 | narf_interrupts::msi_target_apic_id(cpu) << 12;
    let mut words = alloc::vec![0u32; 1024];
    let mut msi_words = alloc::vec![0u32; 1024];
    let mut table = alloc::vec![0u32; 16];
    let (device, cfg) = function(&mut words);
    // The MSI function: capability list, MSI at 0x80, 64-bit, one message.
    msi_words[1] = 0x0010_0000;
    msi_words[0x34 / 4] = MSI_CAP as u32;
    msi_words[MSI_CAP / 4] = 0x05 | (0x0080 << 16);
    let msi_cfg = PhysAddr::from_kernel_ptr(msi_words.as_ptr());
    let msi_addr = crate::PcieAddr::new(0x7f36, 0x06, 0x00, 0x0);
    let msi_device = BusDevice {
        addr: crate::BusAddr::Pcie(msi_addr),
        id: device.id,
        kind: BusKind::Pcie {
            addr: msi_addr,
            cfg_phys: msi_cfg,
        },
    };
    // SAFETY: the owned windows outlive the scoped ECAM map.
    let _mapping = unsafe {
        crate::ecam::__test_windows(&[
            (cfg, words.as_mut_ptr().cast(), 4096),
            (msi_cfg, msi_words.as_mut_ptr().cast(), 4096),
        ])
    };
    let mut t = MsixTable {
        bir: 0,
        table_offset: 0,
        size: 4,
        next_free: 4,
        cfg_phys: cfg,
        device,
        cap_offset: MSIX_CAP as u64,
        region: Some(MmioRegion {
            phys: PhysAddr::from_kernel_ptr(table.as_ptr()),
            virt: table.as_mut_ptr() as u64,
            len: 64,
            kind: crate::bar::BarKind::Mmio64 {
                prefetchable: false,
            },
        }),
    };
    let Ok(v) = narf_interrupts::vector::alloc() else {
        return TestResult::Skip("no free vector");
    };
    let Ok(m) = narf_interrupts::vector::alloc() else {
        let _ = narf_interrupts::vector::free(v);
        return TestResult::Skip("no free vector");
    };
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let r = (|| {
        // SAFETY: the test owns the RAM table.
        unsafe { t.activate_vector(1, v, None) }.map_err(|_| "activate_vector failed")?;
        let cpu = irq_effective_cpu(v).ok_or("activation must record the CPU")?;
        if table[4..8] != [dest(cpu), 0, u32::from(v), 0] {
            return Err("the entry must name the CPU the core chose");
        }
        // echo 0 > /proc/irq/N/smp_affinity_list.
        irq_set_affinity(v, &CpuMask::single(0)).map_err(|_| "MSI-X move refused")?;
        if table[4] != 0xfee0_0000 | apic0 << 12 || irq_effective_cpu(v) != Some(0) {
            return Err("an MSI-X move must rewrite the destination");
        }
        // free_irq + request_irq: deactivated, activated again on CPU 0.
        irq_shutdown(v);
        table[4] = 0;
        // SAFETY: as above.
        unsafe { t.activate_vector(1, v, None) }.map_err(|_| "re-activation failed")?;
        if !irqd_affinity_was_set(v)
            || irq_effective_cpu(v) != Some(0)
            || table[4] != 0xfee0_0000 | apic0 << 12
        {
            return Err("IRQD_AFFINITY_SET must survive re-setup");
        }
        // Plain MSI.
        let mut msi = crate::msi::enable_msi(&cap, &msi_device, 1).map_err(|_| "enable_msi")?;
        // SAFETY: the test owns the synthetic function.
        unsafe { crate::msi::activate_msi(&mut msi, m, None) }.map_err(|_| "activate_msi")?;
        let cpu = irq_effective_cpu(m).ok_or("MSI activation must record the CPU")?;
        if msi_words[(MSI_CAP + 4) / 4] != dest(cpu)
            || msi_words[(MSI_CAP + 0xC) / 4] & 0xffff != u32::from(m)
        {
            return Err("the MSI message must name the CPU the core chose");
        }
        irq_set_affinity(m, &CpuMask::single(0)).map_err(|_| "MSI move refused")?;
        if msi_words[(MSI_CAP + 4) / 4] != 0xfee0_0000 | apic0 << 12 {
            return Err("an MSI move must rewrite the Message Address");
        }
        Ok(())
    })();
    let _ = narf_interrupts::vector::free(v);
    let _ = narf_interrupts::vector::free(m);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "bus/msix",
    smoke_bus_msi_activation_and_user_moves_follow_the_core
);
