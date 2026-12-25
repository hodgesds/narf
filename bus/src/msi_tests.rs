// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The Mask Bits register that the vectors of one MSI function share
//! (`pci_msi_update_mask`), against a synthetic configuration space.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const MSI_CAP: usize = 0x50;
/// Mask Bits of a 64-bit capability.
const MASK: usize = (MSI_CAP + 0x10) / 4;

/// A mask change writes what the function should have and does not trust what
/// the register reads as, and a restore writes the mask of now, not the one of
/// the snapshot.
fn smoke_msi_mask_bits_are_not_read_back() -> TestResult {
    let mut words = alloc::vec![0u32; 1024];
    let window = words.as_mut_ptr();
    // SAFETY: every index is inside the owned window.
    let read = |word: usize| unsafe { window.add(word).read_volatile() };
    // SAFETY: as above.
    let write = |word: usize, value: u32| unsafe { window.add(word).write_volatile(value) };
    // Status bit 4: a capability list. MSI with four vectors, 64-bit address
    // and per-vector masking.
    write(1, 0x0010_0000);
    write(0x34 / 4, MSI_CAP as u32);
    write(MSI_CAP / 4, 0x05 | (0x0184 << 16));
    // A mask that an earlier owner left on the third vector.
    write(MASK, 0b100);
    let cfg = PhysAddr::from_kernel_ptr(window);
    let addr = crate::PcieAddr::new(0x7f37, 0x05, 0x00, 0x0);
    let device = BusDevice {
        addr: crate::BusAddr::Pcie(addr),
        id: crate::DeviceId {
            vendor: 0x1d6a,
            device: 0x04c1,
            class: 0x020000,
            subsystem_vendor: 0,
            subsystem_id: 0,
        },
        kind: BusKind::Pcie {
            addr,
            cfg_phys: cfg,
        },
    };
    // SAFETY: the owned window outlives the scoped ECAM map.
    let _mapping = unsafe { crate::ecam::__test_windows(&[(cfg, window.cast(), 4096)]) };
    let cap = Cap::<BusDeviceCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)");
    let Ok(base) = narf_interrupts::vector::alloc_block_aligned(4, 4) else {
        return TestResult::Fail("no free vectors");
    };
    let r = (|| {
        let msi = enable_msi(&cap, &device, 4).map_err(|_| "the capability was not found")?;
        register_maskbits(&msi, base);
        if read(MASK) != 0 {
            return Err("a new vector starts masked");
        }
        let mask = |vector: u8, masked| {
            if let Some(m) = narf_interrupts::dispatch::hw_mask(vector) {
                (m.mask)(m.cookie, masked);
            }
        };
        mask(base + 1, true);
        // What a function without power reads as.
        write(MASK, u32::MAX);
        mask(base + 3, true);
        if read(MASK) != 0b1010 {
            return Err("masking one vector changed another one");
        }
        let saved = save_msi(&cap, &device).map_err(|_| "save refused")?;
        write(MASK, 0);
        mask(base + 1, false);
        if read(MASK) != 0b1000 {
            return Err("unmasking one vector unmasked another one");
        }
        restore_msi(&cap, &device, &saved).map_err(|_| "restore refused")?;
        if read(MASK) != 0b1000 {
            return Err("the restore brought back an old mask");
        }
        Ok(())
    })();
    for vector in base..base + 4 {
        let _ = narf_interrupts::vector::free(vector);
        MASKBITS.lock()[usize::from(vector)].reg = 0;
    }
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("bus/msi", smoke_msi_mask_bits_are_not_read_back);
