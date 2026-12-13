// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Host services used by the shared Intel PCIe Bluetooth driver.

#[cfg(feature = "builtin")]
pub(crate) use narf_bus::MmioRegion;
#[cfg(feature = "builtin")]
pub(crate) use narf_lib::sync::IrqSafeSpinLock as Lock;
#[cfg(feature = "builtin")]
pub(crate) use narf_scheduler::responsive_spin_until;
#[cfg(feature = "builtin")]
pub(crate) use narf_time::Deadline;

#[cfg(feature = "builtin")]
pub(crate) use narf_console::klog as log;
#[cfg(feature = "module")]
pub(crate) use narf_module_rt::printkln as log;

#[cfg(feature = "module")]
pub(crate) use narf_module_rt::{sync::SpinLock as Lock, time::Deadline};

#[cfg(feature = "module")]
pub(crate) mod module {
    use super::Deadline;
    use crate::btintel_pcie::BtPcieError;

    unsafe extern "C" {
        fn narf_bar_map(dev: u64, index: u8) -> u64;
        fn narf_bar_len(dev: u64, bar: u64, len: *mut u64) -> i32;
        fn narf_mmio_read32(dev: u64, bar: u64, off: u64, out: *mut u32) -> i32;
        fn narf_mmio_write32(dev: u64, bar: u64, off: u64, value: u32) -> i32;
        fn narf_dma_alloc_mapped(
            dev: u64,
            len: usize,
            address_bits: u32,
            cpu: *mut usize,
            bus: *mut u64,
            reserved: *mut usize,
        ) -> u64;
        fn narf_udelay(ns: u64) -> i32;
    }

    #[derive(Debug)]
    pub(crate) struct MmioRegion {
        pub(crate) dev: u64,
        bar: u64,
        pub(crate) len: u64,
    }

    impl MmioRegion {
        pub(crate) fn map(dev: u64, index: u8) -> Result<Self, BtPcieError> {
            let mut len = 0;
            // SAFETY: the token comes from the driver's PCI probe. The KABI
            // validates ownership and copies the range length to a local.
            let bar = unsafe { narf_bar_map(dev, index) };
            if bar == 0 {
                return Err(BtPcieError::BarMapFailed);
            }
            // SAFETY: the handle was just mapped and len is writable.
            if unsafe { narf_bar_len(dev, bar, &mut len) } != 0 {
                return Err(BtPcieError::BarMapFailed);
            }
            Ok(Self { dev, bar, len })
        }

        pub(crate) unsafe fn read32(&self, off: u64) -> u32 {
            let mut value = u32::MAX;
            // SAFETY: KABI validates the owner, the BAR and the offset.
            if unsafe { narf_mmio_read32(self.dev, self.bar, off, &mut value) } != 0 {
                return u32::MAX;
            }
            value
        }

        pub(crate) unsafe fn write32(&self, off: u64, value: u32) {
            // SAFETY: the KABI checks the same owner and range as reads.
            let _ = unsafe { narf_mmio_write32(self.dev, self.bar, off, value) };
        }
    }

    #[derive(Debug)]
    pub(crate) struct DmaBuffer {
        cpu: usize,
        bus: u64,
    }

    impl DmaBuffer {
        pub(crate) fn alloc(dev: u64, len: usize) -> Result<Self, BtPcieError> {
            let (mut cpu, mut bus, mut reserved) = (0, 0, 0);
            // SAFETY: all three outputs are disjoint locals. The owner-scoped
            // PCI context retains the allocation through device teardown.
            let handle =
                unsafe { narf_dma_alloc_mapped(dev, len, 64, &mut cpu, &mut bus, &mut reserved) };
            if handle == 0 || cpu == 0 || reserved < len {
                return Err(BtPcieError::NoMemory);
            }
            Ok(Self { cpu, bus })
        }

        pub(crate) fn bus_addr(&self) -> u64 {
            self.bus
        }

        pub(crate) fn cpu_mut_ptr_at<T>(&self, offset: u64) -> *mut T {
            self.cpu.wrapping_add(offset as usize) as *mut T
        }

        pub(crate) fn cpu_ptr_at<T>(&self, offset: u64) -> *const T {
            self.cpu_mut_ptr_at::<T>(offset).cast_const()
        }
    }

    pub(crate) fn responsive_spin_until(
        mut ready: impl FnMut() -> bool,
        deadline: Deadline,
    ) -> bool {
        loop {
            if ready() {
                return true;
            }
            let delay = deadline.remaining_ns().min(20_000);
            if delay == 0 {
                return false;
            }
            // SAFETY: bounded delay through the kernel's responsive wait.
            let _ = unsafe { narf_udelay(delay) };
        }
    }
}

#[cfg(feature = "module")]
pub(crate) use module::{responsive_spin_until, DmaBuffer, MmioRegion};
