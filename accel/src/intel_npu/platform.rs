// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// NARF host bindings for accel/src/intel_npu/boot.rs (77701e78e).
// Related Linux source: drivers/accel/ivpu/{ivpu_drv.c,ivpu_mmu.c} (v7.4-rc6).
// Linux kernel credits: see LICENSES.md.

use super::boot_mmio::Fault;

#[cfg(feature = "builtin")]
pub(super) use narf_bus::MmioRegion;
#[cfg(feature = "builtin")]
pub(super) use narf_io::{DmaBuffer, DmaDevice, DmaDirection};
#[cfg(feature = "builtin")]
pub(super) use narf_time::Deadline;

#[cfg(feature = "builtin")]
mod native {
    use super::*;
    use narf_bus::{pci, BusDevice, BusDeviceCap, BusKind};
    use narf_capabilities::{Cap, Write};
    use narf_io::iommu::{self, Bdf, DmaBlock, IommuMode};

    #[derive(Debug)]
    pub(in crate::intel_npu) struct Device {
        device: BusDevice,
        cap: Cap<BusDeviceCap, Write>,
    }

    impl Device {
        pub fn new(device: BusDevice, cap: Cap<BusDeviceCap, Write>) -> Self {
            Self { device, cap }
        }

        pub fn requester(&self) -> Option<Bdf> {
            match self.device.kind {
                BusKind::Pcie { addr, .. } if addr.segment == 0 => {
                    Some(Bdf::new(addr.bus, addr.device, addr.function))
                }
                _ => None,
            }
        }

        pub fn bus(&self) -> Result<u8, Fault> {
            self.requester().map(Bdf::bus).ok_or(Fault::Pci)
        }

        pub fn revision(&self) -> Result<u8, Fault> {
            pci::read_config32(&self.cap, &self.device, 8)
                .map(|value| value as u8)
                .map_err(|_| Fault::Pci)
        }

        pub fn dma(&self) -> Result<DmaDevice, Fault> {
            if iommu::mode() != IommuMode::PerDomain {
                return Err(Fault::Dma);
            }
            let mut dma = narf_bus::dma::configure(&self.device).map_err(|_| Fault::Dma)?;
            dma.dma_set_mask_and_coherent(narf_io::dma_bit_mask(48))
                .map_err(|_| Fault::Dma)?;
            Ok(dma)
        }

        pub fn stopped(&self) -> bool {
            *super::super::builtin::STOPPED.lock()
        }

        pub fn enable_master(&self) -> Result<(), Fault> {
            let stopped = super::super::builtin::STOPPED.lock();
            if *stopped {
                return Err(Fault::Pci);
            }
            pci::set_command(&self.cap, &self.device, pci::cmd::BUS_MASTER)
                .map(|_| ())
                .map_err(|_| Fault::Pci)
        }

        pub fn stop(&self) -> bool {
            let _ = pci::clear_command(&self.cap, &self.device, pci::cmd::BUS_MASTER);
            self.requester()
                .is_some_and(|bdf| iommu::block_device_dma(bdf) == Ok(DmaBlock::Blocked))
        }
    }

    pub(in crate::intel_npu) fn allocate(dma: &DmaDevice, len: usize) -> Result<DmaBuffer, Fault> {
        let domain = narf_lib::id::DomainId::new(narf_drivers::BoundKind::Other.default_domain());
        narf_io::dma_alloc_coherent(dma, len, domain).map_err(|_| Fault::Dma)
    }

    pub(in crate::intel_npu) fn bus_address(buffer: &DmaBuffer) -> u64 {
        buffer.dma_addr().raw()
    }

    pub(in crate::intel_npu) async fn sleep_us(min: u64, max: u64) {
        narf_time::usleep_range(min, max).await;
    }

    pub(in crate::intel_npu) fn wall_micros() -> u64 {
        (narf_time::wall::now_wall().as_nanos().max(0) / 1000).min(u64::MAX as i128) as u64
    }
}

#[cfg(feature = "builtin")]
pub(super) use native::*;

#[cfg(feature = "module")]
mod loadable {
    use super::*;
    use alloc::sync::Arc;
    use narf_module_rt::sync::SpinLock;

    unsafe extern "C" {
        fn narf_bar_map(dev: u64, index: u8) -> u64;
        fn narf_bar_len(dev: u64, bar: u64, len: *mut u64) -> i32;
        fn narf_mmio_read32(dev: u64, bar: u64, offset: u64, value: *mut u32) -> i32;
        fn narf_mmio_write32(dev: u64, bar: u64, offset: u64, value: u32) -> i32;
        fn narf_mmio_write64(dev: u64, bar: u64, offset: u64, value: u64) -> i32;
        fn narf_pci_enable(dev: u64, command: u16) -> i32;
        fn narf_accel_dma_prepare(dev: u64) -> i32;
        fn narf_accel_dma_stop(dev: u64) -> i32;
        fn narf_accel_dma_alloc(
            dev: u64,
            len: usize,
            cpu: *mut usize,
            bus: *mut u64,
            actual: *mut usize,
        ) -> u64;
        fn narf_accel_dma_sync(
            dev: u64,
            handle: u64,
            offset: usize,
            len: usize,
            from_device: u32,
        ) -> i32;
        fn narf_dma_free(dev: u64, handle: u64) -> i32;
        fn narf_wall_time(seconds: *mut i64, nanos: *mut u32) -> i32;
    }

    #[derive(Clone, Copy, Debug)]
    pub(in crate::intel_npu) struct MmioRegion {
        token: u64,
        bar: u64,
        pub len: u64,
    }

    impl MmioRegion {
        pub fn map(token: u64, index: u8) -> Option<Self> {
            let mut len = 0;
            // SAFETY: the token belongs to the PCI probe and len is writable.
            let bar = unsafe { narf_bar_map(token, index) };
            if bar == 0 || unsafe { narf_bar_len(token, bar, &mut len) } != 0 {
                return None;
            }
            Some(Self { token, bar, len })
        }

        pub unsafe fn read32(self, offset: u64) -> u32 {
            let mut value = u32::MAX;
            // SAFETY: the ABI checks the live BAR handle and offset.
            if unsafe { narf_mmio_read32(self.token, self.bar, offset, &mut value) } != 0 {
                return u32::MAX;
            }
            value
        }

        pub fn write32(self, offset: u64, value: u32) -> bool {
            // SAFETY: the ABI checks the live BAR handle and offset.
            unsafe { narf_mmio_write32(self.token, self.bar, offset, value) == 0 }
        }

        pub fn write64(self, offset: u64, value: u64) -> bool {
            // SAFETY: the ABI checks the live BAR handle and offset.
            unsafe { narf_mmio_write64(self.token, self.bar, offset, value) == 0 }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in crate::intel_npu) enum DmaDirection {
        ToDevice,
        FromDevice,
    }

    #[derive(Debug)]
    pub(in crate::intel_npu) struct DmaDevice(u64);

    #[derive(Debug)]
    pub(in crate::intel_npu) struct DmaBuffer {
        token: u64,
        handle: u64,
        cpu: usize,
        bus: u64,
        len: usize,
    }

    impl DmaBuffer {
        pub fn len(&self) -> usize {
            self.len
        }

        pub fn as_slice(&self) -> &[u8] {
            // SAFETY: this handle keeps the mapping live. Callers borrow
            // only CPU-owned storage and share device-owned fields via DMA accessors.
            unsafe { core::slice::from_raw_parts(self.cpu as *const u8, self.len) }
        }

        pub fn as_mut_slice(&mut self) -> &mut [u8] {
            // SAFETY: as above, with exclusive CPU ownership.
            unsafe { core::slice::from_raw_parts_mut(self.cpu as *mut u8, self.len) }
        }

        pub fn cpu_mut_ptr_at<T>(&self, offset: u64) -> *mut T {
            self.cpu.wrapping_add(offset as usize) as *mut T
        }

        pub fn cpu_ptr_at<T>(&self, offset: u64) -> *const T {
            self.cpu_mut_ptr_at::<T>(offset).cast_const()
        }

        pub fn sync_for_device(&self, offset: usize, len: usize, _direction: DmaDirection) {
            // SAFETY: live DMA buffer; the ABI validates the requested range.
            let _ = unsafe { narf_accel_dma_sync(self.token, self.handle, offset, len, 0) };
        }

        pub fn sync_for_cpu(&self, offset: usize, len: usize, direction: DmaDirection) {
            if direction == DmaDirection::FromDevice {
                // SAFETY: live DMA buffer; the ABI validates the requested range.
                let _ = unsafe { narf_accel_dma_sync(self.token, self.handle, offset, len, 1) };
            }
        }
    }

    impl Drop for DmaBuffer {
        fn drop(&mut self) {
            // SAFETY: this is our handle; Session retains buffers if DMA cannot be stopped.
            let _ = unsafe { narf_dma_free(self.token, self.handle) };
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Life {
        Idle,
        Attached,
        Blocked,
        Unconfirmed,
    }

    #[derive(Clone, Debug)]
    pub(in crate::intel_npu) struct Device {
        pub token: u64,
        bus: u8,
        revision: u8,
        life: Arc<SpinLock<Life>>,
    }

    impl Device {
        pub fn new(token: u64, bus: u8, revision: u8) -> Self {
            Self {
                token,
                bus,
                revision,
                life: Arc::new(SpinLock::new(Life::Idle)),
            }
        }

        pub fn bus(&self) -> Result<u8, Fault> {
            Ok(self.bus)
        }

        pub fn revision(&self) -> Result<u8, Fault> {
            Ok(self.revision)
        }

        pub fn dma(&self) -> Result<DmaDevice, Fault> {
            let mut life = self.life.lock();
            // SAFETY: the probe owns this token. Acquire a translated domain
            // and retain its internal allocations if the stop cannot be proven.
            if *life != Life::Idle || unsafe { narf_accel_dma_prepare(self.token) } != 0 {
                return Err(Fault::Dma);
            }
            *life = Life::Attached;
            Ok(DmaDevice(self.token))
        }

        pub fn stopped(&self) -> bool {
            matches!(*self.life.lock(), Life::Blocked | Life::Unconfirmed)
        }

        pub fn enable_master(&self) -> Result<(), Fault> {
            let life = self.life.lock();
            // SAFETY: the token has an isolated domain and the lifetime
            // lock excludes the driver's stop callback.
            if *life != Life::Attached || unsafe { narf_pci_enable(self.token, 4) } != 0 {
                return Err(Fault::Pci);
            }
            Ok(())
        }

        pub fn stop(&self) -> bool {
            let mut life = self.life.lock();
            match *life {
                Life::Blocked => return true,
                Life::Idle => {
                    *life = Life::Blocked;
                    return true;
                }
                Life::Attached | Life::Unconfirmed => {}
            }
            // SAFETY: the bound token grants access to this requester's DMA context.
            let stopped = unsafe { narf_accel_dma_stop(self.token) } == 0;
            *life = if stopped {
                Life::Blocked
            } else {
                Life::Unconfirmed
            };
            stopped
        }
    }

    pub(in crate::intel_npu) fn allocate(dma: &DmaDevice, len: usize) -> Result<DmaBuffer, Fault> {
        let (mut cpu, mut bus, mut actual) = (0, 0, 0);
        // SAFETY: the token has a translated domain; all outputs are disjoint locals.
        let handle = unsafe { narf_accel_dma_alloc(dma.0, len, &mut cpu, &mut bus, &mut actual) };
        if handle == 0 {
            return Err(Fault::Dma);
        }
        let buffer = DmaBuffer {
            token: dma.0,
            handle,
            cpu,
            bus,
            len: actual,
        };
        if cpu == 0 || actual < len {
            return Err(Fault::Dma);
        }
        Ok(buffer)
    }

    pub(in crate::intel_npu) fn bus_address(buffer: &DmaBuffer) -> u64 {
        buffer.bus
    }

    pub(in crate::intel_npu) async fn sleep_us(min: u64, _max: u64) {
        narf_module_rt::time::sleep_until(narf_module_rt::time::Deadline::after_ns(min * 1000))
            .await;
    }

    pub(in crate::intel_npu) fn wall_micros() -> u64 {
        let (mut seconds, mut nanos) = (0, 0);
        // SAFETY: both outputs are disjoint writable locals.
        if unsafe { narf_wall_time(&mut seconds, &mut nanos) } != 0 || seconds < 0 {
            return 0;
        }
        (seconds as u64)
            .saturating_mul(1_000_000)
            .saturating_add(u64::from(nanos) / 1000)
    }
}

#[cfg(feature = "module")]
pub(super) use loadable::*;
#[cfg(feature = "module")]
pub(super) use narf_module_rt::time::Deadline;
