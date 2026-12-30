// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Linux PCI DMA interfaces: see LICENSES.md#linux-kernel-credits.
// DMA mask: drivers/gpu/drm/amd/amdgpu/gmc_v{9,10,11,12}_0.c at
// b90c984d615e (GFX9 before 9.4.2 and the supported RDNA GPUs).
// NARF's single AMDGPU owner and device-scoped DMA API are from
// https://github.com/hodgesds/narf, drivers/gpu/src/amdgpu.rs and
// bus/src/dma.rs at 6ea169acad35.

//! DMA configuration for the single AMDGPU instance the driver owns.

use narf_bus::{BusAddr, BusDevice};
use narf_io::{DmaBuffer, DmaDevice, IoError};
use narf_lib::{id::DomainId, sync::SharedRegistryLock};

static DEVICE: SharedRegistryLock<Option<(BusAddr, DmaDevice)>> = SharedRegistryLock::new(None);
const DMA_MASK: u64 = (1 << 44) - 1;

pub(crate) fn configure(device: &BusDevice) -> Result<(), IoError> {
    // A second, distinct function is still refused: this driver owns one
    // GPU. The same function is always re-configured, never served from
    // the cache: `pci_remove` blocks the device and releases its default
    // IOMMU domain, so after a rescan/reprobe the cached `DmaDevice`
    // would map into the detached old domain while the function is
    // attached to a fresh one (every ring/refill would fault).
    if let Some((address, _)) = DEVICE.lock().as_ref() {
        if *address != device.addr {
            return Err(IoError::DomainMismatch);
        }
    }
    let dma = match narf_bus::dma::configure_masked(device, DMA_MASK) {
        Ok(dma) => dma,
        Err(error) => {
            // Do not keep serving the stale requester after a failed
            // re-configure (e.g. the function is still DMA-blocked).
            let mut current = DEVICE.lock();
            if current
                .as_ref()
                .is_some_and(|(address, _)| *address == device.addr)
            {
                *current = None;
            }
            return Err(error);
        }
    };
    let mut current = DEVICE.lock();
    match current.as_ref() {
        Some((address, _)) if *address != device.addr => Err(IoError::DomainMismatch),
        // Same function: replace unconditionally. The fresh context
        // carries the function's current default domain (a new `Arc`
        // after remove/rescan), mask and coherence; keeping the old one
        // when they happen to match would also be correct, but replacing
        // keeps exactly one rule.
        _ => {
            *current = Some((device.addr, dma));
            Ok(())
        }
    }
}

/// Only before controller publication and before any engine is started.
pub(crate) fn discard_probe(device: &BusDevice) {
    let failed = {
        let mut slot = DEVICE.lock();
        slot.take_if(|(addr, _)| *addr == device.addr)
    };
    drop(failed);
}

fn requester() -> Result<DmaDevice, IoError> {
    let dma = DEVICE.lock().as_ref().map(|(_, dma)| dma.clone());
    // Only register models with no PCI function use unscoped memory.
    #[cfg(feature = "kernel-test")]
    if dma.is_none() {
        return Ok(DmaDevice::coherent());
    }
    dma.ok_or(IoError::DomainMismatch)
}

pub(crate) fn alloc_coherent(len: usize, domain: DomainId) -> Result<DmaBuffer, IoError> {
    requester()?.alloc_coherent(len, domain)
}

pub(crate) fn map_sg(pages: &mut narf_io::sg::PageList) -> Result<(), IoError> {
    requester()?.map_sg(pages)
}
