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
use narf_lib::{id::DomainId, sync::IrqSafeSpinLock};

static DEVICE: IrqSafeSpinLock<Option<(BusAddr, DmaDevice)>> = IrqSafeSpinLock::new(None);
const DMA_MASK: u64 = (1 << 44) - 1;

pub(crate) fn configure(device: &BusDevice) -> Result<(), IoError> {
    if let Some((address, _)) = DEVICE.lock().as_ref() {
        return if *address == device.addr {
            Ok(())
        } else {
            Err(IoError::DomainMismatch)
        };
    }
    let dma = narf_bus::dma::configure_masked(device, DMA_MASK)?;
    let mut current = DEVICE.lock();
    match current.as_ref() {
        Some((address, _)) if *address != device.addr => Err(IoError::DomainMismatch),
        Some(_) => Ok(()),
        None => {
            *current = Some((device.addr, dma));
            Ok(())
        }
    }
}

pub(crate) fn alloc_coherent(len: usize, domain: DomainId) -> Result<DmaBuffer, IoError> {
    // Never hold the context lock across page-table allocation/invalidation.
    let dma = DEVICE.lock().as_ref().map(|(_, dma)| dma.clone());
    match dma {
        Some(dma) => dma.alloc_coherent(len, domain),
        None => narf_io::DmaDevice::coherent().alloc_coherent(len, domain),
    }
}

pub(crate) fn map_sg(pages: &mut narf_io::sg::PageList) -> Result<(), IoError> {
    let dma = DEVICE.lock().as_ref().map(|(_, dma)| dma.clone());
    dma.unwrap_or_else(DmaDevice::coherent).map_sg(pages)
}
