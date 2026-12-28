// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Requester ownership for Intel system-memory GPU mappings.
//!
//! NARF's separate CPU/DMA views follow io::DmaDevice (6ea169acad35),
//! https://github.com/hodgesds/narf/blob/6ea169acad35/io/src/coherent_pool.rs.
//! Modified 2026-12-26: retain exact requester mappings for Intel GPU backing.
//! Linux b90c984d615e8ce2af96f5b1411a962d83fed2ad:
//! drivers/gpu/drm/{i915/gt/intel_ggtt.c,i915/gt/gen8_ppgtt.c,xe/xe_pci.c}
//! encode dma_addr_t, not CPU physical addresses, in system-memory PTEs.

use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_bus::{BusAddr, BusDevice, MmioRegion};
use narf_io::{DmaBuffer, DmaDevice, IoError};
use narf_lib::{id::DomainId, sync::IrqSafeSpinLock};

struct Entry {
    function: BusAddr,
    identity: narf_bus::DeviceId,
    bar: u64,
    bar_len: u64,
    dma: DmaDevice,
    scratch: Option<Arc<DmaBuffer>>,
    // Console GGTT mappings have no hardware retirement protocol. Retain
    // their backing for boot lifetime, as the previous raw-frame path did.
    consoles: Vec<Arc<DmaBuffer>>,
}

static DEVICES: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<Entry>> =
    IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new());

/// Replacing a requester's translation root cannot preserve an inherited
/// Nova firmware plane without proving and retaining every GGTT backing page.
/// Keep this explicit firmware/in-place route closed under translation.
pub(crate) fn nova_firmware_route_allowed(
    platform: crate::intel_gpu_gt::GtPlatform,
    mode: narf_io::iommu::IommuMode,
) -> bool {
    platform != crate::intel_gpu_gt::GtPlatform::NovaLakeS || mode.identity_dma_allowed()
}

fn same_context(left: &DmaDevice, right: &DmaDevice) -> bool {
    let same_domain = match (left.iommu_domain(), right.iommu_domain()) {
        (Some(left), Some(right)) => Arc::ptr_eq(left, right),
        (None, None) => narf_io::iommu::mode().identity_dma_allowed(),
        _ => false,
    };
    same_domain
        && left.dma_mask() == right.dma_mask()
        && left.coherent_dma_mask() == right.coherent_dma_mask()
        && left.coherence() == right.coherence()
}

pub(crate) fn configure(device: &BusDevice) -> Result<DmaDevice, IoError> {
    let platform = crate::intel_gpu_gt::GtPlatform::from_pci(device.id.vendor, device.id.device)
        .ok_or(IoError::NotMapped)?;
    let dma =
        narf_bus::dma::configure_masked(device, narf_io::dma_bit_mask(platform.physical_bits()))?;
    if dma.coherence() != narf_io::DmaCoherence::Coherent {
        return Err(IoError::NotMapped);
    }
    Ok(dma)
}

/// Associate a retained requester with its exact physical BAR, never a CPU
/// allocation label or an invented BDF. No DMA allocation/invalidation runs under
/// the registry lock.
pub(crate) fn install(device: &BusDevice, bar: MmioRegion, dma: DmaDevice) -> Result<(), IoError> {
    let mut entries = DEVICES.lock();
    if let Some(old) = entries
        .iter()
        .find(|entry| entry.function == device.addr || entry.bar == bar.phys.raw())
    {
        return if old.function == device.addr
            && old.identity == device.id
            && old.bar == bar.phys.raw()
            && old.bar_len == bar.len
            && same_context(&old.dma, &dma)
        {
            Ok(())
        } else {
            Err(IoError::DomainMismatch)
        };
    }
    entries.try_reserve(1).map_err(|_| IoError::NoMemory)?;
    entries.push(Entry {
        function: device.addr,
        identity: device.id,
        bar: bar.phys.raw(),
        bar_len: bar.len,
        dma,
        scratch: None,
        consoles: Vec::new(),
    });
    Ok(())
}

pub(crate) fn for_bar(bar: u64) -> Option<DmaDevice> {
    DEVICES
        .lock()
        .iter()
        .find(|entry| entry.bar == bar)
        .map(|entry| entry.dma.clone())
}

pub(crate) fn retain_console(bar: u64, buffer: Arc<DmaBuffer>) -> Result<(), IoError> {
    let mut entries = DEVICES.lock();
    let entry = entries
        .iter_mut()
        .find(|entry| entry.bar == bar)
        .ok_or(IoError::NotMapped)?;
    entry
        .consoles
        .try_reserve(1)
        .map_err(|_| IoError::NoMemory)?;
    entry.consoles.push(buffer);
    Ok(())
}

/// One permanently retained scratch mapping per requester. Sharing a physical
/// scratch page would still require independent requester mappings.
pub(crate) fn scratch(bar: u64) -> Option<u64> {
    let dma = {
        let entries = DEVICES.lock();
        let entry = entries.iter().find(|entry| entry.bar == bar)?;
        if let Some(buffer) = &entry.scratch {
            return Some(buffer.dma_addr().raw());
        }
        entry.dma.clone()
    };
    let fresh = Arc::new(dma.alloc_coherent(4096, DomainId::DRIVER_2).ok()?);
    let mut entries = DEVICES.lock();
    let entry = entries.iter_mut().find(|entry| entry.bar == bar)?;
    let buffer = entry.scratch.get_or_insert_with(|| fresh.clone());
    let address = buffer.dma_addr().raw();
    drop(entries);
    drop(fresh);
    Some(address)
}

/// Map one retained display object once. Re-staging the same private DSB or
/// cursor buffer reuses its live mapping rather than retargeting hardware.
pub(crate) fn object_pages(
    bar: Option<u64>,
    object: &narf_lib::tcb_arena::TcbArc<crate::intel_gpu_gem::GemObject>,
    retained: &mut Option<Arc<narf_io::sg::PageList>>,
) -> Result<Vec<u64>, narf_filesystem::FsError> {
    use narf_filesystem::FsError;
    if object.is_vram() {
        return Ok(object.pages().collect());
    }
    if retained.is_none() {
        if let Some(dma) = bar.and_then(for_bar) {
            *retained = Some(crate::intel_gpu_gem::GemObject::map_system_for_device(
                object, &dma,
            )?);
        } else if narf_io::iommu::mode() == narf_io::iommu::IommuMode::PerDomain {
            return Err(FsError::NoDevice);
        }
    }
    match retained {
        Some(mapping) => (0..mapping.page_count())
            .map(|index| mapping.dma_addr(index).ok_or(FsError::NoDevice))
            .collect(),
        None => Ok(object.pages().collect()),
    }
}

/// Translate a known boot-lifetime console's CPU backing for validation;
/// hardware-returned addresses are never cast back to CPU pointers.
pub(crate) fn console_address(bar: Option<u64>, physical: u64) -> Option<u64> {
    if let Some(bar) = bar {
        let entries = DEVICES.lock();
        if let Some(entry) = entries.iter().find(|entry| entry.bar == bar) {
            for buffer in &entry.consoles {
                if let Some(offset) = physical
                    .checked_sub(buffer.phys_addr().raw())
                    .filter(|offset| *offset < buffer.len() as u64)
                {
                    return Some(buffer.dma_addr_at(offset).raw());
                }
            }
        }
    }
    narf_io::iommu::mode()
        .identity_dma_allowed()
        .then_some(physical)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use crate::intel_gpu_gt::GtPlatform;
    use narf_io::iommu::{IommuDomain, IommuMode};
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_nova_firmware_route_refuses_translation_before_attach() -> TestResult {
        for mode in [IommuMode::Disabled, IommuMode::Identity] {
            assert!(nova_firmware_route_allowed(GtPlatform::NovaLakeS, mode));
        }
        assert!(!nova_firmware_route_allowed(
            GtPlatform::NovaLakeS,
            IommuMode::PerDomain
        ));
        assert!(nova_firmware_route_allowed(
            GtPlatform::Battlemage,
            IommuMode::PerDomain
        ));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel/dma",
        smoke_nova_firmware_route_refuses_translation_before_attach
    );

    fn smoke_requester_registry_context_identity_and_masks_are_immutable() -> TestResult {
        let domain = Arc::new(IommuDomain::new(0x701));
        let first = DmaDevice::coherent().with_iommu_domain(domain);
        assert!(same_context(&first, &first.clone()));
        // The same numeric domain ID is insufficient: the retained domain
        // object owns the actual translations and invalidation lifetime.
        let other = DmaDevice::coherent().with_iommu_domain(Arc::new(IommuDomain::new(0x701)));
        assert!(!same_context(&first, &other));
        let mut narrowed = first.clone();
        narrowed
            .dma_set_mask_and_coherent(narf_io::dma_bit_mask(39))
            .unwrap();
        assert!(!same_context(&first, &narrowed));
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/gpu/intel/dma",
        smoke_requester_registry_context_identity_and_masks_are_immutable
    );
}
