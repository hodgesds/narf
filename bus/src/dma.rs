// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-device DMA configuration from firmware: Linux `of_dma_configure`
//! (coherence) plus `of_reserved_mem_device_init` (a `shared-dma-pool`).
//!
//! Spec: `bus/specification/spec.md` §3 ("DMA configuration").
//!
//! * x86_64 is always coherent (Linux x86 selects no
//!   `ARCH_HAS_SYNC_DMA_*`, so `dev_is_dma_coherent` is constant true) and
//!   carries no Devicetree pools: [`configure`] is [`DmaDevice::coherent`].
//! * aarch64 PCI functions take the host bridge node's `of_dma_is_coherent`
//!   (`pci_dma_configure` → `of_dma_configure(bridge->parent->of_node)`),
//!   defaulting to non-coherent like arm64's `dma_default_coherent`. A
//!   `dma-mem` interconnect DMA parent is not followed and counts as
//!   non-coherent.
//! * The function node's `memory-region[0]` `shared-dma-pool` becomes the
//!   device pool. Linux leaves that call to drivers; NARF makes it here
//!   because it cannot remap System RAM non-cacheable (`DMA_DIRECT_REMAP`),
//!   so a reserved pool is the only non-coherent backing. A non-coherent
//!   device without one falls back to the `linux,dma-default` pool
//!   (`DMA_GLOBAL_POOL`), else allocation fails closed.
//! * A DTB-less aarch64 boot is NARF's QEMU `virt` fallback, whose PCIe and
//!   virtio are coherent; it keeps the coherent configuration. aarch64 boots
//!   never carry ACPI (`acpi_rsdp_phys = None`), so `_CCA` has no source.
//! * In `narf_io::iommu::IommuMode::PerDomain` a PCI function also gets its
//!   default IOMMU DMA domain (Linux `iommu_probe_device` →
//!   `iommu_setup_dma_ops`), so its coherent buffers carry IOVAs. A
//!   non-PCI device or a PCI segment other than 0 (the backends drive
//!   segment 0 only) is refused there; platform masters with a DT
//!   `iommus` / IORT stream ID use [`configure_platform`] instead.
//!   There is deliberately no trusted-device exemption list: under
//!   translation a device either attaches to a domain or does not DMA.
//! * In `IommuMode::Blocked` (translated DMA requested, no backend
//!   up) every configure entry refuses `NotMapped`: probe fails
//!   cleanly instead of the driver DMAing identity. The single
//!   exception is the backend bring-up claim (virtio-iommu probing
//!   itself), which `narf_io::iommu::dma_blocked` already excludes.

use narf_io::{CoherentPool, DmaCoherence, DmaDevice, IoError};

use crate::BusDevice;

/// Configure this requester and negotiate its streaming/coherent address
/// ceiling. PCI power transitions and bus mastering stay in the driver's
/// ordered probe sequence (`pci::prepare_memory_probe` before this call).
pub fn configure_masked(device: &BusDevice, mask: u64) -> Result<DmaDevice, IoError> {
    let mut dma = configure(device)?;
    dma.dma_set_mask_and_coherent(mask)?;
    Ok(dma)
}

/// Linux `of_dma_configure` + `of_reserved_mem_device_init` for `device`.
///
/// Errors: a non-PCI device on a Devicetree boot (`NotMapped`: platform
/// device ↔ node association is not implemented for DMA), or a described
/// pool that cannot be mapped (`PoolRejected` / `NotMapped`).
///
/// In `IommuMode::PerDomain` the result also carries the function's default
/// IOMMU domain ([`narf_io::iommu::default_domain`]); a non-PCI device or a
/// PCI segment other than 0 (the 16-bit requester ID has no segment) is
/// `NotMapped` there.
pub fn configure(device: &BusDevice) -> Result<DmaDevice, IoError> {
    let claimant = match device.kind {
        crate::BusKind::Pcie { addr, .. } if addr.segment == 0 => {
            let bdf = narf_io::iommu::Bdf::new(addr.bus, addr.device, addr.function);
            if narf_io::iommu::dma_blocked_for(bdf) {
                narf_io::iommu::log_dma_refusal_once("DMA configure");
                return Err(IoError::NotMapped);
            }
            narf_io::iommu::backend_bringup_claimant()
                .filter(|c| *c == bdf)
                .map(|c| c.raw())
        }
        _ => {
            if narf_io::iommu::dma_blocked() {
                narf_io::iommu::log_dma_refusal_once("DMA configure");
                return Err(IoError::NotMapped);
            }
            None
        }
    };
    let mut dma = configure_coherence(device)?;
    if let Some(bdf) = claimant {
        dma = dma.with_backend_bringup(bdf);
    }
    if matches!(device.kind, crate::BusKind::Pcie { .. }) {
        // pci_setup_device: a PCI function starts at DMA_BIT_MASK(32)
        // until its driver calls dma_set_mask_and_coherent.
        dma = dma.with_pci().with_pci_default_masks();
    }
    if narf_io::iommu::mode() != narf_io::iommu::IommuMode::PerDomain {
        return Ok(dma);
    }
    let crate::BusKind::Pcie { addr, .. } = device.kind else {
        return Err(IoError::NotMapped);
    };
    if addr.segment != 0 {
        return Err(IoError::NotMapped);
    }
    // Compute (and register) ACS groups before the first default
    // domain is created, so group members share it (#4016).
    let _ = crate::iommu_group::group_id(device);
    let bdf = narf_io::iommu::Bdf::new(addr.bus, addr.device, addr.function);
    Ok(dma.with_iommu_domain(narf_io::iommu::default_domain(bdf)?))
}

/// [`configure`] for a platform/DT DMA master whose requester ID is
/// an SMMU stream ID (DT `iommus` cell or IORT ID mapping output),
/// not a PCI BDF. In PerDomain mode the stream ID is registered as
/// its own identity SID range and the device gets the default
/// domain for it, so `dma_alloc_coherent` carries IOVAs exactly as
/// for PCI. Stream IDs above the 16-bit requester space refuse
/// (`NotMapped`) rather than truncating into another device's domain.
pub fn configure_platform(device: &BusDevice, stream_id: u32) -> Result<DmaDevice, IoError> {
    if narf_io::iommu::dma_blocked() {
        return Err(IoError::NotMapped);
    }
    let dma = DmaDevice::coherent();
    let _ = device;
    if narf_io::iommu::mode() != narf_io::iommu::IommuMode::PerDomain {
        return Ok(dma);
    }
    if stream_id > 0xFFFF {
        return Err(IoError::NotMapped);
    }
    #[cfg(target_arch = "aarch64")]
    narf_io::smmuv3::register_iommu_map(stream_id, stream_id, 1, 0xFFFF);
    let bdf = narf_io::iommu::Bdf(stream_id as u16);
    Ok(dma.with_iommu_domain(narf_io::iommu::default_domain(bdf)?))
}

/// DMA facts of one exact platform Devicetree node. Supports the single
/// stream-ID `arm,smmu-v3` binding; other/missing mappings fail closed under
/// translation. Never derives a requester from the MMIO base or CPU domain.
///
/// # Safety
/// Every enabled `no-map` shared DMA pool in `blob` was reserved at boot.
pub unsafe fn platform_from_dt(blob: &[u8], path: &str, mask: u64) -> Result<DmaDevice, IoError> {
    use narf_firmware_fdt as fdt;
    if narf_io::iommu::dma_blocked() {
        return Err(IoError::NotMapped);
    }
    let parts: alloc::vec::Vec<_> = path.split('/').filter(|s| !s.is_empty()).collect();
    let coherence = match fdt::node_dma_coherence(blob, &parts) {
        Some(fdt::DmaCoherenceProp::Coherent) => DmaCoherence::Coherent,
        Some(_) => DmaCoherence::NonCoherent,
        None => return Err(IoError::NotMapped),
    };
    let mut pool = None;
    let mut iommu_spec = None;
    fdt::walk_nodes(blob, |node, props| {
        if !node.matches(&parts) {
            return;
        }
        pool = fdt::memory_region_phandle(props, 0);
        iommu_spec = props
            .into_iter()
            .find(|(name, _)| *name == "iommus")
            .and_then(|(_, value)| {
                (value.len() == 8).then(|| {
                    (
                        u32::from_be_bytes(value[..4].try_into().unwrap()),
                        u32::from_be_bytes(value[4..].try_into().unwrap()),
                    )
                })
            });
    });
    let map = |pool: fdt::SharedDmaPool| {
        // SAFETY: caller reserved these enabled no-map pool ranges at boot.
        unsafe { CoherentPool::reserved(pool.addr, pool.size) }
    };
    let device_pool = pool
        .and_then(|p| fdt::shared_dma_pool(blob, p))
        .map(map)
        .transpose()?;
    let default_pool = if device_pool.is_none() && coherence == DmaCoherence::NonCoherent {
        fdt::default_shared_dma_pool(blob).map(map).transpose()?
    } else {
        None
    };
    let mut dma = DmaDevice::new(coherence, device_pool, default_pool);
    if narf_io::iommu::mode() == narf_io::iommu::IommuMode::PerDomain {
        let (provider, stream) = iommu_spec.ok_or(IoError::NotMapped)?;
        let mut supported = false;
        fdt::for_phandle(blob, provider, |_, props, _| {
            supported = fdt::node_status(props) == fdt::Status::Okay
                && fdt::prop_u32(props, "#iommu-cells") == Some(1)
                && props
                    .into_iter()
                    .any(|(n, v)| n == "compatible" && fdt::compatible_matches(v, "arm,smmu-v3"));
        });
        if !supported || stream > u16::MAX.into() {
            return Err(IoError::NotMapped);
        }
        #[cfg(target_arch = "aarch64")]
        narf_io::smmuv3::register_iommu_map(stream, stream, 1, 0xffff);
        #[cfg(not(target_arch = "aarch64"))]
        return Err(IoError::NotMapped);
        #[cfg(target_arch = "aarch64")]
        {
            dma = dma.with_iommu_domain(narf_io::iommu::default_domain(narf_io::iommu::Bdf(
                stream as u16,
            ))?);
        }
    }
    dma.dma_set_mask_and_coherent(mask)?;
    Ok(dma)
}

fn configure_coherence(device: &BusDevice) -> Result<DmaDevice, IoError> {
    #[cfg(target_arch = "aarch64")]
    {
        const MAX_DTB_SIZE: usize = 2 * 1024 * 1024;
        let Some(phys) = crate::boot_dtb() else {
            return Ok(DmaDevice::coherent());
        };
        // SAFETY: the boot path reserved the firmware DTB in RAM covered by
        // the kernel direct map; `discover` bounds every slice by the blob's
        // own `totalsize` (capped here).
        let Some(blob) =
            (unsafe { narf_firmware_fdt::discover(phys.raw() as usize, MAX_DTB_SIZE) })
        else {
            return Ok(DmaDevice::coherent());
        };
        let crate::BusKind::Pcie { addr, .. } = device.kind else {
            return Err(IoError::NotMapped);
        };
        let devfns = crate::pci::devfn_path(device);
        // SAFETY: boot subtracted every enabled static `/reserved-memory`
        // range from the RAM map, and `pci_from_dt` maps only `no-map`
        // `shared-dma-pool` ranges, which nothing else in the kernel uses.
        unsafe { pci_from_dt(blob, addr.segment, devfns.as_deref(), false) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let _ = device;
        Ok(DmaDevice::coherent())
    }
}

/// Devicetree half of [`configure`] for a PCI function of `domain` reached
/// through `devfns` (root hop first; `None` = no node association, so no
/// device pool). `default_coherent` is the arch `dma_default_coherent`.
///
/// # Safety
/// Every `no-map` `shared-dma-pool` in `blob` must be reserved memory that
/// nothing but the resulting [`CoherentPool`]s uses.
pub unsafe fn pci_from_dt(
    blob: &[u8],
    domain: u16,
    devfns: Option<&[u8]>,
    default_coherent: bool,
) -> Result<DmaDevice, IoError> {
    use narf_firmware_fdt::DmaCoherenceProp as P;
    let coherent = match narf_firmware_fdt::pci_host_bridge_dma_coherence(blob, domain) {
        Some(P::Coherent) => true,
        Some(P::NonCoherent | P::Unresolved) => false,
        Some(P::Default) | None => default_coherent,
    };
    let coherence = if coherent {
        DmaCoherence::Coherent
    } else {
        DmaCoherence::NonCoherent
    };
    let map = |pool: narf_firmware_fdt::SharedDmaPool| {
        // SAFETY: caller contract.
        unsafe { CoherentPool::reserved(pool.addr, pool.size) }
    };
    let device_pool = devfns
        .and_then(|devfns| narf_firmware_fdt::pci_function_dma_pool(blob, domain, devfns))
        .map(map)
        .transpose()?;
    let default_pool = if device_pool.is_none() && !coherent {
        narf_firmware_fdt::default_shared_dma_pool(blob)
            .map(map)
            .transpose()?
    } else {
        None
    };
    Ok(DmaDevice::new(coherence, device_pool, default_pool))
}

#[path = "dma_tests.rs"]
mod tests;
