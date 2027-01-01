// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-bus — boot-time device enumeration.
//!
//! Spec: `bus/specification/spec.md` §3.1, §3.2, §5. Stage 2 baseline
//! per STAGE3.md side track B: PCIe ECAM walk on x86_64 + devicetree
//! virtio-mmio walk on aarch64, both feeding a unified read-only
//! `BusDevice` registry keyed by `BusAddr`. Hot-plug, MSI-X, IOMMU
//! grouping, and the `Cap<BusRegistry, Claim>` → `Cap<BusDevice, _>`
//! flow are Stage-3-proper / Wave-2 work and live behind a placeholder
//! here (see `claim_device`).
//!
//! Non-goals (deferred, flagged to the coordinator):
//! - `Cap<_>`-typed claim API — blocked on Wave 2 cap table.
//! - MSI-X vector allocation — blocked on `interrupts/` Stage 3.
//! - Hot-plug event stream — Stage 3 proper.
//! - ACS / IOMMU-group coordination — Stage 3 proper.
//! - ACPI MCFG parsing — Stage 1/2 does not expose MCFG via BootInfo;
//!   we fall back to the QEMU `q35` ECAM default (`0xb000_0000`, 256
//!   buses × 4 KiB / function). Real MCFG parsing lands with boot/
//!   ACPI work.
//! - Full FDT property walk on aarch64 — we scan the flattened-devicetree
//!   structure for the minimum set of nodes (`virtio_mmio@...`) needed to
//!   produce the registry; a generic property getter is out of scope.
//!
//! The registry is populated once by `init` and is read-only thereafter.
//! Wave 2 will swap the backing store for an RCU-protected list so
//! hot-plug can append without blocking `devices()`.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

/// Leak `s` from the TCB arena: interned registry names are read
/// from FRAME and every domain, so the leaked buffer must not be
/// keyed to whichever domain happened to register it first (the
/// old `String::leak` on the caller-routed heap was). The arena
/// block is intentionally never freed, exactly like the leak it
/// replaces.
pub(crate) fn leak_tcb_str(s: &str) -> &'static str {
    let owned = narf_lib::tcb_arena::TcbString::copy_from_str(s);
    let (ptr, len) = (owned.as_str().as_ptr(), owned.len());
    core::mem::forget(owned);
    // SAFETY: the forgotten arena buffer is never freed, moved
    // or mutated, and held valid UTF-8 copied from `s`.
    unsafe { core::str::from_utf8_unchecked(core::slice::from_raw_parts(ptr, len)) }
}

/// [`leak_tcb_str`] for a registry table of `&'static` entries.
pub(crate) fn leak_tcb_slice<T>(v: narf_lib::tcb_arena::TcbVec<T>) -> &'static [T] {
    let (ptr, len) = (v.as_slice().as_ptr(), v.len());
    core::mem::forget(v);
    // SAFETY: as `leak_tcb_str`: forgotten arena buffer, never
    // freed or mutated after this point.
    unsafe { core::slice::from_raw_parts(ptr, len) }
}

mod creator;
mod tests;

pub mod acpi_notify;
pub mod addr;
pub mod amd_smn;
pub mod bar;
pub mod brcmstb;
pub mod cxl;
pub mod device;
pub mod device_link;
pub mod dma;
pub mod driver_match;
pub mod dt_match;
pub mod ecam;
pub mod gs201_pcie;
pub mod hotplug;
pub mod iommu_group;
pub mod iosf_mbi;
pub mod mlx4_reset;
pub mod module_dt;
pub mod module_sdio;
pub mod module_usb;
pub mod module_wireless;
pub mod msi;
pub mod msix;
pub mod numa;
/// Child nodes of a bus controller's Devicetree node.
pub mod of_bus;
pub mod of_cpu;
pub mod of_net;
pub mod opp;
pub mod p2pdma;
pub mod pci;
pub mod pci_bus_reset;
pub mod pci_cap;
pub mod pci_cap_ext;
pub(crate) mod pci_cfg;
pub mod pci_doe;
pub mod pci_driver_core;
pub mod pci_enable;
pub mod pci_events;
pub mod pci_express;
pub mod pci_firmware;
pub mod pci_fixup;
pub mod pci_ide;
pub mod pci_link;
pub mod pci_osc;
pub mod pci_ready;
pub mod pci_remove;
pub mod pci_reset;
pub(crate) mod pci_reset_quirks;
pub mod pci_resource_io;
pub mod pci_resources;
pub mod pci_rom;
pub mod pci_slot;
pub mod pci_state;
pub mod pcie;
pub mod pcie_aer;
mod pcie_aer_source;
pub mod pcie_aer_stats;
pub mod pcie_dpc;
pub mod pcie_pme;
pub mod pcie_port;
pub mod pcie_recovery;
pub mod pm_qos;
pub mod ports;
/// Matching devices with drivers that turn up in any order.
pub mod probe_slot;
pub mod registry;
pub mod reset_audit;
pub mod smmu_dt;
pub mod sriov;
pub mod sysmmu_dt;
pub mod vgaarb;
pub mod vl805;
pub mod vmd_domain;
pub mod vmd_irq;
pub mod wakeup;
pub mod wakeup_count;

pub use acpi_notify::{AcpiNotify, NotifyEvent, NotifyKind};

#[cfg(target_arch = "x86_64")]
pub mod x86_64;

#[cfg(target_arch = "aarch64")]
pub mod aarch64;

pub use addr::{BusAddr, PcieAddr};
pub use bar::{
    allocate_pci_mmio, assign_unprogrammed_bars, claim_firmware, claim_mmio, init_mmio_pool,
    init_mmio_pool_window, map_bar, map_bar_control, map_firmware_shared, map_mmio_shared,
    read_bar, AssignError, Bar, BarError, BarKind, MmioClaim, MmioRegion, NUM_BARS,
};
pub use device::{BusDevice, BusKind, DeviceId};
pub use driver_match::{
    bound_count as bound_pci_devices, bound_devices as bound_pci_devices_snapshot,
    call_module_wireless_event, detach as detach_pci_device, failed_count as failed_pci_devices,
    module_bar_map, module_context_retired, module_device_live, module_dma_addr, module_dma_alloc,
    module_dma_free, module_dma_read, module_dma_wait8, module_dma_write, module_irq_set_handler,
    module_mmio_read32, module_mmio_wait32, module_mmio_write32, module_msix_claim,
    module_msix_enable, module_netif_link_state, module_netif_monitor_begin,
    module_netif_monitor_enable_tx, module_netif_monitor_end, module_netif_monitor_frame,
    module_netif_register, module_netif_register_with_context, module_netif_rx,
    module_netif_set_link_layer, module_pci_enable, module_pci_prepare_probe, module_spawn_poller,
    module_vmd_bridge, module_vmd_child_bus_publish, module_vmd_child_bus_unpublish,
    probe_all as probe_all_pci, register as register_pci_driver, register_module_pci_driver,
    register_remove as register_pci_remove, register_shutdown as register_pci_shutdown,
    registered as registered_pci_drivers, set_module_callback_call_gate,
    set_module_context_retired_hook, set_module_probe_call_gate, set_module_tx_call_gate,
    set_module_wireless_event_call_gate, set_probe_log, set_probe_log_hook,
    shutdown_bound as shutdown_bound_pci_devices, unregister_module_pci_drivers,
    unregister_module_vmd_child_buses, MatchKind, ModuleCallbackCallGate, ModuleCallbackFn,
    ModuleContextRetiredHook, ModuleProbeCallGate, ModuleProbeFn, ModuleTxCallGate,
    ModuleTxCallback, ModuleTxCtxFn, ModuleTxFn, ModuleTxMetaFn, ModuleWirelessEventCallGate,
    ModuleWirelessEventFn, PciMatch, PciProbeFn, PciRemoveFn, PciShutdownFn, ProbeError,
    SystemState,
};
pub use dt_match::{
    bound as bound_dt_nodes, probe_all as probe_all_dt, probe_blob as probe_dt_blob,
    register as register_dt_driver, register_deferred_probe, registered as registered_dt_drivers,
    unregister as unregister_dt_driver, DeferredProbeFn, DtMatch, DtProbeFn,
};
pub use hotplug::{dispatch_event, register_listener, HotplugError, HotplugEvent, HotplugListener};
pub use msix::{enable_msix, MsixError, MsixTable, MsixVector};
pub use pci_cfg::{find_by_name as find_pci_device, pci_name};
pub use pci_driver_core::PciOpError;
pub use ports::{claim_ports, claim_ports_muxed, hold_io_bar, map_io_bar, PortClaim, PortRegion};
pub use registry::{
    append_devices, append_devices_parked, boot_dtb, bootstrap_registry_authority, claim_device,
    claim_device_cap, devices, init, snapshot, BusDeviceCap, BusDeviceHandle, BusRegistryCap,
    ClaimError,
};
pub use reset_audit::{
    audit_counts as pci_reset_audit_counts, audit_snapshot as pci_reset_audit_snapshot,
    register_reset_declaration as register_pci_reset_declaration, AuditRecord, AuditVerdict,
    DrainVerdict, ResetDeclaration,
};
pub use vmd_domain::{
    allocate_domain_mmio as allocate_vmd_mmio, domain_for_device as vmd_domain_for_device,
    domain_info as vmd_domain_info, membar_window_of, register_domain as register_vmd_domain,
    unregister_domain as unregister_vmd_domain, MembarWindow, VmdDomainError, VmdDomainInfo,
};
pub use vmd_irq::{
    assign_child_vector as vmd_assign_child_vector, bridge_vector as vmd_bridge_vector,
    entry_for_child as vmd_entry_for_child, register_bridge_domain as register_vmd_irq_domain,
    release_device as vmd_release_device, remap_entry_words as vmd_remap_entry_words,
    remap_message as vmd_remap_message, unregister_bridge_domain as unregister_vmd_irq_domain,
    VmdIrqError,
};

/// IOMMU group id for a given device. Stage-3 stub: QEMU's default
/// virtio transport (MMIO on aarch64, PCIe without vIOMMU on x86_64)
/// puts every device in group 0. Real ACS-walked grouping — where the
/// bus crate walks every bridge in a PCIe path looking for Access
/// Control Services, and assigns one group per isolation domain — is
/// Stage-4 per `bus/` §5 x86_64 ACS check. The signature stays stable
/// across the rewire: callers that already treat the return value as
/// opaque don't need to change.
pub fn iommu_group_for(_dev: &BusDevice) -> u32 {
    // Stage-3 invariant: no vIOMMU on the default cargo narf QEMU line, so
    // every device lives in a single shared group. This mirrors the
    // `acs_clean: bool = false` placeholder documented in `bus/` §5.
    0
}
