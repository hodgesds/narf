//! The module backend: the kernel crates' names over the KABI and
//! `narf-module-rt` (see [`crate::os`]).
//!
//! | Name | Over | Not reachable (typed refusal / no-op) |
//! |---|---|---|
//! | `narf_bus`, `narf_driver_runtime` | `narf_pci_identity`, `narf_pci_command`, `narf_pci_config_read32`, `narf_bar_map_control`, `narf_mmio_*`, `narf_msix_*`, `narf_msi_*` | INTx (no pin read, no routing), shutdown / remove upcalls, wake enable |
//! | `narf_io` | `narf_dma_alloc_mapped` / `narf_dma_free` | — |
//! | `narf_interrupts` | module-local vector ids bound by `narf_irq_set_handler` | the aarch64 oneshot INTx line |
//! | `narf_scheduler`, `narf_time`, `narf_lib` | the module executor (`rt::EXEC`, driven by `narf_spawn_poller` and the vector callbacks), `narf_udelay`, `narf_monotonic_ns`, `narf-module-rt` locks | CPU count / id (one CPU) |
//! | `narf_net`, `narf_drivers_net_core`, `narf_ipc` | `narf_netif_register_with_context`, `narf_netif_set_link`, `narf_netif_rx`, `narf_netif_link_state` | `Interface` / `HwNic` registry, `DeviceControl`, TX backpressure, XDP, RX metadata, per-queue RX rings, ethtool |
//! | `narf_power` | — | system PM (`dev_pm_ops`), PCI PM states |
//! | `narf_firmware_fdt`, `narf_acpi`, `narf_aml`, `narf_drivers` | — | Devicetree MAC, `_PRT` / IOAPIC, bound-driver record |
//!
//! `ptp_off.rs`, `macsec_off.rs` and `drvinfo_off.rs` are Linux's
//! `CONFIG_PTP_1588_CLOCK=n` / `CONFIG_MACSEC=n` / `CONFIG_HWMON=n` stubs.

#![allow(dead_code, missing_debug_implementations)]

pub(crate) mod ffi;
pub(crate) mod rt;

mod bus;
mod net;
/// `narf_net::rss`, compiled from the kernel's own (kernel-free) source.
#[path = "../../../../../../net/src/rss.rs"]
#[allow(unexpected_cfgs)]
pub(crate) mod net_rss;
mod sched;

#[cfg(target_arch = "x86_64")]
pub(crate) use bus::{narf_acpi, narf_aml};
pub(crate) use bus::{
    narf_bus, narf_capabilities, narf_driver_runtime, narf_drivers, narf_firmware_fdt,
    narf_interrupts, narf_io, narf_power,
};
pub(crate) use net::{narf_drivers_net_core, narf_ipc, narf_net};
pub(crate) use sched::{narf_lib, narf_scheduler, narf_time};
