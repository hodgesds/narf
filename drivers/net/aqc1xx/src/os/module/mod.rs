//! The module backend: the kernel crates' names over the KABI and
//! `narf-module-rt` (see [`crate::os`]).
//!
//! | Name | Over | Not reachable (typed refusal / no-op) |
//! |---|---|---|
//! | `narf_bus`, `narf_driver_runtime` | `narf_pci_identity`, `narf_pci_command`, `narf_pci_config_read32`, `narf_bar_map_control`, `narf_mmio_*`, `narf_msix_*`, `narf_msi_*` | INTx (no pin read, no routing), shutdown / remove upcalls, Devicetree |
//! | `narf_io` | `narf_dma_alloc_mapped` / `narf_dma_free` (recycled by size class) | — |
//! | `narf_interrupts` | module-local vector ids bound by `narf_irq_set_handler` | affinity (hints only, as built in), the aarch64 oneshot INTx line |
//! | `narf_scheduler`, `narf_time`, `narf_lib` | the module executor (`rt::EXEC`, driven by `narf_spawn_poller` and the vector callbacks), `narf_udelay`, `narf_monotonic_ns`, `narf_cpu_count`, `narf_current_cpu`, `narf-module-rt` locks | the cycle counter (the monotonic clock stands in) |
//! | `narf_net`, `narf_drivers_net_core`, `narf_ipc` | `narf_netif_register_with_context`, `_name`, `_set_tx_meta_callback`, `_set_offloads`, `_set_hw_features`, `_set_link_info`, `_rx_meta`, `_link_state`, `_set_admin`, `_set_config_callback` | `Interface` / `HwNic` registry and its rings, TX backpressure, XDP, ethtool |
//! | `narf_power` | `narf_pci_pm_register` / `_op` / `_unregister` (`dev_pm_ops` behind the PCI bus PM layer) | the `_PRT` INTx walk (`pci_acpi`) |
//! | `narf_firmware_fdt`, `narf_drivers` | — | Devicetree MAC and `interrupt-map`, bound-driver record |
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
/// `narf_net::bypass::xdp_buff`, compiled from the kernel's own
/// (kernel-free) source.
#[path = "../../../../../../net/src/bypass/xdp_buff.rs"]
pub(crate) mod net_xdp_buff;
mod sched;

pub(crate) use bus::{
    narf_bus, narf_capabilities, narf_driver_runtime, narf_drivers, narf_firmware_fdt,
    narf_interrupts, narf_io, narf_power,
};
pub(crate) use net::{narf_drivers_net_core, narf_ipc, narf_net};
pub(crate) use sched::{narf_lib, narf_scheduler, narf_time};
