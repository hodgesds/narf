// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! The module backend: the kernel crates' names over the KABI and
//! `narf-module-rt` (see [`crate::os`]).
//!
//! | Name | Over | Not reachable (typed refusal / no-op) |
//! |---|---|---|
//! | `narf_bus`, `narf_driver_runtime` | `narf_pci_identity`, `narf_pci_command`, `narf_pci_config_read32`, `narf_bar_map_control`, `narf_mmio_*` (64-bit included), `narf_msix_*`, `narf_msi_*`, `narf_pci_intx_pin`, the shutdown upcall (`ctl_pci.rs`) | the remove upcall (module exit removes every function) |
//! | `narf_io` | `narf_dma_alloc_mapped` / `narf_dma_free` (recycled by size class) | — |
//! | `narf_interrupts` | module-local vector ids bound by `narf_irq_set_handler`; the routed INTx as a oneshot line (`narf_pci_intx_*`, `ctl_pci.rs`) | affinity (hints only, as built in) |
//! | `narf_scheduler`, `narf_time`, `narf_lib`, `narf_console` | the module executor (`rt::EXEC`, driven by `narf_spawn_poller` and the vector callbacks), `narf_udelay`, `narf_monotonic_ns`, `narf_wall_time`, `narf_cpu_count`, `narf_current_cpu`, `narf_printk`, `narf-module-rt` locks; `narf_time::phc` over `narf_phc_*` (`ctl_ptp.rs`) | the cycle counter (the monotonic clock stands in) |
//! | `narf_net`, `narf_drivers_net_core`, `narf_ipc` | `narf_netif_register_with_context`, `_name`, `_set_tx_meta_callback`, `_set_offloads`, `_set_hw_features`, `_set_link_info`, `_rx_meta`, `_link_state`, `_set_admin`, `_set_config_callback`; ethtool (`NicControl`, `_set_ethtool_callback`, `_set_driver_info`, `_set_fw_version`, `ctl.rs`); MACsec (`narf_macsec_*`, `ctl_macsec.rs`); the datapath (`data*.rs`): owned frames, TX queues and pools (`narf_netif_set_tx_frame_callback` / `_set_tx_backpressure` / `_set_tx_pools`, `narf_txq_*`, `narf_txpool_*`, `narf_txf_*`, `narf_tx_tstamp_op`), the `Interface` adapter and rings (`narf_netif_publish_rings`, `_set_queue_info`, `_set_rss`, `_set_queue_affinity`, `_ring_attach_state`, `_ring_rx`), native XDP (`narf_netif_set_xdp`, `narf_xdp_*`) | `HwNic` |
//! | `narf_power` | `narf_pci_pm_register` / `_op` / `_unregister` (`dev_pm_ops` behind the PCI bus PM layer); the `_PRT` INTx walk is the kernel's (`narf_pci_intx_route`) | — |
//! | `narf_drivers_hwmon` | `narf_hwmon_register` / `_unregister` (`ctl.rs`) | — |
//! | `narf_firmware_fdt`, `narf_drivers` | the function's Devicetree node (`narf_pci_of_node_props`) and `interrupt-map` route (`narf_pci_intx_route`) | bound-driver record |
//!
//! The control-plane objects (ethtool ops, hwmon device, PHC, MACsec
//! offload) cross as op channels whose records are the kernel's own
//! source (`modules/src/kabi_ctl_abi.rs` as `ctl::abi`, `kabi_ptp_abi.rs`
//! as `ctl_ptp::ptp_abi`, `kabi_macsec_abi.rs` as `ctl_macsec::macsec_abi`).

#![allow(dead_code, missing_debug_implementations)]

pub(crate) mod ffi;
pub(crate) mod rt;

mod bus;
/// The control plane: ethtool, `ETHTOOL_GDRVINFO`, hwmon.
pub(crate) mod ctl;
/// MACsec: `narf_net::macsec` over the kernel's MACsec core.
pub(crate) mod ctl_macsec;
/// `narf_net::nic` (the kernel's ethtool types, the module's ops).
pub(crate) mod ctl_nic;
/// The PCI control plane: Devicetree node, INTx, shutdown, 64-bit MMIO.
pub(crate) mod ctl_pci;
/// PTP: `narf_time::phc`, the wall clock, TX timestamps, `narf_console`.
pub(crate) mod ctl_ptp;
// The netdev datapath: owned-frame TX, the queue contract and pools
// (`data`), the registry adapter's rings (`data_rx`), native XDP
// (`data_xdp`), over the exports in `data_ffi`.
mod data;
pub(crate) mod data_ffi;
mod data_rx;
mod data_xdp;
mod net;
/// `narf_net::rss`, compiled from the kernel's own (kernel-free) source.
#[path = "../../../../../../net/src/rss.rs"]
#[allow(unexpected_cfgs)]
pub(crate) mod net_rss;
/// `narf_net::bypass::xdp_buff`, compiled from the kernel's own
/// (kernel-free) source.
#[path = "../../../../../../net/src/bypass/xdp_buff.rs"]
pub(crate) mod net_xdp_buff;
/// `narf_net::bypass::xdp_frame` (the owned `xdp_frame`), compiled from the
/// kernel's own (kernel-free) source; it names its sibling `xdp_buff`.
#[path = "../../../../../../net/src/bypass/xdp_frame.rs"]
pub(crate) mod net_xdp_frame;
pub(crate) use net_xdp_buff as xdp_buff;
mod sched;

pub(crate) use bus::{
    narf_bus, narf_capabilities, narf_driver_runtime, narf_drivers, narf_firmware_fdt,
    narf_interrupts, narf_io, narf_power,
};
pub(crate) use ctl::narf_drivers_hwmon;
pub(crate) use ctl_ptp::narf_console;
pub(crate) use net::{narf_drivers_net_core, narf_ipc, narf_net};
pub(crate) use sched::{narf_lib, narf_scheduler, narf_time};
