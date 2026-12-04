// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/ethernet/aquantia/atlantic/. See LICENSES.md.

//! The KABI exports the module backend calls (`modules/src/kabi.rs`;
//! signatures and errno conventions in `modules/MODULE_AUTHORING.md`
//! "What you can call"). `dev` is the token the probe received.

unsafe extern "C" {
    pub fn narf_printk(ptr: *const u8, len: usize) -> i32;
    pub fn narf_monotonic_ns() -> u64;
    pub fn narf_udelay(ns: u64) -> i32;

    pub fn narf_register_pci_driver(
        name: *const u8,
        name_len: usize,
        vendor: u16,
        device: u16,
        probe: usize,
    ) -> i32;
    pub fn narf_pci_prepare_probe(dev: u64) -> i32;
    pub fn narf_pci_identity(dev: u64, out: *mut u8, len: usize) -> i32;
    pub fn narf_pci_command(dev: u64, clear: u16, set: u16, out: *mut u16) -> i32;
    pub fn narf_pci_config_read32(dev: u64, off: u16, out: *mut u32) -> i32;

    pub fn narf_bar_map_control(dev: u64, bar: u8) -> u64;
    pub fn narf_bar_len(dev: u64, bar: u64, out_len: *mut u64) -> i32;
    pub fn narf_mmio_read32(dev: u64, bar: u64, off: u64, out: *mut u32) -> i32;
    pub fn narf_mmio_write32(dev: u64, bar: u64, off: u64, value: u32) -> i32;

    pub fn narf_dma_alloc_mapped(
        dev: u64,
        len: usize,
        addr_bits: u32,
        out_cpu: *mut usize,
        out_bus: *mut u64,
        out_len: *mut usize,
    ) -> u64;
    pub fn narf_dma_free(dev: u64, dma: u64) -> i32;
    pub fn narf_dma_retain_on_teardown(dev: u64, retain: u32) -> i32;

    pub fn narf_msix_enable(dev: u64) -> i32;
    pub fn narf_msix_claim(dev: u64, out_vector: *mut u16) -> i32;
    pub fn narf_msi_enable(
        dev: u64,
        want: u16,
        out_count: *mut u16,
        out_base_vector: *mut u16,
        out_addr: *mut u64,
        out_data: *mut u32,
    ) -> i32;
    pub fn narf_msi_set_enabled(dev: u64, enabled: u32) -> i32;
    pub fn narf_irq_set_handler(dev: u64, vector: u16, callback: usize, cookie: u64) -> i32;
    pub fn narf_spawn_poller(dev: u64, callback: usize, cookie: u64) -> i32;

    pub fn narf_netif_register_with_context(
        dev: u64,
        mac: *const u8,
        tx_callback: usize,
        out_ifindex: *mut u32,
    ) -> i32;
    pub fn narf_netif_set_link(dev: u64, ifindex: u32, carrier: u32) -> i32;
    pub fn narf_netif_rx(dev: u64, ifindex: u32, frame: *mut u8, len: usize) -> i32;
    pub fn narf_netif_link_state(dev: u64, ifindex: u32, out_state: *mut u32) -> i32;
    pub fn narf_netif_name(
        dev: u64,
        ifindex: u32,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32;
    #[allow(clippy::too_many_arguments)]
    pub fn narf_netif_rx_meta(
        dev: u64,
        ifindex: u32,
        frame: *mut u8,
        len: usize,
        queue: u32,
        vlan: u32,
        csum: u32,
        hash: u32,
        hash_type: u32,
        timestamp_ns: u64,
    ) -> i32;
    pub fn narf_netif_set_link_info(
        dev: u64,
        ifindex: u32,
        carrier: u32,
        speed_mbps: u32,
        duplex: u32,
    ) -> i32;
    pub fn narf_netif_set_offloads(dev: u64, ifindex: u32, flags: u32, max_tso_bytes: u32) -> i32;
    pub fn narf_netif_set_hw_features(
        dev: u64,
        ifindex: u32,
        hw_features: u64,
        features: u64,
    ) -> i32;
    pub fn narf_netif_set_admin(dev: u64, ifindex: u32, up: u32) -> i32;
    pub fn narf_netif_set_tx_meta_callback(dev: u64, ifindex: u32, callback: usize) -> i32;
    pub fn narf_netif_set_config_callback(
        dev: u64,
        ifindex: u32,
        callback: usize,
        cookie: u64,
    ) -> i32;

    pub fn narf_cpu_count() -> u32;
    pub fn narf_current_cpu() -> u32;

    pub fn narf_pci_pm_register(dev: u64, ifindex: u32, callback: usize, cookie: u64) -> i32;
    pub fn narf_pci_pm_op(dev: u64, op: u32, arg: u32) -> i32;
    pub fn narf_pci_pm_unregister(dev: u64) -> i32;

    // The control plane (`modules/src/kabi_ctl.rs`, `ctl.rs`, `ctl_pci.rs`).
    pub fn narf_mmio_read64(dev: u64, bar: u64, off: u64, out: *mut u64) -> i32;
    pub fn narf_mmio_write64(dev: u64, bar: u64, off: u64, value: u64) -> i32;
    pub fn narf_netif_set_ethtool_callback(
        dev: u64,
        ifindex: u32,
        version: u32,
        callback: usize,
        cookie: u64,
        priv_names: *const u8,
        priv_len: usize,
    ) -> i32;
    pub fn narf_netif_set_driver_info(dev: u64, ifindex: u32, info: *const u8, len: usize) -> i32;
    pub fn narf_netif_set_fw_version(dev: u64, ifindex: u32, fw: *const u8, len: usize) -> i32;
    pub fn narf_hwmon_register(
        dev: u64,
        info: *const u8,
        len: usize,
        version: u32,
        callback: usize,
        cookie: u64,
        out_id: *mut u32,
    ) -> i32;
    pub fn narf_hwmon_unregister(dev: u64, id: u32) -> i32;
    pub fn narf_pci_register_shutdown(dev: u64, callback: usize, cookie: u64) -> i32;
    pub fn narf_pci_register_remove(dev: u64, callback: usize, cookie: u64) -> i32;
    pub fn narf_pci_of_node_props(dev: u64, out: *mut u8, cap: usize, out_len: *mut usize) -> i32;
    pub fn narf_pci_of_mac_nvmem(dev: u64, out: *mut u8) -> i32;
    pub fn narf_pci_intx_pin(dev: u64, out_pin: *mut u8) -> i32;
    pub fn narf_pci_intx_route(dev: u64, out_line: *mut u32, out_flags: *mut u32) -> i32;
    pub fn narf_pci_intx_bind(dev: u64, callback: usize, cookie: u64, out_vector: *mut u16) -> i32;
    pub fn narf_pci_intx_unmask(dev: u64) -> i32;
    pub fn narf_pci_intx_set_wake(dev: u64, on: u32) -> i32;
    pub fn narf_pci_intx_release(dev: u64) -> i32;

    pub fn narf_phc_register(
        dev: u64,
        info: *const u8,
        len: usize,
        version: u32,
        callback: usize,
        cookie: u64,
        out_index: *mut u32,
    ) -> i32;
    pub fn narf_phc_unregister(dev: u64, index: u32) -> i32;
    pub fn narf_phc_clock_event(dev: u64, index: u32, kind: u32, channel: u32, value: u64) -> i32;
    pub fn narf_wall_time(out_secs: *mut i64, out_nanos: *mut u32) -> i32;

    pub fn narf_macsec_set_offload(
        dev: u64,
        ifindex: u32,
        version: u32,
        callback: usize,
        cookie: u64,
    ) -> i32;
    pub fn narf_macsec_clear_offload(dev: u64, ifindex: u32) -> i32;
    pub fn narf_macsec_secy_get(
        dev: u64,
        handle: u64,
        out: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> i32;
    pub fn narf_macsec_secy_state(dev: u64, handle: u64, out_flags: *mut u32) -> i32;
    pub fn narf_macsec_sa_set_next_pn(
        dev: u64,
        handle: u64,
        rx: u32,
        sci: u64,
        an: u32,
        pn: u64,
        sa_id: u64,
    ) -> i32;
    pub fn narf_macsec_pn_wrapped(dev: u64, handle: u64, an: u32) -> i32;
}

/// `narf_pci_pm_op` operations (`modules/src/kabi_net.rs`).
pub const PM_OP_SET_POWER_STATE: u32 = 1;
pub const PM_OP_RESTORE_STATE: u32 = 2;
pub const PM_OP_WAKE_FROM_D3: u32 = 3;
pub const PM_OP_SET_WAKEUP_ENABLE: u32 = 4;
pub const PM_OP_SAVE_STATE: u32 = 5;

/// `0` → `Ok`, a negative errno → `Err`.
pub fn rc(r: i32) -> Result<(), i32> {
    if r == 0 {
        Ok(())
    } else {
        Err(r)
    }
}
