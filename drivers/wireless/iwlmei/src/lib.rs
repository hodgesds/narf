// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! iwlmei — CSME (Intel AMT) Wi-Fi link sharing for iwlwifi.
//!
//! Linux `drivers/net/wireless/intel/iwlwifi/mei/` (v7.3-rc4): `iwl-mei.h`
//! (this crate's API), `main.c` ([`client`]), `net.c` ([`net`]) and
//! `sap.h` ([`sap`]). See `README.md` and `specification/spec.md`.
//!
//! iwlwifi and the CSME firmware's own WLAN driver share one NIC. They
//! talk SAP: ME messages over the MEI client with UUID
//! `13280904-7792-4fcb-a1aa-5e70cbb1e865` signal, and the payloads travel
//! through a shared DMA area mapped with HBM client DMA. Through SAP the
//! host learns whether AMT uses the NIC, asks for or yields ownership,
//! reports its association, MAC, country, SAR limits and RF-kill state,
//! and carries CSME's traffic: frames CSME's filters select are copied to
//! it, frames CSME sends are transmitted through the host's netdev.
//!
//! Like Linux's static-inline stubs without `CONFIG_IWLMEI`, the API exists
//! everywhere; without a bind (no HECI, another architecture, no WLAN
//! client in the firmware) it only caches, `is_connected` is `false` and
//! the ownership calls succeed at once. The MEI binding ([`bind`]) is
//! x86_64-only, like the HECI hardware and `narf-drivers-platform`'s MEI
//! driver it uses.

#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::sync::Arc;

pub mod client;
pub mod net;
pub mod sap;
pub mod shmem;

#[cfg(target_arch = "x86_64")]
pub mod bind;

#[cfg(feature = "kernel-test")]
mod tests;

pub use client::{errno, MeiNetdev, MeiOps, Sap, SapTransport};
pub use net::RxHandlerResult;
pub use sap::{akm, cipher, CollocInfo, ConnInfo, Nvm};

/// The one iwlmei instance (Linux's statics `iwl_mei_global_cldev`,
/// `iwl_mei_cache`).
pub static SAP: Sap = Sap::new();

/// Register iwlmei's MEI client driver. iwlwifi calls this from its own
/// registration: Linux loads iwlmei as iwlwifi's dependency.
pub fn init() {
    #[cfg(target_arch = "x86_64")]
    bind::register();
}

/// `iwl_mei_is_connected`.
pub fn is_connected() -> bool {
    SAP.is_connected()
}

/// `iwl_mei_get_nvm`.
pub async fn get_nvm() -> Option<Box<Nvm>> {
    SAP.get_nvm().await
}

/// `iwl_mei_get_ownership`.
pub async fn get_ownership() -> Result<(), i32> {
    SAP.get_ownership().await
}

/// `iwl_mei_pldr_req`.
pub async fn pldr_req() -> Result<(), i32> {
    SAP.pldr_req().await
}

/// `iwl_mei_alive_notif`.
pub fn alive_notif(success: bool) {
    SAP.alive_notif(success)
}

/// `iwl_mei_set_rfkill_state`.
pub fn set_rfkill_state(hw_rfkill: bool, sw_rfkill: bool) {
    SAP.set_rfkill_state(hw_rfkill, sw_rfkill)
}

/// `iwl_mei_set_nic_info`.
pub fn set_nic_info(mac: &[u8; 6], nvm_mac: &[u8; 6]) {
    SAP.set_nic_info(mac, nvm_mac)
}

/// `iwl_mei_set_country_code`.
pub fn set_country_code(mcc: u16) {
    SAP.set_country_code(mcc)
}

/// `iwl_mei_set_power_limit`.
pub fn set_power_limit(table: &[u16; 10]) {
    SAP.set_power_limit(table)
}

/// `iwl_mei_register`.
pub fn register(ops: Arc<dyn MeiOps>) -> Result<(), i32> {
    SAP.register(ops)
}

/// `iwl_mei_start_unregister`.
pub fn start_unregister() {
    SAP.start_unregister()
}

/// `iwl_mei_unregister_complete`.
pub fn unregister_complete() {
    SAP.unregister_complete()
}

/// `iwl_mei_set_netdev`.
pub fn set_netdev(netdev: Option<Arc<dyn MeiNetdev>>) {
    SAP.set_netdev(netdev)
}

/// `iwl_mei_tx_copy_to_csme`, on the outgoing Ethernet frame.
pub fn tx_copy_to_csme(frame: &[u8]) {
    SAP.tx_copy_to_csme(frame)
}

/// `iwl_mei_rx_handler`, on a received Ethernet frame.
pub fn rx_filter(frame: &[u8]) -> RxHandlerResult {
    SAP.rx_filter(frame)
}

/// `iwl_mei_host_associated`.
pub fn host_associated(conn: &ConnInfo, colloc: Option<&CollocInfo>) {
    SAP.host_associated(conn, colloc)
}

/// `iwl_mei_host_disassociated`.
pub fn host_disassociated() {
    SAP.host_disassociated()
}

/// `iwl_mei_device_state`.
pub fn device_state(up: bool) {
    SAP.device_state(up)
}
