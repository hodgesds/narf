// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.

//! iwlwifi's side of CSME link sharing: Linux mvm's `iwl_mvm_mei_*` helpers
//! (`mvm/mvm.h`), `mei_ops` (`mvm/ops.c`) and the `iwl_mei_*` call sites
//! of `mvm/mac80211.c`, `mvm/fw.c`, `mvm/tx.c`, `mvm/rxmq.c` and
//! `pcie/gen1_2/trans.c`, over `narf-drivers-wireless-iwlmei`.
//!
//! Only the mvm op-mode families take part (Gen2 AX200/AX201 and Gen3
//! AX210/AX211): Linux mld (Bz/Sc) has no iwlmei, and the transport
//! hooks are skipped for the Bz completion format. As in Linux one device
//! registers (`mvm->mei_registered`); every other device — and every hook
//! before registration — is the `!mei_registered` no-op. The device is
//! keyed by its PCI address until it has started, then by its MAC for the
//! data-path and association hooks. Built-in only: `iwlwifi.ko` links no
//! iwlmei and behaves as Linux without `CONFIG_IWLMEI`.

extern crate alloc;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_drivers_wireless_iwlmei as iwlmei;
use narf_lib::sync::IrqSafeSpinLock;

/// `mvm->mei_registered`: the PCI address of the registered device.
static OWNER: IrqSafeSpinLock<Option<narf_bus::BusAddr>> = IrqSafeSpinLock::new(None);
/// The registered device's MAC once started (0 = none).
static OWNER_MAC: AtomicU64 = AtomicU64::new(0);
/// `mvm->mei_rfkill_blocked`, and whether the wiphy has seen it.
static RFKILL_BLOCKED: AtomicBool = AtomicBool::new(false);
static RFKILL_DIRTY: AtomicBool = AtomicBool::new(false);
/// A start deferred while CSME owned the device may retry: SAP connected
/// (`iwl_mvm_mei_sap_connected`) or CSME handed the device over (its "not
/// owner" RF-kill cleared).
static RETRY: AtomicBool = AtomicBool::new(false);
/// `iwl_mvm_mei_get_ownership` refused or timed out: CSME owns the device.
pub(super) const NOT_OWNER: &str = "CSME did not hand the Wi-Fi device over";
/// `MEI_OWNERSHIP_RETAKE_TIMEOUT_MS`: iwlmei asks again after this long.
const RETAKE_MS: u64 = 60_000;
/// `mvm->csme_conn_info` (`iwl_mvm_me_conn_status`).
static CSME_CONN: IrqSafeSpinLock<Option<iwlmei::ConnInfo>> = IrqSafeSpinLock::new(None);

fn mac_key(mac: [u8; 6]) -> u64 {
    let mut b = [0u8; 8];
    b[..6].copy_from_slice(&mac);
    // Bit 63 marks "set" so an all-zero MAC never matches "none".
    u64::from_le_bytes(b) | 1 << 63
}

fn is_owner_mac(mac: [u8; 6]) -> bool {
    OWNER_MAC.load(Ordering::Acquire) == mac_key(mac)
}

/// `mei_ops`.
struct Ops;

impl iwlmei::MeiOps for Ops {
    fn me_conn_status(&self, conn: &iwlmei::ConnInfo) {
        *CSME_CONN.lock() = Some(*conn);
    }

    /// `iwl_mvm_mei_rfkill`: "not owner" is a hard block of its own
    /// (`RFKILL_HARD_BLOCK_NOT_OWNER`), reported by the next platform step.
    fn rfkill(&self, blocked: bool, csme_taking_ownership: bool) {
        if blocked && !csme_taking_ownership {
            return;
        }
        if !blocked {
            RETRY.store(true, Ordering::Release);
        }
        RFKILL_BLOCKED.store(blocked, Ordering::Release);
        RFKILL_DIRTY.store(true, Ordering::Release);
    }

    /// `iwl_mvm_mei_roaming_forbidden` sends the vendor
    /// `ROAMING_FORBIDDEN` event; NARF has no vendor event channel.
    fn roaming_forbidden(&self, _forbidden: bool) {}

    /// `iwl_mvm_mei_sap_connected` registers a hardware that could not
    /// start while CSME owned it (`sap_connected_wk`): the deferred start
    /// (bootstrap.rs) retries.
    fn sap_connected(&self) {
        RETRY.store(true, Ordering::Release);
    }

    /// `iwl_mvm_mei_nic_stolen` shuts every interface down; here the
    /// hard block does (`narf_wireless::rfkill` disconnects on it).
    fn nic_stolen(&self) {
        RFKILL_BLOCKED.store(true, Ordering::Release);
        RFKILL_DIRTY.store(true, Ordering::Release);
    }
}

/// `iwl_mei_is_connected` (`iwl_pcie_prepare_card_hw`'s CSME test).
pub(super) fn is_connected() -> bool {
    iwlmei::is_connected()
}

/// Before an mvm device boots: `iwl_op_mode_mvm_start`'s
/// `iwl_mei_register` (once, for the first device) and
/// `iwl_mvm_mac_start`'s `iwl_mvm_mei_get_ownership`, which fails the
/// start when CSME does not hand the device over.
pub(super) async fn before_start(addr: narf_bus::BusAddr) -> Result<(), &'static str> {
    let owner = {
        let mut owner = OWNER.lock();
        if owner.is_none() && iwlmei::register(Arc::new(Ops)).is_ok() {
            *owner = Some(addr);
        }
        *owner == Some(addr)
    };
    if owner {
        iwlmei::get_ownership().await.map_err(|_| NOT_OWNER)?;
    }
    Ok(())
}

/// `iwl_op_mode_mvm_start` with `trans->csme_own`: the device is not
/// registered while CSME owns it, and `sap_connected_wk` finishes the
/// start later. Wait for SAP to connect or CSME to hand the device over
/// (iwlmei repeats the ownership request after
/// `MEI_OWNERSHIP_RETAKE_TIMEOUT_MS`), at most that long.
pub(super) async fn wait_for_owner() {
    let deadline = narf_time::Deadline::after_ms(RETAKE_MS);
    while !RETRY.swap(false, Ordering::AcqRel) && !deadline.expired() {
        narf_time::sleep_cycles(narf_time::wall::ns_to_cycles(500_000_000)).await;
    }
}

/// Whether a retry of a CSME-deferred start was signalled (test view).
#[cfg(any(test, feature = "kernel-test"))]
pub(super) fn model_take_retry() -> bool {
    RETRY.swap(false, Ordering::AcqRel)
}

/// The mei callbacks as iwlmei calls them (test view).
#[cfg(any(test, feature = "kernel-test"))]
pub(super) fn model_ops() -> Arc<dyn iwlmei::MeiOps> {
    Arc::new(Ops)
}

/// The registered device is up (`iwl_mvm_up` → `iwl_mvm_mei_device_state(true)`,
/// `iwl_mvm_mac_add_interface`'s `iwl_mei_set_nic_info`, and
/// `iwl_mvm_mei_set_sw_rfkill_state` after start).
pub(super) fn started(addr: narf_bus::BusAddr, mac: [u8; 6], hw_rfkill: bool) {
    if *OWNER.lock() != Some(addr) {
        return;
    }
    OWNER_MAC.store(mac_key(mac), Ordering::Release);
    iwlmei::set_nic_info(&mac, &mac);
    iwlmei::device_state(true);
    iwlmei::set_rfkill_state(hw_rfkill, false);
}

/// The registered device went down (`__iwl_mvm_mac_stop` →
/// `iwl_mvm_mei_device_state(false)`): a CSME takeover waiting for it is
/// confirmed now.
pub(super) fn stopped(addr: narf_bus::BusAddr) {
    if *OWNER.lock() == Some(addr) {
        iwlmei::device_state(false);
    }
}

/// The RF-kill switch of the registered device changed
/// (`iwl_mvm_mei_set_sw_rfkill_state`).
pub(super) fn hw_rfkill_changed(addr: narf_bus::BusAddr, killed: bool) {
    if *OWNER.lock() == Some(addr) {
        iwlmei::set_rfkill_state(killed, false);
    }
}

/// CSME's "not owner" RF-kill, when it changed since the last call.
pub(super) fn take_rfkill_change() -> Option<bool> {
    RFKILL_DIRTY
        .swap(false, Ordering::AcqRel)
        .then(|| RFKILL_BLOCKED.load(Ordering::Acquire))
}

/// CSME's "not owner" RF-kill.
pub(super) fn rfkill_blocked() -> bool {
    RFKILL_BLOCKED.load(Ordering::Acquire)
}

/// The netdev CSME transmits through: the station's own TX entry.
struct Netdev(fn(&[u8], narf_net::TxMeta) -> Result<(), ()>);

impl iwlmei::MeiNetdev for Netdev {
    fn xmit(&self, frame: &[u8]) {
        let _ = (self.0)(frame, narf_net::TxMeta::default());
    }
}

/// `iwl_mvm_mac_add_interface` for the station netdev: `iwl_mei_set_nic_info`
/// and `iwl_mei_set_netdev`.
pub(super) fn set_netdev(mac: [u8; 6], tx: fn(&[u8], narf_net::TxMeta) -> Result<(), ()>) {
    if !is_owner_mac(mac) {
        return;
    }
    iwlmei::set_nic_info(&mac, &mac);
    iwlmei::set_netdev(Some(Arc::new(Netdev(tx))));
}

/// `iwl_mei_rx_handler` on a received station frame: `true` when the frame
/// is CSME's alone and must not reach the stack.
pub(super) fn rx_consumed(mac: [u8; 6], frame: &[u8]) -> bool {
    is_owner_mac(mac) && iwlmei::rx_filter(frame) == iwlmei::RxHandlerResult::Consumed
}

/// `iwl_mvm_mei_tx_copy_to_csme` on a transmitted data frame (the
/// Ethernet frame before 802.11 encapsulation: same addresses and
/// payload `iwl_mei_tx_copy_to_csme` rebuilds from the 802.11 one).
pub(super) fn tx_copy(mac: [u8; 6], frame: &[u8]) {
    if is_owner_mac(mac) {
        iwlmei::tx_copy_to_csme(frame);
    }
}

/// `iwl_mvm_mei_host_associated`: the SSID, BSSID and channel, the
/// pairwise suite type (0 open) and the AKM suite type (0 open). A
/// suite iwlmei has no value for (`default:` arms) sends nothing.
pub(super) fn associated(
    mac: [u8; 6],
    ssid: &[u8],
    bssid: [u8; 6],
    channel: u8,
    pairwise_suite: u8,
    akm_suite: u8,
) {
    if !is_owner_mac(mac) || ssid.len() > 32 {
        return;
    }
    let pairwise_cipher = match pairwise_suite {
        2 => iwlmei::cipher::TKIP,
        4 => iwlmei::cipher::CCMP,
        8 => iwlmei::cipher::GCMP,
        9 => iwlmei::cipher::GCMP_256,
        0 => iwlmei::cipher::NONE,
        _ => return,
    };
    let auth_mode = match akm_suite {
        8 => iwlmei::akm::SAE,
        2 => iwlmei::akm::RSNA_PSK,
        1 => iwlmei::akm::RSNA,
        0 => iwlmei::akm::OPEN,
        // "auth method / AKM not supported" (FT, SHA-256 variants, ...).
        _ => return,
    };
    let mut conn = iwlmei::ConnInfo {
        ssid_len: ssid.len() as u8,
        channel,
        pairwise_cipher,
        auth_mode,
        bssid,
        ..iwlmei::ConnInfo::default()
    };
    conn.ssid[..ssid.len()].copy_from_slice(ssid);
    // "TODO: add support for collocated AP data": Linux passes NULL.
    iwlmei::host_associated(&conn, None);
}

/// The SSID of the Gen2 join in flight (`vif->cfg.ssid` at association).
static JOIN_SSID: IrqSafeSpinLock<Option<([u8; 6], alloc::vec::Vec<u8>)>> =
    IrqSafeSpinLock::new(None);

/// A Gen2 station join began for `ssid`.
pub(super) fn join_started(mac: [u8; 6], ssid: &[u8]) {
    if is_owner_mac(mac) {
        *JOIN_SSID.lock() = Some((mac, ssid.to_vec()));
    }
}

/// The Gen2 join's port opened: [`associated`] with the SSID it started for.
pub(super) fn joined(mac: [u8; 6], bssid: [u8; 6], channel: u8, pairwise: u8, akm: u8) {
    let ssid = match JOIN_SSID.lock().as_ref() {
        Some((m, ssid)) if *m == mac => ssid.clone(),
        _ => return,
    };
    associated(mac, &ssid, bssid, channel, pairwise, akm);
}

/// `iwl_mvm_mei_host_disassociated`.
pub(super) fn disassociated(mac: [u8; 6]) {
    if is_owner_mac(mac) {
        iwlmei::host_disassociated();
    }
}

/// `iwl_mvm_update_mcc`'s `iwl_mei_set_country_code` with the applied
/// two-letter code.
pub(super) fn set_country(country: [u8; 2]) {
    if OWNER.lock().is_some() {
        iwlmei::set_country_code(u16::from_be_bytes(country));
    }
}

/// `iwl_mvm_sar_select_profile`'s `iwl_mei_set_power_limit`: the first
/// ten `__le16` of the per-chain table.
pub(super) fn set_power_limit(table: &[u16; 10]) {
    if OWNER.lock().is_some() {
        iwlmei::set_power_limit(table);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "mei_tests.rs"]
mod tests;
