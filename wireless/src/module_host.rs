// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Native wireless family host (family `WIFI`, version 2).
//!
//! The cfg80211 glue that makes Wi-Fi `.ko` datapaths work. A loadable
//! driver owns its probe device, its chip and its station state machine
//! (including the supplicant, as ath11k's in-driver SME does); the native side
//! owns the 802.11 control plane — the wiphy record nl80211 renders and the
//! [`WirelessNetIface`] shell nl80211 drives — and the per-session event
//! channel to the module. Frames never pass through the host: they flow
//! through the module's netdev (`narf_netif_register_with_context` /
//! `narf_netif_rx`), which the netif bridge names `wlan%d` for a device with a
//! wireless session.
//!
//! ## Protocol
//!
//! Module → native, through `narf_wireless_submit` + `narf_wireless_poll`
//! (every opcode completes synchronously at submit; the poll only collects
//! the reply and frees the operation slot):
//!
//! | Opcode | Request | Reply |
//! |---|---|---|
//! | `REGISTER_WIPHY` | wiphy record bound to the module's netdev (see [`decode_register_wiphy`]) | wiphy index u32 |
//! | `SCAN_RESULT` | one BSS and its IEs ([`decode_scan_result`]) | empty |
//! | `SCAN_DONE` | status i32 (0, or a negative errno for an aborted scan) | empty |
//! | `CONNECT_RESULT` | 802.11 status, BSSID, frequency ([`decode_connect_result`]) | empty |
//! | `DISCONNECTED` | reason u16, locally-generated u8, reserved u8 | empty |
//! | `CONTROL_PORT_RX` | src, proto, unencrypted, PDU (`FLAG_EXTERNAL_SME` only) | empty |
//! | `CQM` | RSSI crossing (`ext::CQM_RSSI`) or beacon loss ([`crate::module_wire`]) | empty |
//! | `CHANNEL_SWITCH` | the associated station's channel switch (announced / done) | empty |
//! | `MICHAEL_MIC_FAILURE` | source, group, key index | empty |
//! | `STATION_INFO` / `SURVEY` | the AP station record / survey (`ext::STATION_STATS`) | empty |
//! | `TX_POWER` | the link's TX power in dBm (`ext::TX_POWER`) | empty |
//! | `WOWLAN_SUPPORT` / `GTK_REKEY` / `WOWLAN_WAKEUP` | `wiphy->wowlan`; a D3 rekey's replay counter; the WoWLAN wake reason (`cfg80211_report_wowlan_wakeup`) (`ext::WOWLAN`) | empty |
//! | `RFKILL` | the radio's hardware kill state (`wiphy_rfkill_set_hw_state`) | empty |
//! | `SCHED_SCAN_SUPPORT` / `SCHED_SCAN_RESULT` / `SCHED_SCAN_RESULTS` / `SCHED_SCAN_STOPPED` | the scheduled-scan limits; one found BSS; publish them (`cfg80211_sched_scan_results`); the module ended the scan (`ext::SCHED_SCAN`) | empty |
//!
//! Native → module, through the session's event callback (registered by
//! `narf_wireless_open_with_event`; the callback's return is the module's
//! acceptance, the outcome arrives later as one of the reports above):
//!
//! | Event | Payload |
//! |---|---|
//! | `SCAN_REQUEST` | [`encode_scan_request`] |
//! | `CONNECT` | [`encode_connect`] — Open, a PSK/PMK, or an SAE password |
//! | `DISCONNECT` | reason u16, reserved u16 |
//! | `SCAN_ABORT` | empty |
//! | `SET_IFTYPE` | iftype u32 (2 station, 6 monitor, 8 P2P client); a synchronous mode change, refused while associated, scanning, or up; P2P GO (9) and P2P device (10) are refused — GO needs the AP owner, DEVICE is a control-only interface, never a mode of this netdev |
//! | `SET_MONITOR_CHANNEL` | frequency u32, width u32, center1 u32, center2 u32 (nl80211 width values); retained while down, capture starts on admin-UP |
//! | `SET_POWER_SAVE` | enabled u8, reserved u8[3]; only with `FLAG_POWER_SAVE` |
//! | `ADD_KEY` / `DEL_KEY` / `SET_AUTHORIZED` / `CONTROL_PORT_TX` | key, key id, port and EAPOL records; only with `FLAG_EXTERNAL_SME` |
//! | `SET_CQM_RSSI` | one RSSI threshold and its hysteresis, or disabled; only with `ext::CQM_RSSI` |
//! | `SET_TX_POWER` | the user TX power limit in dBm, or automatic; only with `ext::TX_POWER` |
//! | `SET_WOWLAN` / `SET_REKEY_DATA` | the WoWLAN triggers, patterns and net-detect request; the GTK rekey material; only with `ext::WOWLAN` |
//! | `ROAM` | [`encode_connect`] for another BSS of the associated ESS; only with `ext::ROAM` |
//! | `SCHED_SCAN_START` / `SCHED_SCAN_STOP` | the parsed scheduled-scan request; empty; only with `ext::SCHED_SCAN` |
//! | `AP_START` / `AP_STOP` / `AP_SET_BEACON` / `AP_ADD_STA` / `AP_SET_STA` / `AP_DEL_STA` / `AP_ADD_KEY` / `AP_DEL_KEY` / `AP_DEFAULT_KEY` / `AP_MGMT_TX` / `AP_REGISTER_FRAME` / `AP_CONTROL_TX` | [`crate::module_wire`] AP records (each starting with the shell's `seq u64`); only with `ext::AP` — each completes as [`OP_AP_RESULT`] and native AP receive events arrive as [`OP_AP_EVENT`] |
//!
//! The records from `CQM` on are [`crate::module_wire`]'s, which the
//! kernel-free module build compiles too. Their capability bits ride the
//! `REGISTER_WIPHY` extension word (`module_wire::FLAG_EXTENDED`).
//!
//! The shell advertises the module's SME offloads (`flags`), so nl80211's
//! CONNECT hands a PSK (`NL80211_ATTR_PMK`) or SAE password straight to
//! [`WirelessNetIface::associate`] and through `CONNECT` to the module's
//! supplicant — the same split as a FullMAC driver. A module with
//! `FLAG_EXTERNAL_SME` also takes a `CONNECT` whose handshake userspace
//! runs (`SecurityConfig::External`: 802.1X, FT, OWE), with the keys, port
//! authorization and EAPOL carried as events and `CONTROL_PORT_RX`. The
//! frame-level userspace MLME (AUTHENTICATE/ASSOCIATE) is not carried.
//!
//! A module that advertises MONITOR (mode bit 4, `mt76.ko`) also answers
//! `SET_IFTYPE` / `SET_MONITOR_CHANNEL`. The shell's
//! `validate_monitor_flags` refuses any explicitly supplied MONITOR_FLAGS
//! mask — the built-in mt76 default, so ACTIVE/injection, error-frame and
//! cooked/control requests never reach the module; absent flags select the
//! passive raw OTHER_BSS/CONTROL profile. Capture itself stays in the
//! module over the `narf_netif_monitor_*` KABI exports, whose kernel-side
//! token enforces the generation / namespace / mode-rebind rules.
//!
//! A module that advertises P2P (mode bit 8, `mt76.ko`) also answers
//! `SET_IFTYPE` to P2P client (8), which the module runs as a station role:
//! the join carries the P2P network flag into the retained boot owner, so
//! the BSS-basic record retargets to `CONNECTION_P2P_CLIENT` exactly as
//! built in. The shell renders the P2P device/client/GO interface types
//! from the mode bit (the trait default) and the one built-in interface
//! combination (at most two STATION|P2P_CLIENT, one AP|P2P_GO, one
//! P2P_DEVICE, three interfaces on one channel); a second interface is
//! refused because the module supports no virtual interfaces, and NoA
//! offload stays unadvertised (`supports_p2p_go_power_save` is false), so
//! a NoA request never reaches the module. No new event or opcode is needed
//! for P2P: the mode change rides `SET_IFTYPE` and the join rides `CONNECT`.
//!
//! A module that advertises AP (mode bit 2, `mt76.ko`) also answers
//! `SET_IFTYPE` to AP (3), which the module runs as its native AP owner:
//! the START carries the beacon template and crypto/control-port settings,
//! stations and keys ride the AP events, and the module's AP data step
//! feeds Ethernet frames and `ApRxEvent` reports back. The shell renders
//! the AP interface type from the mode bit (the trait default) and the one
//! built-in interface combination (the same combination as P2P advertises);
//! a second interface is refused because the module supports no virtual
//! interfaces. The auth/assoc state machine stays userspace (hostapd): the
//! driver exposes the AP control plane and hostapd drives auth/assoc via
//! nl80211, exactly as the built-in AP does. Each AP event carries the
//! shell's `seq u64` and completes as `OP_AP_RESULT`; the shell keeps the
//! AP state (started, peers, frame registrations, control port) and the
//! retained event authority for `OP_AP_EVENT` delivery, which requires
//! administrative UP, as the built-in delivery does. AP GET_STATION returns
//! the built-in default record for known peers (no measured station
//! fields), and `key_sequence_ap_async` stays unsupported (no wire op). P2P
//! GO (9) stays refused: it needs the AP owner plus P2P device/ROC, which
//! the module does not carry.
//!
//! Lifetime rules (same contract as every `module_wireless::Host`): hosts
//! are kernel-resident — no hook points into unloadable text. The module's
//! event callback is stored in the session, invoked only through the bus
//! call gate (which pins the live module and enters its effective domain),
//! and forgotten when the session closes or the device is retired. Requests
//! and replies are bounded copies (`MAX_REQUEST` / `MAX_REPLY`); no Rust
//! object, firmware pointer, DMA pointer or future crosses the boundary.
//!
//! Perf class: no hot path — bring-up, scan, connect and link-loss rates.

use crate::{
    ap_control::{self, ApEventAuthority},
    iface::{HwCaps, WirelessBand, WirelessIfaceInfo, WirelessModes},
    module_wire as wire, registry,
    scan::{BssInfo, BssSecurity, ScanRequest},
    ApConfig, ApStartSettings, AssociateRequest, ControlPort, ControlPortTxRequest,
    InterfaceCombination, InterfaceTypeLimit, MgmtTxRequest, OwnedKey, SecurityConfig,
    StationConfig, StationInfo, WirelessConfig, WirelessError, WirelessNetIface,
};
use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::{
    future::Future,
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering},
    task::{Context, Poll, Waker},
};
use narf_bus::{BusDevice, BusDeviceCap, ModuleWirelessEventFn};
use narf_capabilities::{Cap, CapError, CapOp, Write};
use narf_ipc::{Consumer, Producer};
use narf_lib::tcb_arena::TcbArc;
use narf_lib::{
    mutex::Mutex,
    sync::{IrqSafeSpinLock, SharedRegistryLock},
};
use narf_net::{Frame, Interface, RX_RING_N, TX_RING_N};

/// Family id for the generic Wi-Fi protocol: ASCII `"wifi"`. Distinct from
/// the mt76 private family (`0x6d74_3736`, `"mt76"`); `register` refuses a
/// second host for the same family, so the two hosts coexist.
pub const FAMILY_WIFI: u32 = 0x7769_6669;
/// Protocol version. Extended by bumping the version, never by silently
/// repurposing an opcode. Version 2 binds the wiphy to the module's netdev
/// and carries the station control plane.
pub const VERSION: u32 = 2;

/// Module → native opcodes.
pub const OP_REGISTER_WIPHY: u32 = 0x01;
pub const OP_SCAN_RESULT: u32 = 0x02;
pub const OP_SCAN_DONE: u32 = 0x03;
pub const OP_CONNECT_RESULT: u32 = 0x04;
pub const OP_DISCONNECTED: u32 = 0x05;
/// A received control-port frame for nl80211's connection owner
/// (`cfg80211_rx_control_port`): `src[6] | proto u16 (BE, as on the wire)
/// | unencrypted u8 | reserved u8 | pdu` (the payload after the Ethernet
/// header). Only on a session whose wiphy set [`FLAG_EXTERNAL_SME`].
pub const OP_CONTROL_PORT_RX: u32 = 0x06;

/// Native → module events (a separate namespace from the opcodes).
pub const EVENT_SCAN_REQUEST: u32 = 0x01;
pub const EVENT_CONNECT: u32 = 0x02;
pub const EVENT_DISCONNECT: u32 = 0x03;
pub const EVENT_SCAN_ABORT: u32 = 0x04;
/// Synchronous mode change: iftype u32 (`NL80211_IFTYPE_STATION` = 2,
/// `NL80211_IFTYPE_MONITOR` = 6, `NL80211_IFTYPE_P2P_CLIENT` = 8). The module
/// validates its own state and switches the netdev's link representation;
/// the shell updates its `current_iftype` only on acceptance. P2P GO (9)
/// and P2P device (10) are refused by the shell: GO needs the AP owner,
/// DEVICE is a control-only interface, never a mode of this netdev.
pub const EVENT_SET_IFTYPE: u32 = 0x05;
/// Monitor channel selection: frequency u32, width u32, center1 u32,
/// center2 u32 (little-endian, nl80211 width values). The module validates
/// the channel against its radio and the current regulatory domain and
/// retains it while down; capture starts on admin-UP.
pub const EVENT_SET_MONITOR_CHANNEL: u32 = 0x06;
/// `ieee80211_set_power_mgmt`: enabled u8 (0 or 1), reserved u8[3]. Sent
/// only to a module that advertised [`FLAG_POWER_SAVE`]; its return is
/// the acceptance, the module applies the change asynchronously.
pub const EVENT_SET_POWER_SAVE: u32 = 0x07;
/// nl80211 NEW_KEY (`ieee80211_add_key`), see [`encode_add_key`].
pub const EVENT_ADD_KEY: u32 = 0x08;
/// nl80211 DEL_KEY: `idx u8 | pairwise u8 | has_peer u8 | reserved u8 |
/// peer[6]`.
pub const EVENT_DEL_KEY: u32 = 0x09;
/// nl80211 SET_STATION AUTHORIZED for the AP: `peer[6] | authorized u8 |
/// reserved u8`.
pub const EVENT_SET_AUTHORIZED: u32 = 0x0a;
/// nl80211 CONTROL_PORT_FRAME: `dest[6] | proto u16 (BE) | no_encrypt u8 |
/// reserved u8 | pdu`.
pub const EVENT_CONTROL_PORT_TX: u32 = 0x0b;

/// `REGISTER_WIPHY` flags: the module's SME offloads and scan features.
/// The module runs the WPA2 4-way handshake from a supplied PMK.
pub const FLAG_PSK_OFFLOAD: u8 = 0x01;
/// The module runs WPA3-SAE from a supplied password.
pub const FLAG_SAE_OFFLOAD: u8 = 0x02;
/// The module reports link loss and local teardown as `DISCONNECTED`.
pub const FLAG_REPORTS_DISCONNECT: u8 = 0x04;
/// The module's firmware scans from a random source address
/// (`NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR`; ath11k sets it when firmware
/// has `WMI_TLV_SERVICE_SPOOF_MAC_SUPPORT`). Only then does the shell
/// accept `NL80211_SCAN_FLAG_RANDOM_ADDR` and put the address in
/// `SCAN_REQUEST`.
pub const FLAG_SCAN_RANDOM_MAC: u8 = 0x08;
/// The module carries station power save (mac80211 `SUPPORTS_PS`, as
/// ath11k sets it, mac.c:10508): nl80211 `SET/GET_POWER_SAVE` work, the
/// default is on (`WIPHY_FLAG_PS_ON_BY_DEFAULT`, net/wireless/core.c:559)
/// and a change reaches the module as `SET_POWER_SAVE`.
pub const FLAG_POWER_SAVE: u8 = 0x10;
/// The module runs a `CONNECT` without its own handshake for a userspace
/// supplicant (`SecurityConfig::External`: WPA2/WPA3-Enterprise, FT,
/// OWE...): the shell reports `supports_external_supplicant`, nl80211 then
/// offers NEW_KEY / DEL_KEY / SET_STATION / CONTROL_PORT_FRAME and
/// `CONTROL_PORT_OVER_NL80211`, and those reach the module as `ADD_KEY`,
/// `DEL_KEY`, `SET_AUTHORIZED` and `CONTROL_PORT_TX`; received EAPOL comes
/// back as `CONTROL_PORT_RX`. The cfg80211 SME + mac80211 split for a
/// connect-based driver; the frame-level userspace MLME
/// (AUTHENTICATE/ASSOCIATE) is still not carried.
pub const FLAG_EXTERNAL_SME: u8 = 0x20;
/// An `ext_flags u32` ([`crate::module_wire::ext`]) follows the band list.
pub const FLAG_EXTENDED: u8 = crate::module_wire::FLAG_EXTENDED;
const KNOWN_FLAGS: u8 = FLAG_PSK_OFFLOAD
    | FLAG_SAE_OFFLOAD
    | FLAG_REPORTS_DISCONNECT
    | FLAG_SCAN_RANDOM_MAC
    | FLAG_POWER_SAVE
    | FLAG_EXTERNAL_SME
    | FLAG_EXTENDED;

/// `SCAN_REQUEST` flag bits.
/// Active scan (probe requests).
pub const SCAN_FLAG_ACTIVE: u8 = 0x01;
/// `NL80211_SCAN_FLAG_COLOCATED_6GHZ`: scan non-PSC 6 GHz channels only
/// after an RNR names them. A hint; a module that does not read it scans
/// as before.
pub const SCAN_FLAG_COLOCATED_6GHZ: u8 = 0x02;
/// `NL80211_SCAN_FLAG_RANDOM_ADDR`: `addr[6] | mask[6]` follow the IEs.
/// Sent only to a module that advertised [`FLAG_SCAN_RANDOM_MAC`].
pub const SCAN_FLAG_RANDOM_ADDR: u8 = 0x04;

/// `CONNECT` security selector.
pub const SECURITY_OPEN: u8 = 0;
/// `secret` is the 32-byte PMK (WPA2-PSK).
pub const SECURITY_PSK: u8 = 1;
/// `secret` is the SAE password (WPA3-Personal), 1..=63 bytes... or longer:
/// SAE passwords are not bounded by the WPA2 passphrase rule.
pub const SECURITY_SAE: u8 = 2;
/// No in-module handshake (`SecurityConfig::External`); `secret` is the
/// 8-byte [`encode_external_security`] record and `ie` userspace's
/// elements (RSNE / RSNXE / ...). Only with [`FLAG_EXTERNAL_SME`].
pub const SECURITY_EXTERNAL: u8 = 3;

/// Wire limits. Ciphers must be distinct known suites, so their count is
/// bounded by [`KNOWN_CIPHERS`]: all nine of ath11k's `cipher_suites[]`
/// (mac.c `__ath11k_mac_register`) fit.
const MAX_CIPHERS: usize = KNOWN_CIPHERS.len();
const MAX_BANDS: usize = 3;
const MAX_CHANNELS_PER_BAND: usize = 64;
const MAX_CHANNEL_NUMBER: u32 = 233;
const MAX_SCAN_SSIDS: u8 = 16;
const MAX_SCAN_IE_LEN: u16 = 2048;
const MAX_SSID: usize = 32;
const MAX_BSS_IES: usize = 2048;
const MAX_SAE_PASSWORD: usize = 256;
/// Scan results a single scan keeps; a module flooding results past this is
/// refused rather than grown without bound.
const MAX_SCAN_RESULTS: usize = 256;

/// How long a shell operation waits for the module's report.
const SCAN_TIMEOUT_MS: u64 = 15_000;
/// SAE plus the 4-way handshake on a slow AP takes seconds.
const CONNECT_TIMEOUT_MS: u64 = 20_000;
const DISCONNECT_TIMEOUT_MS: u64 = 3_000;
/// An AP operation is one firmware command round-trip (START/STOP/BEACON,
/// station, key, TX), like a disconnect.
const AP_TIMEOUT_MS: u64 = 3_000;
/// Re-check cadence while waiting for a report.
const WAIT_SLICE_MS: u64 = 10;

/// Stable wiphy ids minted by this host live in this range so they can
/// never collide with the builtin drivers' FNV-1a(name) ids, and never
/// overlap the control-wdev space (bit 63).
const MODULE_WIPHY_ID_BASE: u64 = 1 << 62;

static SESSIONS: SharedRegistryLock<Vec<Arc<Session>>> = SharedRegistryLock::new(Vec::new());
static NEXT_OPERATION: AtomicU64 = AtomicU64::new(1);
static NEXT_WIPHY: AtomicU64 = AtomicU64::new(0);
/// Serialises wiphy registration (name check + `registry::register`) so two
/// concurrent `REGISTER_WIPHY` submissions can never publish the same name.
static REGISTER_GUARD: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());

/// Cipher suites a module may advertise.
const KNOWN_CIPHERS: &[u32] = &[
    // `WLAN_CIPHER_SUITE_WEP40` / `_WEP104` (iwlwifi lists both).
    0x000f_ac01,
    0x000f_ac05,
    crate::CIPHER_SUITE_TKIP,
    crate::CIPHER_SUITE_CCMP,
    crate::CIPHER_SUITE_AES_CMAC,
    crate::CIPHER_SUITE_GCMP,
    crate::CIPHER_SUITE_GCMP_256,
    crate::CIPHER_SUITE_CCMP_256,
    crate::CIPHER_SUITE_BIP_GMAC_128,
    crate::CIPHER_SUITE_BIP_GMAC_256,
    crate::CIPHER_SUITE_BIP_CMAC_256,
];

static HOST: narf_bus::module_wireless::Host = narf_bus::module_wireless::Host {
    family: FAMILY_WIFI,
    version: VERSION,
    open,
    submit,
    poll,
    cancel,
    close,
};

#[path = "module_host_tests.rs"]
mod tests;

/// Register the generic Wi-Fi family host. Called from
/// [`crate::register_initcalls`] at boot, before any module can load.
pub fn register() {
    let _ = narf_bus::module_wireless::register(&HOST);
}

/// A module's event acceptance as the trait's positive errno.
fn event_errno(rc: i32) -> Result<(), i32> {
    match rc {
        0 => Ok(()),
        rc => Err(rc.saturating_abs()),
    }
}

/// Deliver one native→module event to a session's callback. Returns
/// `-EOPNOTSUPP` for an unknown event, `-EMSGSIZE` for an over-bounded
/// payload, and `-ENODEV` when the session is unknown, closed, revoked, or
/// was opened without an event callback. Otherwise the callback's return:
/// whether the module accepted the event.
pub fn deliver_event(session_id: u64, event: u32, payload: &[u8]) -> i32 {
    if !matches!(
        event,
        EVENT_SCAN_REQUEST
            | EVENT_CONNECT
            | EVENT_DISCONNECT
            | EVENT_SCAN_ABORT
            | EVENT_SET_IFTYPE
            | EVENT_SET_MONITOR_CHANNEL
            | EVENT_SET_POWER_SAVE
            | EVENT_ADD_KEY
            | EVENT_DEL_KEY
            | EVENT_SET_AUTHORIZED
            | EVENT_CONTROL_PORT_TX
            | wire::EVENT_SET_CQM_RSSI
            | wire::EVENT_SET_TX_POWER
            | wire::EVENT_SET_WOWLAN
            | wire::EVENT_SET_REKEY_DATA
            | wire::EVENT_ROAM
            | wire::EVENT_SCHED_SCAN_START
            | wire::EVENT_SCHED_SCAN_STOP
            | wire::EVENT_AP_START
            | wire::EVENT_AP_STOP
            | wire::EVENT_AP_SET_BEACON
            | wire::EVENT_AP_ADD_STA
            | wire::EVENT_AP_SET_STA
            | wire::EVENT_AP_DEL_STA
            | wire::EVENT_AP_ADD_KEY
            | wire::EVENT_AP_DEL_KEY
            | wire::EVENT_AP_DEFAULT_KEY
            | wire::EVENT_AP_MGMT_TX
            | wire::EVENT_AP_REGISTER_FRAME
            | wire::EVENT_AP_CONTROL_TX
    ) {
        return -95;
    }
    if payload.len() > narf_bus::module_wireless::MAX_REQUEST {
        return -90;
    }
    let session = match session(session_id) {
        Ok(session) => session,
        Err(error) => return error,
    };
    if session.current().is_err() {
        return -19;
    }
    let Some(callback) = session.event else {
        return -19;
    };
    narf_bus::call_module_wireless_event(session.owner, callback, session.token, event, payload)
}

/// Native work behind one submitted operation. Every v2 opcode completes at
/// submit, so `future` is `None`; the slot keeps the shape that cancellation
/// and close already handle.
type NativeWork = Pin<Box<dyn Future<Output = Result<Vec<u8>, i32>> + Send>>;
struct Operation {
    id: u64,
    started: bool,
    cancelled: bool,
    future: Option<NativeWork>,
    result: Option<Result<Vec<u8>, i32>>,
}
impl Operation {
    fn advance(&mut self, cx: &mut Context<'_>) {
        if let Some(future) = self.future.as_mut() {
            self.started = true;
            if let Poll::Ready(result) = future.as_mut().poll(cx) {
                self.future = None;
                self.result = Some(if self.cancelled && result.is_ok() {
                    Err(-114)
                } else {
                    result
                });
            }
        }
    }
    fn request_cancel(&mut self) {
        self.cancelled = true;
        if !self.started {
            self.future = None;
            self.result = Some(Err(-125));
        }
    }
}

struct Session {
    id: u64,
    owner: u64,
    token: u64,
    cap: Cap<BusDeviceCap, Write>,
    closed: AtomicBool,
    /// Per-session event callback from `narf_wireless_open_with_event`.
    /// `None` for plain-open sessions. Immutable after `open`.
    event: Option<ModuleWirelessEventFn>,
    operation: Mutex<Option<Operation>>,
    /// Published wiphy shell, if this session completed `REGISTER_WIPHY`.
    wiphy: IrqSafeSpinLock<Option<TcbArc<ModuleWiphy>>>,
}

struct Current;
impl CapOp<BusDeviceCap, Write> for Current {
    type Output = ();
    fn execute(self, _: &Cap<BusDeviceCap, Write>) -> Result<(), CapError> {
        Ok(())
    }
}
impl Session {
    fn current(&self) -> Result<(), i32> {
        if self.closed.load(Ordering::Acquire) {
            return Err(-19);
        }
        self.cap.invoke(Current).map_err(|_| -19)
    }
}

fn session(id: u64) -> Result<Arc<Session>, i32> {
    SESSIONS
        .lock()
        .iter()
        .find(|s| s.id == id)
        .cloned()
        .ok_or(-19)
}

/// The scheduled scan as the shell sees it (`rdev->sched_scan_req`, legacy
/// request id 0 only).
#[derive(Default)]
struct SchedScan {
    /// `SCHED_SCAN_SUPPORT`, reported once, and its pass-all flag.
    support: Option<crate::SchedScanSupport>,
    pass_all: bool,
    /// A request the module accepted and has not ended.
    running: bool,
    /// BSSs reported since the last `SCHED_SCAN_RESULTS`.
    results: Vec<(BssInfo, Vec<u8>)>,
}

/// One BSS the module reported, with its IEs for
/// [`WirelessNetIface::scan_information_elements`].
#[derive(Clone, Debug)]
struct Bss {
    info: BssInfo,
    ies: Vec<u8>,
}

/// The scan a shell `scan()` is waiting on.
#[derive(Default)]
struct PendingScan {
    results: Vec<BssInfo>,
    done: Option<i32>,
}

/// What a shell `associate()` / `disassociate()` is waiting on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pending {
    Idle,
    Connect,
    Connected,
    Refused(u16),
    Disconnect,
    Disconnected,
}

/// One AP operation the shell is waiting to complete (`OP_AP_RESULT`).
/// `result` is `(status, ack)` once the report arrived; `None` while
/// waiting. Only one AP operation is in flight at a time — nl80211
/// serializes AP controls through the authority reservation, and the shell
/// refuses a second one with `Busy`.
#[derive(Clone, Copy, PartialEq, Eq)]
struct ApPending {
    seq: u64,
    op: u32,
    result: Option<(i32, bool)>,
}

struct ShellState {
    bssid: Option<[u8; 6]>,
    scan: Option<PendingScan>,
    /// Every BSS reported since registration, newest per BSSID.
    bss: Vec<Bss>,
    pending: Pending,
    /// The in-flight AP operation, if any.
    ap: Option<ApPending>,
}

/// The AP the shell runs (only with `ext::AP`): started state, known
/// peers, frame registrations, the control port the START carried, and
/// the retained event authority for `OP_AP_EVENT` delivery. Peers are
/// learned from the shell's own add/del_station calls — the driver never
/// spontaneously reports associations; assoc arrives as a Management
/// `ApRxEvent` delivered to hostapd, which then calls NEW_STATION.
#[derive(Default)]
struct ApState {
    started: bool,
    peers: Vec<[u8; 6]>,
    registrations: Vec<(u16, Vec<u8>)>,
    control_port: Option<ControlPort>,
    event_authority: Option<ApEventAuthority>,
    /// Completion sequence minted per AP operation.
    seq: u64,
}

/// Native wiphy shell for one module session: the cfg80211-visible side of
/// the module's radio. It carries the bands/modes/caps/ciphers and SME
/// offloads the module advertised into nl80211, turns nl80211's scan,
/// connect and disconnect into events, and the module's reports back into
/// results, carrier and nl80211 notifications. Its name is the module's
/// netdev's, which is how nl80211 resolves one to the other.
pub struct ModuleWiphy {
    name: String,
    mac: [u8; 6],
    wiphy_id: u64,
    session_id: u64,
    flags: u8,
    max_scan_ssids: u8,
    max_scan_ie_len: u16,
    /// Current `NL80211_IFTYPE_*` (station = 2 until a `SET_IFTYPE` the
    /// module accepted moves it). The shell's SET_WIPHY gates monitor
    /// channel selection on this value.
    iftype: AtomicU32,
    info: IrqSafeSpinLock<WirelessIfaceInfo>,
    /// Validated cipher suites, leaked once at registration so
    /// `cipher_suites()` can return the `&'static [u32]` the trait requires
    /// (one small slice per probe device for the process lifetime).
    ciphers: &'static [u32],
    connected: AtomicBool,
    /// `REGISTER_WIPHY`'s extension word ([`wire::ext`]); 0 without
    /// `FLAG_EXTENDED`.
    ext: u32,
    /// The module's last `STATION_INFO` and when it arrived (monotonic ms).
    station: IrqSafeSpinLock<Option<(wire::StationRecord, u64)>>,
    /// The module's last `SURVEY`.
    survey: IrqSafeSpinLock<Vec<crate::SurveyInfo>>,
    /// The module's last `TX_POWER` (dBm; `i32::MIN` none).
    tx_power: AtomicI32,
    /// The module's `WOWLAN_SUPPORT`, once reported.
    wowlan: IrqSafeSpinLock<Option<wire::WowlanCapability>>,
    /// The configuration the module accepted (`wiphy->wowlan_config`).
    wowlan_config: IrqSafeSpinLock<Option<crate::WowlanConfig>>,
    /// The scheduled scan (`ext::SCHED_SCAN`).
    sched: IrqSafeSpinLock<SchedScan>,
    /// The AP control serial: `reserve_ap_control` hands the nl80211 AP
    /// authority its exclusive reservation, exactly as the built-in iface's
    /// `ExclusiveControl` does.
    ap_serial: Arc<ap_control::ExclusiveControl>,
    /// AP authority generation, starting at 1 and bumped on every accepted
    /// `SET_IFTYPE` into AP (the module mints its own grant per generation).
    ap_generation: AtomicU64,
    /// The AP the shell runs (only with `ext::AP`).
    ap: IrqSafeSpinLock<ApState>,
    state: IrqSafeSpinLock<ShellState>,
    rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
    tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
}

impl ModuleWiphy {
    fn set_carrier(&self, up: bool) {
        self.connected.store(up, Ordering::Release);
        let _ = narf_net::iface::set_link_metadata(&self.name, up, None, None);
    }

    /// Wait until `done` holds or `timeout_ms` passes; `true` if it held.
    async fn wait_for(&self, timeout_ms: u64, mut done: impl FnMut(&ShellState) -> bool) -> bool {
        let deadline = narf_time::Deadline::after_ms(timeout_ms);
        loop {
            if done(&self.state.lock()) {
                return true;
            }
            if deadline.expired() {
                return false;
            }
            narf_time::sleep_ms(WAIT_SLICE_MS).await;
        }
    }

    fn report_scan_result(&self, bss: Bss) -> Result<(), i32> {
        let mut state = self.state.lock();
        if let Some(scan) = state.scan.as_mut() {
            if scan.done.is_none() {
                if scan.results.len() >= MAX_SCAN_RESULTS {
                    return Err(-28);
                }
                scan.results.retain(|r| r.bssid != bss.info.bssid);
                scan.results.push(bss.info.clone());
            }
        }
        // Driver-initiated scans (an in-driver autoconnect) feed the table
        // too, so a later CONNECT's IEs are known either way.
        state.bss.retain(|b| b.info.bssid != bss.info.bssid);
        if state.bss.len() >= MAX_SCAN_RESULTS {
            state.bss.remove(0);
        }
        state.bss.push(bss);
        Ok(())
    }

    fn report_scan_done(&self, status: i32) {
        if let Some(scan) = self.state.lock().scan.as_mut() {
            scan.done.get_or_insert(status);
        }
    }

    fn report_connect(&self, status: u16, bssid: [u8; 6]) {
        let mut state = self.state.lock();
        if status == 0 {
            state.bssid = Some(bssid);
            if state.pending == Pending::Connect {
                state.pending = Pending::Connected;
            }
            drop(state);
            self.set_carrier(true);
        } else if state.pending == Pending::Connect {
            state.pending = Pending::Refused(status);
        }
    }

    fn report_disconnect(&self, reason: u16, local: bool) {
        let (was_connected, requested) = {
            let mut state = self.state.lock();
            let requested = state.pending == Pending::Disconnect;
            if requested {
                state.pending = Pending::Disconnected;
            }
            let was = state.bssid.take().is_some();
            (was, requested)
        };
        *self.station.lock() = None;
        self.tx_power.store(i32::MIN, Ordering::Release);
        self.set_carrier(false);
        // A link loss the SME did not ask for is reported to nl80211 the way
        // cfg80211_disconnected does; a requested one completes the SME's own
        // DISCONNECT, which nl80211 reports itself.
        if was_connected && !requested {
            crate::nl80211::notify_disconnect(&self.name, reason, !local);
        }
    }

    /// The extension reports describe the current association: refused
    /// (`-ENOTCONN`) without one.
    fn associated(&self) -> Result<(), i32> {
        if self.state.lock().bssid.is_some() {
            Ok(())
        } else {
            Err(-107)
        }
    }

    /// `ieee80211_cqm_rssi_notify` / `ieee80211_cqm_beacon_loss_notify`.
    fn report_cqm(&self, cqm: wire::Cqm) -> Result<(), i32> {
        self.associated()?;
        match cqm {
            wire::Cqm::Rssi { high, level_dbm } => {
                if self.ext & wire::ext::CQM_RSSI == 0 {
                    return Err(-95);
                }
                crate::nl80211::notify_cqm_rssi(&self.name, high, level_dbm);
            }
            wire::Cqm::BeaconLoss => crate::nl80211::notify_cqm_beacon_loss(&self.name),
        }
        Ok(())
    }

    /// `cfg80211_ch_switch_started_notify` / `cfg80211_ch_switch_notify`.
    fn report_channel_switch(&self, event: wire::ChannelSwitch) -> Result<(), i32> {
        self.associated()?;
        if band_id_for(event.frequency_mhz).is_none() {
            return Err(-22);
        }
        crate::nl80211::notify_channel_switch(
            &self.name,
            event.frequency_mhz,
            event.width,
            event.center1_mhz,
            event.center2_mhz,
            event.count,
            event.block_tx,
            event.started,
        );
        Ok(())
    }

    /// `cfg80211_michael_mic_failure`.
    fn report_michael_failure(&self, failure: wire::MichaelFailure) -> Result<(), i32> {
        self.associated()?;
        crate::nl80211::notify_michael_mic_failure(
            &self.name,
            failure.source,
            failure.group,
            failure.key_idx,
        );
        Ok(())
    }

    /// The AP station's record, kept for GET_STATION while its BSSID is
    /// the association's.
    fn report_station(&self, record: wire::StationRecord) -> Result<(), i32> {
        if self.ext & wire::ext::STATION_STATS == 0 {
            return Err(-95);
        }
        if self.state.lock().bssid != Some(record.bssid) {
            return Err(-107);
        }
        *self.station.lock() = Some((record, narf_time::wall::monotonic_ns() / 1_000_000));
        Ok(())
    }

    fn report_survey(&self, survey: Vec<crate::SurveyInfo>) -> Result<(), i32> {
        if self.ext & wire::ext::STATION_STATS == 0 {
            return Err(-95);
        }
        if survey
            .iter()
            .any(|entry| band_id_for(entry.frequency_mhz).is_none())
        {
            return Err(-22);
        }
        *self.survey.lock() = survey;
        Ok(())
    }

    fn report_tx_power(&self, dbm: Option<i32>) -> Result<(), i32> {
        if self.ext & wire::ext::TX_POWER == 0 {
            return Err(-95);
        }
        if dbm.is_some() {
            self.associated()?;
        }
        self.tx_power
            .store(dbm.unwrap_or(i32::MIN), Ordering::Release);
        Ok(())
    }

    /// `wiphy->wowlan`, reported once (it is part of the wiphy).
    fn report_wowlan_support(&self, capability: wire::WowlanCapability) -> Result<(), i32> {
        if self.ext & wire::ext::WOWLAN == 0 {
            return Err(-95);
        }
        let mut wowlan = self.wowlan.lock();
        if wowlan.is_some() {
            return Err(-16);
        }
        *wowlan = Some(capability);
        Ok(())
    }

    /// `cfg80211_gtk_rekey_notify` for the association.
    fn report_gtk_rekey(&self, bssid: [u8; 6], replay: [u8; 8]) -> Result<(), i32> {
        if self.ext & wire::ext::WOWLAN == 0 {
            return Err(-95);
        }
        if self.state.lock().bssid != Some(bssid) {
            return Err(-107);
        }
        crate::nl80211::notify_gtk_rekey(&self.name, bssid, replay);
        Ok(())
    }

    /// `cfg80211_report_wowlan_wakeup` for the shell's netdev.
    fn report_wowlan_wakeup(&self, wakeup: Option<crate::WowlanWakeup>) -> Result<(), i32> {
        if self.ext & wire::ext::WOWLAN == 0 {
            return Err(-95);
        }
        crate::nl80211::report_wowlan_wakeup(&self.name, wakeup.as_ref());
        Ok(())
    }

    /// The scheduled-scan limits, reported once (part of the wiphy).
    fn report_sched_support(
        &self,
        (support, pass_all): (crate::SchedScanSupport, bool),
    ) -> Result<(), i32> {
        if self.ext & wire::ext::SCHED_SCAN == 0 {
            return Err(-95);
        }
        let mut sched = self.sched.lock();
        if sched.support.is_some() {
            return Err(-16);
        }
        sched.support = Some(support);
        sched.pass_all = pass_all;
        Ok(())
    }

    /// One BSS of the running scheduled scan, kept for the next
    /// publication; it also feeds the CONNECT IE table, as a
    /// driver-initiated scan's results do.
    fn report_sched_result(&self, bss: Bss) -> Result<(), i32> {
        {
            let mut sched = self.sched.lock();
            if self.ext & wire::ext::SCHED_SCAN == 0 || !sched.running {
                return Err(-22);
            }
            let entry = (bss.info.clone(), bss.ies.clone());
            if let Some(old) = sched.results.iter_mut().find(|old| {
                old.0.bssid == entry.0.bssid && old.0.frequency_mhz == entry.0.frequency_mhz
            }) {
                *old = entry;
            } else if sched.results.len() < MAX_SCAN_RESULTS {
                sched.results.push(entry);
            } else {
                return Err(-28);
            }
        }
        let mut state = self.state.lock();
        state.bss.retain(|b| b.info.bssid != bss.info.bssid);
        if state.bss.len() >= MAX_SCAN_RESULTS {
            state.bss.remove(0);
        }
        state.bss.push(bss);
        Ok(())
    }

    /// `cfg80211_sched_scan_results`: the kept BSSs go to GET_SCAN's cache
    /// first, then `NL80211_CMD_SCHED_SCAN_RESULTS`.
    fn report_sched_results(&self) -> Result<(), i32> {
        let results = {
            let mut sched = self.sched.lock();
            if self.ext & wire::ext::SCHED_SCAN == 0 || !sched.running {
                return Err(-22);
            }
            core::mem::take(&mut sched.results)
        };
        if results.is_empty() {
            return Ok(());
        }
        let link = narf_net::iface::lookup(&self.name).ok_or(-19)?;
        crate::nl80211::module_scheduled_results(&self.name, link.net_ns_id, link.ifindex, results)
            .map_err(|_| -16)?;
        crate::nl80211::notify_sched_scan_results(&self.name);
        Ok(())
    }

    /// `cfg80211_sched_scan_stopped`: the module ended the running request.
    /// A stop the shell asked for already notified; a late report is
    /// accepted and ignored.
    fn report_sched_stopped(&self) -> Result<(), i32> {
        if self.ext & wire::ext::SCHED_SCAN == 0 {
            return Err(-95);
        }
        let was_running = {
            let mut sched = self.sched.lock();
            sched.results.clear();
            core::mem::replace(&mut sched.running, false)
        };
        if was_running {
            crate::nl80211::notify_sched_scan_stopped(&self.name);
        }
        Ok(())
    }

    /// Map a module AP completion status (0 or a negative errno) to the
    /// shell's error, the same mapping `event_mapped` uses for synchronous
    /// module refusals.
    fn ap_error(status: i32) -> WirelessError {
        match status {
            0 => WirelessError::HardwareError,
            -13 => WirelessError::Denied,
            -16 => WirelessError::Busy,
            -19 | -95 => WirelessError::NotSupported,
            -22 => WirelessError::InvalidArgs,
            _ => WirelessError::HardwareError,
        }
    }

    /// Mint the next AP completion sequence.
    fn next_ap_seq(&self) -> u64 {
        let mut ap = self.ap.lock();
        ap.seq = ap.seq.wrapping_add(1);
        ap.seq
    }

    /// Send one AP event and await its `OP_AP_RESULT`; returns
    /// `(status, ack)` on a timely completion. The caller maps the status
    /// and applies the state change on success. A timed-out operation
    /// leaves the module's state unknown — no STOP is sent, so a started
    /// AP is never killed by a late completion; the late result is refused
    /// as stale by `report_ap_result`.
    async fn ap_request(
        &self,
        op: u32,
        seq: u64,
        payload: &[u8],
    ) -> Result<(i32, bool), WirelessError> {
        {
            let mut state = self.state.lock();
            if state.ap.is_some() {
                return Err(WirelessError::Busy);
            }
            state.ap = Some(ApPending {
                seq,
                op,
                result: None,
            });
        }
        if let Err(error) = self.event(op, payload) {
            self.state.lock().ap = None;
            return Err(error);
        }
        let reported = self
            .wait_for(AP_TIMEOUT_MS, |state| {
                state.ap.is_some_and(|pending| {
                    pending.seq == seq && pending.op == op && pending.result.is_some()
                })
            })
            .await;
        let outcome = self.state.lock().ap.take();
        match outcome.and_then(|pending| pending.result) {
            Some(result) => Ok(result),
            None if !reported => Err(WirelessError::Timeout),
            None => Err(WirelessError::HardwareError),
        }
    }

    /// Shared START implementation for `start_ap_async` and
    /// `start_ap_with_settings_async`: mint the event authority first (it
    /// must be current before any module state changes), send
    /// `EVENT_AP_START`, and on success install the started state, the
    /// control port and the retained event authority.
    async fn start_ap_with_settings(
        &self,
        authority: &ap_control::ApControlAuthority,
        config: ApConfig,
        settings: ApStartSettings,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        if self.ext & wire::ext::AP == 0 {
            return Err(WirelessError::NotSupported);
        }
        let event_authority = authority.event_authority()?;
        let seq = self.next_ap_seq();
        let payload =
            wire::encode_ap_start(seq, &config, &settings).ok_or(WirelessError::InvalidArgs)?;
        let (status, _) = self.ap_request(wire::EVENT_AP_START, seq, &payload).await?;
        authority.check_for(self)?;
        if status != 0 {
            return Err(Self::ap_error(status));
        }
        let mut ap = self.ap.lock();
        ap.started = true;
        ap.control_port = Some(settings.control_port);
        ap.event_authority = Some(event_authority);
        Ok(())
    }

    /// `OP_AP_RESULT`: complete the awaited AP operation. A result with no
    /// matching in-flight operation (stale, or for an op the shell never
    /// sent) is refused; the module has already applied the outcome, so
    /// there is nothing to do with it.
    fn report_ap_result(&self, seq: u64, op: u32, status: i32, ack: bool) -> Result<(), i32> {
        if self.ext & wire::ext::AP == 0 {
            return Err(-95);
        }
        let mut state = self.state.lock();
        match state.ap.as_mut() {
            Some(pending) if pending.seq == seq && pending.op == op && pending.result.is_none() => {
                pending.result = Some((status, ack));
                Ok(())
            }
            _ => Err(-22),
        }
    }

    /// `OP_AP_EVENT`: one native AP receive event. Management frames go to
    /// the retained event authority only when a registration admits them
    /// (same rule as the built-in `deliver_ap_event_with`: frame ≥ 24
    /// bytes, `frame_type = le16(frame[0..2]) & 0x00fc`, and the prefix
    /// matches the frame past its 24-byte management header); control PDUs
    /// go to the same authority only when they match the started AP's
    /// control port. A packet loss of a station that the shell knows goes to
    /// the MLME group (`cfg80211_cqm_pktloss_notify`). Delivery requires
    /// administrative UP, as the built-in delivery does — an event while
    /// down is refused and dropped.
    fn report_ap_event(&self, event: wire::ApEvent) -> Result<(), i32> {
        if self.ext & wire::ext::AP == 0 {
            return Err(-95);
        }
        let (authority, registrations, control_port) = {
            let ap = self.ap.lock();
            if !ap.started {
                return Err(-107);
            }
            if matches!(&event, wire::ApEvent::PacketLoss { peer, .. } if !ap.peers.contains(peer))
            {
                return Err(-2);
            }
            (
                ap.event_authority.clone(),
                ap.registrations.clone(),
                ap.control_port,
            )
        };
        let authority = authority.ok_or(-107)?;
        match event {
            wire::ApEvent::Management {
                frequency_mhz,
                signal_dbm,
                frame,
            } => {
                if frame.len() < 24 {
                    return Err(-22);
                }
                let frame_type = u16::from_le_bytes([frame[0], frame[1]]) & 0x00fc;
                let admitted = registrations.iter().any(|(registered, prefix)| {
                    *registered == frame_type && frame[24..].starts_with(prefix)
                });
                if !admitted {
                    return Err(-22);
                }
                authority
                    .management_received(frequency_mhz, signal_dbm, &frame)
                    .map_err(|_| -107)
            }
            wire::ApEvent::Control {
                peer,
                ethertype,
                unencrypted,
                pdu,
            } => {
                let port = control_port.ok_or(-107)?;
                if !port.enabled || port.ethertype != ethertype {
                    return Err(-22);
                }
                authority
                    .control_received(peer, ethertype, &pdu, unencrypted)
                    .map_err(|_| -107)
            }
            wire::ApEvent::PacketLoss { peer, packets } => {
                authority.current().map_err(|_| -107)?;
                crate::nl80211::notify_cqm_packet_loss(&self.name, peer, packets);
                Ok(())
            }
        }
    }

    fn wowlan_capability(&self) -> Option<wire::WowlanCapability> {
        if self.ext & wire::ext::WOWLAN == 0 {
            return None;
        }
        *self.wowlan.lock()
    }

    /// `CONNECT` or `ROAM`: send the event, wait for `CONNECT_RESULT`.
    async fn join(&self, event: u32, req: AssociateRequest) -> Result<(), WirelessError> {
        let payload = encode_connect(&req, self.flags)?;
        {
            let mut state = self.state.lock();
            if state.pending == Pending::Connect || state.pending == Pending::Disconnect {
                return Err(WirelessError::Busy);
            }
            state.pending = Pending::Connect;
        }
        if let Err(error) = self.event(event, &payload) {
            self.state.lock().pending = Pending::Idle;
            return Err(error);
        }
        let reported = self
            .wait_for(CONNECT_TIMEOUT_MS, |state| {
                state.pending != Pending::Connect
            })
            .await;
        let outcome = core::mem::replace(&mut self.state.lock().pending, Pending::Idle);
        match outcome {
            Pending::Connected => Ok(()),
            Pending::Refused(_) => Err(WirelessError::Denied),
            _ if !reported => {
                // Abandon the attempt so the module does not finish it later.
                let _ = self.event(EVENT_DISCONNECT, &encode_disconnect(3));
                Err(WirelessError::Timeout)
            }
            _ => Err(WirelessError::HardwareError),
        }
    }

    fn event(&self, event: u32, payload: &[u8]) -> Result<(), WirelessError> {
        match deliver_event(self.session_id, event, payload) {
            0 => Ok(()),
            -16 => Err(WirelessError::Busy),
            -19 => Err(WirelessError::NotSupported),
            _ => Err(WirelessError::HardwareError),
        }
    }

    /// Like [`Self::event`], but a module `-22` (an invalid mode or channel
    /// the host did not pre-validate) stays `InvalidArgs` instead of
    /// collapsing to a hardware error. Used by the synchronous mode controls,
    /// whose failures the shell reports as `EINVAL`.
    fn event_mapped(&self, event: u32, payload: &[u8]) -> Result<(), WirelessError> {
        match deliver_event(self.session_id, event, payload) {
            0 => Ok(()),
            -13 => Err(WirelessError::Denied),
            -16 => Err(WirelessError::Busy),
            -19 | -95 => Err(WirelessError::NotSupported),
            -22 => Err(WirelessError::InvalidArgs),
            _ => Err(WirelessError::HardwareError),
        }
    }
}

impl Interface for ModuleWiphy {
    fn name(&self) -> &str {
        &self.name
    }
    fn mac(&self) -> [u8; 6] {
        self.mac
    }
    fn mtu(&self) -> u32 {
        1500
    }
    fn link_up(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx
    }
}

/// Sends `SCAN_ABORT` if a shell scan is dropped before the module reported
/// `SCAN_DONE` (nl80211 abort, or the SME giving up), and clears the scan.
struct ScanGuard<'a>(&'a ModuleWiphy);
impl Drop for ScanGuard<'_> {
    fn drop(&mut self) {
        let unfinished = {
            let mut state = self.0.state.lock();
            let unfinished = state.scan.as_ref().is_some_and(|s| s.done.is_none());
            state.scan = None;
            unfinished
        };
        if unfinished {
            let _ = deliver_event(self.0.session_id, EVENT_SCAN_ABORT, &[]);
        }
    }
}

#[async_trait]
impl WirelessNetIface for ModuleWiphy {
    /// The stable id minted at `REGISTER_WIPHY`, not the default
    /// FNV-1a(name), so the reply index and every later lookup agree.
    fn wiphy_id(&self) -> u64 {
        self.wiphy_id
    }
    fn get_wireless_info(&self) -> WirelessIfaceInfo {
        self.info.lock().clone()
    }
    fn cipher_suites(&self) -> &'static [u32] {
        self.ciphers
    }
    fn max_scan_ssids(&self) -> u8 {
        self.max_scan_ssids
    }
    fn max_scan_ie_len(&self) -> u16 {
        self.max_scan_ie_len
    }
    fn supports_handshake_offload(&self) -> bool {
        self.flags & FLAG_PSK_OFFLOAD != 0
    }
    fn supports_sae_offload(&self) -> bool {
        self.flags & FLAG_SAE_OFFLOAD != 0
    }
    fn reports_disconnect_events(&self) -> bool {
        self.flags & FLAG_REPORTS_DISCONNECT != 0
    }
    fn supports_scan_random_mac(&self) -> bool {
        self.flags & FLAG_SCAN_RANDOM_MAC != 0
    }
    fn power_save_default(&self) -> Option<bool> {
        (self.flags & FLAG_POWER_SAVE != 0).then_some(true)
    }
    fn supports_external_supplicant(&self) -> bool {
        self.flags & FLAG_EXTERNAL_SME != 0
    }
    // The four below run in the caller's netlink syscall: the module
    // validates them synchronously (its callback's return is mac80211's
    // pre-`drv_set_key` errno) and applies them in order on its own task.
    fn add_key(&self, key: crate::KeyParams) -> Result<(), i32> {
        if !self.supports_external_supplicant() {
            return Err(crate::EOPNOTSUPP);
        }
        let payload = encode_add_key(&key)?;
        event_errno(deliver_event(self.session_id, EVENT_ADD_KEY, &payload))
    }
    fn del_key(&self, idx: u8, pairwise: bool, peer: Option<[u8; 6]>) -> Result<(), i32> {
        if !self.supports_external_supplicant() {
            return Err(crate::EOPNOTSUPP);
        }
        let mut payload = alloc::vec![idx, u8::from(pairwise), u8::from(peer.is_some()), 0];
        payload.extend_from_slice(&peer.unwrap_or([0; 6]));
        event_errno(deliver_event(self.session_id, EVENT_DEL_KEY, &payload))
    }
    fn set_port_authorized(&self, peer: [u8; 6], authorized: bool) -> Result<(), i32> {
        if !self.supports_external_supplicant() {
            return Err(crate::EOPNOTSUPP);
        }
        let mut payload = Vec::with_capacity(8);
        payload.extend_from_slice(&peer);
        payload.push(u8::from(authorized));
        payload.push(0);
        event_errno(deliver_event(
            self.session_id,
            EVENT_SET_AUTHORIZED,
            &payload,
        ))
    }
    fn tx_control_port(
        &self,
        dest: [u8; 6],
        proto: u16,
        frame: Vec<u8>,
        no_encrypt: bool,
    ) -> Result<(), i32> {
        if !self.supports_external_supplicant() {
            return Err(crate::EOPNOTSUPP);
        }
        let mut payload = Vec::with_capacity(10 + frame.len());
        payload.extend_from_slice(&dest);
        payload.extend_from_slice(&proto.to_be_bytes());
        payload.push(u8::from(no_encrypt));
        payload.push(0);
        payload.extend_from_slice(&frame);
        event_errno(deliver_event(
            self.session_id,
            EVENT_CONTROL_PORT_TX,
            &payload,
        ))
    }
    fn set_power_save(&self, enabled: bool) -> Result<(), i32> {
        if self.flags & FLAG_POWER_SAVE == 0 {
            return Err(crate::EOPNOTSUPP);
        }
        match deliver_event(
            self.session_id,
            EVENT_SET_POWER_SAVE,
            &[u8::from(enabled), 0, 0, 0],
        ) {
            0 => Ok(()),
            rc => Err(rc),
        }
    }
    /// `IEEE80211_VIF_SUPPORTS_CQM_RSSI` on the station vif
    /// (`ext::CQM_RSSI`); one threshold only, as mac80211 takes it for a
    /// `VIF_BEACON_FILTER` driver (no `NL80211_EXT_FEATURE_CQM_RSSI_LIST`).
    fn supports_cqm_rssi(&self) -> bool {
        self.ext & wire::ext::CQM_RSSI != 0 && self.current_iftype() == 2
    }
    fn set_cqm_rssi(&self, config: Option<crate::CqmRssiConfig>) -> Result<(), i32> {
        if !self.supports_cqm_rssi() {
            return Err(crate::EOPNOTSUPP);
        }
        let config = match config {
            None => None,
            Some(config) if config.thresholds_dbm.len() == 1 => {
                Some((config.thresholds_dbm[0], config.hysteresis_db))
            }
            Some(_) => return Err(crate::EOPNOTSUPP),
        };
        event_errno(deliver_event(
            self.session_id,
            wire::EVENT_SET_CQM_RSSI,
            &wire::encode_set_cqm_rssi(config),
        ))
    }
    /// GET_STATION for the AP: the module's last record, its connected and
    /// inactive times advanced to now (`sta_set_sinfo`).
    fn station_info(&self) -> Option<crate::StationInfo> {
        if self.ext & wire::ext::STATION_STATS == 0 {
            return None;
        }
        let bssid = self.state.lock().bssid?;
        let (record, at_ms) = (*self.station.lock())?;
        if record.bssid != bssid {
            return None;
        }
        let now_ms = narf_time::wall::monotonic_ns() / 1_000_000;
        Some(record.at(now_ms.saturating_sub(at_ms)))
    }
    fn supports_survey(&self) -> bool {
        self.ext & wire::ext::STATION_STATS != 0
    }
    fn survey_info(&self) -> Vec<crate::SurveyInfo> {
        self.survey.lock().clone()
    }
    /// `ieee80211_set_tx_power`: the user level (whole dBm, the i8 range
    /// the radio takes) goes to the module, which bounds its links by it.
    fn set_tx_power(&self, setting: u32, mbm: i32) -> Result<(), i32> {
        if self.ext & wire::ext::TX_POWER == 0 {
            return Err(crate::EOPNOTSUPP);
        }
        let level = crate::user_power_level(setting, mbm)?;
        event_errno(deliver_event(
            self.session_id,
            wire::EVENT_SET_TX_POWER,
            &wire::encode_power(level.map(|dbm| dbm.clamp(0, i32::from(i8::MAX)))),
        ))
    }
    /// `ieee80211_get_tx_power`: the associated link's power.
    fn tx_power_dbm(&self) -> Option<i32> {
        if self.ext & wire::ext::TX_POWER == 0 || self.state.lock().bssid.is_none() {
            return None;
        }
        match self.tx_power.load(Ordering::Acquire) {
            i32::MIN => None,
            dbm => Some(dbm),
        }
    }
    /// `wiphy->max_sched_scan_*` as the module reported them (station
    /// only; `ext::SCHED_SCAN`).
    fn sched_scan_support(&self) -> Option<crate::SchedScanSupport> {
        if self.ext & wire::ext::SCHED_SCAN == 0 || self.current_iftype() != 2 {
            return None;
        }
        self.sched.lock().support
    }
    /// A request without match sets reports every BSS (the module said so).
    fn sched_scan_pass_all(&self) -> bool {
        self.sched_scan_support().is_some() && self.sched.lock().pass_all
    }

    /// `rdev_sched_scan_start`: the module validates the request in its
    /// callback and starts the firmware scan afterwards; a later failure
    /// comes back as `SCHED_SCAN_STOPPED`. Positive errno, as cfg80211's.
    fn start_sched_scan(&self, request: crate::SchedScanRequest) -> Result<(), i32> {
        if self.sched_scan_support().is_none() {
            return Err(crate::EOPNOTSUPP);
        }
        let payload = wire::encode_sched_scan_request(&request).ok_or(22)?;
        {
            let mut sched = self.sched.lock();
            if sched.running {
                // cfg80211_sched_scan_req_possible: one legacy request.
                return Err(115);
            }
            // Running before the module is called (no host lock is held
            // across the call gate); a refusal reverts it.
            sched.running = true;
            sched.results.clear();
        }
        match deliver_event(self.session_id, wire::EVENT_SCHED_SCAN_START, &payload) {
            0 => Ok(()),
            rc => {
                self.sched.lock().running = false;
                Err(rc.checked_neg().filter(|&errno| errno > 0).unwrap_or(5))
            }
        }
    }

    /// `rdev_sched_scan_stop` (ENOENT when none runs). nl80211 notifies
    /// SCHED_SCAN_STOPPED on success; the module's own report is then
    /// ignored.
    fn stop_sched_scan(&self) -> Result<(), i32> {
        if self.ext & wire::ext::SCHED_SCAN == 0 {
            return Err(crate::EOPNOTSUPP);
        }
        {
            let mut sched = self.sched.lock();
            if !sched.running {
                return Err(2);
            }
            sched.running = false;
            sched.results.clear();
        }
        match deliver_event(self.session_id, wire::EVENT_SCHED_SCAN_STOP, &[]) {
            0 => Ok(()),
            rc => {
                self.sched.lock().running = true;
                Err(rc.checked_neg().filter(|&errno| errno > 0).unwrap_or(5))
            }
        }
    }

    /// `wiphy->wowlan` as the module reported it.
    fn wowlan_support(&self) -> Option<crate::WowlanSupport> {
        self.wowlan_capability()
            .map(|capability| capability.support)
    }
    /// `nl80211_parse_sched_scan` for `nd_config` takes the wiphy's
    /// scheduled-scan limits with `wowlan->max_nd_match_sets`: the module's
    /// `SCHED_SCAN_SUPPORT` when it reported one, else the trait's
    /// low-power profile.
    fn wowlan_net_detect_limits(&self) -> Option<crate::SchedScanSupport> {
        let support = self.wowlan_capability()?.support;
        if support.net_detect_max_match_sets == 0 {
            return None;
        }
        let base = (self.ext & wire::ext::SCHED_SCAN != 0)
            .then(|| self.sched.lock().support)
            .flatten()
            .unwrap_or(crate::SchedScanSupport::NET_DETECT);
        Some(crate::SchedScanSupport {
            max_match_sets: support.net_detect_max_match_sets,
            random_mac: support.net_detect_random_mac,
            ..base
        })
    }
    /// `nl80211_set_wowlan`: the module validates and keeps it (its
    /// `.set_wakeup`); the shell keeps what the module accepted.
    fn set_wowlan(&self, config: Option<crate::WowlanConfig>) -> Result<(), i32> {
        if self.wowlan_capability().is_none() {
            return Err(crate::EOPNOTSUPP);
        }
        let payload = wire::encode_set_wowlan(config.as_ref()).ok_or(22)?;
        event_errno(deliver_event(
            self.session_id,
            wire::EVENT_SET_WOWLAN,
            &payload,
        ))?;
        *self.wowlan_config.lock() = config;
        Ok(())
    }
    fn wowlan_config(&self) -> Option<crate::WowlanConfig> {
        self.wowlan_config.lock().clone()
    }
    fn supports_gtk_rekey_offload(&self) -> bool {
        self.wowlan_capability()
            .is_some_and(|capability| capability.support.gtk_rekey)
    }
    fn supports_ext_kek_kck(&self) -> bool {
        self.wowlan_capability()
            .is_some_and(|capability| capability.ext_kek_kck)
    }
    fn set_gtk_rekey_data(&self, data: crate::GtkRekeyData) -> Result<(), i32> {
        let material =
            crate::GtkRekeyMaterial::new(&data.kek, &data.kck, data.replay_counter, data.akm)
                .ok_or(22)?;
        self.set_gtk_rekey_material(material)
    }
    fn set_gtk_rekey_material(&self, data: crate::GtkRekeyMaterial) -> Result<(), i32> {
        if !self.supports_gtk_rekey_offload() {
            return Err(crate::EOPNOTSUPP);
        }
        event_errno(deliver_event(
            self.session_id,
            wire::EVENT_SET_REKEY_DATA,
            &wire::encode_rekey_data(&data),
        ))
    }
    fn connected_bssid(&self) -> Option<[u8; 6]> {
        self.state.lock().bssid
    }
    fn scan_information_elements(&self, bssid: [u8; 6]) -> Option<Vec<u8>> {
        self.state
            .lock()
            .bss
            .iter()
            .find(|b| b.info.bssid == bssid)
            .map(|b| b.ies.clone())
    }

    async fn scan(&self, req: ScanRequest) -> Result<Vec<BssInfo>, WirelessError> {
        let payload =
            encode_scan_request(&req, self.max_scan_ssids, self.max_scan_ie_len, self.flags)?;
        {
            let mut state = self.state.lock();
            if state.scan.is_some() {
                return Err(WirelessError::Busy);
            }
            state.scan = Some(PendingScan::default());
        }
        let guard = ScanGuard(self);
        self.event(EVENT_SCAN_REQUEST, &payload)?;
        let finished = self
            .wait_for(SCAN_TIMEOUT_MS, |state| {
                state.scan.as_ref().is_some_and(|s| s.done.is_some())
            })
            .await;
        if !finished {
            // The guard sees the scan still unfinished: it aborts it in the
            // module and clears it.
            drop(guard);
            return Err(WirelessError::Timeout);
        }
        let scan = self.state.lock().scan.take().unwrap_or_default();
        drop(guard);
        match scan.done {
            Some(0) => Ok(scan.results),
            Some(-16) => Err(WirelessError::Busy),
            _ => Err(WirelessError::HardwareError),
        }
    }

    async fn associate(&self, req: AssociateRequest) -> Result<(), WirelessError> {
        self.join(EVENT_CONNECT, req).await
    }

    /// `ext::ROAM` on a station: the module reassociates (`roam_from`).
    fn supports_roam(&self) -> bool {
        self.ext & wire::ext::ROAM != 0 && self.current_iftype() == 2
    }
    async fn roam(&self, req: AssociateRequest) -> Result<(), WirelessError> {
        if !self.supports_roam() {
            return Err(WirelessError::NotSupported);
        }
        self.join(wire::EVENT_ROAM, req).await
    }

    async fn disassociate(&self) -> Result<(), WirelessError> {
        if self.state.lock().bssid.is_none() {
            return Ok(());
        }
        self.state.lock().pending = Pending::Disconnect;
        // WLAN_REASON_DEAUTH_LEAVING.
        if self.event(EVENT_DISCONNECT, &encode_disconnect(3)).is_ok() {
            let _ = self
                .wait_for(DISCONNECT_TIMEOUT_MS, |state| {
                    state.pending == Pending::Disconnected
                })
                .await;
        }
        // Whatever the module managed, the SME's view is now disconnected.
        {
            let mut state = self.state.lock();
            state.pending = Pending::Idle;
            state.bssid = None;
        }
        self.set_carrier(false);
        Ok(())
    }

    async fn set_config(&self, _cfg: WirelessConfig) -> Result<(), WirelessError> {
        Err(WirelessError::NotSupported)
    }

    fn current_iftype(&self) -> u32 {
        self.iftype.load(Ordering::Acquire)
    }

    /// Any explicitly supplied MONITOR_FLAGS mask is refused — the built-in
    /// mt76 driver's trait default, so ACTIVE/injection, error-frame and
    /// cooked/control requests never reach the module. Absent flags select
    /// the module's passive raw OTHER_BSS/CONTROL profile. A module with
    /// `ext::MONITOR_FLAGS` (iwlwifi's fixed listener filter) also takes a
    /// mask of only CONTROL / OTHER_BSS, as the built-in iwlwifi does; no
    /// event is sent, the listener passes both anyway.
    fn validate_monitor_flags(&self, flags: u32) -> Result<(), WirelessError> {
        if self.ext & wire::ext::MONITOR_FLAGS != 0
            && self.info.lock().modes.contains(WirelessModes::MONITOR)
            && flags & !wire::ext::MONITOR_FLAGS_PASSIVE == 0
        {
            return Ok(());
        }
        Err(WirelessError::NotSupported)
    }

    /// Down-only mode change to a role the module carries (station, monitor,
    /// AP, or P2P client; P2P GO stays built-in-only, P2P device is a
    /// control-only interface, never a mode of this netdev). The host refuses
    /// an associated radio, a pending scan, a running AP, or an up/carrier
    /// netdev before the module ever sees the request; the module validates
    /// its own state and switches the link representation, and the host
    /// records the new type only on acceptance. Entering AP bumps the AP
    /// authority generation, so the module's grant from the previous AP
    /// visit can never be reused.
    fn set_iftype(&self, iftype: u32) -> Result<(), WirelessError> {
        const STATION: u32 = 2;
        const AP: u32 = 3;
        const MONITOR: u32 = 6;
        const P2P_CLIENT: u32 = 8;
        if iftype == AP && self.ext & wire::ext::AP == 0 {
            return Err(WirelessError::NotSupported);
        }
        if !matches!(iftype, STATION | AP | MONITOR | P2P_CLIENT) {
            return Err(WirelessError::NotSupported);
        }
        if iftype == self.current_iftype() {
            return Ok(());
        }
        let state = self.state.lock();
        if state.bssid.is_some() || state.scan.is_some() || self.ap.lock().started {
            return Err(WirelessError::Busy);
        }
        drop(state);
        if narf_net::iface::lookup(&self.name).is_some_and(|entry| entry.link_up || entry.carrier) {
            return Err(WirelessError::Busy);
        }
        self.event_mapped(EVENT_SET_IFTYPE, &iftype.to_le_bytes())?;
        self.iftype.store(iftype, Ordering::Release);
        if iftype == AP {
            self.ap_generation.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }

    /// Retain a receive-only monitor channel while down. The host gates on
    /// monitor mode; the module validates the channel against its radio and
    /// the current regulatory domain.
    fn set_monitor_channel(&self, channel: crate::monitor::Channel) -> Result<(), WirelessError> {
        if self.current_iftype() != 6 {
            return Err(WirelessError::NotSupported);
        }
        let mut payload = Vec::with_capacity(16);
        payload.extend_from_slice(&channel.frequency_mhz.to_le_bytes());
        payload.extend_from_slice(&channel.width.to_le_bytes());
        payload.extend_from_slice(&channel.center1_mhz.to_le_bytes());
        payload.extend_from_slice(&channel.center2_mhz.to_le_bytes());
        self.event_mapped(EVENT_SET_MONITOR_CHANNEL, &payload)
    }

    /// The one built-in interface combination, when the module advertises
    /// P2P or AP: at most two STATION|P2P_CLIENT, one AP|P2P_GO, one P2P_DEVICE,
    /// three interfaces on one channel (`Mt76Iface::interface_combinations`,
    /// Linux `if_comb_chanctx_base` with NARF's single channel context).
    /// A module without either mode bit keeps the implicit cfg80211
    /// one-interface-per-iftype combinations (the trait default: empty).
    fn interface_combinations(&self) -> Vec<InterfaceCombination> {
        let modes = self.info.lock().modes;
        if !modes.contains(WirelessModes::P2P) && !modes.contains(WirelessModes::AP) {
            return Vec::new();
        }
        alloc::vec![InterfaceCombination {
            limits: alloc::vec![
                InterfaceTypeLimit {
                    max: 2,
                    iftypes: alloc::vec![2, 8],
                },
                InterfaceTypeLimit {
                    max: 1,
                    iftypes: alloc::vec![3, 9],
                },
                InterfaceTypeLimit {
                    max: 1,
                    iftypes: alloc::vec![10],
                },
            ],
            max_interfaces: 3,
            max_channels: 1,
            sta_ap_beacon_interval_match: false,
            beacon_interval_min_gcd: None,
            radar_detect_widths: None,
        }]
    }

    /// The module carries the AP control plane (only with `ext::AP`).
    fn supports_ap(&self) -> bool {
        self.ext & wire::ext::AP != 0
    }

    /// The AP control plane is complete for a userspace authenticator
    /// (hostapd drives auth/assoc via nl80211); the frame-level userspace
    /// MLME stays unsupported, as the built-in AP does not carry it either.
    fn supports_ap_authenticator(&self) -> bool {
        self.ext & wire::ext::AP != 0
    }

    /// The AP authority generation, bumped on every accepted `SET_IFTYPE`
    /// into AP; legacy (no generation) without `ext::AP`.
    fn ap_control_generation(&self) -> Option<core::num::NonZeroU64> {
        if self.ext & wire::ext::AP == 0 {
            return None;
        }
        core::num::NonZeroU64::new(self.ap_generation.load(Ordering::Acquire))
    }

    /// Serialize nl80211 AP controls through the shell's exclusive serial,
    /// exactly as the built-in iface serializes them through its own.
    fn reserve_ap_control(
        &self,
    ) -> Result<Option<Arc<dyn ap_control::ApControlReservation>>, WirelessError> {
        if self.ext & wire::ext::AP == 0 {
            return Ok(None);
        }
        self.ap_serial.try_reserve().map(Some)
    }

    /// AP peers the shell knows (from its own add/del_station calls), for
    /// the dump form of `NL80211_CMD_GET_STATION`.
    fn ap_station_macs(&self) -> Vec<[u8; 6]> {
        self.ap.lock().peers.clone()
    }

    /// What the shell tracks about one AP client: the built-in default
    /// record for a known peer (no measured station fields).
    fn ap_station_info(&self, peer: [u8; 6]) -> Option<StationInfo> {
        self.ap
            .lock()
            .peers
            .contains(&peer)
            .then(StationInfo::default)
    }

    /// Start the module AP with default settings (the `start_ap_async`
    /// contract); the settings-carrying form is
    /// `start_ap_with_settings_async` below.
    async fn start_ap_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        config: ApConfig,
    ) -> Result<(), WirelessError> {
        self.start_ap_with_settings(authority, config, ApStartSettings::default())
            .await
    }

    /// Start the module AP: mint the event authority first (it must be
    /// current before any module state changes), send `EVENT_AP_START`,
    /// and on success install the started state, the control port and the
    /// retained event authority.
    async fn start_ap_with_settings_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        config: ApConfig,
        settings: ApStartSettings,
    ) -> Result<(), WirelessError> {
        self.start_ap_with_settings(authority, config, settings)
            .await
    }

    async fn stop_ap_async(
        &self,
        authority: &ap_control::ApControlAuthority,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        if self.ext & wire::ext::AP == 0 {
            return Err(WirelessError::NotSupported);
        }
        let seq = self.next_ap_seq();
        let mut payload = Vec::with_capacity(8);
        payload.extend_from_slice(&seq.to_le_bytes());
        let (status, _) = self.ap_request(wire::EVENT_AP_STOP, seq, &payload).await?;
        authority.check_for(self)?;
        if status != 0 {
            return Err(Self::ap_error(status));
        }
        let mut ap = self.ap.lock();
        ap.started = false;
        ap.peers.clear();
        ap.registrations.clear();
        ap.control_port = None;
        ap.event_authority = None;
        Ok(())
    }

    async fn set_beacon_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        head: Option<Vec<u8>>,
        tail: Option<Vec<u8>>,
        probe_resp: Option<Vec<u8>>,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        if self.ext & wire::ext::AP == 0 {
            return Err(WirelessError::NotSupported);
        }
        let seq = self.next_ap_seq();
        let payload =
            wire::encode_ap_beacon(seq, head.as_deref(), tail.as_deref(), probe_resp.as_deref())
                .ok_or(WirelessError::InvalidArgs)?;
        let (status, _) = self
            .ap_request(wire::EVENT_AP_SET_BEACON, seq, &payload)
            .await?;
        authority.check_for(self)?;
        if status != 0 {
            return Err(Self::ap_error(status));
        }
        Ok(())
    }

    async fn add_station_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        station: StationConfig,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        if self.ext & wire::ext::AP == 0 {
            return Err(WirelessError::NotSupported);
        }
        let seq = self.next_ap_seq();
        let payload = wire::encode_ap_station(seq, &station).ok_or(WirelessError::InvalidArgs)?;
        let (status, _) = self
            .ap_request(wire::EVENT_AP_ADD_STA, seq, &payload)
            .await?;
        authority.check_for(self)?;
        if status != 0 {
            return Err(Self::ap_error(status));
        }
        let mut ap = self.ap.lock();
        if !ap.peers.contains(&station.mac) {
            ap.peers.push(station.mac);
        }
        Ok(())
    }

    async fn set_station_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        station: StationConfig,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        if self.ext & wire::ext::AP == 0 {
            return Err(WirelessError::NotSupported);
        }
        let seq = self.next_ap_seq();
        let payload = wire::encode_ap_station(seq, &station).ok_or(WirelessError::InvalidArgs)?;
        let (status, _) = self
            .ap_request(wire::EVENT_AP_SET_STA, seq, &payload)
            .await?;
        authority.check_for(self)?;
        if status != 0 {
            return Err(Self::ap_error(status));
        }
        Ok(())
    }

    async fn del_station_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        peer: Option<[u8; 6]>,
        reason: u16,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        if self.ext & wire::ext::AP == 0 {
            return Err(WirelessError::NotSupported);
        }
        let seq = self.next_ap_seq();
        let payload = wire::encode_ap_del_station(seq, peer, reason);
        let (status, _) = self
            .ap_request(wire::EVENT_AP_DEL_STA, seq, &payload)
            .await?;
        authority.check_for(self)?;
        if status != 0 {
            return Err(Self::ap_error(status));
        }
        let mut ap = self.ap.lock();
        match peer {
            Some(peer) => ap.peers.retain(|known| *known != peer),
            None => ap.peers.clear(),
        }
        Ok(())
    }

    async fn add_key_ap_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        key: OwnedKey,
    ) -> Result<(), i32> {
        authority.check_for(self).map_err(|_| -95)?;
        if self.ext & wire::ext::AP == 0 {
            return Err(-95);
        }
        let seq = self.next_ap_seq();
        let payload = wire::encode_ap_key(seq, key.params()).ok_or(-22)?;
        let (status, _) = self
            .ap_request(wire::EVENT_AP_ADD_KEY, seq, &payload)
            .await
            .map_err(|_| -5)?;
        authority.check_for(self).map_err(|_| -95)?;
        if status != 0 {
            return Err(status);
        }
        Ok(())
    }

    async fn del_key_ap_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        index: u8,
        pairwise: bool,
        peer: Option<[u8; 6]>,
    ) -> Result<(), i32> {
        authority.check_for(self).map_err(|_| -95)?;
        if self.ext & wire::ext::AP == 0 {
            return Err(-95);
        }
        let seq = self.next_ap_seq();
        let payload = wire::encode_ap_del_key(seq, index, pairwise, peer);
        let (status, _) = self
            .ap_request(wire::EVENT_AP_DEL_KEY, seq, &payload)
            .await
            .map_err(|_| -5)?;
        authority.check_for(self).map_err(|_| -95)?;
        if status != 0 {
            return Err(status);
        }
        Ok(())
    }

    async fn default_key_ap_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        index: u8,
        unicast: bool,
        multicast: bool,
        management: bool,
        beacon: bool,
    ) -> Result<(), i32> {
        authority.check_for(self).map_err(|_| -95)?;
        if self.ext & wire::ext::AP == 0 {
            return Err(-95);
        }
        let seq = self.next_ap_seq();
        let payload =
            wire::encode_ap_default_key(seq, index, unicast, multicast, management, beacon);
        let (status, _) = self
            .ap_request(wire::EVENT_AP_DEFAULT_KEY, seq, &payload)
            .await
            .map_err(|_| -5)?;
        authority.check_for(self).map_err(|_| -95)?;
        if status != 0 {
            return Err(status);
        }
        Ok(())
    }

    async fn tx_control_port_ap_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        request: ControlPortTxRequest,
    ) -> Result<bool, i32> {
        authority.check_for(self).map_err(|_| -95)?;
        if self.ext & wire::ext::AP == 0 {
            return Err(-95);
        }
        let seq = self.next_ap_seq();
        let payload = wire::encode_ap_control_tx(seq, &request).ok_or(-22)?;
        let (status, ack) = self
            .ap_request(wire::EVENT_AP_CONTROL_TX, seq, &payload)
            .await
            .map_err(|_| -5)?;
        authority.check_for(self).map_err(|_| -95)?;
        if status != 0 {
            return Err(status);
        }
        Ok(ack)
    }

    async fn mgmt_tx_ap_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        cookie: u64,
        request: MgmtTxRequest,
    ) -> Result<bool, WirelessError> {
        authority.check_for(self)?;
        if self.ext & wire::ext::AP == 0 {
            return Err(WirelessError::NotSupported);
        }
        let seq = self.next_ap_seq();
        let payload =
            wire::encode_ap_mgmt_tx(seq, cookie, &request).ok_or(WirelessError::InvalidArgs)?;
        let (status, ack) = self
            .ap_request(wire::EVENT_AP_MGMT_TX, seq, &payload)
            .await?;
        authority.check_for(self)?;
        if status != 0 {
            return Err(Self::ap_error(status));
        }
        Ok(ack)
    }

    async fn register_mgmt_frame_ap_async(
        &self,
        authority: &ap_control::ApControlAuthority,
        frame_type: u16,
        match_prefix: Vec<u8>,
    ) -> Result<(), WirelessError> {
        authority.check_for(self)?;
        if self.ext & wire::ext::AP == 0 {
            return Err(WirelessError::NotSupported);
        }
        let seq = self.next_ap_seq();
        let payload = wire::encode_ap_register_frame(seq, frame_type, &match_prefix)
            .ok_or(WirelessError::InvalidArgs)?;
        let (status, _) = self
            .ap_request(wire::EVENT_AP_REGISTER_FRAME, seq, &payload)
            .await?;
        authority.check_for(self)?;
        if status != 0 {
            return Err(Self::ap_error(status));
        }
        let mut ap = self.ap.lock();
        if !ap
            .registrations
            .iter()
            .any(|(registered, prefix)| *registered == frame_type && *prefix == match_prefix)
        {
            ap.registrations.push((frame_type, match_prefix));
        }
        Ok(())
    }
}

/// Decoded `REGISTER_WIPHY`.
#[derive(Debug, PartialEq, Eq)]
struct RegisterWiphy {
    ifindex: u32,
    mac: [u8; 6],
    bands: Vec<WirelessBand>,
    modes: WirelessModes,
    hw_caps: HwCaps,
    flags: u8,
    max_scan_ssids: u8,
    max_scan_ie_len: u16,
    ciphers: Vec<u32>,
    /// [`wire::ext`] bits (0 without [`FLAG_EXTENDED`]).
    ext: u32,
}

fn take_u8(bytes: &[u8], cursor: &mut usize) -> Result<u8, i32> {
    let byte = bytes.get(*cursor).ok_or(-22)?;
    *cursor += 1;
    Ok(*byte)
}
fn take_u16(bytes: &[u8], cursor: &mut usize) -> Result<u16, i32> {
    let end = cursor.checked_add(2).ok_or(-22)?;
    let chunk = bytes.get(*cursor..end).ok_or(-22)?;
    *cursor = end;
    chunk.try_into().map(u16::from_le_bytes).map_err(|_| -22)
}
fn take_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32, i32> {
    let end = cursor.checked_add(4).ok_or(-22)?;
    let chunk = bytes.get(*cursor..end).ok_or(-22)?;
    *cursor = end;
    chunk.try_into().map(u32::from_le_bytes).map_err(|_| -22)
}
fn take_bytes<'a>(bytes: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8], i32> {
    let end = cursor.checked_add(len).ok_or(-22)?;
    let chunk = bytes.get(*cursor..end).ok_or(-22)?;
    *cursor = end;
    Ok(chunk)
}
fn take_mac(bytes: &[u8], cursor: &mut usize) -> Result<[u8; 6], i32> {
    let mut mac = [0u8; 6];
    mac.copy_from_slice(take_bytes(bytes, cursor, 6)?);
    Ok(mac)
}

/// Band id for a band's representative frequency. Must stay in sync with
/// the band mapping in `nl80211::wiphy_attrs`, which renders these bands.
fn band_id_for(freq_mhz: u32) -> Option<u32> {
    match freq_mhz {
        2400..=2500 => Some(0),
        4900..=5900 => Some(1),
        5901..=7200 => Some(3),
        _ => None,
    }
}

/// Decode `REGISTER_WIPHY` (little-endian, exact length):
///
/// ```text
/// ifindex u32 | mac[6] | modes u32 | hw_caps u8 | cipher_count u8 | band_count u8
/// | flags u8 | max_scan_ssids u8 | reserved u8 | max_scan_ie_len u16
/// cipher_count x cipher_suite u32
/// per band: freq_mhz u32 | channel_count u8 | reserved u8 | channel_count x channel u8
/// ```
///
/// `ifindex` is the module's own netdev (`narf_netif_register_with_context`
/// on this device); the wiphy takes its name. `modes` are the
/// `WirelessModes` bits (STATION=1, AP=2, MONITOR=4, P2P=8); `hw_caps` bits
/// are HT=1, VHT=2, HE=4, EHT=8; `flags` are the `FLAG_*` SME offloads.
/// Reserved bytes must be zero, lengths must match exactly, every cipher must
/// be a known suite, band frequencies must map to distinct wiphy bands, and
/// channel numbers must be 1..=233, unique within their band. With
/// [`FLAG_EXTENDED`] an `ext_flags u32` of known [`wire::ext`] bits ends
/// the record.
fn decode_register_wiphy(request: &[u8]) -> Result<RegisterWiphy, i32> {
    let mut cursor = 0;
    let ifindex = take_u32(request, &mut cursor)?;
    let mac = take_mac(request, &mut cursor)?;
    let modes_raw = take_u32(request, &mut cursor)?;
    let hw_caps = take_u8(request, &mut cursor)?;
    let cipher_count = take_u8(request, &mut cursor)? as usize;
    let band_count = take_u8(request, &mut cursor)? as usize;
    let flags = take_u8(request, &mut cursor)?;
    let max_scan_ssids = take_u8(request, &mut cursor)?;
    let reserved = take_u8(request, &mut cursor)?;
    let max_scan_ie_len = take_u16(request, &mut cursor)?;
    if ifindex == 0
        || reserved != 0
        || flags & !KNOWN_FLAGS != 0
        || max_scan_ssids > MAX_SCAN_SSIDS
        || max_scan_ie_len > MAX_SCAN_IE_LEN
        || cipher_count > MAX_CIPHERS
        || band_count == 0
        || band_count > MAX_BANDS
    {
        return Err(-22);
    }
    let modes = WirelessModes::from_bits(modes_raw).ok_or(-22)?;
    if modes.is_empty() || hw_caps & !0xF != 0 {
        return Err(-22);
    }
    let mut ciphers = Vec::with_capacity(cipher_count);
    for _ in 0..cipher_count {
        let cipher = take_u32(request, &mut cursor)?;
        if !KNOWN_CIPHERS.contains(&cipher) || ciphers.contains(&cipher) {
            return Err(-22);
        }
        ciphers.push(cipher);
    }
    let mut bands = Vec::with_capacity(band_count);
    let mut seen_bands = Vec::with_capacity(band_count);
    for _ in 0..band_count {
        let freq_mhz = take_u32(request, &mut cursor)?;
        let channel_count = take_u8(request, &mut cursor)? as usize;
        if take_u8(request, &mut cursor)? != 0
            || channel_count == 0
            || channel_count > MAX_CHANNELS_PER_BAND
        {
            return Err(-22);
        }
        let band_id = band_id_for(freq_mhz).ok_or(-22)?;
        if seen_bands.contains(&band_id) {
            return Err(-22);
        }
        seen_bands.push(band_id);
        let mut channels = Vec::with_capacity(channel_count);
        for _ in 0..channel_count {
            let channel = take_u8(request, &mut cursor)? as u32;
            if channel == 0 || channel > MAX_CHANNEL_NUMBER || channels.contains(&channel) {
                return Err(-22);
            }
            channels.push(channel);
        }
        bands.push(WirelessBand { freq_mhz, channels });
    }
    let ext = if flags & FLAG_EXTENDED != 0 {
        take_u32(request, &mut cursor)?
    } else {
        0
    };
    if ext & !wire::ext::KNOWN != 0 || cursor != request.len() {
        return Err(-22);
    }
    Ok(RegisterWiphy {
        ifindex,
        mac,
        bands,
        modes,
        hw_caps: HwCaps {
            ht_supported: hw_caps & 1 != 0,
            vht_supported: hw_caps & 2 != 0,
            he_supported: hw_caps & 4 != 0,
            eht_supported: hw_caps & 8 != 0,
        },
        flags,
        max_scan_ssids,
        max_scan_ie_len,
        ciphers,
        ext,
    })
}

fn security_from_wire(value: u8) -> Result<BssSecurity, i32> {
    Ok(match value {
        0 => BssSecurity::Open,
        1 => BssSecurity::Wep,
        2 => BssSecurity::Wpa,
        3 => BssSecurity::Wpa2,
        4 => BssSecurity::Wpa3,
        _ => return Err(-22),
    })
}

/// Decode `SCAN_RESULT` (little-endian, exact length):
///
/// ```text
/// bssid[6] | channel u8 | security u8 | frequency_mhz u32 | rssi i8 | reserved u8
/// | ssid_len u8 | reserved u8 | ie_len u16 | ssid | ies
/// ```
///
/// `security` is open/WEP/WPA/WPA2/WPA3 = 0..=4, `ssid_len` ≤ 32, `ie_len` ≤
/// 2048 (the beacon/probe-response body after the fixed fields).
fn decode_scan_result(request: &[u8]) -> Result<Bss, i32> {
    let mut cursor = 0;
    let bssid = take_mac(request, &mut cursor)?;
    let channel = u32::from(take_u8(request, &mut cursor)?);
    let security = security_from_wire(take_u8(request, &mut cursor)?)?;
    let frequency_mhz = take_u32(request, &mut cursor)?;
    let rssi = take_u8(request, &mut cursor)? as i8;
    let reserved_a = take_u8(request, &mut cursor)?;
    let ssid_len = take_u8(request, &mut cursor)? as usize;
    let reserved_b = take_u8(request, &mut cursor)?;
    let ie_len = take_u16(request, &mut cursor)? as usize;
    if reserved_a != 0
        || reserved_b != 0
        || ssid_len > MAX_SSID
        || ie_len > MAX_BSS_IES
        || band_id_for(frequency_mhz).is_none()
    {
        return Err(-22);
    }
    let ssid = take_bytes(request, &mut cursor, ssid_len)?.to_vec();
    let ies = take_bytes(request, &mut cursor, ie_len)?.to_vec();
    if cursor != request.len() {
        return Err(-22);
    }
    Ok(Bss {
        info: BssInfo {
            bssid,
            ssid,
            frequency_mhz,
            channel,
            rssi,
            security,
        },
        ies,
    })
}

/// Decode `CONNECT_RESULT`: `status u16 | reserved u16 | bssid[6] | reserved
/// u16 | frequency_mhz u32`. `status` is the IEEE 802.11 status code; 0 is
/// success and carries the associated BSS.
fn decode_connect_result(request: &[u8]) -> Result<(u16, [u8; 6], u32), i32> {
    let mut cursor = 0;
    let status = take_u16(request, &mut cursor)?;
    let reserved_a = take_u16(request, &mut cursor)?;
    let bssid = take_mac(request, &mut cursor)?;
    let reserved_b = take_u16(request, &mut cursor)?;
    let frequency_mhz = take_u32(request, &mut cursor)?;
    if reserved_a != 0 || reserved_b != 0 || cursor != request.len() {
        return Err(-22);
    }
    if status == 0 && (bssid == [0; 6] || band_id_for(frequency_mhz).is_none()) {
        return Err(-22);
    }
    Ok((status, bssid, frequency_mhz))
}

/// Decode `DISCONNECTED`: `reason u16 | locally_generated u8 | reserved u8`.
fn decode_disconnected(request: &[u8]) -> Result<(u16, bool), i32> {
    let mut cursor = 0;
    let reason = take_u16(request, &mut cursor)?;
    let local = take_u8(request, &mut cursor)?;
    let reserved = take_u8(request, &mut cursor)?;
    if local > 1 || reserved != 0 || cursor != request.len() {
        return Err(-22);
    }
    Ok((reason, local == 1))
}

/// Decode `SCAN_DONE`: `status i32` — 0, or a negative errno.
fn decode_scan_done(request: &[u8]) -> Result<i32, i32> {
    let mut cursor = 0;
    let status = take_u32(request, &mut cursor)? as i32;
    if status > 0 || cursor != request.len() {
        return Err(-22);
    }
    Ok(status)
}

/// Encode `SCAN_REQUEST`:
///
/// ```text
/// flags u8 | frequency_count u8 | ssid_count u8 | reserved u8
/// | ie_len u16 | reserved u16 | frequencies u32[] | ssids (len u8 + bytes)[] | ies
/// | [addr[6] mask[6] when SCAN_FLAG_RANDOM_ADDR]
/// ```
///
/// `flags` is [`SCAN_FLAG_ACTIVE`] | [`SCAN_FLAG_COLOCATED_6GHZ`] |
/// [`SCAN_FLAG_RANDOM_ADDR`]. Frequencies are centre frequencies in MHz
/// (empty = every channel the wiphy advertised); an empty SSID list is a
/// wildcard scan. The two later flag bits extend version 2 additively:
/// every v2 module reads only bit 0 and ignores bytes after the IEs, and
/// the random address goes only to a module that advertised
/// [`FLAG_SCAN_RANDOM_MAC`] (`-EINVAL` otherwise, which nl80211 already
/// prevents by not offering the feature).
fn encode_scan_request(
    req: &ScanRequest,
    max_ssids: u8,
    max_ie_len: u16,
    module_flags: u8,
) -> Result<Vec<u8>, WirelessError> {
    if req.random_mac.is_some() && module_flags & FLAG_SCAN_RANDOM_MAC == 0 {
        return Err(WirelessError::InvalidArgs);
    }
    if req.ssids.len() > usize::from(max_ssids.max(1))
        || req.ssids.iter().any(|s| s.len() > MAX_SSID)
        || req.frequencies_mhz.len() > 255
    {
        return Err(WirelessError::InvalidArgs);
    }
    // Legacy channel-only requests (no frequency) are 2.4/5 GHz numbers.
    let mut frequencies = req.frequencies_mhz.clone();
    if frequencies.is_empty() {
        for &channel in &req.channels {
            let freq = match channel {
                1..=13 => 2407 + 5 * channel,
                14 => 2484,
                32..=177 => 5000 + 5 * channel,
                _ => return Err(WirelessError::InvalidArgs),
            };
            frequencies.push(freq);
        }
    }
    if frequencies.len() > 255 || req.extra_ies.len() > usize::from(max_ie_len) {
        return Err(WirelessError::InvalidArgs);
    }
    let mut flags = 0;
    if req.active {
        flags |= SCAN_FLAG_ACTIVE;
    }
    if req.colocated_6ghz {
        flags |= SCAN_FLAG_COLOCATED_6GHZ;
    }
    if req.random_mac.is_some() {
        flags |= SCAN_FLAG_RANDOM_ADDR;
    }
    let mut out = alloc::vec![flags, frequencies.len() as u8, req.ssids.len() as u8, 0];
    out.extend_from_slice(&(req.extra_ies.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    for freq in frequencies {
        out.extend_from_slice(&freq.to_le_bytes());
    }
    for ssid in &req.ssids {
        out.push(ssid.len() as u8);
        out.extend_from_slice(ssid);
    }
    out.extend_from_slice(&req.extra_ies);
    if let Some(random) = &req.random_mac {
        out.extend_from_slice(&random.addr);
        out.extend_from_slice(&random.mask);
    }
    Ok(out)
}

/// Encode `CONNECT`:
///
/// ```text
/// bssid[6] | security u8 | reserved u8 | frequency_mhz u32 | ssid_len u8
/// | reserved u8 | ie_len u16 | secret_len u16 | reserved u16 | ssid | ies | secret
/// ```
///
/// `bssid` all-zero and `frequency_mhz` 0 leave the choice of BSS to the
/// module. `security` is [`SECURITY_OPEN`] (no secret), [`SECURITY_PSK`]
/// (32-byte PMK) or [`SECURITY_SAE`] (the password); a mode the module did
/// not advertise as offloaded, or an external supplicant, is refused here.
pub fn encode_connect(req: &AssociateRequest, flags: u8) -> Result<Vec<u8>, WirelessError> {
    let external: [u8; 8];
    let (security, secret): (u8, &[u8]) = match &req.security {
        SecurityConfig::Open => (SECURITY_OPEN, &[]),
        SecurityConfig::Wpa2 { psk } if flags & FLAG_PSK_OFFLOAD != 0 => (SECURITY_PSK, psk),
        SecurityConfig::Wpa3 { password }
            if flags & FLAG_SAE_OFFLOAD != 0
                && !password.is_empty()
                && password.len() <= MAX_SAE_PASSWORD =>
        {
            (SECURITY_SAE, password)
        }
        SecurityConfig::External(ext) if flags & FLAG_EXTERNAL_SME != 0 => {
            external = encode_external_security(ext);
            (SECURITY_EXTERNAL, &external)
        }
        _ => return Err(WirelessError::NotSupported),
    };
    if req.ssid.is_empty() || req.ssid.len() > MAX_SSID || req.ie.len() > MAX_BSS_IES {
        return Err(WirelessError::InvalidArgs);
    }
    let mut out = Vec::new();
    out.extend_from_slice(&req.bssid);
    out.push(security);
    out.push(0);
    out.extend_from_slice(&req.frequency_mhz.to_le_bytes());
    out.push(req.ssid.len() as u8);
    out.push(0);
    out.extend_from_slice(&(req.ie.len() as u16).to_le_bytes());
    out.extend_from_slice(&(secret.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&req.ssid);
    out.extend_from_slice(&req.ie);
    out.extend_from_slice(secret);
    Ok(out)
}

/// `SECURITY_EXTERNAL`'s secret: `use_mfp u8 | privacy u8 |
/// control_port u8 | no_encrypt u8 | over_nl80211 u8 | no_preauth u8 |
/// ethertype u16 (LE)` — `cfg80211_crypto_settings`' control-port fields
/// and `NL80211_ATTR_USE_MFP` / `PRIVACY`.
pub fn encode_external_security(ext: &crate::ExternalSecurity) -> [u8; 8] {
    let p = &ext.control_port;
    let e = p.ethertype.to_le_bytes();
    [
        u8::from(ext.use_mfp),
        u8::from(ext.privacy),
        u8::from(p.enabled),
        u8::from(p.no_encrypt),
        u8::from(p.over_nl80211),
        u8::from(p.no_preauth),
        e[0],
        e[1],
    ]
}

/// Encode `ADD_KEY`: `idx u8 | pairwise u8 | has_peer u8 | default_mgmt u8
/// | cipher u32 | peer[6] | key_len u8 | seq_len u8 | key | seq`.
pub fn encode_add_key(key: &crate::KeyParams) -> Result<Vec<u8>, i32> {
    if key.key.len() > 32 || key.seq.len() > 16 {
        return Err(22); // nl80211_parse_key: WLAN_MAX_KEY_LEN / seq <= 16
    }
    let mut out = Vec::with_capacity(16 + key.key.len() + key.seq.len());
    out.push(key.idx);
    out.push(u8::from(key.pairwise));
    out.push(u8::from(key.peer.is_some()));
    out.push(u8::from(key.default_mgmt));
    out.extend_from_slice(&key.cipher.to_le_bytes());
    out.extend_from_slice(&key.peer.unwrap_or([0; 6]));
    out.push(key.key.len() as u8);
    out.push(key.seq.len() as u8);
    out.extend_from_slice(&key.key);
    out.extend_from_slice(&key.seq);
    Ok(out)
}

/// Encode `DISCONNECT`: `reason u16 | reserved u16`.
fn encode_disconnect(reason: u16) -> [u8; 4] {
    let mut out = [0u8; 4];
    out[..2].copy_from_slice(&reason.to_le_bytes());
    out
}

/// Malformed/unsupported requests cause no allocation, native I/O, queue
/// mutation or operation-id publication.
fn validate(opcode: u32, request: &[u8]) -> Result<(), i32> {
    match opcode {
        OP_REGISTER_WIPHY => decode_register_wiphy(request).map(|_| ()),
        OP_SCAN_RESULT => decode_scan_result(request).map(|_| ()),
        OP_SCAN_DONE => decode_scan_done(request).map(|_| ()),
        OP_CONNECT_RESULT => decode_connect_result(request).map(|_| ()),
        OP_DISCONNECTED => decode_disconnected(request).map(|_| ()),
        OP_CONTROL_PORT_RX => decode_control_port_rx(request).map(|_| ()),
        wire::OP_CQM => wire::decode_cqm(request).map(|_| ()),
        wire::OP_CHANNEL_SWITCH => wire::decode_channel_switch(request).map(|_| ()),
        wire::OP_MICHAEL_MIC_FAILURE => wire::decode_michael_failure(request).map(|_| ()),
        wire::OP_STATION_INFO => wire::decode_station_record(request).map(|_| ()),
        wire::OP_SURVEY => wire::decode_survey(request).map(|_| ()),
        wire::OP_TX_POWER => wire::decode_power(request, false).map(|_| ()),
        wire::OP_WOWLAN_SUPPORT => wire::decode_wowlan_support(request).map(|_| ()),
        wire::OP_GTK_REKEY => wire::decode_gtk_rekey(request).map(|_| ()),
        wire::OP_WOWLAN_WAKEUP => wire::decode_wowlan_wakeup(request).map(|_| ()),
        wire::OP_RFKILL => wire::decode_rfkill(request).map(|_| ()),
        wire::OP_SCHED_SCAN_SUPPORT => wire::decode_sched_scan_support(request).map(|_| ()),
        wire::OP_SCHED_SCAN_RESULT => decode_scan_result(request).map(|_| ()),
        wire::OP_SCHED_SCAN_RESULTS | wire::OP_SCHED_SCAN_STOPPED if request.is_empty() => Ok(()),
        wire::OP_SCHED_SCAN_RESULTS | wire::OP_SCHED_SCAN_STOPPED => Err(-22),
        wire::OP_AP_RESULT => wire::decode_ap_result(request).map(|_| ()).ok_or(-22),
        wire::OP_AP_EVENT => wire::decode_ap_event(request).map(|_| ()).ok_or(-22),
        _ => Err(-95),
    }
}

/// A decoded `CONTROL_PORT_RX`: `(src, proto, unencrypted, pdu)`.
type ControlPortRx<'a> = ([u8; 6], u16, bool, &'a [u8]);

/// Decode `CONTROL_PORT_RX`.
fn decode_control_port_rx(request: &[u8]) -> Result<ControlPortRx<'_>, i32> {
    if request.len() < 10 || request[8] > 1 || request[9] != 0 {
        return Err(-22);
    }
    let mut src = [0u8; 6];
    src.copy_from_slice(&request[..6]);
    let proto = u16::from_be_bytes([request[6], request[7]]);
    Ok((src, proto, request[8] == 1, &request[10..]))
}

/// Mint a stable wiphy id.
fn alloc_wiphy_id() -> Result<u64, i32> {
    let counter = NEXT_WIPHY
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |id| id.checked_add(1))
        .map_err(|_| -75)?;
    Ok(MODULE_WIPHY_ID_BASE | counter)
}

fn execute(session: &Arc<Session>, opcode: u32, request: &[u8]) -> Result<Vec<u8>, i32> {
    if opcode == OP_REGISTER_WIPHY {
        return register_wiphy(session, request);
    }
    // Every report needs the wiphy it reports on.
    let shell = session.wiphy.lock().clone().ok_or(-22)?;
    match opcode {
        OP_SCAN_RESULT => shell.report_scan_result(decode_scan_result(request)?)?,
        OP_SCAN_DONE => shell.report_scan_done(decode_scan_done(request)?),
        OP_CONNECT_RESULT => {
            let (status, bssid, _frequency) = decode_connect_result(request)?;
            shell.report_connect(status, bssid);
        }
        OP_DISCONNECTED => {
            let (reason, local) = decode_disconnected(request)?;
            shell.report_disconnect(reason, local);
        }
        OP_CONTROL_PORT_RX => {
            if shell.flags & FLAG_EXTERNAL_SME == 0 {
                return Err(-95);
            }
            let (src, proto, unencrypted, pdu) = decode_control_port_rx(request)?;
            if !crate::nl80211::rx_control_port(&shell.name, src, proto, pdu, unencrypted) {
                return Err(-19);
            }
        }
        wire::OP_CQM => shell.report_cqm(wire::decode_cqm(request)?)?,
        wire::OP_CHANNEL_SWITCH => {
            shell.report_channel_switch(wire::decode_channel_switch(request)?)?
        }
        wire::OP_MICHAEL_MIC_FAILURE => {
            shell.report_michael_failure(wire::decode_michael_failure(request)?)?
        }
        wire::OP_STATION_INFO => shell.report_station(wire::decode_station_record(request)?)?,
        wire::OP_SURVEY => shell.report_survey(wire::decode_survey(request)?)?,
        wire::OP_TX_POWER => shell.report_tx_power(wire::decode_power(request, false)?)?,
        wire::OP_WOWLAN_SUPPORT => {
            shell.report_wowlan_support(wire::decode_wowlan_support(request)?)?
        }
        wire::OP_GTK_REKEY => {
            let (bssid, replay) = wire::decode_gtk_rekey(request)?;
            shell.report_gtk_rekey(bssid, replay)?
        }
        wire::OP_WOWLAN_WAKEUP => {
            shell.report_wowlan_wakeup(wire::decode_wowlan_wakeup(request)?)?
        }
        // wiphy_rfkill_set_hw_state: the rfkill core is told and a newly
        // blocked radio's interfaces go down.
        wire::OP_RFKILL => {
            crate::rfkill::set_hw_blocked(shell.wiphy_id, wire::decode_rfkill(request)?)
        }
        wire::OP_SCHED_SCAN_SUPPORT => {
            shell.report_sched_support(wire::decode_sched_scan_support(request)?)?
        }
        wire::OP_SCHED_SCAN_RESULT => shell.report_sched_result(decode_scan_result(request)?)?,
        wire::OP_SCHED_SCAN_RESULTS => shell.report_sched_results()?,
        wire::OP_SCHED_SCAN_STOPPED => shell.report_sched_stopped()?,
        wire::OP_AP_RESULT => {
            let (seq, op, status, ack) = wire::decode_ap_result(request).ok_or(-22)?;
            shell.report_ap_result(seq, op, status, ack)?
        }
        wire::OP_AP_EVENT => shell.report_ap_event(wire::decode_ap_event(request).ok_or(-22)?)?,
        _ => return Err(-95),
    }
    Ok(Vec::new())
}

fn register_wiphy(session: &Arc<Session>, request: &[u8]) -> Result<Vec<u8>, i32> {
    if session.wiphy.lock().is_some() {
        return Err(-16);
    }
    let decoded = decode_register_wiphy(request)?;
    // The wiphy is the module's netdev's: registered by this very module on
    // this very device, with this ifindex.
    let name =
        narf_bus::driver_match::module_netif_name(session.owner, session.token, decoded.ifindex)
            .ok_or(-19)?;
    let _guard = REGISTER_GUARD.lock();
    if session.wiphy.lock().is_some() {
        return Err(-16);
    }
    if registry::list().iter().any(|iface| iface.name() == name) {
        return Err(-17);
    }
    let wiphy_id = alloc_wiphy_id()?;
    let ciphers: &'static [u32] = Box::leak(decoded.ciphers.into_boxed_slice());
    let shell = TcbArc::new(ModuleWiphy {
        name: name.clone(),
        mac: decoded.mac,
        wiphy_id,
        session_id: session.id,
        flags: decoded.flags,
        max_scan_ssids: decoded.max_scan_ssids,
        max_scan_ie_len: decoded.max_scan_ie_len,
        iftype: AtomicU32::new(2),
        info: IrqSafeSpinLock::new(WirelessIfaceInfo {
            base_name: name,
            base_mac: decoded.mac,
            bands: decoded.bands,
            modes: decoded.modes,
            hw_caps: decoded.hw_caps,
        }),
        ciphers,
        connected: AtomicBool::new(false),
        ext: decoded.ext,
        station: IrqSafeSpinLock::new(None),
        survey: IrqSafeSpinLock::new(Vec::new()),
        tx_power: AtomicI32::new(i32::MIN),
        wowlan: IrqSafeSpinLock::new(None),
        wowlan_config: IrqSafeSpinLock::new(None),
        sched: IrqSafeSpinLock::new(SchedScan::default()),
        ap_serial: Arc::new(ap_control::ExclusiveControl::new()),
        ap_generation: AtomicU64::new(1),
        ap: IrqSafeSpinLock::new(ApState::default()),
        state: IrqSafeSpinLock::new(ShellState {
            bssid: None,
            scan: None,
            bss: Vec::new(),
            pending: Pending::Idle,
            ap: None,
        }),
        rx: IrqSafeSpinLock::new(None),
        tx: IrqSafeSpinLock::new(None),
    });
    registry::register(shell.clone());
    let index = registry::wiphy_index(wiphy_id).ok_or(-5)?;
    *session.wiphy.lock() = Some(shell);
    Ok(index.to_le_bytes().to_vec())
}

fn open(
    owner: u64,
    token: u64,
    id: u64,
    _device: BusDevice,
    cap: Cap<BusDeviceCap, Write>,
    event: Option<ModuleWirelessEventFn>,
) -> Result<(), i32> {
    // No device I/O here: the broker already proved this session is bound
    // to the module's exact probe device. The module owns the chip; the
    // host owns the wiphy record.
    cap.invoke(Current).map_err(|_| -19)?;
    insert_session(new_session(id, owner, token, cap, event))
}

/// Build a session. The probe device itself is not stored: the broker
/// already proved the binding, and every host action keys off the session.
fn new_session(
    id: u64,
    owner: u64,
    token: u64,
    cap: Cap<BusDeviceCap, Write>,
    event: Option<ModuleWirelessEventFn>,
) -> Arc<Session> {
    Arc::new(Session {
        id,
        owner,
        token,
        cap,
        closed: AtomicBool::new(false),
        event,
        operation: Mutex::new(None),
        wiphy: IrqSafeSpinLock::new(None),
    })
}

/// Publish a session. One session per probe device: this host serves every
/// Wi-Fi device on the machine, so the check is per (owner, token).
fn insert_session(entry: Arc<Session>) -> Result<(), i32> {
    let mut sessions = SESSIONS.lock();
    if sessions
        .iter()
        .any(|s| s.owner == entry.owner && s.token == entry.token)
    {
        return Err(-16);
    }
    sessions.push(entry);
    Ok(())
}

fn submit(id: u64, opcode: u32, request: &[u8]) -> Result<u64, i32> {
    validate(opcode, request)?;
    let session = session(id)?;
    session.current()?;
    let mut slot = session.operation.try_lock().ok_or(-16)?;
    if slot.is_some() {
        return Err(-16);
    }
    let operation = NEXT_OPERATION
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |id| id.checked_add(1))
        .map_err(|_| -75)?;
    let result = execute(&session, opcode, request);
    *slot = Some(Operation {
        id: operation,
        started: true,
        cancelled: false,
        future: None,
        result: Some(result),
    });
    Ok(operation)
}

fn poll(
    id: u64,
    operation: u64,
    capacity: usize,
    publish: &mut narf_bus::module_wireless::Publish<'_>,
) -> (i32, usize) {
    let session = match session(id) {
        Ok(s) => s,
        Err(e) => return (e, 0),
    };
    if let Err(error) = session.current() {
        return (error, 0);
    }
    let Some(mut slot) = session.operation.try_lock() else {
        return (-11, 0);
    };
    let Some(work) = slot.as_mut().filter(|work| work.id == operation) else {
        return (-22, 0);
    };
    work.advance(&mut Context::from_waker(Waker::noop()));
    if session.current().is_err() {
        return (-19, 0);
    }
    let Some(result) = work.result.as_ref() else {
        return (-11, 0);
    };
    let result = match result {
        Err(error) => (*error, 0),
        Ok(bytes) => {
            if capacity < bytes.len() {
                return (-105, bytes.len());
            }
            match publish(bytes) {
                Ok(()) => (0, bytes.len()),
                Err(error) => (error, 0),
            }
        }
    };
    *slot = None;
    result
}

fn cancel(id: u64, operation: u64) -> i32 {
    let session = match session(id) {
        Ok(s) => s,
        Err(e) => return e,
    };
    if let Err(error) = session.current() {
        return error;
    }
    let Some(mut slot) = session.operation.try_lock() else {
        return -16;
    };
    let Some(work) = slot.as_mut().filter(|work| work.id == operation) else {
        return -22;
    };
    work.request_cancel();
    0
}

fn close(id: u64) {
    let removed = {
        let mut sessions = SESSIONS.lock();
        sessions
            .iter()
            .position(|s| s.id == id)
            .map(|index| sessions.remove(index))
    };
    let Some(session) = removed else {
        return;
    };
    session.closed.store(true, Ordering::Release);
    let wiphy = session.wiphy.lock().take();
    if let Some(wiphy) = wiphy {
        // The radio is going away: an association does not survive it.
        if wiphy.state.lock().bssid.take().is_some() {
            crate::nl80211::notify_disconnect(&wiphy.name, 3, false);
        }
        wiphy.set_carrier(false);
        crate::nl80211::notify_interface_removed(wiphy.as_ref());
        registry::unregister(wiphy.name());
    }
    session.cap.revoke();
    narf_scheduler::spawn(async move {
        let mut slot = session.operation.lock().await;
        if let Some(work) = slot.as_mut() {
            if work.started {
                if let Some(future) = work.future.take() {
                    let _ = future.await;
                }
            }
        }
        *slot = None;
    });
}
