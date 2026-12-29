//! LE auto-connect registry: the host side of mgmt ADD_DEVICE
//! (0x0033), REMOVE_DEVICE (0x0034) and LOAD_CONN_PARAM (0x0035).
//!
//! Linux keeps this per `hci_dev` as `le_conn_params` plus the
//! `pend_le_conns` and `pend_le_reports` lists (net/bluetooth/hci_core.c
//! and hci_sync.c): a peer added with action 0x02 ("auto-connect remote
//! device") is connected whenever it advertises and is not already
//! connected, one with 0x01 when it advertises to this side, and one with
//! 0x00 is reported. NARF keeps the same record here, keyed by
//! controller index, and the pump (`pump_background.rs`) scans passively
//! for these peers and connects to the one it hears.
//!
//! Peers are stored in the pump's HCI address domain:
//! `[address_type, bd_addr]` with type 0 for LE public and 1 for LE
//! random (only static random identities are accepted by mgmt).
//!
//! The registry is plain data under one lock. The pump reads a
//! snapshot every step and compares the `generation` counter, so
//! mgmt never has to reach into a pump core that a step owns.
//!
//! Reference: Bluetooth Core Specification 5.3, Vol 4 Part E §7.8.10..16;
//! Linux v7.4 `net/bluetooth/mgmt.c` (`add_device`, `remove_device`,
//! `load_conn_param`, `set_device_flags`) and `hci_conn_params`
//! semantics. No Linux code is copied.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use narf_lib::sync::SharedRegistryLock;

/// mgmt ADD_DEVICE action 0x00: background scan, report only.
pub const ACTION_REPORT: u8 = 0x00;
/// mgmt ADD_DEVICE action 0x01: allow incoming connection
/// (BR/EDR) or connect on directed advertising (LE).
pub const ACTION_DIRECT: u8 = 0x01;
/// mgmt ADD_DEVICE action 0x02: auto-connect remote device.
pub const ACTION_ALWAYS: u8 = 0x02;

/// mgmt SET_DEVICE_FLAGS: the peer may wake the host (Linux
/// `HCI_CONN_FLAG_REMOTE_WAKEUP`).
pub const FLAG_REMOTE_WAKEUP: u32 = 0x01;
/// A controller that resolves addresses keeps the peer in device privacy
/// mode: it is heard under its identity address too (Linux
/// `HCI_CONN_FLAG_DEVICE_PRIVACY`).
pub const FLAG_DEVICE_PRIVACY: u32 = 0x02;
/// Such a controller resolves the peer's addresses (Linux
/// `HCI_CONN_FLAG_ADDRESS_RESOLUTION`).
pub const FLAG_ADDRESS_RESOLUTION: u32 = 0x04;

/// LE connection parameters for one peer (mgmt
/// `mgmt_conn_param`), in HCI units: intervals in 1.25 ms,
/// latency in connection events, timeout in 10 ms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnParams {
    pub min_interval: u16,
    pub max_interval: u16,
    pub latency: u16,
    pub timeout: u16,
}

impl ConnParams {
    /// The range checks LE Create Connection itself enforces
    /// (§7.8.12) plus the latency bound the supervision timeout
    /// implies (Vol 6 Part B §4.5.2): interval 0x0006..=0x0C80,
    /// min <= max, latency <= 0x01F3, timeout 0x000A..=0x0C80, and
    /// `latency <= timeout * 4 / max_interval - 1` (the timeout must
    /// outlast `(1 + latency) * interval * 2`). The same bounds
    /// Linux applies in `hci_check_conn_params`.
    pub fn is_valid(&self) -> bool {
        if self.min_interval > self.max_interval
            || self.min_interval < 0x0006
            || self.max_interval > 0x0C80
        {
            return false;
        }
        if self.timeout < 0x000A || self.timeout > 0x0C80 {
            return false;
        }
        if self.latency > 0x01F3 {
            return false;
        }
        // timeout_ms = timeout * 10 and interval_ms = max * 1.25, so
        // (1 + latency) * interval_ms * 2 < timeout_ms reduces to
        // 1 + latency < timeout * 4 / max.
        let max_latency =
            (u32::from(self.timeout) * 4 / u32::from(self.max_interval)).saturating_sub(1);
        u32::from(self.latency) <= max_latency
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Entry {
    /// The action it was added with, unless it was removed since.
    action: Option<u8>,
    /// `FLAG_*`.
    flags: u32,
    /// Parameters from LOAD_CONN_PARAM, if any.
    params: Option<ConnParams>,
}

#[derive(Debug, Default)]
struct Controller {
    peers: BTreeMap<[u8; 7], Entry>,
    /// Bumped on every change a pump has to act on.
    generation: u64,
    /// Bumped on every power-on: the controller was reset, so its
    /// filter accept list and any pending create are gone.
    power_epoch: u64,
}

static REGISTRY: SharedRegistryLock<BTreeMap<usize, Controller>> =
    SharedRegistryLock::new(BTreeMap::new());

/// A peer that was added.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub peer: [u8; 7],
    /// `ACTION_*`.
    pub action: u8,
    /// `FLAG_*`.
    pub flags: u32,
}

/// Have controller `index` do `action` for `peer` from here on. Returns
/// whether anything changed.
pub fn add(index: usize, peer: [u8; 7], action: u8) -> bool {
    let mut reg = REGISTRY.lock();
    let ctrl = reg.entry(index).or_default();
    let entry = ctrl.peers.entry(peer).or_default();
    if entry.action == Some(action) {
        return false;
    }
    entry.action = Some(action);
    ctrl.generation = ctrl.generation.wrapping_add(1);
    true
}

/// Stop auto-connecting to `peer`. Returns whether it was added.
/// Stored connection parameters survive (Linux keeps the
/// `hci_conn_params` entry with auto_connect DISABLED).
pub fn remove(index: usize, peer: &[u8; 7]) -> bool {
    let mut reg = REGISTRY.lock();
    let Some(ctrl) = reg.get_mut(&index) else {
        return false;
    };
    let Some(entry) = ctrl.peers.get_mut(peer) else {
        return false;
    };
    if entry.action.is_none() {
        return false;
    }
    entry.action = None;
    if entry.params.is_none() {
        ctrl.peers.remove(peer);
    }
    ctrl.generation = ctrl.generation.wrapping_add(1);
    true
}

/// Forget `peer` with its parameters (Linux `hci_conn_params_del`).
pub fn forget_peer(index: usize, peer: &[u8; 7]) {
    let mut reg = REGISTRY.lock();
    let Some(ctrl) = reg.get_mut(&index) else {
        return;
    };
    if ctrl.peers.remove(peer).is_some() {
        ctrl.generation = ctrl.generation.wrapping_add(1);
    }
}

/// Stop auto-connecting to every peer; returns the peers removed,
/// in registry order.
pub fn remove_all(index: usize) -> Vec<[u8; 7]> {
    let mut reg = REGISTRY.lock();
    let Some(ctrl) = reg.get_mut(&index) else {
        return Vec::new();
    };
    let removed: Vec<[u8; 7]> = ctrl
        .peers
        .iter()
        .filter(|(_, e)| e.action.is_some())
        .map(|(p, _)| *p)
        .collect();
    if removed.is_empty() {
        return removed;
    }
    for p in &removed {
        if let Some(e) = ctrl.peers.get_mut(p) {
            e.action = None;
        }
    }
    ctrl.peers.retain(|_, e| e.params.is_some());
    ctrl.generation = ctrl.generation.wrapping_add(1);
    removed
}

/// LOAD_CONN_PARAM: with `replace`, first drop the parameters of
/// every peer that is not marked for auto-connect (Linux
/// `hci_conn_params_clear_disabled`, done when more than one entry
/// is loaded); then store `entries`, later entries for the same
/// peer winning. Invalid entries must be filtered out by the
/// caller.
pub fn load_params(index: usize, entries: &[([u8; 7], ConnParams)], replace: bool) {
    let mut reg = REGISTRY.lock();
    let ctrl = reg.entry(index).or_default();
    if replace {
        ctrl.peers.retain(|_, e| e.action.is_some());
        for e in ctrl.peers.values_mut() {
            e.params = None;
        }
    }
    for (peer, params) in entries {
        ctrl.peers.entry(*peer).or_default().params = Some(*params);
    }
    ctrl.generation = ctrl.generation.wrapping_add(1);
}

/// Stored connection parameters for `peer`.
pub fn params(index: usize, peer: &[u8; 7]) -> Option<ConnParams> {
    REGISTRY
        .lock()
        .get(&index)
        .and_then(|c| c.peers.get(peer))
        .and_then(|e| e.params)
}

/// What is to be done for `peer`, if it was added.
pub fn action(index: usize, peer: &[u8; 7]) -> Option<u8> {
    REGISTRY
        .lock()
        .get(&index)
        .and_then(|c| c.peers.get(peer))
        .and_then(|e| e.action)
}

/// The flags of `peer`.
pub fn flags(index: usize, peer: &[u8; 7]) -> u32 {
    REGISTRY
        .lock()
        .get(&index)
        .and_then(|c| c.peers.get(peer))
        .map_or(0, |e| e.flags)
}

/// Whether there is a record of `peer` (Linux `hci_conn_params_lookup`).
pub fn is_known(index: usize, peer: &[u8; 7]) -> bool {
    REGISTRY
        .lock()
        .get(&index)
        .is_some_and(|c| c.peers.contains_key(peer))
}

/// Have a record of `peer`, without an action (Linux `hci_conn_params_add`).
/// One that is there stays as it is.
pub fn remember(index: usize, peer: &[u8; 7]) {
    let mut reg = REGISTRY.lock();
    let ctrl = reg.entry(index).or_default();
    let _ = ctrl.peers.entry(*peer).or_default();
}

/// Set the flags of `peer`, of which there is a record from here on (Linux
/// `set_device_flags`).
pub fn set_flags(index: usize, peer: &[u8; 7], flags: u32) {
    let mut reg = REGISTRY.lock();
    let ctrl = reg.entry(index).or_default();
    ctrl.peers.entry(*peer).or_default().flags = flags;
    ctrl.generation = ctrl.generation.wrapping_add(1);
}

/// The added peers of controller `index` (sorted) and the
/// registry generation they were read at.
pub fn targets(index: usize) -> (u64, Vec<Target>) {
    let reg = REGISTRY.lock();
    match reg.get(&index) {
        Some(c) => (
            c.generation,
            c.peers
                .iter()
                .filter_map(|(p, e)| {
                    Some(Target {
                        peer: *p,
                        action: e.action?,
                        flags: e.flags,
                    })
                })
                .collect(),
        ),
        None => (0, Vec::new()),
    }
}

/// Record that controller `index` is being powered on (and so
/// reset): the pump forgets what it programmed into the old
/// controller state.
pub fn note_power_on(index: usize) {
    let mut reg = REGISTRY.lock();
    let ctrl = reg.entry(index).or_default();
    ctrl.power_epoch = ctrl.power_epoch.wrapping_add(1);
}

/// The power-on counter [`note_power_on`] advances.
pub fn power_epoch(index: usize) -> u64 {
    REGISTRY.lock().get(&index).map_or(0, |c| c.power_epoch)
}

/// Drop everything recorded for controller `index` (the controller
/// went away; a later controller at the same ordinal starts clean).
pub fn forget(index: usize) {
    REGISTRY.lock().remove(&index);
}

/// Test-only: drop every controller's record.
#[doc(hidden)]
pub fn __test_reset() {
    REGISTRY.lock().clear();
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    const P1: [u8; 7] = [0, 1, 2, 3, 4, 5, 6];
    const P2: [u8; 7] = [1, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xC5];

    fn smoke_autoconnect_registry() -> TestResult {
        __test_reset();
        let (g0, t0) = targets(7);
        let mut ok = g0 == 0 && t0.is_empty();
        let peers = || -> Vec<[u8; 7]> { targets(7).1.iter().map(|t| t.peer).collect() };
        ok &= add(7, P2, ACTION_ALWAYS) && add(7, P1, ACTION_REPORT);
        ok &= !add(7, P1, ACTION_REPORT) && action(7, &P1) == Some(ACTION_REPORT);
        ok &= targets(7).0 == 2 && peers() == [P1, P2];
        set_flags(7, &P1, FLAG_DEVICE_PRIVACY);
        ok &= flags(7, &P1) == FLAG_DEVICE_PRIVACY && !is_known(8, &P1);
        set_flags(8, &P1, 0);
        ok &= flags(7, &P2) == 0 && is_known(8, &P1);
        forget_peer(8, &P1);
        // Params outlive REMOVE_DEVICE; the peer stops being a target.
        let p = ConnParams {
            min_interval: 0x0018,
            max_interval: 0x0028,
            latency: 0,
            timeout: 0x01F4,
        };
        load_params(7, &[(P1, p)], false);
        ok &= params(7, &P1) == Some(p);
        ok &= remove(7, &P1) && !remove(7, &P1);
        ok &= params(7, &P1) == Some(p) && action(7, &P1).is_none() && is_known(7, &P1);
        ok &= peers() == [P2];
        // A replacing load drops parameters of peers not auto-connected.
        load_params(7, &[], true);
        ok &= params(7, &P1).is_none();
        ok &= remove_all(7) == [P2] && targets(7).1.is_empty();
        ok &= remove_all(7).is_empty();
        note_power_on(7);
        ok &= power_epoch(7) == 1 && power_epoch(8) == 0;
        forget(7);
        ok &= power_epoch(7) == 0 && targets(7).1.is_empty();
        __test_reset();
        if !ok {
            return TestResult::Fail("auto-connect registry bookkeeping wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/autoconnect", smoke_autoconnect_registry);

    fn smoke_autoconnect_conn_params_validation() -> TestResult {
        let good = ConnParams {
            min_interval: 0x0018,
            max_interval: 0x0028,
            latency: 0,
            timeout: 0x01F4,
        };
        let mut ok = good.is_valid();
        ok &= !ConnParams {
            min_interval: 0x0030,
            ..good
        }
        .is_valid(); // min > max
        ok &= !ConnParams {
            min_interval: 0x0005,
            ..good
        }
        .is_valid(); // interval below 7.5 ms
        ok &= !ConnParams {
            max_interval: 0x0C81,
            ..good
        }
        .is_valid();
        ok &= !ConnParams {
            timeout: 0x0009,
            ..good
        }
        .is_valid();
        ok &= !ConnParams {
            latency: 0x01F4,
            ..good
        }
        .is_valid();
        // 50 ms interval, 500 ms timeout: 500 * 4 / 40 - 1 = 4, so
        // latency 4 fits and 5 does not.
        let short = ConnParams {
            timeout: 0x0032,
            ..good
        };
        ok &= ConnParams {
            latency: 4,
            ..short
        }
        .is_valid();
        ok &= !ConnParams {
            latency: 5,
            ..short
        }
        .is_valid();
        if !ok {
            return TestResult::Fail("connection parameter checks wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "bluetooth/autoconnect",
        smoke_autoconnect_conn_params_validation
    );
}
