// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! LE Audio ISO connection tracking + settings bits (#4062).
//!
//! CIG/CIS/BIG HCI command builders landed; ISO connection
//! tracking in the pump and the mgmt settings bits 18-21 are
//! still absent. This module is the tracking core: CIS/BIG
//! handle registry with lifecycle states, and the settings-bit
//! advertisement decision from controller feature facts (bits
//! are only advertised when the controller actually supports
//! the role). ISO socket type and pump wiring remain the
//! remainder. No hardware claim.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use narf_lib::sync::SharedRegistryLock;

/// Mgmt setting bit: CIS central.
pub const SETTING_CIS_CENTRAL: u32 = 1 << 18;
/// Mgmt setting bit: CIS peripheral.
pub const SETTING_CIS_PERIPHERAL: u32 = 1 << 19;
/// Mgmt setting bit: ISO broadcaster.
pub const SETTING_ISO_BROADCASTER: u32 = 1 << 20;
/// Mgmt setting bit: ISO sync receiver.
pub const SETTING_ISO_SYNC_RECEIVER: u32 = 1 << 21;

/// Controller ISO feature facts (from LE feature reads).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IsoFeatures {
    /// Connected Isochronous Stream central supported.
    pub cis_central: bool,
    /// CIS peripheral supported.
    pub cis_peripheral: bool,
    /// Broadcast Isochronous Stream broadcaster supported.
    pub bis_broadcaster: bool,
    /// BIS sync receiver supported.
    pub bis_sync_receiver: bool,
}

/// Settings bits to advertise for these features. A bit is only
/// set when the controller supports the role — advertising CIS
/// central without it would fail every LE Audio setup attempt
/// in userspace instead of refusing honestly at discovery.
pub fn settings_bits(features: &IsoFeatures) -> u32 {
    let mut bits = 0;
    if features.cis_central {
        bits |= SETTING_CIS_CENTRAL;
    }
    if features.cis_peripheral {
        bits |= SETTING_CIS_PERIPHERAL;
    }
    if features.bis_broadcaster {
        bits |= SETTING_ISO_BROADCASTER;
    }
    if features.bis_sync_receiver {
        bits |= SETTING_ISO_SYNC_RECEIVER;
    }
    bits
}

/// ISO connection kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsoKind {
    /// Connected isochronous stream (in a CIG).
    Cis {
        /// CIG identifier.
        cig_id: u8,
        /// CIS identifier within the group.
        cis_id: u8,
    },
    /// Broadcast isochronous stream (in a BIG).
    Bis {
        /// BIG handle.
        big_handle: u8,
    },
}

/// Lifecycle state of one ISO connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsoState {
    /// Create/accept issued, awaiting established event.
    Pending,
    /// LE CIS Established / BIG sync established.
    Established,
    /// Disconnect issued, awaiting completion.
    Disconnecting,
}

/// One tracked ISO connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsoConnection {
    /// Controller connection handle.
    pub handle: u16,
    /// Kind and group identity.
    pub kind: IsoKind,
    /// Lifecycle state.
    pub state: IsoState,
}

/// The ISO connection registry.
#[derive(Clone, Debug, Default)]
pub struct IsoRegistry {
    connections: Vec<IsoConnection>,
}

impl IsoRegistry {
    /// Empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Track a new pending connection. Duplicate handles refuse.
    pub fn add(&mut self, handle: u16, kind: IsoKind) -> bool {
        if handle > 0x0fff || self.connections.iter().any(|c| c.handle == handle) {
            return false;
        }
        self.connections.push(IsoConnection {
            handle,
            kind,
            state: IsoState::Pending,
        });
        true
    }

    /// LE CIS Established / sync established event.
    pub fn established(&mut self, handle: u16) -> bool {
        self.transition(handle, IsoState::Pending, IsoState::Established)
    }

    /// Disconnect issued.
    pub fn disconnecting(&mut self, handle: u16) -> bool {
        self.transition(handle, IsoState::Established, IsoState::Disconnecting)
            || self.transition(handle, IsoState::Pending, IsoState::Disconnecting)
    }

    /// Disconnection complete: drop the entry.
    pub fn remove(&mut self, handle: u16) -> bool {
        let before = self.connections.len();
        self.connections.retain(|c| c.handle != handle);
        self.connections.len() != before
    }

    fn transition(&mut self, handle: u16, from: IsoState, to: IsoState) -> bool {
        match self
            .connections
            .iter_mut()
            .find(|c| c.handle == handle && c.state == from)
        {
            Some(c) => {
                c.state = to;
                true
            }
            None => false,
        }
    }

    /// Look up a connection.
    pub fn get(&self, handle: u16) -> Option<&IsoConnection> {
        self.connections.iter().find(|c| c.handle == handle)
    }

    /// Established CIS count in one CIG.
    pub fn established_in_cig(&self, cig_id: u8) -> usize {
        self.connections
            .iter()
            .filter(|c| {
                c.state == IsoState::Established
                    && matches!(c.kind, IsoKind::Cis { cig_id: g, .. } if g == cig_id)
            })
            .count()
    }
}

/// Per-controller ISO state the pump/mgmt share (#4062 wiring):
/// registered feature facts plus the live connection registry.
/// A controller that never registers features advertises no
/// settings bits 18-21 — the bits are earned, not assumed.
static ISO_STATE: SharedRegistryLock<BTreeMap<usize, (IsoFeatures, IsoRegistry)>> =
    SharedRegistryLock::new(BTreeMap::new());

/// Record a controller's ISO feature facts (from its LE feature
/// read, by whichever driver/pump path learned them).
pub fn register_features(index: usize, features: IsoFeatures) {
    ISO_STATE
        .lock()
        .entry(index)
        .or_insert_with(|| (IsoFeatures::default(), IsoRegistry::new()))
        .0 = features;
}

/// A controller's registered ISO features (none by default).
pub fn features_for(index: usize) -> IsoFeatures {
    ISO_STATE
        .lock()
        .get(&index)
        .map_or(IsoFeatures::default(), |(f, _)| *f)
}

/// Mgmt settings bits 18-21 to advertise for `index`.
pub fn settings_bits_for(index: usize) -> u32 {
    settings_bits(&features_for(index))
}

/// Track a pending CIS/BIS handle on `index` (Create CIS / BIG
/// sync issued). Duplicate or out-of-range handles refuse.
pub fn track(index: usize, handle: u16, kind: IsoKind) -> bool {
    ISO_STATE
        .lock()
        .entry(index)
        .or_insert_with(|| (IsoFeatures::default(), IsoRegistry::new()))
        .1
        .add(handle, kind)
}

/// LE CIS Established / BIG sync established on `index`.
pub fn established(index: usize, handle: u16) -> bool {
    ISO_STATE
        .lock()
        .get_mut(&index)
        .is_some_and(|(_, r)| r.established(handle))
}

/// Disconnect issued for an ISO handle on `index`.
pub fn disconnecting(index: usize, handle: u16) -> bool {
    ISO_STATE
        .lock()
        .get_mut(&index)
        .is_some_and(|(_, r)| r.disconnecting(handle))
}

/// Disconnection complete: drop the ISO entry on `index`.
pub fn remove(index: usize, handle: u16) -> bool {
    ISO_STATE
        .lock()
        .get_mut(&index)
        .is_some_and(|(_, r)| r.remove(handle))
}

/// Look up a tracked ISO connection on `index`.
pub fn connection(index: usize, handle: u16) -> Option<IsoConnection> {
    ISO_STATE
        .lock()
        .get(&index)
        .and_then(|(_, r)| r.get(handle).copied())
}

/// Established CIS count in one CIG on `index`.
pub fn established_in_cig(index: usize, cig_id: u8) -> usize {
    ISO_STATE
        .lock()
        .get(&index)
        .map_or(0, |(_, r)| r.established_in_cig(cig_id))
}

/// Forget a controller's ISO state (detach / power-off): a later
/// controller reusing the index must not inherit CIS handles or
/// settings bits from a radio that is gone.
pub fn clear(index: usize) {
    ISO_STATE.lock().remove(&index);
}

/// Test-only: drain every controller's ISO state.
#[doc(hidden)]
pub fn __test_reset() {
    ISO_STATE.lock().clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_bits_follow_features() {
        let f = IsoFeatures {
            cis_central: true,
            cis_peripheral: true,
            bis_broadcaster: false,
            bis_sync_receiver: true,
        };
        assert_eq!(
            settings_bits(&f),
            SETTING_CIS_CENTRAL | SETTING_CIS_PERIPHERAL | SETTING_ISO_SYNC_RECEIVER
        );
        assert_eq!(settings_bits(&IsoFeatures::default()), 0);
    }

    #[test]
    fn connection_lifecycle() {
        let mut r = IsoRegistry::new();
        assert!(r.add(
            0x40,
            IsoKind::Cis {
                cig_id: 1,
                cis_id: 0
            }
        ));
        assert!(!r.add(
            0x40,
            IsoKind::Cis {
                cig_id: 1,
                cis_id: 1
            }
        ));
        assert!(!r.add(0x1000, IsoKind::Bis { big_handle: 1 }));
        assert!(r.established(0x40));
        assert!(!r.established(0x40), "already established");
        assert_eq!(r.established_in_cig(1), 1);
        assert!(r.disconnecting(0x40));
        assert!(r.remove(0x40));
        assert!(r.get(0x40).is_none());
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_iso_conn() -> TestResult {
        let mut r = IsoRegistry::new();
        if !r.add(0x40, IsoKind::Bis { big_handle: 1 }) || !r.established(0x40) {
            return TestResult::Fail("ISO tracking wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/iso", smoke_iso_conn);
}
