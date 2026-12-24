// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Bluetooth/Wi-Fi coexistence contract (#4065 slice 1).
//!
//! Combo chips in tree (MT7925/MT7922, QCNFA765/WCN6855, Intel)
//! share one 2.4 GHz antenna path between BT and Wi-Fi, but the
//! two stacks had no shared view of each other's activity: no
//! SCO/ACL priority signalling to wifi, no wifi channel/activity
//! import for BT, no vendor coex commands. Linux handles this in
//! the wifi drivers (iwlwifi/ath11k/mt76 coex + firmware).
//!
//! This module is the contract both sides program against, ahead
//! of any per-vendor firmware command (which needs Daniel's call
//! on the first combo — P14s QCNFA765 vs Alder Lake MT7925 — and
//! hardware validation):
//!
//! * BT publishes [`BtActivity`] per controller: SCO/eSCO voice
//!   (the latency-critical tenant), ACL data, LE advertising /
//!   scanning / connected, and inquiry/page activity.
//! * Wi-Fi publishes [`WifiActivity`]: associated channel and
//!   whether it is scanning or carrying latency-sensitive TX.
//! * [`arbitrate`] is the shared decision: what wifi should do
//!   (nothing, defer scan, yield the antenna to SCO) given both
//!   snapshots. Vendor firmware setup consumes the same state;
//!   it does not invent its own.
//!
//! State is per-controller atomics: publish/query never blocks a
//! pump, and a stale snapshot only ever over-yields.

use core::sync::atomic::{AtomicU32, Ordering};

/// Controllers tracked (mgmt index space; combo chips are one BT
/// function each, dongles simply never publish wifi activity).
pub const MAX_CONTROLLERS: usize = 4;

/// What a Bluetooth controller is doing that wifi must know
/// about. Priority order is SCO > ACL > LE > inquiry/page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BtActivity(u32);

impl BtActivity {
    /// SCO/eSCO voice link up: periodic reserved slots, the one
    /// tenant wifi must not starve.
    pub const SCO: BtActivity = BtActivity(1 << 0);
    /// ACL data connection(s) up.
    pub const ACL: BtActivity = BtActivity(1 << 1);
    /// LE connection(s) up.
    pub const LE_CONNECTED: BtActivity = BtActivity(1 << 2);
    /// LE advertising (any set enabled).
    pub const LE_ADVERTISING: BtActivity = BtActivity(1 << 3);
    /// LE scanning or BR/EDR inquiry.
    pub const SCANNING: BtActivity = BtActivity(1 << 4);
    /// Paging / connecting.
    pub const CONNECTING: BtActivity = BtActivity(1 << 5);

    pub const fn empty() -> BtActivity {
        BtActivity(0)
    }
    pub const fn bits(self) -> u32 {
        self.0
    }
    pub const fn from_bits_truncate(bits: u32) -> BtActivity {
        BtActivity(bits & 0x3f)
    }
    pub const fn contains(self, other: BtActivity) -> bool {
        self.0 & other.0 == other.0
    }
    pub const fn intersects(self, other: BtActivity) -> bool {
        self.0 & other.0 != 0
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl core::ops::BitOr for BtActivity {
    type Output = BtActivity;
    fn bitor(self, rhs: BtActivity) -> BtActivity {
        BtActivity(self.0 | rhs.0)
    }
}

/// What wifi is doing that BT (and the arbitrator) must know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WifiActivity {
    /// Associated channel centre in MHz; 0 = not associated.
    /// Only 2.4 GHz (2402–2480) contends with BT.
    pub channel_mhz: u32,
    /// A scan (off-channel excursion) is running or queued.
    pub scanning: bool,
    /// Latency-sensitive TX queued (voice/video access category).
    pub latency_tx: bool,
}

impl WifiActivity {
    pub const IDLE: WifiActivity = WifiActivity {
        channel_mhz: 0,
        scanning: false,
        latency_tx: false,
    };

    /// Whether wifi currently contends for the shared antenna.
    pub fn contends(&self) -> bool {
        (2402..=2480).contains(&self.channel_mhz)
    }
}

/// The arbitration outcome for wifi.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoexDecision {
    /// No contention: wifi proceeds normally.
    Proceed,
    /// BT is active but not voice: wifi proceeds, but should not
    /// start an off-channel scan that would strand BT slots.
    DeferScan,
    /// SCO voice is up on the shared antenna: wifi yields —
    /// defer scan and hold bulk TX behind the voice slots.
    YieldToSco,
}

/// Shared arbitration: BT voice wins the antenna, BT data wins
/// over wifi scanning, everything else proceeds. Wifi off the
/// 2.4 GHz band (or unassociated and not scanning) never yields.
pub fn arbitrate(bt: BtActivity, wifi: WifiActivity) -> CoexDecision {
    if !wifi.contends() && !wifi.scanning {
        return CoexDecision::Proceed;
    }
    if bt.contains(BtActivity::SCO) {
        return CoexDecision::YieldToSco;
    }
    if wifi.scanning
        && bt.intersects(
            BtActivity::ACL
                | BtActivity::LE_CONNECTED
                | BtActivity::LE_ADVERTISING
                | BtActivity::CONNECTING,
        )
    {
        return CoexDecision::DeferScan;
    }
    CoexDecision::Proceed
}

static BT_ACTIVITY: [AtomicU32; MAX_CONTROLLERS] = [const { AtomicU32::new(0) }; MAX_CONTROLLERS];
static WIFI_CHANNEL_MHZ: AtomicU32 = AtomicU32::new(0);
static WIFI_FLAGS: AtomicU32 = AtomicU32::new(0);
const WIFI_SCANNING: u32 = 1 << 0;
const WIFI_LATENCY_TX: u32 = 1 << 1;

/// Publish one controller's BT activity (pump/mgmt state changes).
pub fn publish_bt_activity(index: usize, activity: BtActivity) {
    if let Some(slot) = BT_ACTIVITY.get(index) {
        slot.store(activity.bits(), Ordering::Release);
    }
}

/// Current BT activity of one controller (empty when unknown).
pub fn bt_activity(index: usize) -> BtActivity {
    BT_ACTIVITY.get(index).map_or(BtActivity::empty(), |slot| {
        BtActivity::from_bits_truncate(slot.load(Ordering::Acquire))
    })
}

/// Publish wifi activity (association/scan state changes).
pub fn publish_wifi_activity(activity: WifiActivity) {
    WIFI_CHANNEL_MHZ.store(activity.channel_mhz, Ordering::Release);
    let mut flags = 0;
    if activity.scanning {
        flags |= WIFI_SCANNING;
    }
    if activity.latency_tx {
        flags |= WIFI_LATENCY_TX;
    }
    WIFI_FLAGS.store(flags, Ordering::Release);
}

/// Current wifi activity snapshot.
pub fn wifi_activity() -> WifiActivity {
    let flags = WIFI_FLAGS.load(Ordering::Acquire);
    WifiActivity {
        channel_mhz: WIFI_CHANNEL_MHZ.load(Ordering::Acquire),
        scanning: flags & WIFI_SCANNING != 0,
        latency_tx: flags & WIFI_LATENCY_TX != 0,
    }
}

/// Forget one controller's published activity (detach): a later
/// controller reusing the index must not inherit a stale SCO/ACL
/// claim that makes wifi yield to a radio that is gone.
pub fn clear_bt_activity(index: usize) {
    publish_bt_activity(index, BtActivity::empty());
}

/// Test-only: drain every published snapshot.
#[doc(hidden)]
pub fn __test_reset() {
    for slot in &BT_ACTIVITY {
        slot.store(0, Ordering::Release);
    }
    publish_wifi_activity(WifiActivity::IDLE);
}

/// The decision wifi should act on right now for `index`'s combo.
pub fn decision_for(index: usize) -> CoexDecision {
    arbitrate(bt_activity(index), wifi_activity())
}

/// Packet-traffic arbitration over the published snapshots
/// (#4065): translate BT/wifi activity into PTA requests and
/// grant the antenna. SCO voice is the highest priority tenant,
/// latency wifi TX outranks bulk BT, and non-contending wifi
/// (off 2.4 GHz, not scanning) never blocks BT. The arbiter is
/// shared state so equal-priority fairness accounting persists
/// across calls; per-vendor firmware coex commands remain gated
/// on Daniel's combo call + hardware validation — this grants
/// in software only and invents no vendor bytes.
pub fn pta_grant(index: usize) -> crate::coex_pta::Grant {
    use crate::coex_pta::{Priority, PtaArbiter, Request, Requester};
    use narf_lib::sync::IrqSafeSpinLock;
    static ARBITER: IrqSafeSpinLock<PtaArbiter> = IrqSafeSpinLock::new(PtaArbiter::new());
    let bt = bt_activity(index);
    let wifi = wifi_activity();
    let bt_req = if bt.contains(BtActivity::SCO) {
        Some(Request {
            who: Requester::Bluetooth,
            priority: Priority::Voice,
            duration_us: 1_250,
        })
    } else if bt.intersects(BtActivity::ACL | BtActivity::LE_CONNECTED) {
        Some(Request {
            who: Requester::Bluetooth,
            priority: Priority::Bulk,
            duration_us: 1_000,
        })
    } else if bt
        .intersects(BtActivity::LE_ADVERTISING | BtActivity::SCANNING | BtActivity::CONNECTING)
    {
        Some(Request {
            who: Requester::Bluetooth,
            priority: Priority::Maintenance,
            duration_us: 500,
        })
    } else {
        None
    };
    let wifi_req = if wifi.latency_tx && wifi.contends() {
        Some(Request {
            who: Requester::Wifi,
            priority: Priority::TimeCritical,
            duration_us: 1_000,
        })
    } else if wifi.contends() || wifi.scanning {
        Some(Request {
            who: Requester::Wifi,
            priority: Priority::Bulk,
            duration_us: 1_000,
        })
    } else {
        None
    };
    let overlap = wifi.contends() || wifi.scanning;
    ARBITER.lock().arbitrate(bt_req, wifi_req, overlap)
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::*;

    fn smoke_coex_contract() -> TestResult {
        let wifi24 = WifiActivity {
            channel_mhz: 2437,
            scanning: false,
            latency_tx: false,
        };
        let wifi5 = WifiActivity {
            channel_mhz: 5180,
            ..wifi24
        };
        // SCO on the shared band: wifi yields.
        if arbitrate(BtActivity::SCO | BtActivity::ACL, wifi24) != CoexDecision::YieldToSco {
            return TestResult::Fail("SCO did not win the antenna");
        }
        // SCO with wifi on 5 GHz: no contention.
        if arbitrate(BtActivity::SCO, wifi5) != CoexDecision::Proceed {
            return TestResult::Fail("5 GHz wifi yielded to SCO");
        }
        // ACL up + wifi wants to scan: defer the scan.
        let scanning = WifiActivity {
            scanning: true,
            ..wifi24
        };
        if arbitrate(BtActivity::ACL, scanning) != CoexDecision::DeferScan {
            return TestResult::Fail("scan not deferred for ACL");
        }
        // Idle BT: everything proceeds.
        if arbitrate(BtActivity::empty(), scanning) != CoexDecision::Proceed {
            return TestResult::Fail("idle BT blocked wifi");
        }
        // Registry round-trip.
        publish_bt_activity(0, BtActivity::SCO);
        publish_wifi_activity(wifi24);
        if bt_activity(0) != BtActivity::SCO
            || wifi_activity() != wifi24
            || decision_for(0) != CoexDecision::YieldToSco
            || !bt_activity(99).is_empty()
        {
            return TestResult::Fail("coex registry round-trip wrong");
        }
        __test_reset();
        if !bt_activity(0).is_empty() || wifi_activity() != WifiActivity::IDLE {
            return TestResult::Fail("coex test reset left stale activity");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/coex", smoke_coex_contract);
}
