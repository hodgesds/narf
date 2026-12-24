// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Wi-Fi/BT coexistence PTA arbitration (#4065 remainder).
//!
//! The coex contract (BT activity export, wifi activity import,
//! arbitration decision) landed; per-vendor firmware commands
//! wait on Daniel's combo-chip call. This module is the packet
//! traffic arbitration core those commands will program: BT and
//! Wi-Fi present priority requests for the shared antenna, SCO
//! voice outranks everything, and fairness accounting keeps a
//! bulk Wi-Fi transfer from starving BT (and vice versa) across
//! arbitration windows. No vendor command bytes are invented.

/// Who is asking for the antenna.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Requester {
    /// Bluetooth.
    Bluetooth,
    /// Wi-Fi.
    Wifi,
}

/// Request priority (higher wins). SCO voice is isochronous and
/// cannot wait; BT inquiry/page and Wi-Fi beacon reception are
/// time-critical; bulk data yields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    /// Bulk data transfer.
    Bulk,
    /// Connection maintenance (ACL sniff, wifi PS poll).
    Maintenance,
    /// Time-critical reception (beacon, inquiry scan).
    TimeCritical,
    /// Isochronous voice (SCO/eSCO).
    Voice,
}

/// One antenna request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    /// Who asks.
    pub who: Requester,
    /// Priority class.
    pub priority: Priority,
    /// Requested grant duration in microseconds.
    pub duration_us: u32,
}

/// Arbitration outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grant {
    /// This requester gets the antenna for its duration.
    Granted(Requester),
    /// Both may proceed (non-overlapping channels / no conflict).
    Both,
    /// Neither: no requests.
    Idle,
}

/// Fairness accounting across arbitration windows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PtaArbiter {
    bt_granted_us: u64,
    wifi_granted_us: u64,
    windows: u64,
}

impl PtaArbiter {
    /// Fresh arbiter.
    pub const fn new() -> Self {
        Self {
            bt_granted_us: 0,
            wifi_granted_us: 0,
            windows: 0,
        }
    }

    /// Arbitrate one window. `channels_overlap` says the Wi-Fi
    /// channel overlaps the BT hopping band edge in use; without
    /// overlap both proceed. With overlap, higher priority wins;
    /// equal priority goes to whoever has received less airtime
    /// (fairness), BT winning exact ties as the narrower-band
    /// radio.
    pub fn arbitrate(
        &mut self,
        bt: Option<Request>,
        wifi: Option<Request>,
        channels_overlap: bool,
    ) -> Grant {
        self.windows += 1;
        let grant = match (bt, wifi) {
            (None, None) => Grant::Idle,
            (Some(_), None) => Grant::Granted(Requester::Bluetooth),
            (None, Some(_)) => Grant::Granted(Requester::Wifi),
            (Some(b), Some(w)) => {
                if !channels_overlap {
                    Grant::Both
                } else if b.priority != w.priority {
                    Grant::Granted(if b.priority > w.priority {
                        Requester::Bluetooth
                    } else {
                        Requester::Wifi
                    })
                } else if self.bt_granted_us <= self.wifi_granted_us {
                    Grant::Granted(Requester::Bluetooth)
                } else {
                    Grant::Granted(Requester::Wifi)
                }
            }
        };
        match grant {
            Grant::Granted(Requester::Bluetooth) => {
                if let Some(b) = bt {
                    self.bt_granted_us += u64::from(b.duration_us);
                }
            }
            Grant::Granted(Requester::Wifi) => {
                if let Some(w) = wifi {
                    self.wifi_granted_us += u64::from(w.duration_us);
                }
            }
            Grant::Both => {
                if let Some(b) = bt {
                    self.bt_granted_us += u64::from(b.duration_us);
                }
                if let Some(w) = wifi {
                    self.wifi_granted_us += u64::from(w.duration_us);
                }
            }
            Grant::Idle => {}
        }
        grant
    }

    /// Granted airtime totals (BT, Wi-Fi) in microseconds.
    pub const fn airtime_us(&self) -> (u64, u64) {
        (self.bt_granted_us, self.wifi_granted_us)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(who: Requester, priority: Priority) -> Request {
        Request {
            who,
            priority,
            duration_us: 1000,
        }
    }

    #[test]
    fn voice_outranks_bulk() {
        let mut pta = PtaArbiter::new();
        let g = pta.arbitrate(
            Some(req(Requester::Bluetooth, Priority::Voice)),
            Some(req(Requester::Wifi, Priority::Bulk)),
            true,
        );
        assert_eq!(g, Grant::Granted(Requester::Bluetooth));
        let g = pta.arbitrate(
            Some(req(Requester::Bluetooth, Priority::Bulk)),
            Some(req(Requester::Wifi, Priority::TimeCritical)),
            true,
        );
        assert_eq!(g, Grant::Granted(Requester::Wifi));
    }

    #[test]
    fn no_overlap_both_proceed() {
        let mut pta = PtaArbiter::new();
        let g = pta.arbitrate(
            Some(req(Requester::Bluetooth, Priority::Bulk)),
            Some(req(Requester::Wifi, Priority::Bulk)),
            false,
        );
        assert_eq!(g, Grant::Both);
        assert_eq!(pta.airtime_us(), (1000, 1000));
        assert_eq!(pta.arbitrate(None, None, true), Grant::Idle);
    }

    #[test]
    fn equal_priority_fairness_alternates() {
        let mut pta = PtaArbiter::new();
        let bt = Some(req(Requester::Bluetooth, Priority::Bulk));
        let wifi = Some(req(Requester::Wifi, Priority::Bulk));
        assert_eq!(
            pta.arbitrate(bt, wifi, true),
            Grant::Granted(Requester::Bluetooth)
        );
        assert_eq!(
            pta.arbitrate(bt, wifi, true),
            Grant::Granted(Requester::Wifi)
        );
        assert_eq!(
            pta.arbitrate(bt, wifi, true),
            Grant::Granted(Requester::Bluetooth)
        );
    }
}

// ── kernel smoke ─────────────────────────────────────────────────
#[cfg(any(test, feature = "kernel-test"))]
mod kernel_smoke {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn smoke_coex_pta() -> TestResult {
        let mut pta = PtaArbiter::new();
        let g = pta.arbitrate(
            Some(Request {
                who: Requester::Bluetooth,
                priority: Priority::Voice,
                duration_us: 500,
            }),
            Some(Request {
                who: Requester::Wifi,
                priority: Priority::Bulk,
                duration_us: 500,
            }),
            true,
        );
        if g != Grant::Granted(Requester::Bluetooth) {
            return TestResult::Fail("PTA arbitration wrong");
        }
        TestResult::Pass
    }
    kernel_test_in!("bluetooth/coex", smoke_coex_pta);
}
