// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/kernel/debug/ieee80211/phy<N>/`, after Linux 7.4-rc6: cfg80211
//! makes one directory per wiphy (`net/wireless/core.c::wiphy_register`,
//! named `phy<index>` like nl80211's `NL80211_ATTR_WIPHY_NAME`), fills it
//! with `net/wireless/debugfs.c::cfg80211_debugfs_rdev_add`, and for a
//! radio Linux drives through mac80211 (`WirelessNetIface::mac80211_hw`)
//! `net/mac80211/debugfs.c::debugfs_hw_add` and
//! `debugfs_netdev.c::ieee80211_debugfs_add_netdev` add their files.
//!
//! Every wiphy:
//! - `rts_threshold`, `fragmentation_threshold` (0444, `%d`): the
//!   wiphy's settings, `-1` (`wiphy_new`'s `(u32)-1`, off) when the driver
//!   keeps none — what nl80211 reports.
//! - `short_retry_limit`, `long_retry_limit` (0444, `%d`): 7 and 4, the
//!   `wiphy_new` defaults; no NARF driver implements a retry-limit change,
//!   so the wiphy keeps them (nl80211 reports the same).
//!
//! A mac80211 radio also has:
//! - `rate_ctrl_alg` (0400): `hw/driver` — NARF runs no host rate-control
//!   algorithm; every driver's rate selection is in the driver or firmware
//!   (`local->rate_ctrl == NULL`).
//! - `statistics/dot11{ACKFailure,RTSFailure,FCSError,RTSSuccess}Count`
//!   (0400): `drv_get_stats`; no NARF driver has the op, so a read fails
//!   `EOPNOTSUPP` as Linux's does for such a driver (`format_devstat_counter`).
//! - `netdev:<if>/` for each of the radio's netdevs: `txpower` (0400,
//!   `%d`, the link's power in dBm) while the driver reports one, and on
//!   a station or P2P client `bssid` (0400, `%pM`, all zero while not
//!   associated).
//!
//! Not exposed, for want of the state in NARF (there is no mac80211
//! layer; drivers own their MAC): `hwflags` (mac80211's `IEEE80211_HW_*`
//! flags), `queues`, `misc`, `aqm`, `airtime_flags`, `aql_*`,
//! `force_tx_status`, `total_ps_buffered`, `wep_iv` (no software WEP),
//! `user_power` / `power` / `hw_conf`, `reset`, `keys/`, the
//! `CONFIG_MAC80211_DEBUG_COUNTERS` statistics, the netdev `flags`,
//! `state`, `aid`, `hw_queues`, rate masks and AP/mesh files, and
//! `stations/<addr>/` (none of `debugfs_sta.c`'s station fields — flags,
//! PS buffering, sequence control, aggregation sessions, negotiated
//! HT/VHT/HE capabilities, airtime fairness — is kept per peer).
//! `ht40allow_map` needs per-channel HT40 regulatory flags NARF's band
//! table does not carry.

use alloc::{format, string::String, sync::Arc, vec::Vec};

use narf_filesystem::debugfs::{DebugDir, DebugFile};
use narf_filesystem::FsError;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;
use narf_wireless::WirelessNetIface;

/// This module's refresh-hook owner name.
const OWNER: &str = "ieee80211";

/// `NL80211_IFTYPE_STATION` / `NL80211_IFTYPE_P2P_CLIENT`.
const IFTYPE_STATION: u32 = 2;
const IFTYPE_P2P_CLIENT: u32 = 8;

/// A wiphy directory this module made.
struct Made {
    wiphy: u64,
    name: String,
    /// The kernel's own name of each netdev, and the name its directory has.
    netdevs: Vec<(String, Arc<str>)>,
}

static MADE: IrqSafeSpinLock<Vec<Made>> = IrqSafeSpinLock::new(Vec::new());

/// `cfg80211_init` → `debugfs_create_dir("ieee80211", NULL)`, and the hook
/// that keeps it in step with the wiphy registry.
pub fn init() {
    if let Some(root) = root() {
        root.set_refresh(OWNER, refresh);
    }
}

fn root() -> Option<DebugDir> {
    DebugDir::root().dir("ieee80211")
}

fn wiphy(id: u64) -> Result<TcbArc<dyn WirelessNetIface>, FsError> {
    narf_wireless::registry::wiphys()
        .into_iter()
        .find(|w| w.wiphy_id() == id)
        .ok_or(FsError::NoDevice)
}

/// The netdevs of wiphy `id` (control-only wdevs have none).
fn netdevs(id: u64) -> Vec<TcbArc<dyn WirelessNetIface>> {
    narf_wireless::registry::list()
        .into_iter()
        .filter(|i| i.wiphy_id() == id && narf_wireless::registry::control_for(&**i).is_none())
        .collect()
}

fn netdev(id: u64, name: &str) -> Result<TcbArc<dyn WirelessNetIface>, FsError> {
    netdevs(id)
        .into_iter()
        .find(|i| i.name() == name)
        .ok_or(FsError::NoDevice)
}

/// What one wiphy's directory should hold.
struct Want {
    wiphy: u64,
    name: String,
    mac80211: bool,
    /// Each netdev's name, whether it reports a TX power, and whether it is
    /// a station (has `bssid`).
    netdevs: Vec<(String, bool, bool)>,
}

fn wanted() -> Vec<Want> {
    narf_wireless::registry::wiphys()
        .into_iter()
        .enumerate()
        .map(|(index, rep)| {
            let id = rep.wiphy_id();
            let mac80211 = rep.mac80211_hw();
            let netdevs = if mac80211 {
                netdevs(id)
                    .iter()
                    .map(|i| {
                        let iftype = i.current_iftype();
                        (
                            String::from(i.name()),
                            i.tx_power_dbm().is_some(),
                            iftype == IFTYPE_STATION || iftype == IFTYPE_P2P_CLIENT,
                        )
                    })
                    .collect()
            } else {
                Vec::new()
            };
            Want {
                wiphy: id,
                name: format!("phy{index}"),
                mac80211,
                netdevs,
            }
        })
        .collect()
}

/// Bring `ieee80211/` in step with the registry. The driver queries run
/// before the module's list is locked.
fn refresh() {
    let Some(root) = root() else {
        return;
    };
    let want = wanted();
    let mut made = MADE.lock();
    made.retain(|m| {
        let keep = want.iter().any(|w| w.wiphy == m.wiphy && w.name == m.name);
        if !keep {
            root.remove(&m.name);
        }
        keep
    });
    for w in want {
        let slot = match made.iter().position(|m| m.wiphy == w.wiphy) {
            Some(slot) => slot,
            None => {
                let Some(dir) = root.dir(&w.name) else {
                    continue;
                };
                populate_phy(&dir, w.wiphy, w.mac80211);
                made.push(Made {
                    wiphy: w.wiphy,
                    name: w.name.clone(),
                    netdevs: Vec::new(),
                });
                made.len() - 1
            }
        };
        let Some(dir) = root.child(&w.name) else {
            continue;
        };
        let m = &mut made[slot];
        // `ieee80211_debugfs_rename_netdev`: a directory follows the name that
        // programs see.
        m.netdevs.retain(|(name, shown)| {
            let keep = w.netdevs.iter().any(|(n, ..)| n == name)
                && narf_net::iface::ifname_of(name) == *shown;
            if !keep {
                dir.remove(&format!("netdev:{shown}"));
            }
            keep
        });
        for (name, txpower, station) in &w.netdevs {
            let shown = narf_net::iface::ifname_of(name);
            let Some(nd) = dir.dir(&format!("netdev:{shown}")) else {
                continue;
            };
            populate_netdev(&nd, w.wiphy, name, *txpower, *station);
            if !m.netdevs.iter().any(|(known, _)| known == name) {
                m.netdevs.push((name.clone(), shown));
            }
        }
    }
}

/// `%d\n` of a `u32` wiphy setting, as cfg80211's `DEBUGFS_READONLY_FILE`
/// prints it.
fn signed(out: &mut String, value: u32) {
    out.push_str(&format!("{}\n", value as i32));
}

fn populate_phy(dir: &DebugDir, id: u64, mac80211: bool) {
    dir.set_refresh(OWNER, refresh);
    dir.ensure_file("rts_threshold", || {
        DebugFile::show(0o444, move |out| {
            signed(out, wiphy(id)?.rts_threshold().unwrap_or(u32::MAX));
            Ok(())
        })
    });
    dir.ensure_file("fragmentation_threshold", || {
        DebugFile::show(0o444, move |out| {
            let w = wiphy(id)?;
            signed(out, w.fragmentation_threshold().unwrap_or(u32::MAX));
            Ok(())
        })
    });
    dir.ensure_file("short_retry_limit", || {
        DebugFile::show(0o444, move |out| {
            wiphy(id)?;
            out.push_str("7\n");
            Ok(())
        })
    });
    dir.ensure_file("long_retry_limit", || {
        DebugFile::show(0o444, move |out| {
            wiphy(id)?;
            out.push_str("4\n");
            Ok(())
        })
    });
    if !mac80211 {
        return;
    }
    dir.ensure_file("rate_ctrl_alg", || {
        DebugFile::show(0o400, |out| {
            out.push_str("hw/driver\n");
            Ok(())
        })
    });
    if let Some(stats) = dir.dir("statistics") {
        for name in [
            "dot11ACKFailureCount",
            "dot11RTSFailureCount",
            "dot11FCSErrorCount",
            "dot11RTSSuccessCount",
        ] {
            stats.ensure_file(name, || {
                DebugFile::show(0o400, |_| Err(FsError::Unsupported))
            });
        }
    }
}

fn populate_netdev(dir: &DebugDir, id: u64, name: &str, txpower: bool, station: bool) {
    if txpower {
        let owned = String::from(name);
        dir.ensure_file("txpower", move || {
            DebugFile::show(0o400, move |out| {
                // `link->conf->txpower` is INT_MIN until a channel is set.
                let dbm = netdev(id, &owned)?.tx_power_dbm().unwrap_or(i32::MIN);
                out.push_str(&format!("{dbm}\n"));
                Ok(())
            })
        });
    } else {
        dir.remove("txpower");
    }
    if station {
        let owned = String::from(name);
        dir.ensure_file("bssid", move || {
            DebugFile::show(0o400, move |out| {
                let b = netdev(id, &owned)?.connected_bssid().unwrap_or([0; 6]);
                out.push_str(&format!(
                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n",
                    b[0], b[1], b[2], b[3], b[4], b[5]
                ));
                Ok(())
            })
        });
    } else {
        dir.remove("bssid");
    }
}

#[cfg(feature = "kernel-test")]
#[path = "ieee80211_debugfs_tests.rs"]
mod tests;
