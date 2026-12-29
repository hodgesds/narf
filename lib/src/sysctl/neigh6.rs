// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `net.ipv6.neigh.*`: `nd_tbl` (net/ipv6/ndisc.c of Linux v7.4), whose values for a device
//! a router may change too. How a table goes by them is in [`super::neigh`].

pub use super::neigh::{File, Gc, Stat, Table, Unit, Var, What};

/// `retrans_time` is in jiffies (`ndisc_ifinfo_sysctl_change`).
static FILES: [File; 21] = super::neigh::files(Unit::Int);

/// `nd_tbl`.
pub static ND: Table = Table::new(
    [
        3, 3, 0, 0, 1000, 30_000, 5000, 5000, 60_000, 212_992, 64, 1000, 800, 0,
    ],
    [30_000, 128, 512, 1024],
    &FILES,
);

/// `notifier` is told when a file has changed RETRANS_TIME or BASE_REACHABLE_TIME of a
/// device.
pub fn install_notifier(notifier: super::neigh::Notifier) {
    ND.install_notifier(notifier);
}

/// `NEIGH_VAR(idev->nd_parms, …)`.
pub fn get(net_ns_id: u64, iface: &str, var: Var) -> i32 {
    ND.get(net_ns_id, iface, var)
}

/// How many there are to be of `var`, or how many milliseconds: none for a value below 0.
pub fn count(net_ns_id: u64, iface: &str, var: Var) -> u32 {
    ND.count(net_ns_id, iface, var)
}

/// `NEIGH_VAR_SET`.
pub fn set(net_ns_id: u64, iface: &str, var: Var, v: i32) {
    ND.set(net_ns_id, iface, var, v);
}

/// [`Table::reachable_ms`] of a device.
pub fn reachable_ms(net_ns_id: u64, iface: &str) -> Option<u32> {
    ND.reachable_ms(net_ns_id, Some(iface))
}

/// [`Table::draw_reachable_ms`] of a device.
pub fn draw_reachable_ms(net_ns_id: u64, iface: &str, random: u32) -> u32 {
    ND.draw_reachable_ms(net_ns_id, Some(iface), random)
}

#[doc(hidden)]
pub fn __reset_for_test() {
    ND.__reset_for_test();
}
