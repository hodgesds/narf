// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The clock of the IPv6 state that ends by itself.
//!
//! Linux gives each neighbour (`neigh_timer_handler`), each tentative address
//! (`addrconf_dad_work`) and each reassembly (`ip6_frag_expire`) a timer, and
//! collects idle neighbours, routes and addresses periodically
//! (`neigh_periodic_work`, `fib6_run_gc`, `addrconf_verify_work`). Here two
//! works do that. Each runs only while something waits for it: whoever adds
//! such state arms the work, and the work arms itself again while any is left.

use narf_scheduler::narf_time::{monotonic_ns, timer::ns_to_jiffies};
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkRef};

/// How often neighbours being asked for, tentative addresses and incomplete
/// reassemblies are looked at: `ND_RETRANS_TIMER`, one second.
const TICK_NS: u64 = 1_000_000_000;

/// How often idle neighbours and expired routes and addresses are collected:
/// `nd_tbl.gc_interval` and `ip6_rt_gc_interval`, 30 seconds.
const GC_INTERVAL_NS: u64 = 30_000_000_000;

static TICK_WORK: DelayedWork = DelayedWork::new(WorkFn::Sync(tick_fn), false);
/// Deferrable: collecting does not wake an idle CPU.
static GC_WORK: DelayedWork = DelayedWork::new(WorkFn::Sync(gc_fn), true);

fn arm(work: &'static DelayedWork, delay_ns: u64) {
    // SAFETY: both delayed works are statics.
    unsafe {
        workqueue::queue_delayed_work(
            workqueue::system_power_efficient_wq(),
            work,
            ns_to_jiffies(delay_ns),
        )
    };
}

/// A neighbour is being asked for, an address is tentative, or a reassembly
/// has started. Does nothing while the work is already due.
pub(crate) fn arm_tick() {
    arm(&TICK_WORK, TICK_NS);
}

/// Something that expires, or a neighbour, was added. Does nothing while the
/// work is already due.
pub(crate) fn arm_gc() {
    arm(&GC_WORK, GC_INTERVAL_NS);
}

fn tick_fn(_: WorkRef) {
    let now = monotonic_ns();
    let (probes, failed, neighbours_left) = super::ndp::timer_pass(now);
    super::route::neighbours_failed(failed);
    for probe in &probes {
        crate::ipv6_stack::send_neigh_probe(probe);
    }
    let (dad_probes, tentative_left) = super::addrs::dad_pass(now);
    for probe in &dad_probes {
        crate::ipv6_stack::send_dad_probe(probe);
    }
    let reassemblies_left = crate::ipv6_stack::expire_reassemblies(now);
    if neighbours_left || tentative_left || reassemblies_left {
        arm_tick();
    }
}

fn gc_fn(_: WorkRef) {
    let now = monotonic_ns();
    let neighbours_left = super::ndp::gc_pass(now);
    let routes_left = super::route::age_tick(now);
    let addresses_left = super::addrs::age_tick(now);
    if neighbours_left || routes_left || addresses_left {
        arm_gc();
    }
}
