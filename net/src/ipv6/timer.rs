// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The clock of the IPv6 state that ends by itself.
//!
//! Linux gives each neighbour (`neigh_timer_handler`), each tentative address
//! (`addrconf_dad_work`), each device that looks for a router
//! (`addrconf_rs_timer`), each multicast group (`mld_mca_work`, `igmp_timer_expire`) and each
//! reassembly (`ip6_frag_expire`) a timer (the end of the reachable time of an IPv4 neighbour
//! is here too), one more to the address lifetimes
//! (`addrconf_verify_work`), and collects idle neighbours and expired routes
//! periodically (`neigh_periodic_work`, `fib6_run_gc`). Here one work runs at
//! the earliest deadline of all the former, and another does the collecting.
//! Each runs only while something waits for it: whoever adds such state arms the
//! work, and the work arms itself again while any is left.

use core::sync::atomic::{AtomicU64, Ordering};

use narf_lib::sysctl::{ipv6_net as sysctl, neigh6};
use narf_scheduler::narf_time::{monotonic_ns, timer::ns_to_jiffies};
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkRef};

/// How soon lifetimes that have just been given are looked at.
const TICK_NS: u64 = 1_000_000_000;

/// The longest the work sleeps with something left to wait for.
const LONGEST_NS: u64 = 3_600 * 1_000_000_000;

/// How often idle neighbours and expired routes are collected: every
/// `net.ipv6.route.gc_interval` of the namespace that wants it most often, and at least
/// every half `net.ipv6.neigh.default.base_reachable_time`, which is 15 seconds.
fn gc_interval_ns() -> u64 {
    // `round_jiffies`: whole seconds.
    let half = neigh6::ND.least_default(neigh6::Var::BaseReachableTime) / 2000;
    let seconds = sysctl::least(sysctl::NetKey::RouteGcInterval)
        .min(i64::from(half))
        .clamp(1, 30);
    u64::try_from(seconds).unwrap_or(1) * TICK_NS
}

static DEADLINE_WORK: DelayedWork = DelayedWork::new(WorkFn::Sync(deadline_fn), false);
/// Deferrable: collecting does not wake an idle CPU.
// DRIVER_0 (net): gc_fn only retains/drops FRAME-heap neighbour and
// route entries and re-arms; its one local Vec<String> clone set is
// dropped inside the scope. No frame is sent and no shared buffer
// grows here (that is why DEADLINE_WORK, which sends probes and
// starts neighbour resolution, stays unscoped).
static GC_WORK: DelayedWork =
    DelayedWork::new_in_domain(WorkFn::Sync(gc_fn), true, narf_lib::id::DomainId::DRIVER_0);

/// When `DEADLINE_WORK` is due (monotonic ns); `u64::MAX` while nothing waits.
static DUE_NS: AtomicU64 = AtomicU64::new(u64::MAX);

/// Something ends, or is to be done, at `deadline_ns`: the work runs then, if
/// it is not due before.
pub(crate) fn arm_at(deadline_ns: u64) {
    let now = monotonic_ns();
    let wanted = deadline_ns.min(now.saturating_add(LONGEST_NS));
    let before = DUE_NS.fetch_min(wanted, Ordering::AcqRel);
    let wq = workqueue::system_power_efficient_wq();
    if before <= now {
        // Overdue: it is about to run, and setting its timer anew would only
        // put it off. This does nothing unless it never got to be queued.
        // SAFETY: the delayed work is a static.
        unsafe { workqueue::queue_delayed_work(wq, &DEADLINE_WORK, 1) };
        return;
    }
    if before <= wanted {
        return;
    }
    // Between taking the work and setting its timer nobody else can take it:
    // whoever tries waits for this task, which therefore keeps its CPU.
    let _pin = narf_scheduler::preempt_disable();
    let mut at = wanted;
    loop {
        let delay = ns_to_jiffies(at.saturating_sub(now)).max(1);
        // SAFETY: the delayed work is a static.
        unsafe { workqueue::mod_delayed_work(wq, &DEADLINE_WORK, delay) };
        // Somebody else may have asked for an earlier run meanwhile and been
        // overwritten just now.
        let due = DUE_NS.load(Ordering::Acquire);
        if due >= at {
            return;
        }
        at = due;
    }
}

/// An address has got an end.
pub(crate) fn arm_tick() {
    arm_at(monotonic_ns().saturating_add(TICK_NS));
}

/// Something that expires, or a neighbour, was added. Does nothing while the
/// work is already due.
pub(crate) fn arm_gc() {
    // SAFETY: the delayed work is a static.
    unsafe {
        workqueue::queue_delayed_work(
            workqueue::system_power_efficient_wq(),
            &GC_WORK,
            ns_to_jiffies(gc_interval_ns()),
        )
    };
}

fn deadline_fn(_: WorkRef) {
    // First, so that whoever arms the work from here on is not overlooked.
    DUE_NS.store(u64::MAX, Ordering::Release);
    let now = monotonic_ns();
    crate::netlink_route::neigh_event::tell_waiting();
    let (probes, failed, next_neighbour) = super::ndp::timer_pass(now);
    for (net_ns_id, iface, ip) in &failed {
        crate::ipv6_stack::neighbor_failed(*net_ns_id, iface, *ip);
    }
    super::route::neighbours_failed(failed);
    for probe in &probes {
        crate::ipv6_stack::send_neigh_probe(probe);
    }
    let (dad_probes, next_probe) = super::addrs::dad_pass(now);
    for probe in &dad_probes {
        crate::ipv6_stack::send_dad_probe(probe);
    }
    let next = [
        next_neighbour,
        crate::arp_cache::timer_pass(now),
        next_probe,
        super::pneigh::timer_pass(now),
        crate::arp_proxy::timer_pass(now),
        crate::bridge::gc_pass(now),
        crate::igmp::timer_pass(now),
        super::conf::timer_pass(now),
        super::mcast::timer_pass(now),
        super::addrs::age_tick(now),
        crate::ipv6_stack::expire_reassemblies(now),
    ];
    if let Some(deadline_ns) = next.into_iter().flatten().min() {
        arm_at(deadline_ns);
    }
}

fn gc_fn(_: WorkRef) {
    let _stack = crate::crossing::into_stack();
    let now = monotonic_ns();
    let neighbours_left = super::ndp::gc_pass(now);
    let routes_left = super::route::age_tick(now);
    if neighbours_left || routes_left {
        arm_gc();
    }
}
