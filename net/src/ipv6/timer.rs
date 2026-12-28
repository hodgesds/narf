// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The clock of the IPv6 state that ends by itself.
//!
//! Linux gives each neighbour (`neigh_timer_handler`), each tentative address
//! (`addrconf_dad_work`) and each reassembly (`ip6_frag_expire`) a timer, one
//! more to the address lifetimes (`addrconf_verify_work`), and collects idle
//! neighbours and expired routes periodically (`neigh_periodic_work`,
//! `fib6_run_gc`). Here one work runs at the earliest deadline of all the
//! former, and another does the collecting. Each runs only while something
//! waits for it: whoever adds such state arms the work, and the work arms
//! itself again while any is left.

use core::sync::atomic::{AtomicU64, Ordering};

use narf_scheduler::narf_time::{monotonic_ns, timer::ns_to_jiffies};
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkRef};

/// How often tentative addresses are looked at: `ND_RETRANS_TIMER`, one
/// second, which is also the longest a probe waits before it is sent
/// (`MAX_RTR_SOLICITATION_DELAY`).
const TICK_NS: u64 = 1_000_000_000;

/// The longest the work sleeps with something left to wait for.
const LONGEST_NS: u64 = 3_600 * 1_000_000_000;

/// How often idle neighbours and expired routes are collected:
/// `nd_tbl.gc_interval` and `ip6_rt_gc_interval`, 30 seconds.
const GC_INTERVAL_NS: u64 = 30_000_000_000;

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

/// An address is tentative.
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
            ns_to_jiffies(GC_INTERVAL_NS),
        )
    };
}

fn deadline_fn(_: WorkRef) {
    // First, so that whoever arms the work from here on is not overlooked.
    DUE_NS.store(u64::MAX, Ordering::Release);
    let now = monotonic_ns();
    let (probes, failed, next_neighbour) = super::ndp::timer_pass(now);
    for (net_ns_id, iface, ip) in &failed {
        crate::ipv6_stack::neighbor_failed(*net_ns_id, iface, *ip);
    }
    super::route::neighbours_failed(failed);
    for probe in &probes {
        crate::ipv6_stack::send_neigh_probe(probe);
    }
    let (dad_probes, tentative_left) = super::addrs::dad_pass(now);
    for probe in &dad_probes {
        crate::ipv6_stack::send_dad_probe(probe);
    }
    if tentative_left {
        arm_tick();
    }
    let next_address = super::addrs::age_tick(now);
    let next_reassembly = crate::ipv6_stack::expire_reassemblies(now);
    let next = [next_neighbour, next_address, next_reassembly];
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
