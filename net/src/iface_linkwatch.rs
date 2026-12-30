// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/link_watch.c (linkwatch_fire_event,
// linkwatch_urgent_event, linkwatch_event, linkwatch_run_queue, linkwatch_sync_dev),
// net/sched/sch_generic.c (qdisc_tx_changing) of v7.4.
// Linux kernel credits: see LICENSES.md.

//! When others hear that the carrier of a device came or went: its transmit queues, the
//! notifiers, and who listens for `RTM_NEWLINK`.
//!
//! The first change is told of at once, and so is every one that is urgent: a device with
//! a new carrier can send again, and what a device on top of another one or a bond does
//! is up to its lower devices. Any other within a second waits until that second is over.
//! What a device did meanwhile is told of once, as it is then.

use super::*;
use crate::rtnl::{rtnl_lock, rtnl_trylock};
use narf_scheduler::narf_time::monotonic_ns;
use narf_scheduler::narf_time::timer::ns_to_jiffies;
use narf_scheduler::workqueue::{self, DelayedWork, WorkFn, WorkRef};

/// `HZ`: how far apart the changes that are not urgent are told of.
const APART_NS: u64 = 1_000_000_000;
/// `MAX_DO_DEV_PER_LOOP`.
const MOST: usize = 100;

/// `linkwatch_nextevent`.
static NEXT_NS: AtomicU64 = AtomicU64::new(0);
/// The place of a change among those that wait, from 1.
static PLACE: AtomicU64 = AtomicU64::new(1);
/// `linkwatch_work`.
static WORK: DelayedWork = DelayedWork::new(WorkFn::Sync(linkwatch_event), false);

/// What is kept of a device.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LinkWatch {
    /// `__LINK_STATE_LINKWATCH_PENDING`: nobody was told of its last change yet. Its
    /// place among those that wait, 0 for none.
    waits: u64,
    /// `qdisc_tx_changing`: its queues are to work again once it has a carrier.
    stopped: bool,
}

impl LinkWatch {
    /// That of a new device, with or without `carrier`.
    pub(super) const fn new(carrier: bool) -> Self {
        Self {
            waits: 0,
            stopped: !carrier,
        }
    }

    /// `dev_activate` as the device opens, with or without `carrier`.
    pub(super) fn opened(&mut self, carrier: bool) {
        self.stopped = !carrier;
    }
}

/// What is kept of the device `name`.
fn kept_of(name: &str) -> Option<LinkWatch> {
    let entries = IFACES.lock();
    let mut entries = entries.as_ref()?.iter();
    let found = entries.find(|entry| entry.name == name)?;
    Some(found.link_watch)
}

/// `linkwatch_urgent_event` for `dev`, which is up.
fn is_urgent(dev: &NetIfaceSnapshot) -> bool {
    let stopped = || kept_of(&dev.name).is_some_and(|kept| kept.stopped);
    crate::netlink_route::link_ops::dev_get_iflink(dev) != dev.ifindex
        || crate::bonding::is_bond_master(&dev.name)
        || crate::bonding::bond_of_slave(&dev.name).is_some()
        || (dev.carrier && stopped())
}

/// Whether a change that is not urgent may be told of now: none was for a second, and
/// none waits.
fn is_first(now: u64) -> bool {
    let next = |next: u64| (now >= next).then_some(now + APART_NS);
    !WORK.is_pending()
        && NEXT_NS
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, next)
            .is_ok()
}

/// `linkwatch_fire_event`: the carrier of `dev`, which is up, is another one than before.
#[inline(never)]
pub(super) fn fire_event(dev: &NetIfaceSnapshot) {
    let now = monotonic_ns();
    if is_urgent(dev) || is_first(now) {
        return do_dev(&dev.name);
    }
    let _ = with_features(&dev.name, |entry| {
        if entry.link_watch.waits == 0 {
            entry.link_watch.waits = PLACE.fetch_add(1, Ordering::Relaxed);
        }
    });
    schedule(NEXT_NS.load(Ordering::Acquire).saturating_sub(now));
}

fn schedule(delay_ns: u64) {
    let delay = ns_to_jiffies(delay_ns.min(APART_NS)).max(1);
    // SAFETY: a static work stays in place for ever.
    unsafe { workqueue::schedule_delayed_work(&WORK, delay) };
}

/// `linkwatch_do_dev`: a device that is up is told of as it is now. `dev_activate` or
/// `dev_deactivate`, then `netif_state_change`.
#[inline(never)]
fn do_dev(name: &str) {
    let dev = with_features(name, |entry| {
        entry.link_watch.waits = 0;
        entry.link_up.then(|| {
            entry.link_watch.stopped = entry.carrier_known && !entry.carrier;
            snapshot(entry)
        })
    });
    let Ok(Some(dev)) = dev else {
        return;
    };
    crate::txq::linkwatch_do_dev(&dev);
    crate::netdev_notifier::call_netdevice_notifiers(crate::netdev_notifier::NETDEV_CHANGE, &dev);
    crate::netlink_route::rtmsg_ifinfo_change(dev.net_ns_id, &dev.name, 0);
}

fn linkwatch_event(_: WorkRef) {
    let _stack = crate::crossing::into_stack();
    // The holder of the RTNL may wait for what this CPU does.
    let Some(_rtnl) = rtnl_trylock() else {
        return schedule(0);
    };
    let early = NEXT_NS
        .load(Ordering::Acquire)
        .saturating_sub(monotonic_ns());
    if early != 0 {
        return schedule(early);
    }
    linkwatch_run_queue();
}

/// `linkwatch_run_queue`: tell now of what waits, in the order in which it came.
#[inline(never)]
pub fn linkwatch_run_queue() {
    let _rtnl = rtnl_lock();
    NEXT_NS.store(monotonic_ns() + APART_NS, Ordering::Release);
    let mut queue: Vec<(u64, String)> = narf_lib::sync::snapshot_pre_reserved(
        || IFACES.lock(),
        |entries| waiting(entries.as_deref()).count(),
        |entries, found| {
            let names = waiting(entries.as_deref());
            found.extend(names.map(|entry| (entry.link_watch.waits, entry.name.clone())));
        },
    );
    queue.sort_unstable();
    for (_, name) in queue.iter().take(MOST) {
        do_dev(name);
    }
    if queue.len() > MOST {
        schedule(APART_NS);
    }
}

fn waiting(entries: Option<&[NetIfaceEntry]>) -> impl Iterator<Item = &NetIfaceEntry> {
    let entries = entries.unwrap_or(&[]).iter();
    entries.filter(|entry| entry.link_watch.waits != 0)
}

/// `linkwatch_sync_dev`: whoever asks for the carrier of the device `name` does not see one
/// that others are still to be told of.
#[inline(never)]
pub fn linkwatch_sync_dev(name: &str) {
    if kept_of(name).is_some_and(|kept| kept.waits != 0) {
        let _stack = crate::crossing::into_stack();
        let _rtnl = rtnl_lock();
        do_dev(name);
    }
}
