// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Pure interface metadata changes and detached, registration-owned effects.
//! PUBLISH is acquired before the exact Registry/IFACES mutation, and all
//! registry/IRQ locks are released before any ndo callback runs.
use super::*;

/// A trusted driver captures its original receiver in this target. It must
/// use that receiver's actual device grant, never a fresh name lookup.
pub trait OpenStopTarget: core::fmt::Debug + Send + Sync {
    fn transition(&self, event: OpenStopEvent);
    /// A synchronous, fallible `ndo_open` (Linux `__dev_open`), run after
    /// `NETDEV_PRE_UP` and before `IFF_UP` is committed for this
    /// registration (`expected`), with no registry lock held. An `Err`
    /// (positive errno) leaves the device down and is returned to the
    /// caller; the UP [`OpenStopTarget::transition`] still follows a
    /// success. The default opens nothing here (the transition does the
    /// work after the commit).
    fn open(&self, expected: &NetIfaceSnapshot) -> Result<(), i32> {
        let _ = expected;
        Ok(())
    }
}

/// The original metadata transition. This observation supplies no grant.
/// A stale UP cannot start a replacement; DOWN may clean up the captured
/// old device under its own still-current device capability.
#[derive(Clone, Debug)]
pub struct OpenStopEvent {
    snapshot: NetIfaceSnapshot,
}
impl OpenStopEvent {
    /// Observe only this exact registration's existing administrative state.
    /// A rebind may preserve UP without a new transition. No callback runs,
    /// no receiver is recaptured by name, and the observation grants nothing.
    pub fn observe(expected: &NetIfaceSnapshot) -> Option<Self> {
        let guard = IFACES.lock();
        let entry = guard.as_ref()?.iter().find(|entry| {
            expected.registration_epoch != 0
                && expected.ownership_epoch != 0
                && entry.name == expected.name
                && entry.registration_epoch == expected.registration_epoch
                && entry.ownership_epoch == expected.ownership_epoch
                && entry.ifindex == expected.ifindex
                && entry.net_ns_id == expected.net_ns_id
                && entry.mac == expected.mac
                && entry.link_layer == expected.link_layer
                && entry.packet_generation == expected.packet_generation
                && entry.link_up == expected.link_up
        })?;
        Some(Self {
            snapshot: snapshot(entry),
        })
    }
    pub fn name(&self) -> &str {
        &self.snapshot.name
    }
    pub fn up(&self) -> bool {
        self.snapshot.link_up
    }
    /// Clone the sealed original transition observation without a lookup.
    /// This supplies neither currentness nor native operation authority.
    pub fn original_snapshot(&self) -> NetIfaceSnapshot {
        self.snapshot.clone()
    }
    /// Capture this original event's current UP Ethernet identity outside
    /// native State/provider locks. The returned fixed weak observation only
    /// denies after metadata retirement; it supplies no device, RF, wake,
    /// administrative or cleanup authority and cannot keep a provider alive.
    pub fn native_identity(&self) -> Option<crate::native_emission::Lifetime> {
        if !self.up() {
            return None;
        }
        let (identity, registration) = super::native_identity(
            &self.snapshot.name,
            self.snapshot.net_ns_id,
            self.snapshot.ifindex,
            self.snapshot.ownership_epoch,
            self.snapshot.mac,
        )?;
        (registration == self.snapshot.registration_epoch && identity.current()).then_some(identity)
    }
    pub fn current(&self) -> bool {
        let guard = IFACES.lock();
        guard.as_ref().is_some_and(|entries| {
            entries.iter().any(|entry| {
                entry.registration_epoch != 0
                    && entry.registration_epoch == self.snapshot.registration_epoch
                    && entry.net_ns_id == self.snapshot.net_ns_id
                    && entry.ownership_epoch == self.snapshot.ownership_epoch
                    && entry.link_up == self.snapshot.link_up
            })
        })
    }
}

/// Install an original-receiver target only for this actual registration.
/// The snapshot is an identity fence; trusted driver binding and current
/// device authority remain independent preconditions.
pub fn set_open_stop_target(expected: &NetIfaceSnapshot, target: Arc<dyn OpenStopTarget>) -> bool {
    narf_memory::debug_assert_shared(&*target);
    let mut guard = IFACES.lock();
    let Some(entry) = guard.as_mut().and_then(|entries| {
        entries.iter_mut().find(|entry| {
            expected.registration_epoch != 0
                && entry.registration_epoch == expected.registration_epoch
        })
    }) else {
        return false;
    };
    entry.open_stop = None;
    entry.ndo_open_stop = None;
    entry.open_stop_target = Some(target);
    true
}

/// Linux `__dev_open` up to `ndo_open`, for a device that is not up yet:
/// `NETDEV_PRE_UP` (a notifier's errno vetoes), then the fallible
/// `ndo_open` ([`NdoOpenStopFn`] or [`OpenStopTarget::open`]). Nothing for
/// an up or unknown device (`netif_open`'s `IFF_UP` check; the commit
/// reports the unknown one). Runs with no registry lock held; `Err` is a
/// positive errno.
pub(crate) fn dev_pre_open(name: &str) -> Result<(), i32> {
    use crate::netdev_notifier as nn;
    let (dev, hook, target) = {
        let guard = IFACES.lock();
        let Some(entry) = guard
            .as_ref()
            .and_then(|entries| entries.iter().find(|entry| entry.name == name))
        else {
            return Ok(());
        };
        if entry.link_up {
            return Ok(());
        }
        (
            snapshot(entry),
            entry.ndo_open_stop,
            entry.open_stop_target.clone(),
        )
    };
    let err = nn::notifier_to_errno(nn::call_netdevice_notifiers(nn::NETDEV_PRE_UP, &dev));
    if err != 0 {
        return Err(-err);
    }
    match (hook, target) {
        (Some(hook), _) => hook(&dev.name, true),
        (None, Some(target)) => target.open(&dev),
        (None, None) => Ok(()),
    }
}

/// Undo a [`dev_pre_open`] whose `IFF_UP` commit then failed: the fallible
/// hook's `ndo_stop`.
pub(crate) fn dev_pre_open_undo(name: &str) {
    let hook = IFACES
        .lock()
        .as_ref()
        .and_then(|entries| entries.iter().find(|entry| entry.name == name))
        .and_then(|entry| entry.ndo_open_stop);
    if let Some(hook) = hook {
        let _ = hook(name, false);
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Change {
    Link(bool),
    Mtu(u32),
    Mac([u8; 6]),
}
#[derive(Clone, Copy)]
pub(crate) enum Binding {
    Name,
    Registration(Option<u64>),
}
pub(crate) struct Effects {
    link: Option<LinkEffect>,
    retired_capture: Option<NetIfaceSnapshot>,
    /// MTU/MAC change on an interface with a `DeviceControl` hook. It is
    /// authorized inside the grant but committed afterwards through
    /// `try_set_mtu`/`try_set_mac`, so the driver callback runs with no
    /// IFACES, Registry or PUBLISH lock held.
    device: Option<Change>,
    native: Vec<crate::native_emission::Retirement>,
    /// A registry-only MTU / MAC change: NETDEV_CHANGEMTU (with the old
    /// MTU) / NETDEV_CHANGEADDR for the netdev notifier chain.
    netdev: Option<(u32, NetIfaceSnapshot, Option<u32>)>,
}
struct LinkEffect {
    event: OpenStopEvent,
    legacy: Option<OpenStopFn>,
    /// The fallible hook: its open ran before the commit, its stop runs here.
    ndo: Option<NdoOpenStopFn>,
    target: Option<Arc<dyn OpenStopTarget>>,
}
impl Effects {
    fn invalidate(&self) {
        if let Some(old) = &self.retired_capture {
            monitor::invalidate(old);
        }
    }
    /// `fib_netdev_event`: the IPv4 routes out of a device go when it is set
    /// down, and those to the prefixes of its addresses come back when it is
    /// up. Under PUBLISH, as the change itself, so that the routes hear of
    /// changes in their order.
    #[inline(never)]
    fn tell_routes(&self) {
        let Some(LinkEffect { event, .. }) = &self.link else {
            return;
        };
        let dev = &event.snapshot;
        if event.up() {
            crate::ifaddr::device_up(dev.net_ns_id, &dev.name);
            if dev.no_carrier() {
                crate::route::carrier_changed(dev.net_ns_id, &dev.name, false);
            }
        } else {
            crate::route::device_down(dev.net_ns_id, &dev.name);
        }
    }

    /// A registry-only MTU change: `(old, new)`.
    fn netdev_mtu(&self) -> Option<(u32, u32)> {
        match &self.netdev {
            Some((crate::netdev_notifier::NETDEV_CHANGEMTU, dev, Some(old))) => {
                Some((*old, dev.mtu))
            }
            _ => None,
        }
    }

    /// Run the effects; returns the registry-only change's notifier errno
    /// (`notifier_to_errno`: negative, 0 when none refused), and for a device that is up
    /// or down now what its notifiers are still to hear.
    fn notify(self) -> (i32, Option<LinkNotice>) {
        use crate::netdev_notifier as nn;
        for native in self.native {
            native.notify();
        }
        let mut err = 0;
        if let Some((event, dev, old_mtu)) = self.netdev {
            err = nn::notifier_to_errno(nn::call_netdevice_notifiers_info(
                event,
                &nn::NetdevNotifierInfo {
                    old_mtu,
                    ..nn::NetdevNotifierInfo::new(&dev)
                },
            ));
        }
        let Some(LinkEffect {
            event,
            legacy,
            ndo,
            target,
        }) = self.link
        else {
            return (err, None);
        };
        // `__dev_close_many`: NETDEV_GOING_DOWN, then `dev_deactivate_many`
        // (`noop_qdisc` on every queue), before `ndo_stop`.
        if !event.up() && event.current() {
            nn::call_netdevice_notifiers(nn::NETDEV_GOING_DOWN, &event.snapshot);
            crate::txq::dev_deactivate(&event.snapshot);
        }
        // Neither IFACES, Registry nor PUBLISH is held over driver code.
        if let Some(ndo) = ndo {
            // `ndo_stop` (the open ran in `dev_pre_open`, before the commit).
            if !event.up() && event.current() {
                let _ = ndo(event.name(), false);
            }
        } else if let Some(target) = target {
            target.transition(event.clone());
        } else if let Some(legacy) = legacy {
            // Legacy hooks keep their existing original-device binding
            // precondition. This check alone is not an SMP receiver lease.
            if event.current() {
                legacy(event.name(), event.up());
            }
        }
        // `__dev_open`: `ndo_open`, then `dev_activate` (which waits for
        // carrier).
        if event.up() && event.current() {
            crate::txq::dev_activate(&event.snapshot);
        }
        (err, Some(LinkNotice(Box::new(event))))
    }
}

/// A device that `__dev_open` or `__dev_close_many` is through with: who listens to
/// `RTNLGRP_LINK` hears of it next, and then NETDEV_UP or NETDEV_DOWN is raised.
#[must_use]
#[derive(Debug)]
pub(crate) struct LinkNotice(Box<OpenStopEvent>);

impl LinkNotice {
    /// The rest of `netif_open` and `netif_close_many`.
    #[inline(never)]
    pub(crate) fn tell(self) {
        use crate::netlink_route::{rtmsg_ifinfo_change, IFF_RUNNING, IFF_UP};
        let dev = &self.0.snapshot;
        rtmsg_ifinfo_change(dev.net_ns_id, &dev.name, IFF_UP | IFF_RUNNING);
        self.call_notifiers();
    }

    /// NETDEV_UP or NETDEV_DOWN, once the link message is sent.
    #[inline(never)]
    pub(crate) fn call_notifiers(self) {
        use crate::netdev_notifier as nn;
        let event = self.0;
        // A reentrant callback may retire/rebind or reverse the transition.
        // Serialize this final original-event check with registration/mode
        // publication, then notify only that current metadata generation.
        let _publish = monitor::PUBLISH.lock();
        let current = event.current();
        if current {
            crate::raw_sock::netdev_event(
                event.snapshot.net_ns_id,
                event.snapshot.ifindex,
                if event.up() {
                    crate::raw_sock::NetdevEvent::Up
                } else {
                    crate::raw_sock::NetdevEvent::Down
                },
            );
        }
        drop(_publish);
        if current {
            super::vlan_link_event(event.name(), event.up());
            if event.up() {
                crate::ipv6::addrs::device_up(event.snapshot.net_ns_id, event.name());
            } else {
                crate::ipv6::addrs::device_down(event.snapshot.net_ns_id, event.name());
            }
            // `__dev_open` → NETDEV_UP / `__dev_close_many` → NETDEV_DOWN,
            // after the in-tree listeners above.
            nn::call_netdevice_notifiers(
                if event.up() {
                    nn::NETDEV_UP
                } else {
                    nn::NETDEV_DOWN
                },
                &event.snapshot,
            );
        }
    }
}

/// The registry-only half of `netif_set_mtu_ext`'s rollback: `old` back,
/// then NETDEV_CHANGEMTU again with the refused `new` as the old MTU.
fn revert_mtu(name: &str, old: u32, new: u32) {
    let reverted = {
        let _publish = monitor::PUBLISH.lock();
        let mut guard = IFACES.lock();
        guard
            .as_mut()
            .and_then(|entries| entries.iter_mut().find(|entry| entry.name == name))
            .filter(|entry| entry.mtu == new)
            .map(|entry| {
                entry.mtu = old;
                snapshot(entry)
            })
    };
    if let Some(dev) = reverted {
        crate::netdev_notifier::call_netdevice_notifiers_mtu(
            crate::netdev_notifier::NETDEV_CHANGEMTU,
            &dev,
            new,
        );
    }
}

/// Called inside the actual grant and exact typed-registry invocation.
/// No callback, notifier or capability operation runs under IFACES.
/// The effects are boxed: `Effects` carries up to three interface
/// snapshots, and by value it was most of `apply_name`'s frame on the
/// frame gate's worst direct-call path.
pub(crate) fn mutate(name: &str, binding: Binding, change: Change) -> Option<Box<Effects>> {
    let mut guard = IFACES.lock();
    let entry = guard
        .as_mut()?
        .iter_mut()
        .find(|entry| entry.name == name)?;
    if let Binding::Registration(expected) = binding {
        if entry.registration_epoch == 0 || expected != Some(entry.registration_epoch) {
            return None;
        }
    }
    let mut effects = Box::new(Effects {
        link: None,
        retired_capture: None,
        device: None,
        native: Vec::new(),
        netdev: None,
    });
    if entry.control.is_some() && matches!(change, Change::Mtu(_) | Change::Mac(_)) {
        effects.device = Some(change);
        return Some(effects);
    }
    match change {
        Change::Mtu(mtu) => {
            let old = entry.mtu;
            entry.mtu = mtu;
            if old != mtu {
                effects.netdev = Some((
                    crate::netdev_notifier::NETDEV_CHANGEMTU,
                    snapshot(entry),
                    Some(old),
                ));
            }
        }
        Change::Mac(mac) => {
            if entry.mac != mac {
                if entry.link_layer == LinkLayer::Ieee80211Radiotap {
                    effects.retired_capture = Some(snapshot(entry));
                }
                effects.native.push(entry.retire_native());
                entry.ownership_epoch = next_ownership_epoch();
                if entry.link_layer == LinkLayer::Ieee80211Radiotap {
                    entry.monitor_epoch = 0;
                    entry.packet_generation = monitor::next_epoch().unwrap_or(u64::MAX);
                    monitor::carrier(entry, false);
                }
            }
            entry.mac = mac;
            entry.addr_assign_type = 3;
            effects.netdev = Some((
                crate::netdev_notifier::NETDEV_CHANGEADDR,
                snapshot(entry),
                None,
            ));
        }
        Change::Link(up) => {
            if entry.link_up != up {
                if !up {
                    effects.native.push(entry.retire_native());
                }
                entry.link_up = up;
                if up {
                    entry.link_watch.opened(entry.carrier);
                } else {
                    entry.ownership_epoch = next_ownership_epoch();
                    entry.monitor_epoch = 0;
                    if entry.link_layer == LinkLayer::Ieee80211Radiotap {
                        entry.packet_generation = monitor::next_epoch().unwrap_or(u64::MAX);
                        monitor::carrier(entry, false);
                    }
                    effects.retired_capture = Some(snapshot(entry));
                }
                effects.link = Some(LinkEffect {
                    event: OpenStopEvent {
                        snapshot: snapshot(entry),
                    },
                    legacy: entry.open_stop,
                    ndo: entry.ndo_open_stop,
                    target: entry.open_stop_target.clone(),
                });
            }
        }
    }
    Some(effects)
}

pub(crate) fn apply(
    admin: &crate::stack::AdminHandle,
    change: Change,
) -> Result<Option<LinkNotice>, crate::stack::AdminError> {
    #[cfg(feature = "kernel-test")]
    crate::stack::metadata::before_apply(admin.iface_name());
    let publish = monitor::PUBLISH.lock();
    let effects = admin.invoke_metadata(change)?;
    effects.invalidate();
    effects.tell_routes();
    drop(publish);
    let device = effects.device;
    let refused_mtu = effects.netdev_mtu();
    let (err, notice) = effects.notify();
    if let (Some((old, new)), true) = (refused_mtu, err != 0) {
        // `netif_set_mtu_ext`: a NETDEV_CHANGEMTU errno puts the old MTU
        // back and notifies again. `notifier_to_errno` is negative; the
        // request fails with the positive errno, as the kernel path's
        // `netif_set_mtu_ext` returns it.
        revert_mtu(admin.iface_name(), old, new);
        return Err(crate::stack::AdminError::DeviceError(-err));
    }
    // Hardware-aware commit for DeviceControl interfaces, preserving the
    // driver's Linux errno.
    match device {
        // `AdminHandle::set_mtu` / `set_mac` ran the PRE checks.
        Some(Change::Mtu(mtu)) => {
            super::netif_set_mtu_ext(admin.iface_name(), mtu, true).map_err(|code| match code {
                19 => crate::stack::AdminError::NoIface,
                22 => crate::stack::AdminError::InvalidMtu,
                other => crate::stack::AdminError::DeviceError(other),
            })
        }
        Some(Change::Mac(mac)) => super::netif_set_mac_address(admin.iface_name(), mac, true)
            .map_err(|code| match code {
                19 => crate::stack::AdminError::NoIface,
                22 => crate::stack::AdminError::InvalidMac,
                other => crate::stack::AdminError::DeviceError(other),
            }),
        _ => Ok(()),
    }
    .map(|()| notice)
}
pub(super) fn apply_name(name: &str, change: Change) -> bool {
    let publish = monitor::PUBLISH.lock();
    let Some(effects) = mutate(name, Binding::Name, change) else {
        return false;
    };
    effects.invalidate();
    effects.tell_routes();
    drop(publish);
    if let (_, Some(notice)) = effects.notify() {
        notice.tell();
    }
    true
}
