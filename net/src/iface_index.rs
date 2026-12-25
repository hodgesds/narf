// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The kernel's own number of a network device.
//!
//! The ifindex ([`NetIfaceEntry::ifindex`]) is what programs see and give, as a
//! number of a network namespace ([`super::by_index_in`]). A [`DevUid`] is the
//! kernel's own, as the key is for names ([`super::names`]): what is kept for a
//! device or about one has it, where Linux has a `struct net_device *`.

use core::sync::atomic::{AtomicU32, Ordering};

use super::{
    snapshot, NetIfaceEntry, NetIfaceSnapshot, IFACES, LOOPBACK_IFINDEX, NAMESPACE_LOOPBACKS,
    RETIRED,
};

/// Tells a [`DevUid`] from an ifindex, which is at most `INT_MAX`, in
/// [`lookup_port`].
const PORT_UID: u32 = 1 << 31;

/// The kernel's own number of a device: unique in the machine over all network
/// namespaces, and the same for as long as the device exists, wherever it moves.
/// No program ever sees it or gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DevUid(u32);

impl DevUid {
    /// No device.
    pub const NONE: Self = Self(0);

    /// The number itself, for a place that carries one as an integer.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// What [`Self::raw`] gave.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// The device as a redirect target ([`lookup_port`]).
    #[must_use]
    pub const fn port(self) -> u32 {
        self.0 | PORT_UID
    }

    /// The number of a new device.
    pub(super) fn new(entries: &[NetIfaceEntry]) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(1);
        loop {
            let uid = Self(NEXT.fetch_add(1, Ordering::Relaxed) & !PORT_UID);
            // After two billion devices the numbers start again.
            let taken = uid == Self::NONE
                || entries.iter().any(|entry| entry.uid == uid)
                || RETIRED.lock().iter().any(|entry| entry.uid == uid)
                || NAMESPACE_LOOPBACKS
                    .lock()
                    .values()
                    .any(|lo| lo.entry.uid == uid);
            if !taken {
                return uid;
            }
        }
    }
}

/// The device `uid`, in whatever namespace it is.
#[must_use]
pub fn lookup_uid(uid: DevUid) -> Option<NetIfaceSnapshot> {
    let entry = {
        let g = IFACES.lock();
        let entries = g.as_deref().unwrap_or(&[]);
        entries.iter().find(|entry| entry.uid == uid).map(snapshot)
    };
    entry.or_else(|| {
        let loopbacks = NAMESPACE_LOOPBACKS.lock();
        let lo = loopbacks.values().find(|lo| lo.entry.uid == uid)?;
        Some(snapshot(&lo.entry))
    })
}

/// The [`DevUid`] of the device `key`; not of a namespace's own `lo`.
#[must_use]
pub fn uid_of(key: &str) -> Option<DevUid> {
    let g = IFACES.lock();
    let entries = g.as_deref().unwrap_or(&[]);
    let entry = entries.iter().find(|entry| entry.name == key)?;
    Some(entry.uid)
}

/// The target of an XDP redirect as the 32 bits that carry it from the program to
/// the device's transmit: what [`DevUid::port`] gives, or a plain ifindex, which is
/// one of the initial namespace. A number from a program goes through
/// [`redirect_port`] first.
#[must_use]
pub fn lookup_port(port: u32) -> Option<NetIfaceSnapshot> {
    if port & PORT_UID != 0 {
        lookup_uid(DevUid(port & !PORT_UID))
    } else {
        super::by_index_in(0, port)
    }
}

/// The device `key` for [`lookup_port`]; not a namespace's own `lo`.
#[must_use]
pub fn port_of(key: &str) -> Option<u32> {
    let g = IFACES.lock();
    let entries = g.as_deref().unwrap_or(&[]);
    let entry = entries.iter().find(|entry| entry.name == key)?;
    Some(match entry.net_ns_id {
        0 => entry.ifindex,
        _ => entry.uid.port(),
    })
}

/// What a program that runs on a frame of the device `key` means with `ifindex`
/// (`dev_get_by_index_rcu(dev_net(dev), ifindex)`), for [`lookup_port`]: a device of
/// that device's namespace, or 0, which is none.
#[must_use]
pub fn redirect_port(key: &str, ifindex: u32) -> u32 {
    if ifindex > i32::MAX as u32 {
        return 0;
    }
    let net_ns_id = {
        let g = IFACES.lock();
        let entries = g.as_deref().unwrap_or(&[]);
        let net_ns_id = match entries.iter().find(|entry| entry.name == key) {
            Some(entry) => entry.net_ns_id,
            None => 0,
        };
        if net_ns_id == 0 {
            return ifindex;
        }
        let named =
            |entry: &&NetIfaceEntry| entry.net_ns_id == net_ns_id && entry.ifindex == ifindex;
        if let Some(entry) = entries.iter().find(named) {
            return entry.uid.port();
        }
        net_ns_id
    };
    let loopbacks = NAMESPACE_LOOPBACKS.lock();
    match loopbacks.get(&net_ns_id) {
        Some(lo) if ifindex == LOOPBACK_IFINDEX => lo.entry.uid.port(),
        _ => 0,
    }
}
