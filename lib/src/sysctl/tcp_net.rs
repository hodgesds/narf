// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: include/net/netns/ipv4.h, net/ipv4/tcp_ipv4.c
// (tcp_sk_init, tcp_set_hashinfo) of v6.17.
// Linux kernel credits: see LICENSES.md.

//! `net.ipv4.tcp_*` about the window that a connection offers, of which each network
//! namespace has its own values. A connection keeps the [`Namespace`] it is in, so
//! that a segment takes no lock to read them.

use alloc::collections::BTreeMap;
use core::ops::Deref;
use core::sync::atomic::{AtomicU32, Ordering};

use crate::sync::SharedRegistryLock;
use crate::tcb_arena::TcbArc;

/// The values of one namespace. Their names are those of the files without `tcp_`.
#[derive(Debug)]
pub struct Tunables {
    /// Not 0, a window with a scale may become smaller than what was offered before,
    /// down to the memory that is there.
    pub shrink_window: AtomicU32,
    /// Not 0, a peer that offers no window scale is offered 32767 bytes at most: it may
    /// take the field for a signed number.
    pub workaround_signed_windows: AtomicU32,
}

impl Tunables {
    /// `tcp_sk_init`.
    const fn defaults() -> Self {
        Self {
            shrink_window: AtomicU32::new(0),
            workaround_signed_windows: AtomicU32::new(0),
        }
    }
}

/// The initial namespace's.
pub static INITIAL: Tunables = Tunables::defaults();

/// Those of the other namespaces, by id, once something asked for them.
static PRIVATE: SharedRegistryLock<BTreeMap<u64, TcbArc<Tunables>>> =
    SharedRegistryLock::new(BTreeMap::new());

/// The [`Tunables`] of one namespace.
#[derive(Clone, Debug)]
pub enum Namespace {
    Initial,
    Private(TcbArc<Tunables>),
}

impl Deref for Namespace {
    type Target = Tunables;

    #[inline]
    fn deref(&self) -> &Tunables {
        match self {
            Self::Initial => &INITIAL,
            Self::Private(tunables) => tunables,
        }
    }
}

/// The values of namespace `net_ns_id`.
pub fn of(net_ns_id: u64) -> Namespace {
    if net_ns_id == 0 {
        return Namespace::Initial;
    }
    let mut namespaces = PRIVATE.lock();
    let tunables = namespaces
        .entry(net_ns_id)
        .or_insert_with(|| TcbArc::new(Tunables::defaults()));
    Namespace::Private(tunables.clone())
}

/// Namespace `net_ns_id` is gone.
pub fn remove_namespace(net_ns_id: u64) {
    let old = PRIVATE.lock().remove(&net_ns_id);
    // Freed without the lock.
    drop(old);
}

/// The values of the initial namespace back where they start. Test-only.
pub fn __reset_for_test() {
    let new = Tunables::defaults();
    for (value, default) in [
        (&INITIAL.shrink_window, &new.shrink_window),
        (
            &INITIAL.workaround_signed_windows,
            &new.workaround_signed_windows,
        ),
    ] {
        value.store(default.load(Ordering::Relaxed), Ordering::Relaxed);
    }
}
