// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/net_namespace.c (net_ns_get_ownership),
// net/sysctl_net.c (net_ctl_permissions, net_ctl_set_ownership).
// Linux kernel credits: see LICENSES.md.

//! The user namespaces that the network namespaces belong to (`net->user_ns`):
//! whose the directories of a namespace's devices in sysfs and its `net.*`
//! sysctls are.

use crate::tcb_map::TcbMap;
use crate::NsOwner;
use alloc::sync::Arc;
use narf_lib::sync::{IrqSafeSpinLock, OnceLock};

/// The owner of each network namespace but the initial one, `None` for the
/// initial user namespace.
type Owners = TcbMap<u64, Option<Arc<dyn NsOwner>>>;

static OWNERS: IrqSafeSpinLock<Owners> = IrqSafeSpinLock::new(TcbMap::new());

static ADMINISTERS: OnceLock<fn(u64) -> bool> = OnceLock::new();

/// The network namespace `net_ns` begins (`setup_net`): called before it has a
/// device.
pub fn register(net_ns: u64, owner: Option<Arc<dyn NsOwner>>) {
    let before = OWNERS.lock().insert(net_ns, owner);
    drop(before);
}

/// The network namespace `net_ns` ended and has no device any more.
pub fn unregister(net_ns: u64) {
    // A last reference goes after the lock.
    let owner = OWNERS.lock().remove(&net_ns);
    drop(owner);
    crate::procfs::net_values::forget(net_ns);
}

/// Whether the network namespace `net_ns` has not ended.
pub fn lasts(net_ns: u64) -> bool {
    net_ns == 0 || OWNERS.lock().contains_key(&net_ns)
}

/// `net_ns_get_ownership`: the host's user and group id of root in the user
/// namespace that `net_ns` belongs to, as its maps are now, and the host's root
/// for the one that has none.
pub fn root_of(net_ns: u64) -> (u32, u32) {
    let owners = OWNERS.lock();
    match owners.get(&net_ns) {
        Some(Some(owner)) => owner.root_ids(),
        _ => (0, 0),
    }
}

/// Install what tells whether the calling task has CAP_NET_ADMIN over a network
/// namespace.
pub fn install_administers(administers: fn(u64) -> bool) {
    let _ = ADMINISTERS.set(administers);
}

/// Whether the calling task has CAP_NET_ADMIN over `net_ns`.
pub fn caller_administers(net_ns: u64) -> bool {
    ADMINISTERS
        .get()
        .is_some_and(|administers| administers(net_ns))
}
