// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Per-network-namespace netfilter state.
//!
//! Namespace id zero is the initial network namespace.  Non-zero ids are
//! minted by the userspace namespace layer and select independent rule,
//! conntrack, and NAT stores here.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;

use narf_capabilities::{Cap, CapKind, CapType, Invoke};
use narf_lib::sync::SharedRegistryLock;

use super::conntrack::Conntrack;
use super::filter::Filter;
use super::nat::Nat;

/// All mutable netfilter state owned by one network namespace.
#[derive(Debug)]
pub struct NetfilterNamespace {
    id: u64,
    pub(crate) filter: Filter,
    pub(crate) conntrack: Conntrack,
    /// The flows of IPv6 packets.
    pub(crate) conntrack6: Conntrack<[u8; 16]>,
    pub(crate) nat: Nat,
}

#[derive(Copy, Clone, Debug)]
pub struct NetfilterAdminCap;

impl CapType for NetfilterAdminCap {
    const KIND: CapKind = CapKind::NetfilterAdmin;
}

/// Operations independently delegable for a namespace firewall.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NetfilterRights(u32);

impl NetfilterRights {
    pub const READ: Self = Self(1 << 0);
    pub const RULESET: Self = Self(1 << 1);
    pub const CONNTRACK: Self = Self(1 << 2);
    pub const NAT: Self = Self(1 << 3);
    pub const ALL: Self = Self(Self::READ.0 | Self::RULESET.0 | Self::CONNTRACK.0 | Self::NAT.0);

    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }
}

/// Authority inseparably bound to one network namespace: delegated until it
/// is revoked, or found for one request.
#[derive(Clone, Debug)]
pub struct NetfilterAdminHandle {
    /// `None` for the authority of one request.
    cap: Option<Cap<NetfilterAdminCap, Invoke>>,
    net_ns_id: u64,
    rights: NetfilterRights,
}

impl NetfilterAdminHandle {
    pub fn mint(net_ns_id: u64, rights: NetfilterRights) -> Self {
        Self {
            cap: Some(
                Cap::bootstrap_with(&crate::creator::creator())
                    .expect("creator-gated mint (#1538)"),
            ),
            net_ns_id,
            rights,
        }
    }

    /// The authority of one request over namespace `net_ns_id`. For a caller
    /// that has just found opener and sender of the socket to hold
    /// CAP_NET_ADMIN over it (`netlink_net_capable`), and that drops it when
    /// the request is answered.
    pub fn for_request(net_ns_id: u64) -> Self {
        Self {
            cap: None,
            net_ns_id,
            rights: NetfilterRights::ALL,
        }
    }

    pub fn net_ns_id(&self) -> u64 {
        self.net_ns_id
    }

    pub fn check(&self, required: NetfilterRights) -> Result<(), NetfilterAuthorityError> {
        if let Some(cap) = &self.cap {
            cap.check_live()
                .map_err(|_| NetfilterAuthorityError::Revoked)?;
        }
        self.rights
            .contains(required)
            .then_some(())
            .ok_or(NetfilterAuthorityError::RightsTooWeak)
    }

    pub fn revoke(self) {
        if let Some(cap) = self.cap {
            cap.revoke();
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NetfilterAuthorityError {
    Revoked,
    RightsTooWeak,
}

impl NetfilterNamespace {
    fn new(id: u64) -> Self {
        let (conntrack, conntrack6) = super::conntrack::tables(id, 0);
        Self {
            id,
            filter: Filter::new(),
            conntrack,
            conntrack6,
            nat: Nat::new(),
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }
}

static NAMESPACES: SharedRegistryLock<BTreeMap<u64, Arc<NetfilterNamespace>>> =
    SharedRegistryLock::new(BTreeMap::new());

/// Resolve (and, on first use, create) the state for `id`.
pub fn get(id: u64) -> Arc<NetfilterNamespace> {
    let mut namespaces = NAMESPACES.lock();
    namespaces
        .entry(id)
        .or_insert_with(|| Arc::new(NetfilterNamespace::new(id)))
        .clone()
}

/// The state of `id`, if it has any yet: nothing is created for a namespace
/// that never configured netfilter.
pub(crate) fn lookup(id: u64) -> Option<Arc<NetfilterNamespace>> {
    NAMESPACES.lock().get(&id).cloned()
}

pub(crate) fn remove(id: u64) {
    if id == 0 {
        return;
    }
    let gone = NAMESPACES.lock().remove(&id);
    // Not under the lock, which every packet of a namespace takes. A packet on
    // another CPU may still hold the namespace: it finds little to free.
    if let Some(gone) = gone {
        gone.filter.clear();
        gone.conntrack.clear();
        gone.conntrack6.clear();
    }
    narf_lib::sysctl::conntrack::remove_namespace(id);
}

#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn reset_all() {
    let ids: alloc::vec::Vec<u64> = NAMESPACES.lock().keys().copied().collect();
    ids.into_iter().for_each(remove);
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use crate::netfilter::rules::Match;
    use crate::netfilter::Verdict;

    fn namespace_rulesets_are_isolated() -> narf_kernel_test::TestResult {
        reset_all();
        crate::netfilter::filter::nf_table_add_in(
            41,
            "filter",
            "input",
            Match::any(),
            Verdict::Drop,
        );
        narf_kernel_test::kt_assert_eq!(get(41).filter.snapshot().len(), 1);
        narf_kernel_test::kt_assert!(get(42).filter.snapshot().is_empty());
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netfilter/namespace", namespace_rulesets_are_isolated);

    fn authority_is_scoped_limited_and_revocable() -> narf_kernel_test::TestResult {
        let admin = NetfilterAdminHandle::mint(77, NetfilterRights::READ);
        narf_kernel_test::kt_assert_eq!(admin.net_ns_id(), 77);
        narf_kernel_test::kt_assert_eq!(admin.check(NetfilterRights::READ), Ok(()));
        narf_kernel_test::kt_assert_eq!(
            admin.check(NetfilterRights::RULESET),
            Err(NetfilterAuthorityError::RightsTooWeak)
        );
        let copy = admin.clone();
        admin.revoke();
        narf_kernel_test::kt_assert_eq!(
            copy.check(NetfilterRights::READ),
            Err(NetfilterAuthorityError::Revoked)
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/netfilter/namespace",
        authority_is_scoped_limited_and_revocable
    );
}
