// SPDX-License-Identifier: (GPL-2.0-only WITH Linux-syscall-note) AND GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C)2006-2007 USAGI/WIDE Project
// Copyright (c) 2015 secunet Security Networks AG
// Linux sources for portions of this file:
// - include/uapi/linux/snmp.h (GPL-2.0-only WITH Linux-syscall-note)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/include/uapi/linux/snmp.h
//   Original authors: Hideaki YOSHIFUJI
// - net/xfrm/xfrm_proc.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_proc.c
//   Original authors: USAGI/WIDE Project, Masahide NAKAMURA
// - net/xfrm/xfrm_device.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_device.c
//   Original authors: Steffen Klassert <steffen.klassert@secunet.com>
// Modified for NARF. Attribution updated 2026-12-17.
// License texts are in the repository LICENSES directory.

//! IPsec: the xfrm framework (RFC 4301 architecture) with Linux's
//! interfaces.
//!
//! - [`state`]: the SAD — SAs by `(daddr, SPI, protocol, family, mark)`,
//!   transport / tunnel / BEET modes, NAT-T encapsulation, soft and
//!   hard lifetimes, anti-replay ([`replay`]), larval (ACQUIRE) states.
//! - [`policy`]: the SPD — in / out / fwd policies by priority, selectors,
//!   templates, socket policies, the per-namespace default actions, and
//!   sub policies checked ahead of the main ones.
//! - [`migrate`]: `XFRM_MSG_MIGRATE` / `XFRM_MSG_MIGRATE_STATE`, moving
//!   SAs and templates to new endpoints (MOBIKE).
//! - [`netlink`]: `NETLINK_XFRM` (`ip xfrm`, strongSwan, libreswan).
//! - [`esp`] / [`ah`]: RFC 4303 / RFC 4302 for IPv4 and IPv6 over the
//!   crypto API ([`algo`]).
//! - [`ipcomp`]: RFC 3173 IP payload compression (deflate) and the IPIP /
//!   IPv6-in-IPv6 tunnel SAs for its uncompressed tunnel-mode packets.
//! - [`input`] / [`output`]: the receive and transmit hooks the IPv4 and
//!   IPv6 paths call, UDP encapsulation (RFC 3948) and the inbound
//!   policy check.
//! - [`espintcp`]: ESP and IKE over TCP (RFC 8229, `TCP_ULP` `espintcp`).
//! - [`sock`]: `IP_XFRM_POLICY` / `IPV6_XFRM_POLICY` / `IP_IPSEC_POLICY`
//!   socket policies and `UDP_ENCAP` sockets.
//! - [`dev`]: xfrm interfaces (`IFLA_INFO_KIND` `"xfrm"`, `if_id`).
//! - [`device`]: IPsec hardware offload (`XFRMA_OFFLOAD_DEV`,
//!   `xfrmdev_ops`): crypto offload and packet offload on NICs.
//!
//! Every table is per network namespace ([`net`]). The hooks cost one
//! relaxed load while no namespace has any xfrm configuration
//! ([`active`]).

pub mod ah;
pub mod algo;
pub mod dev;
pub mod device;
pub mod esp;
pub mod espintcp;
pub(crate) mod hash;
pub mod input;
pub mod ipcomp;
pub mod migrate;
pub(crate) mod mobility;
pub mod netlink;
pub mod output;
pub mod policy;
pub mod raw;
pub mod replay;
pub mod selector;
pub mod sock;
mod spd;
pub mod state;
pub mod uapi;

#[cfg(any(test, feature = "kernel-test"))]
mod ah6_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod dev_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod espintcp_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod hash_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ipcomp_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod migrate_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod mobility_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod offload_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod raw_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod subpolicy_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod tests;

use crate::tcb_map::TcbMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
#[cfg(any(test, feature = "kernel-test"))]
use narf_lib::tcb_arena::TcbVec;

use narf_lib::sync::IrqSafeSpinLock;

/// Per-namespace xfrm state (`struct netns_xfrm`).
#[derive(Debug)]
pub struct NetXfrm {
    pub net_ns_id: u64,
    pub sad: IrqSafeSpinLock<state::Sad>,
    pub spd: IrqSafeSpinLock<policy::Spd>,
    mib: [AtomicU64; MIB_COUNT],
}

impl NetXfrm {
    fn new(net_ns_id: u64) -> Self {
        Self {
            net_ns_id,
            sad: IrqSafeSpinLock::new(state::Sad::default()),
            spd: IrqSafeSpinLock::new(policy::Spd::default()),
            mib: [const { AtomicU64::new(0) }; MIB_COUNT],
        }
    }

    /// `XFRM_INC_STATS`.
    pub fn inc(&self, m: Mib) {
        self.mib[m as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// One counter's value.
    pub fn stat(&self, m: Mib) -> u64 {
        self.mib[m as usize].load(Ordering::Relaxed)
    }
}

static NETS: IrqSafeSpinLock<TcbMap<u64, Arc<NetXfrm>>> = IrqSafeSpinLock::new(TcbMap::new());

/// Count of configuration objects across namespaces (states, policies,
/// socket policies, encapsulation sockets). Zero keeps every packet hook
/// to one load.
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

/// The most states, and the most policies, that a network namespace other than
/// the initial one has. Linux has no number and charges their memory to nobody.
/// Here it is the bound on that memory, and on the entries with one and the same
/// addresses, which a lookup reads one after the other with interrupts off.
pub(crate) const MAX_ENTRIES: usize = 4096;

/// How many entries of a table a walk takes with the lock over it held.
pub(crate) const WALKED: usize = 32;

/// Whether namespace `net_ns_id`, with `held` states or policies, may have one
/// more (`ENOMEM`, what `xfrm_state_alloc` and `xfrm_policy_alloc` failing
/// becomes).
pub(crate) fn check_room(net_ns_id: u64, held: usize) -> Result<(), i32> {
    if net_ns_id != 0 && held >= MAX_ENTRIES {
        return Err(state::ENOMEM);
    }
    Ok(())
}

/// Whether any namespace has xfrm configuration.
#[inline]
pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed) != 0
}

pub(crate) fn active_add(n: usize) {
    ACTIVE.fetch_add(n, Ordering::Relaxed);
}

pub(crate) fn active_sub(n: usize) {
    let _ = ACTIVE.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        Some(v.saturating_sub(n))
    });
}

/// The namespace's tables, created on first use (`xfrm_net_init`).
pub fn net(net_ns_id: u64) -> Arc<NetXfrm> {
    let mut nets = NETS.lock();
    nets.entry(net_ns_id)
        .or_insert_with(|| Arc::new(NetXfrm::new(net_ns_id)))
        .clone()
}

/// The namespace's tables if it has any.
pub fn net_if_exists(net_ns_id: u64) -> Option<Arc<NetXfrm>> {
    NETS.lock().get(&net_ns_id).cloned()
}

/// Every namespace with tables.
pub(crate) fn all_nets() -> Vec<Arc<NetXfrm>> {
    narf_lib::sync::snapshot_pre_reserved(
        || NETS.lock(),
        |nets| nets.len(),
        |nets, all| all.extend(nets.values().cloned()),
    )
}

/// `xfrm_net_exit`: drop the namespace's SAs (keys wiped as the last
/// reference goes), policies and sockets.
pub fn remove_namespace(net_ns_id: u64) {
    dev::netns_exit(net_ns_id);
    let Some(n) = NETS.lock().remove(&net_ns_id) else {
        return;
    };
    let states = n.states_drain(|_| true);
    for x in &states {
        x.kill();
        device::state_release(x);
    }
    active_sub(states.len());
    active_sub(n.spd.lock().blocked_by_default());
    let pols = n.policies_drain(|_| true);
    for (_, p) in &pols {
        device::policy_release(p);
    }
    active_sub(pols.len());
    sock::remove_namespace(net_ns_id);
}

/// Seconds added to the wall clock by tests that age lifetimes.
static TEST_CLOCK_SKEW: AtomicI64 = AtomicI64::new(0);

/// `ktime_get_real_seconds`.
pub fn now_secs() -> u64 {
    let ns = narf_scheduler::narf_time::monotonic_ns() as i64
        + narf_scheduler::narf_time::wall_offset_ns();
    let secs = ns.max(0) / 1_000_000_000 + TEST_CLOCK_SKEW.load(Ordering::Relaxed);
    secs.max(0) as u64
}

/// Move the xfrm clock forward by `secs` (lifetime tests).
#[doc(hidden)]
pub fn __advance_clock_for_test(secs: i64) {
    TEST_CLOCK_SKEW.fetch_add(secs, Ordering::Relaxed);
}

/// `LINUX_MIB_XFRM*` (`/proc/net/xfrm_stat`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Mib {
    InError,
    InBufferError,
    InHdrError,
    InNoStates,
    InStateProtoError,
    InStateModeError,
    InStateSeqError,
    InStateExpired,
    InStateMismatch,
    InStateInvalid,
    InTmplMismatch,
    InNoPols,
    InPolBlock,
    InPolError,
    OutError,
    OutBundleGenError,
    OutBundleCheckError,
    OutNoStates,
    OutStateProtoError,
    OutStateModeError,
    OutStateSeqError,
    OutStateExpired,
    OutPolBlock,
    OutPolDead,
    OutPolError,
    FwdHdrError,
    OutStateInvalid,
    AcquireError,
    OutStateDirError,
    InStateDirError,
    /// IP-TFS is not implemented: always 0.
    InIptfsError,
    /// IP-TFS is not implemented: always 0.
    OutNoQueueSpace,
}

const MIB_COUNT: usize = 32;

/// The `/proc/net/xfrm_stat` names, in `xfrm_mib_list` order.
pub const MIB_NAMES: [&str; MIB_COUNT] = [
    "XfrmInError",
    "XfrmInBufferError",
    "XfrmInHdrError",
    "XfrmInNoStates",
    "XfrmInStateProtoError",
    "XfrmInStateModeError",
    "XfrmInStateSeqError",
    "XfrmInStateExpired",
    "XfrmInStateMismatch",
    "XfrmInStateInvalid",
    "XfrmInTmplMismatch",
    "XfrmInNoPols",
    "XfrmInPolBlock",
    "XfrmInPolError",
    "XfrmOutError",
    "XfrmOutBundleGenError",
    "XfrmOutBundleCheckError",
    "XfrmOutNoStates",
    "XfrmOutStateProtoError",
    "XfrmOutStateModeError",
    "XfrmOutStateSeqError",
    "XfrmOutStateExpired",
    "XfrmOutPolBlock",
    "XfrmOutPolDead",
    "XfrmOutPolError",
    "XfrmFwdHdrError",
    "XfrmOutStateInvalid",
    "XfrmAcquireError",
    "XfrmOutStateDirError",
    "XfrmInStateDirError",
    "XfrmInIptfsError",
    "XfrmOutNoQueueSpace",
];

/// `/proc/net/xfrm_stat` for a namespace (`xfrm_statistics_seq_show`).
pub fn stat_snapshot(net_ns_id: u64) -> Vec<(&'static str, u64)> {
    let n = net_if_exists(net_ns_id);
    // `xfrm_state_update_stats`: packet-offload SAs pull their device
    // counters first.
    if let Some(n) = &n {
        device::update_net_stats(n);
    }
    MIB_NAMES
        .iter()
        .enumerate()
        .map(|(i, name)| {
            (
                *name,
                n.as_ref().map_or(0, |n| n.mib[i].load(Ordering::Relaxed)),
            )
        })
        .collect()
}

/// The kernel → user multicast sink (`xfrm_nlmsg_multicast`), installed by
/// the socket layer: `(net_ns_id, group, message)`; returns whether any
/// socket received it (`netlink_broadcast` → -ESRCH otherwise).
pub type EventSink = fn(u64, u32, &[u8]) -> bool;

static EVENT_SINK: AtomicUsize = AtomicUsize::new(0);

/// Install the multicast sink. Idempotent.
pub fn install_event_sink(sink: EventSink) {
    EVENT_SINK.store(sink as usize, Ordering::Release);
}

/// `xfrm_nlmsg_multicast`.
pub(crate) fn multicast(net_ns_id: u64, group: u32, msg: &[u8]) -> bool {
    tests_capture(net_ns_id, group, msg);
    let raw = EVENT_SINK.load(Ordering::Acquire);
    if raw == 0 {
        return false;
    }
    // SAFETY: only `install_event_sink` stores here, a valid `EventSink`.
    let sink: EventSink = unsafe { core::mem::transmute::<usize, EventSink>(raw) };
    sink(net_ns_id, group, msg)
}

/// Kernel tests read the multicasts the xfrm layer emitted.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) static CAPTURED: IrqSafeSpinLock<TcbVec<(u64, u32, Vec<u8>)>> =
    IrqSafeSpinLock::new(TcbVec::new());

#[cfg(any(test, feature = "kernel-test"))]
fn tests_capture(net_ns_id: u64, group: u32, msg: &[u8]) {
    let mut c = CAPTURED.lock();
    if c.len() < 256 {
        c.push((net_ns_id, group, msg.to_vec()));
    }
}

#[cfg(not(any(test, feature = "kernel-test")))]
fn tests_capture(_: u64, _: u32, _: &[u8]) {}

/// Kernel tests: pretend a key manager listens on every group, so
/// ACQUIRE creates larval states with no socket open.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) static TEST_KM_ALIVE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// `km_is_alive` / a delivered `km_query`.
pub(crate) fn km_delivered(delivered: bool) -> bool {
    #[cfg(any(test, feature = "kernel-test"))]
    if TEST_KM_ALIVE.load(Ordering::Relaxed) {
        return true;
    }
    delivered
}
