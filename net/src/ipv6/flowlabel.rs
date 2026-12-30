// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Flow labels (RFC 6437; `ip6_make_flowlabel`, include/net/ipv6.h, and
//! net/ipv6/ip6_flowlabel.c of v7.4): the labels that this host gives its packets, and
//! those that programs hold (`IPV6_FLOWLABEL_MGR`, `/proc/net/ip6_flowlabel`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::sysctl::ipv6_net::{self as net6, NetKey};
use narf_lib::tcb_arena::TcbVec;
use narf_scheduler::narf_time::monotonic_ns;

use super::tx_headers::TxHeaders;
use crate::ip_output::{get_random_u32, siphash24, OnceKey};
use crate::per_net::PerNet;
use crate::tcb_map::TcbMap;

/// `IPV6_FLOWLABEL_MASK`.
pub const MASK: u32 = 0x000f_ffff;
/// `IPV6_FLOWLABEL_STATELESS_FLAG`: with `net.ipv6.flowlabel_state_ranges`, the labels that
/// have it are those that nobody holds.
pub const STATELESS: u32 = 0x0008_0000;

// ── The labels that packets are given ───────────────────────────────────

/// Who says whether a packet without a flow label is given one (`ip6_autoflowlabel`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Auto {
    /// `net.ipv6.auto_flowlabels`.
    #[default]
    Host,
    /// `IPV6_AUTOFLOWLABEL` of its socket, where the former leaves that a choice.
    Socket(bool),
    /// Nobody: neighbour discovery and tunnels have none.
    Never,
}

impl From<Option<bool>> for Auto {
    /// What the option of a socket says, which is `None` until it is set.
    fn from(option: Option<bool>) -> Self {
        option.map_or(Self::Host, Self::Socket)
    }
}

/// `IP6_AUTO_FLOW_LABEL_OFF`, `_OPTOUT` and `_FORCED`; 2 is `_OPTIN`.
const OFF: i32 = 0;
const OPT_OUT: i32 = 1;
const FORCED: i32 = 3;

/// `ip6_default_np_autolabel`: what `IPV6_AUTOFLOWLABEL` is while the socket has not set it.
pub fn is_automatic(net_ns_id: u64) -> bool {
    matches!(
        net6::int(net_ns_id, NetKey::AutoFlowlabels),
        OPT_OUT | FORCED
    )
}

/// `ip6_make_flowlabel`: the label of a packet that has the label `own`, or 0, and is of
/// the flow that `hash` tells from others.
pub(crate) fn make(net_ns_id: u64, own: u32, auto: Auto, hash: impl FnOnce() -> u32) -> u32 {
    let own = own & MASK;
    let mode = net6::int(net_ns_id, NetKey::AutoFlowlabels);
    let given = match auto {
        Auto::Host => is_automatic(net_ns_id),
        Auto::Socket(on) => (on && mode != OFF) || mode == FORCED,
        Auto::Never => false,
    };
    if own != 0 || !given {
        return own;
    }
    of_hash(net_ns_id, hash())
}

/// The label that a packet with the hash `hash` is given then.
pub(crate) fn of_hash(net_ns_id: u64, hash: u32) -> u32 {
    let label = u32::from_be_bytes(hash.rotate_left(16).to_ne_bytes()) & MASK;
    if net6::is_on(net_ns_id, NetKey::FlowlabelStateRanges) {
        label | STATELESS
    } else {
        label
    }
}

/// `skb_get_hash_flowi6`: tells the flow of a packet from others.
fn hash(ends: (&[u8; 16], &[u8; 16]), proto: u8, ports: (u16, u16)) -> u32 {
    static KEY: OnceKey = OnceKey::new();
    let half = |address: &[u8; 16], at: usize| {
        let mut word = [0; 8];
        word.copy_from_slice(&address[at..at + 8]);
        u64::from_le_bytes(word)
    };
    let (source, destination) = ends;
    let words = [
        half(source, 0),
        half(source, 8),
        half(destination, 0),
        half(destination, 8),
        (u64::from(proto) << 32) | (u64::from(ports.0) << 16) | u64::from(ports.1),
    ];
    siphash24(&KEY.get(), &words) as u32
}

/// [`make`] for `flowinfo`, the traffic class and the label of a packet between `ends`.
pub(crate) fn complete(
    net_ns_id: u64,
    flowinfo: u32,
    auto: Auto,
    ends: (&[u8; 16], &[u8; 16]),
    proto: u8,
    ports: (u16, u16),
) -> u32 {
    let label = make(net_ns_id, flowinfo, auto, || hash(ends, proto, ports));
    (flowinfo & !MASK) | label
}

/// [`hash`] for a TCP segment, whole from its IPv6 header on.
pub(crate) fn hash_of_packet(packet: &[u8]) -> u32 {
    const TCP: u8 = 6;
    let ends = packet.get(8..24).zip(packet.get(24..40));
    let ends = ends.and_then(|(from, to)| Some((from.first_chunk()?, to.first_chunk()?)));
    let ports = packet.get(40..44).unwrap_or(&[0; 4]);
    let port = |at: usize| u16::from_be_bytes([ports[at], ports[at + 1]]);
    ends.map_or(0, |ends| hash(ends, TCP, (port(0), port(2))))
}

/// `FLOWLABEL_REFLECT_ESTABLISHED`, `_TCP_RESET`, `_ICMPV6_ECHO_REPLIES`: the bits of
/// `net.ipv6.flowlabel_reflect`, for what an answer has the label of what it answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reflect {
    Established = 1,
    TcpReset = 2,
    EchoReplies = 4,
}

pub fn reflects(net_ns_id: u64, what: Reflect) -> bool {
    net6::int(net_ns_id, NetKey::FlowlabelReflect) & what as i32 != 0
}

// ── The labels that programs hold ───────────────────────────────────────

const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const ESRCH: i32 = 3;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
const ERANGE: i32 = 34;
const ENOBUFS: i32 = 105;

/// `IPV6_FL_F_CREATE`, `IPV6_FL_F_EXCL`.
const CREATE: u16 = 1;
const EXCL: u16 = 2;
/// `IPV6_FL_F_REFLECT`, `IPV6_FL_F_REMOTE`: a request that is about no label that is held.
pub const FLAG_REFLECT: u16 = 4;
pub const FLAG_REMOTE: u16 = 8;

/// `IPV6_FL_S_*`: who may have the same label.
const SHARE_NONE: u8 = 0;
const SHARE_EXCL: u8 = 1;
const SHARE_PROCESS: u8 = 2;
const SHARE_USER: u8 = 3;
const SHARE_ANY: u8 = 255;

const SECOND: u64 = 1_000_000_000;
/// `FL_MIN_LINGER`, `FL_MAX_LINGER`: seconds.
const MIN_LINGER: u16 = 6;
const MAX_LINGER: u16 = 150;
/// `FL_MAX_PER_SOCK`, `FL_MAX_SIZE`.
const MAX_PER_SOCKET: usize = 32;
const MAX_LABELS: usize = 8192;
/// `unpriv_user_limit`: how many labels a namespace has before only administrators make
/// more: half of what all namespaces together have then.
pub(crate) const MAX_IN_NAMESPACE: usize = (MAX_LABELS - MAX_LABELS / 4) / 2;

/// `struct in6_flowlabel_req`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub dst: [u8; 16],
    /// In host order.
    pub label: u32,
    pub action: u8,
    pub share: u8,
    pub flags: u16,
    /// Seconds.
    pub expires: u16,
    pub linger: u16,
}

impl Request {
    /// How long it is, with four bytes that say nothing.
    pub const LEN: usize = 32;

    pub fn decode(raw: &[u8; Self::LEN]) -> Self {
        let mut dst = [0; 16];
        dst.copy_from_slice(&raw[..16]);
        let short = |at: usize| u16::from_ne_bytes([raw[at], raw[at + 1]]);
        Self {
            dst,
            label: u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]),
            action: raw[20],
            share: raw[21],
            flags: short(22),
            expires: short(24),
            linger: short(26),
        }
    }

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut raw = [0; Self::LEN];
        raw[..16].copy_from_slice(&self.dst);
        raw[16..20].copy_from_slice(&self.label.to_be_bytes());
        raw[20] = self.action;
        raw[21] = self.share;
        raw[22..24].copy_from_slice(&self.flags.to_ne_bytes());
        raw[24..26].copy_from_slice(&self.expires.to_ne_bytes());
        raw[26..28].copy_from_slice(&self.linger.to_ne_bytes());
        raw
    }
}

/// Who makes a request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caller {
    pub task: u64,
    /// The host's id of the user.
    pub user: u32,
    /// `capable(CAP_NET_ADMIN)`, and that over the network namespace.
    pub is_host_admin: bool,
    pub is_net_admin: bool,
}

/// `fl->opt`: the extension headers that go with a label, those that every fragment has.
#[derive(Debug, Default)]
struct Options {
    hop: TcbVec<u8>,
    dst0: TcbVec<u8>,
    routing: TcbVec<u8>,
}

impl Options {
    /// Those of `headers`, which are none for the destination alone.
    fn of(headers: &TxHeaders) -> Self {
        let keep = |header: &[u8]| header.iter().copied().collect();
        Self {
            hop: keep(&headers.hop),
            dst0: keep(&headers.dst0),
            routing: keep(&headers.routing),
        }
    }

    fn is_none(&self) -> bool {
        self.hop.is_empty() && self.dst0.is_empty() && self.routing.is_empty()
    }
}

/// `struct ip6_flowlabel`: times are in nanoseconds since the boot.
#[derive(Debug)]
struct Lease {
    dst: [u8; 16],
    share: u8,
    /// The task or the user that it is shared by.
    owner: u64,
    users: u32,
    linger: u64,
    last_use: u64,
    expires: u64,
    options: Options,
}

/// `check_linger`: more than [`MAX_LINGER`] is for administrators of the host.
fn check_linger(seconds: u16, caller: &Caller) -> Result<u64, i32> {
    if seconds > MAX_LINGER && !caller.is_host_admin {
        return Err(EPERM);
    }
    Ok(u64::from(seconds.max(MIN_LINGER)) * SECOND)
}

impl Lease {
    /// `fl_create`.
    fn new(request: &Request, caller: &Caller, now: u64) -> Result<Self, i32> {
        let mut lease = Self {
            dst: request.dst,
            share: request.share,
            owner: 0,
            users: 1,
            linger: 0,
            last_use: now,
            expires: now,
            options: Options::default(),
        };
        lease.renew(request, caller, now)?;
        let mapped = request.dst[..10] == [0; 10] && request.dst[10..12] == [0xff; 2];
        if mapped || request.dst == [0; 16] {
            return Err(EINVAL);
        }
        lease.owner = match request.share {
            SHARE_EXCL | SHARE_ANY => 0,
            SHARE_PROCESS => caller.task,
            SHARE_USER => u64::from(caller.user),
            _ => return Err(EINVAL),
        };
        Ok(lease)
    }

    /// `fl6_renew`.
    fn renew(&mut self, request: &Request, caller: &Caller, now: u64) -> Result<(), i32> {
        let linger = check_linger(request.linger, caller)?;
        let expires = check_linger(request.expires, caller)?;
        self.last_use = now;
        self.linger = self.linger.max(linger);
        self.expires = self.expires.max(now + expires.max(self.linger));
        Ok(())
    }

    /// `fl_shared_exclusive`, and one with options is as such: others may not just use it.
    fn is_for_all(&self) -> bool {
        self.share == SHARE_ANY && self.options.is_none()
    }

    /// Whether who asks for `new` may have the label too.
    fn is_shared_with(&self, new: &Self) -> bool {
        self.share != SHARE_EXCL && self.share == new.share && self.owner == new.owner
    }

    /// One more socket has the label, as `new` asks for it.
    fn join(&mut self, new: &Self) {
        self.linger = self.linger.max(new.linger);
        self.expires = self.expires.max(new.expires);
        self.users += 1;
    }
}

/// `fl_ht`, by the label.
static LEASES: PerNet<TcbMap<u32, Lease>> = PerNet::new(TcbMap::new());
/// `fl_size`: how many there are in all namespaces.
static COUNT: AtomicUsize = AtomicUsize::new(0);

/// `ip6_fl_gc`: labels that nobody has go when their time is over.
fn sweep(leases: &mut TcbMap<u32, Lease>, now: u64) {
    let before = leases.len();
    leases.retain(|_, lease| {
        if lease.users == 0 {
            lease.expires = lease.expires.max(lease.last_use + lease.linger);
        }
        lease.users != 0 || now < lease.expires
    });
    COUNT.fetch_sub(before - leases.len(), Ordering::Relaxed);
}

/// `ip6_fl_purge`.
pub(super) fn remove_namespace(net_ns_id: u64) {
    let leases = LEASES.of(net_ns_id);
    let gone = core::mem::take(&mut *leases.lock());
    COUNT.fetch_sub(gone.len(), Ordering::Relaxed);
    LEASES.remove(net_ns_id);
}

/// `np->ipv6_fl_list`: the labels that a socket holds, until it is closed. A copy of its
/// options has none.
#[derive(Debug, Default)]
pub struct Held {
    net_ns_id: u64,
    /// One that it has asked for more than once is there as often.
    labels: TcbVec<u32>,
}

impl Clone for Held {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        while let Some(label) = self.labels.pop() {
            self.release(label);
        }
    }
}

/// Whether a program of namespace `net_ns_id` may ask for `label`.
pub fn check(net_ns_id: u64, label: u32) -> Result<(), i32> {
    if label & !MASK != 0 {
        return Err(EINVAL);
    }
    if label & STATELESS != 0 && net6::is_on(net_ns_id, NetKey::FlowlabelStateRanges) {
        return Err(ERANGE);
    }
    Ok(())
}

impl Held {
    /// [`Self::get_with`] without options.
    pub fn get(&mut self, net_ns_id: u64, request: &Request, caller: &Caller) -> Result<u32, i32> {
        self.get_with(net_ns_id, request, caller, &TxHeaders::default())
    }

    /// `ipv6_flowlabel_get`: the socket, of namespace `net_ns_id`, has the label that
    /// `request` names from now on, or a new one that nobody has, if it names none. A label
    /// that nobody had goes with the extension headers `options`, of which there may be none
    /// for the destination alone.
    pub fn get_with(
        &mut self,
        net_ns_id: u64,
        request: &Request,
        caller: &Caller,
        options: &TxHeaders,
    ) -> Result<u32, i32> {
        let ranges = net6::is_on(net_ns_id, NetKey::FlowlabelStateRanges);
        check(net_ns_id, request.label)?;
        if !options.dst1.is_empty() {
            return Err(EINVAL);
        }
        let now = monotonic_ns();
        let mut new = Lease::new(request, caller, now)?;
        new.options = Options::of(options);
        self.net_ns_id = net_ns_id;
        let leases = LEASES.of_mut(net_ns_id);
        let mut leases = leases.lock();
        sweep(&mut leases, now);
        if let Some(known) = leases.get_mut(&request.label) {
            if request.flags & EXCL != 0 {
                return Err(EEXIST);
            }
            if !known.is_shared_with(&new) {
                return Err(EPERM);
            }
            if self.has_most() && !caller.is_host_admin {
                return Err(ENOBUFS);
            }
            known.join(&new);
            self.labels.push(request.label);
            return Ok(request.label);
        }
        if request.flags & CREATE == 0 {
            return Err(ENOENT);
        }
        self.has_room(leases.len(), caller)?;
        let mut label = request.label;
        while label == 0 || (request.label == 0 && leases.contains_key(&label)) {
            let most = if ranges { MASK & !STATELESS } else { MASK };
            label = get_random_u32() & most;
        }
        leases.insert(label, new);
        COUNT.fetch_add(1, Ordering::Relaxed);
        self.labels.push(label);
        Ok(label)
    }

    /// `fl_sock_at_lease_limit`: one that the socket has asked for more than once counts as
    /// often.
    fn has_most(&self) -> bool {
        self.labels.len() >= MAX_PER_SOCKET
    }

    /// `mem_check`: the last quarter of all labels, and more than its share for a socket or
    /// for a namespace, which has `in_namespace` of them, are for administrators.
    fn has_room(&self, in_namespace: usize, caller: &Caller) -> Result<(), i32> {
        let room = MAX_LABELS.saturating_sub(COUNT.load(Ordering::Relaxed));
        if room > MAX_LABELS - MAX_PER_SOCKET {
            return Ok(());
        }
        let many = self.has_most()
            || (!self.labels.is_empty() && room < MAX_LABELS / 2)
            || room < MAX_LABELS / 4
            || in_namespace >= MAX_IN_NAMESPACE;
        if room == 0 || (many && !caller.is_host_admin) {
            return Err(ENOBUFS);
        }
        Ok(())
    }

    /// `fl_release`.
    fn release(&self, label: u32) {
        let leases = LEASES.of(self.net_ns_id);
        let mut leases = leases.lock();
        if let Some(lease) = leases.get_mut(&label) {
            lease.last_use = monotonic_ns();
            lease.users -= 1;
        }
    }

    /// `ipv6_flowlabel_put`: the socket has `label` no longer.
    pub fn put(&mut self, label: u32) -> Result<(), i32> {
        let at = self.labels.iter().rposition(|held| *held == label);
        let label = self.labels.remove(at.ok_or(ESRCH)?);
        self.release(label);
        Ok(())
    }

    /// `ipv6_flowlabel_renew`: a label of the socket, or for an administrator of the
    /// namespace any of it, stays for longer.
    pub fn renew(&self, net_ns_id: u64, request: &Request, caller: &Caller) -> Result<(), i32> {
        let any = request.share == SHARE_NONE && caller.is_net_admin;
        if !any && !self.labels.contains(&request.label) {
            return Err(ESRCH);
        }
        let now = monotonic_ns();
        let leases = LEASES.of(net_ns_id);
        let mut leases = leases.lock();
        sweep(&mut leases, now);
        let lease = leases.get_mut(&request.label).ok_or(ESRCH)?;
        lease.renew(request, caller, now)
    }

    /// `ipv6_flowlabel_opt_get`: what there is to say of `label`, if the socket has it.
    pub fn describe(&self, label: u32) -> Result<Request, i32> {
        if !self.labels.contains(&label) {
            return Err(ENOENT);
        }
        let leases = LEASES.of(self.net_ns_id);
        let leases = leases.lock();
        let lease = leases.get(&label).ok_or(ENOENT)?;
        Ok(Request {
            dst: lease.dst,
            label,
            share: lease.share,
            expires: (lease.expires.saturating_sub(monotonic_ns()) / SECOND) as u16,
            linger: (lease.linger / SECOND) as u16,
            ..Request::default()
        })
    }

    /// `fl6_sock_lookup`: whether the socket, of namespace `net_ns_id`, may send packets with
    /// `label`. Without having it, it may not while somebody there has a label that is not
    /// for all.
    pub fn may_use(&self, net_ns_id: u64, label: u32) -> bool {
        let label = label & MASK;
        let leases = LEASES.of(net_ns_id);
        let mut leases = leases.lock();
        if self.labels.contains(&label) {
            if let Some(lease) = leases.get_mut(&label) {
                lease.last_use = monotonic_ns();
            }
            return true;
        }
        if label == 0 {
            return true;
        }
        // `fl_free`: one whose time is over is not there any more.
        sweep(&mut leases, monotonic_ns());
        leases.values().all(Lease::is_for_all)
    }

    /// `fl6_merge_options`: the extension headers of a packet that the socket sends with
    /// `label` and would send with `headers`. If the socket has the label, those that go with
    /// it come in the place of all but the ones for the destination.
    pub fn merge(&self, label: u32, headers: TxHeaders) -> TxHeaders {
        if !self.labels.contains(&label) {
            return headers;
        }
        let leases = LEASES.of(self.net_ns_id);
        let leases = leases.lock();
        let Some(Lease { options, .. }) = leases.get(&label) else {
            return headers;
        };
        TxHeaders {
            hop: options.hop.to_vec(),
            dst0: options.dst0.to_vec(),
            routing: options.routing.to_vec(),
            ..headers
        }
    }
}

/// A line of `/proc/net/ip6_flowlabel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shown {
    pub label: u32,
    pub share: u8,
    /// The task that it is shared by, or the host's id of the user.
    pub task: Option<u64>,
    pub user: Option<u32>,
    pub users: u32,
    /// Seconds.
    pub linger: u64,
    pub expires: i64,
    pub dst: [u8; 16],
}

/// `ip6fl_seq_show`.
pub fn list(net_ns_id: u64) -> Vec<Shown> {
    let now = monotonic_ns();
    let leases = LEASES.of(net_ns_id);
    let mut leases = leases.lock();
    sweep(&mut leases, now);
    let shown = leases.iter().map(|(label, lease)| Shown {
        label: *label,
        share: lease.share,
        task: (lease.share == SHARE_PROCESS).then_some(lease.owner),
        user: (lease.share == SHARE_USER).then_some(lease.owner as u32),
        users: lease.users,
        linger: lease.linger / SECOND,
        expires: (lease.expires as i64 - now as i64) / SECOND as i64,
        dst: lease.dst,
    });
    shown.collect()
}

/// The labels of `net_ns_id` that nobody has go now, and not after their time.
#[doc(hidden)]
pub fn __forget_unused_for_test(net_ns_id: u64) {
    let leases = LEASES.of(net_ns_id);
    sweep(&mut leases.lock(), u64::MAX);
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;
    use narf_kernel_test::TestResult;

    /// `ip6_fl_gc`: a label stays for its linger time after nobody has it, and for as long
    /// as it was asked for.
    fn a_label_goes_after_its_time() -> TestResult {
        let request = Request {
            dst: [1; 16],
            share: SHARE_ANY,
            linger: 10,
            expires: 7,
            ..Request::default()
        };
        let mut leases = TcbMap::new();
        for (label, users) in [(1, 0), (2, 1)] {
            let Ok(mut lease) = Lease::new(&request, &Caller::default(), SECOND) else {
                return TestResult::Fail("a lease is refused");
            };
            (lease.users, lease.last_use) = (users, 5 * SECOND);
            leases.insert(label, lease);
        }
        COUNT.fetch_add(2, Ordering::Relaxed);
        let mut left = |now: u64| {
            sweep(&mut leases, now * SECOND);
            leases.keys().copied().sum::<u32>()
        };
        let seen = [left(14), left(15), left(1000)];
        COUNT.fetch_sub(1, Ordering::Relaxed);
        if seen != [3, 2, 2] {
            return TestResult::Fail("a label goes too early, too late, or while it is held");
        }
        TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/ipv6_flowlabel", a_label_goes_after_its_time);

    /// `fl6_sock_lookup`: a label that is for one socket alone keeps others from labels that
    /// they do not have, while somebody has it and until its time is over.
    fn a_label_for_one_counts_until_its_time() -> TestResult {
        const NET: u64 = 0x6f1a_be10;
        let request = Request {
            dst: [1; 16],
            share: SHARE_EXCL,
            ..Request::default()
        };
        let Ok(lease) = Lease::new(&request, &Caller::default(), 0) else {
            return TestResult::Fail("a lease is refused");
        };
        COUNT.fetch_add(1, Ordering::Relaxed);
        LEASES.of_mut(NET).lock().insert(5, lease);
        let other = Held::default();
        let held = other.may_use(NET, 6);
        let given_back = |at: u64| {
            if let Some(lease) = LEASES.of(NET).lock().get_mut(&5) {
                (lease.users, lease.last_use, lease.expires) = (0, at, at);
            }
            other.may_use(NET, 6)
        };
        let lingers = given_back(monotonic_ns());
        // It has nobody and has not been used since the boot, nor asked for since.
        if let Some(lease) = LEASES.of(NET).lock().get_mut(&5) {
            lease.linger = 0;
        }
        let over = given_back(0);
        let left = LEASES.of(NET).lock().len();
        remove_namespace(NET);
        if (held, lingers, over, left) != (false, false, true, 0) {
            return TestResult::Fail("a label for one socket counts too long, or not long enough");
        }
        TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/ipv6_flowlabel", a_label_for_one_counts_until_its_time);
}
