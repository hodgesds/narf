// SPDX-License-Identifier: GPL-2.0-only
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2002 David S. Miller (davem@redhat.com)
// Linux sources for portions of this file:
// - net/xfrm/xfrm_state.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_state.c
//   Original authors: Mitsuru KANDA (USAGI), Kazunori MIYAZAWA (USAGI), Kunihiro Ishiguro, YOSHIFUJI Hideaki (USAGI), Derek Atkins
// - net/xfrm/xfrm_user.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_user.c
//   Original authors: David S. Miller; changes by Mitsuru KANDA (USAGI), Kazunori MIYAZAWA (USAGI), Kunihiro Ishiguro
// - net/xfrm/xfrm_policy.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/xfrm/xfrm_policy.c
//   Original authors: Mitsuru KANDA (USAGI), Kazunori MIYAZAWA (USAGI), Kunihiro Ishiguro, YOSHIFUJI Hideaki, Derek Atkins
// - net/ipv4/udp.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/ipv4/udp.c
//   Original authors: Ross Biro, Fred N. van Kempen, Arnt Gulbrandsen, Alan Cox, Hirokazu Takahashi
// Modified for NARF. Attribution updated 2026-12-15.
// License texts are in the repository LICENSES directory.

//! Per-socket IPsec state: socket policies (`IP_XFRM_POLICY` /
//! `IPV6_XFRM_POLICY`, and the PF_KEY form `IP_IPSEC_POLICY` /
//! `IPV6_IPSEC_POLICY`) and UDP encapsulation sockets (`UDP_ENCAP`).
//!
//! Sockets live in the socket layer, which registers them here through
//! [`XfrmSock`]: the packet hooks find a socket by what it is bound to
//! (namespace, family, protocol, local address and port), as the
//! datagram path would. Entries hold the socket weakly and fall away
//! when it closes.
//!
//! The table finds the sockets a packet may belong to by namespace, protocol
//! and port (`udp_table`), so what a packet reads does not depend on how many
//! other sockets there are. The socket layer says when a socket's port changes
//! ([`port_changed`]) and when it closes ([`forget`]).
//!
//! Lock order: the table's lock is innermost. A socket is asked for its
//! binding, which takes the socket's own lock, and let go of, which may
//! close it, only once the table's lock is released: a socket sends, and
//! so comes here, from its close too. A packet takes references only to
//! sockets of its own namespace and protocol, so the packets that a closing
//! TCP socket sends never keep another socket.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::{TcbArc, TcbWeak};
use narf_lib::tcb_map::TcbChunks;

use super::policy::{validate_tmpls, verify_policy_info, XfrmPolicy};
use super::selector::{addr_any, addr_equal, selector_match, Flow};
use super::state::{EINVAL, EMSGSIZE, ENOPROTOOPT, EOPNOTSUPP};
use super::uapi::*;

/// `IP_IPSEC_POLICY` / `IP_XFRM_POLICY` / `IPV6_*` option numbers.
pub const IP_IPSEC_POLICY: i32 = 16;
pub const IP_XFRM_POLICY: i32 = 17;
pub const IPV6_IPSEC_POLICY: i32 = 34;
pub const IPV6_XFRM_POLICY: i32 = 35;

/// What a socket is bound to.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct SockBinding {
    pub net_ns_id: u64,
    pub family: u16,
    pub proto: u8,
    pub addr: XAddr,
    /// Host order; 0 while unbound.
    pub port: u16,
}

/// A socket as the xfrm layer sees it.
pub trait XfrmSock: Send + Sync {
    /// The protocol of the packets that may belong to this socket, `None` when
    /// it never has a binding. The same for the socket's whole life.
    fn xfrm_proto(&self) -> Option<u8>;
    /// The current local binding, `None` when it has none. Called for a
    /// packet, so it must not wait for a lock that is held to send one.
    fn xfrm_binding(&self) -> Option<SockBinding>;
    /// `sk->sk_mark`.
    fn xfrm_mark(&self) -> u32 {
        0
    }
}

struct Entry {
    sock: TcbWeak<dyn XfrmSock>,
    net_ns_id: u64,
    /// [`XfrmSock::xfrm_proto`].
    proto: Option<u8>,
    /// The port of its binding; 0 while it has none.
    port: u16,
    /// Of two entries the one that came first has the lower number.
    stamp: u64,
    /// In, out.
    pols: [Option<Arc<XfrmPolicy>>; 2],
    /// `up->encap_type` once `UDP_ENCAP` was set.
    encap: Option<u16>,
}

impl Entry {
    /// Its place in [`Socks::ports`], if a packet may belong to the socket.
    fn place(&self, id: usize) -> Option<Place> {
        let proto = self.proto.filter(|_| self.port != 0)?;
        Some((self.net_ns_id, proto, self.port, self.stamp, id))
    }

    fn objects(&self) -> usize {
        self.pols.iter().flatten().count() + usize::from(self.encap.is_some())
    }
}

/// Namespace, protocol, port, [`Entry::stamp`] and the entry's key.
type Place = (u64, u8, u16, u64, usize);

struct Socks {
    /// By the address of the socket ([`id`]).
    entries: BTreeMap<usize, Entry>,
    /// The entries whose socket has a port.
    ports: BTreeSet<Place>,
    /// How many of the policies have an index (`net->xfrm.policy_byidx`).
    indexes: BTreeMap<u32, u32>,
    stamp: u64,
}

impl Socks {
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            ports: BTreeSet::new(),
            indexes: BTreeMap::new(),
            stamp: 0,
        }
    }

    fn entry(
        &mut self,
        sock: &TcbWeak<dyn XfrmSock>,
        net_ns_id: u64,
        proto: Option<u8>,
    ) -> &mut Entry {
        self.entries.entry(id(sock)).or_insert_with(|| {
            self.stamp += 1;
            Entry {
                sock: sock.clone(),
                net_ns_id,
                proto,
                port: 0,
                stamp: self.stamp,
                pols: [None, None],
                encap: None,
            }
        })
    }

    /// The entry of `sock` has `port` now.
    fn set_port(&mut self, sock: &TcbWeak<dyn XfrmSock>, port: u16) {
        let id = id(sock);
        let Some(e) = self.entries.get_mut(&id) else {
            return;
        };
        if let Some(place) = e.place(id) {
            self.ports.remove(&place);
        }
        e.port = port;
        if let Some(place) = e.place(id) {
            self.ports.insert(place);
        }
    }

    /// The entries with this port, those that came first ahead.
    fn with_port(&self, net_ns_id: u64, proto: u8, port: u16) -> impl Iterator<Item = &Entry> {
        let from: Place = (net_ns_id, proto, port, 0, 0);
        let to: Place = (net_ns_id, proto, port, u64::MAX, usize::MAX);
        self.ports
            .range(from..=to)
            .filter_map(move |(.., id)| self.entries.get(id))
    }

    /// Put `pol` in the place of an entry's policy, and return that.
    fn set_policy(
        &mut self,
        id: usize,
        dir: u8,
        pol: Option<Arc<XfrmPolicy>>,
    ) -> Option<Arc<XfrmPolicy>> {
        let e = self.entries.get_mut(&id)?;
        if let Some(p) = &pol {
            *self.indexes.entry(p.index()).or_default() += 1;
        }
        let old = core::mem::replace(&mut e.pols[usize::from(dir)], pol)?;
        let index = old.index();
        if let Some(n) = self.indexes.get_mut(&index) {
            *n -= 1;
            if *n == 0 {
                self.indexes.remove(&index);
            }
        }
        Some(old)
    }

    /// Take the entry at `id` out.
    fn remove(&mut self, id: usize) -> Option<Entry> {
        for dir in [XFRM_POLICY_IN, XFRM_POLICY_OUT] {
            if let Some(old) = self.set_policy(id, dir, None) {
                old.kill();
                super::active_sub(1);
            }
        }
        let e = self.entries.remove(&id)?;
        if let Some(place) = e.place(id) {
            self.ports.remove(&place);
        }
        super::active_sub(e.objects());
        Some(e)
    }
}

/// Innermost: see the module's lock order.
static SOCKS: IrqSafeSpinLock<Socks> = IrqSafeSpinLock::new(Socks::new());

/// The key of a socket's entry: its address, which no other socket gets while
/// the entry has a reference to it, if only a weak one.
fn id(sock: &TcbWeak<dyn XfrmSock>) -> usize {
    sock.as_ptr().cast::<()>() as usize
}

/// The protocol for [`Socks::entry`], asked for before the table is locked.
fn proto_of(sock: &TcbWeak<dyn XfrmSock>) -> Option<u8> {
    sock.upgrade()?.xfrm_proto()
}

/// The entry of `sock` is new, maybe: note the port that the socket has. It may
/// get another one at the same time, so ask again until both agree. One that
/// never has a port is not asked.
fn note_port(sock: &TcbWeak<dyn XfrmSock>) {
    let port = || {
        let sock = sock.upgrade()?;
        sock.xfrm_proto()?;
        Some(sock.xfrm_binding().map_or(0, |b| b.port))
    };
    let mut now = port();
    while let Some(noted) = now {
        SOCKS.lock().set_port(sock, noted);
        now = port().filter(|port| *port != noted);
    }
}

/// `sock` is bound to `port` now, or with 0 to none any more (`udp_lib_get_port`,
/// `udp_lib_unhash`). The caller may hold the lock of what it tells as its
/// binding.
pub fn port_changed(sock: &TcbWeak<dyn XfrmSock>, port: u16) {
    if super::active() {
        SOCKS.lock().set_port(sock, port);
    }
}

/// `sock` closes (`xfrm_sk_free_policy`).
pub fn forget(sock: &TcbWeak<dyn XfrmSock>) {
    if super::active() {
        let gone = SOCKS.lock().remove(id(sock));
        drop(gone);
    }
}

/// `xfrm_sk_policy_insert`: set (or clear) one direction.
fn insert(sock: &TcbWeak<dyn XfrmSock>, net_ns_id: u64, dir: u8, pol: Option<Arc<XfrmPolicy>>) {
    if let Some(p) = &pol {
        let idx = super::net(net_ns_id)
            .spd
            .lock()
            .gen_index(XFRM_POLICY_MAX + dir, 0);
        p.set_index(idx);
    }
    let proto = proto_of(sock);
    let has = pol.is_some();
    let old = {
        let mut socks = SOCKS.lock();
        if has {
            socks.entry(sock, net_ns_id, proto);
        }
        let old = socks.set_policy(id(sock), dir, pol);
        if !has
            && socks
                .entries
                .get(&id(sock))
                .is_some_and(|e| e.objects() == 0)
        {
            let _ = socks.remove(id(sock));
        }
        old
    };
    match (old.is_some(), has) {
        (false, true) => super::active_add(1),
        (true, false) => super::active_sub(1),
        _ => {}
    }
    if let Some(old) = old {
        old.kill();
    }
    if has {
        note_port(sock);
    }
}

/// `setsockopt(IP_XFRM_POLICY / IPV6_XFRM_POLICY / IP_IPSEC_POLICY /
/// IPV6_IPSEC_POLICY)` (`xfrm_user_policy`). `data` is `None` for a null
/// `optval` with a zero length, which clears both directions. `sk_family`
/// is the socket's family. Each key manager's `compile_policy` is tried
/// in registration order, netlink's (`*_XFRM_POLICY`) then PF_KEY's
/// (`*_IPSEC_POLICY`, [`crate::key::compile_policy`]): the first to
/// compile the value wins, else the last one's error stands, as on a
/// Linux with both built in.
pub fn user_policy(
    sock: &TcbWeak<dyn XfrmSock>,
    net_ns_id: u64,
    sk_family: u16,
    optname: i32,
    data: Option<&[u8]>,
) -> Result<(), i32> {
    let Some(data) = data else {
        insert(sock, net_ns_id, XFRM_POLICY_IN, None);
        insert(sock, net_ns_id, XFRM_POLICY_OUT, None);
        return Ok(());
    };
    if data.is_empty() || data.len() > 4096 {
        return Err(EMSGSIZE);
    }
    let (dir, pol) = match compile_policy(sk_family, optname, data) {
        Ok(v) => v,
        Err(_) => crate::key::compile_policy(net_ns_id, sk_family, optname, data)?,
    };
    insert(sock, net_ns_id, dir, Some(pol));
    Ok(())
}

/// `xfrm_compile_policy`: an `xfrm_userpolicy_info` and its templates.
fn compile_policy(sk_family: u16, optname: i32, data: &[u8]) -> Result<(u8, Arc<XfrmPolicy>), i32> {
    match (sk_family, optname) {
        (AF_INET, IP_XFRM_POLICY) | (AF_INET6, IPV6_XFRM_POLICY) => {}
        (AF_INET | AF_INET6, _) => return Err(EOPNOTSUPP),
        _ => return Err(EINVAL),
    }
    if data.len() < USERPOLICY_INFO_LEN {
        return Err(EINVAL);
    }
    let p = UserpolicyInfo::parse(data);
    verify_policy_info(&p).map_err(|_| EINVAL)?;
    let mut tmpls: Vec<UserTmpl> = data[USERPOLICY_INFO_LEN..]
        .chunks_exact(USER_TMPL_LEN)
        .map(UserTmpl::parse)
        .collect();
    validate_tmpls(&mut tmpls, p.sel.family, p.dir).map_err(|_| EINVAL)?;
    if p.dir > XFRM_POLICY_OUT {
        return Err(EINVAL);
    }
    let pol = XfrmPolicy::new(&p, &tmpls, XFRM_POLICY_TYPE_MAIN, Mark::default(), 0);
    Ok((p.dir, pol))
}

/// `setsockopt(UDP_ENCAP)`: 0 and `UDP_ENCAP_ESPINUDP` install the ESP
/// decapsulation hook, `UDP_ENCAP_L2TPINUDP` only records the type.
pub fn set_udp_encap(sock: &TcbWeak<dyn XfrmSock>, net_ns_id: u64, val: i32) -> Result<(), i32> {
    let ty = match val {
        0 => 0,
        v if v == i32::from(UDP_ENCAP_ESPINUDP) => UDP_ENCAP_ESPINUDP,
        v if v == i32::from(UDP_ENCAP_L2TPINUDP) => UDP_ENCAP_L2TPINUDP,
        _ => return Err(ENOPROTOOPT),
    };
    let proto = proto_of(sock);
    let first = {
        let mut socks = SOCKS.lock();
        let e = socks.entry(sock, net_ns_id, proto);
        e.encap.replace(ty).is_none()
    };
    if first {
        super::active_add(1);
        note_port(sock);
    }
    Ok(())
}

/// `getsockopt(UDP_ENCAP)`.
pub fn udp_encap(sock: &TcbWeak<dyn XfrmSock>) -> u16 {
    let socks = SOCKS.lock();
    socks
        .entries
        .get(&id(sock))
        .and_then(|e| e.encap)
        .unwrap_or(0)
}

fn bound_to(
    b: &SockBinding,
    net_ns_id: u64,
    family: u16,
    proto: u8,
    addr: &XAddr,
    port: u16,
) -> bool {
    b.net_ns_id == net_ns_id
        && b.proto == proto
        && b.port == port
        && port != 0
        && (b.family == family || (b.family == AF_INET6 && family == AF_INET))
        && (addr_any(&b.addr, b.family)
            || addr_equal(&b.addr, addr, family)
            || (b.family == AF_INET6
                && family == AF_INET
                && b.addr[..12] == V4MAPPED_PREFIX
                && b.addr[12..] == addr[..4]))
}

const V4MAPPED_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

/// The encapsulation type of the UDP socket a datagram to
/// `daddr:dport` reaches, if it set `UDP_ENCAP` to an ESP type.
pub fn encap_for(net_ns_id: u64, family: u16, daddr: &XAddr, dport: u16) -> Option<u16> {
    let socks: Vec<(TcbArc<dyn XfrmSock>, u16)> = narf_lib::sync::snapshot_pre_reserved(
        || SOCKS.lock(),
        |socks| socks.with_port(net_ns_id, IPPROTO_UDP, dport).count(),
        |socks, held| {
            let on_port = socks.with_port(net_ns_id, IPPROTO_UDP, dport);
            held.extend(on_port.filter_map(|e| {
                let ty = e.encap.filter(|&ty| ty != UDP_ENCAP_L2TPINUDP)?;
                Some((e.sock.upgrade()?, ty))
            }));
        },
    );
    socks.iter().find_map(|(s, ty)| {
        let b = s.xfrm_binding()?;
        bound_to(&b, net_ns_id, family, IPPROTO_UDP, daddr, dport).then_some(*ty)
    })
}

/// `xfrm_sk_policy_lookup`: the policy of the socket that owns the local
/// end of `fl` for `dir` (in: destination, out: source).
pub fn sock_policy(net_ns_id: u64, dir: u8, fl: &Flow, if_id: u32) -> Option<Arc<XfrmPolicy>> {
    if dir > XFRM_POLICY_OUT {
        return None;
    }
    let (addr, port) = if dir == XFRM_POLICY_IN {
        (fl.daddr, fl.dport)
    } else {
        (fl.saddr, fl.sport)
    };
    let socks: Vec<(TcbArc<dyn XfrmSock>, Arc<XfrmPolicy>)> = narf_lib::sync::snapshot_pre_reserved(
        || SOCKS.lock(),
        |socks| socks.with_port(net_ns_id, fl.proto, port).count(),
        |socks, held| {
            let on_port = socks.with_port(net_ns_id, fl.proto, port);
            held.extend(on_port.filter_map(|e| {
                let pol = e.pols[usize::from(dir)].as_ref()?;
                Some((e.sock.upgrade()?, pol.clone()))
            }));
        },
    );
    for (s, pol) in &socks {
        let Some(b) = s.xfrm_binding() else {
            continue;
        };
        if !bound_to(&b, net_ns_id, fl.family, fl.proto, &addr, port) {
            continue;
        }
        if !pol.mark.matches(s.xfrm_mark()) || pol.if_id != if_id {
            return None;
        }
        return selector_match(&pol.sel, fl, fl.family).then(|| pol.clone());
    }
    None
}

/// `sk->sk_policy[dir]` of `sock`.
pub(super) fn policy_of(sock: &TcbWeak<dyn XfrmSock>, dir: u8) -> Option<Arc<XfrmPolicy>> {
    let socks = SOCKS.lock();
    let policies = &socks.entries.get(&id(sock))?.pols;
    policies.get(usize::from(dir))?.clone()
}

/// Whether a socket policy holds `index`.
pub(crate) fn index_in_use(index: u32) -> bool {
    SOCKS.lock().indexes.contains_key(&index)
}

/// Socket policies per direction (in, out, fwd) for `GETSPDINFO`.
pub(crate) fn policy_counts(net_ns_id: u64) -> [u32; 3] {
    let mut c = [0u32; 3];
    let socks = SOCKS.lock();
    for e in socks.entries.values().filter(|e| e.net_ns_id == net_ns_id) {
        for (d, p) in e.pols.iter().enumerate() {
            c[d] += u32::from(p.is_some());
        }
    }
    c
}

/// The namespace's live socket policies with their direction.
pub(crate) fn socket_policies(net_ns_id: u64) -> Vec<(u8, Arc<XfrmPolicy>)> {
    let socks = SOCKS.lock();
    // In pieces, as there are as many as programs make.
    let mut out = TcbChunks::new();
    for e in socks.entries.values().filter(|e| e.net_ns_id == net_ns_id) {
        for (d, p) in e.pols.iter().enumerate() {
            if let Some(p) = p {
                out.push((d as u8, p.clone()));
            }
        }
    }
    drop(socks);
    out.into_iter().collect()
}

/// A place among the socket policies: the key of a socket and the number of its
/// policy.
pub(crate) type PolicyPlace = (usize, usize);

/// The next few of [`socket_policies`] behind the one at `last`, or from the first
/// on, each with its place and direction.
pub(crate) fn socket_policies_behind(
    net_ns_id: u64,
    last: Option<PolicyPlace>,
) -> Vec<(PolicyPlace, u8, Arc<XfrmPolicy>)> {
    let socks = SOCKS.lock();
    let sockets = socks.entries.range(last.map_or(0, |(id, _)| id)..);
    let of_ns = sockets.filter(|(_, e)| e.net_ns_id == net_ns_id);
    let policies = of_ns.flat_map(|(id, e)| {
        let policies = e.pols.iter().enumerate();
        policies.filter_map(move |(d, p)| Some(((*id, d), d as u8, p.as_ref()?.clone())))
    });
    policies
        .skip_while(|(place, ..)| last.is_some_and(|last| *place <= last))
        .take(super::WALKED)
        .collect()
}

/// Forget the namespace's sockets.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    let of_ns = |(id, e): (&usize, &Entry)| (e.net_ns_id == net_ns_id).then_some(*id);
    let gone: Vec<usize> = narf_lib::sync::snapshot_pre_reserved(
        || SOCKS.lock(),
        |socks| socks.entries.len(),
        |socks, gone| gone.extend(socks.entries.iter().filter_map(of_ns)),
    );
    let mut socks = SOCKS.lock();
    for id in gone {
        let _ = socks.remove(id);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};

    use narf_kernel_test::{kernel_test_in, TestResult};

    use super::super::selector::a4;
    use super::*;

    const NS: u64 = 0x1f5e_c0de_0001;
    const PORT: u16 = 4500;
    const ADDR: [u8; 4] = [192, 0, 2, 9];

    /// What a [`Probe`] saw.
    #[derive(Default)]
    struct Seen {
        asked: AtomicBool,
        closed: AtomicBool,
        /// The table was locked at one of them.
        locked: AtomicBool,
    }

    impl Seen {
        fn look(&self) {
            // Another CPU may use the table for a moment. This one keeps it
            // locked for good, if at all.
            let free = (0..1_000_000).any(|_| {
                core::hint::spin_loop();
                SOCKS.try_lock().is_some()
            });
            if !free {
                self.locked.store(true, Ordering::Release);
            }
        }
    }

    /// A socket that looks at the table's lock when it is asked for its
    /// binding and when it closes, as a real one may send a packet then.
    struct Probe {
        seen: Arc<Seen>,
        /// The descriptor: gone once the socket was asked with `close` set.
        open: IrqSafeSpinLock<Option<TcbArc<Probe>>>,
        close: AtomicBool,
        proto: Option<u8>,
    }

    impl Probe {
        fn new(seen: &Arc<Seen>, proto: Option<u8>) -> TcbArc<Self> {
            TcbArc::new(Self {
                seen: seen.clone(),
                open: IrqSafeSpinLock::new(None),
                close: AtomicBool::new(false),
                proto,
            })
        }
    }

    /// An outbound policy that allows every IPv4 packet.
    fn allow() -> Arc<XfrmPolicy> {
        let policy = UserpolicyInfo {
            sel: Selector {
                family: AF_INET,
                ..Default::default()
            },
            dir: XFRM_POLICY_OUT,
            ..Default::default()
        };
        XfrmPolicy::new(&policy, &[], XFRM_POLICY_TYPE_MAIN, Mark::default(), 0)
    }

    /// A packet of the probes' address and port.
    fn packet(proto: u8) -> Flow {
        Flow {
            family: AF_INET,
            saddr: a4(ADDR),
            daddr: a4([192, 0, 2, 10]),
            proto,
            sport: PORT,
            dport: 9,
            ..Flow::default()
        }
    }

    impl XfrmSock for Probe {
        fn xfrm_proto(&self) -> Option<u8> {
            self.proto
        }

        fn xfrm_binding(&self) -> Option<SockBinding> {
            self.seen.asked.store(true, Ordering::Release);
            self.seen.look();
            if self.close.load(Ordering::Acquire) {
                let descriptor = self.open.lock().take();
                drop(descriptor);
            }
            Some(SockBinding {
                net_ns_id: NS,
                family: AF_INET,
                proto: IPPROTO_UDP,
                addr: a4(ADDR),
                port: PORT,
            })
        }
    }

    impl Drop for Probe {
        fn drop(&mut self) {
            self.seen.closed.store(true, Ordering::Release);
            self.seen.look();
        }
    }

    /// A packet asks the sockets with a policy or `UDP_ENCAP` for their
    /// bindings, and may be the last to let go of one, without the table's
    /// lock.
    fn smoke_xfrm_sockets_are_asked_without_the_table_lock() -> TestResult {
        super::super::remove_namespace(NS);
        let seen = Arc::new(Seen::default());
        let probe = Probe::new(&seen, Some(IPPROTO_UDP));
        let whole: TcbWeak<Probe> = TcbArc::downgrade(&probe);
        let sock: TcbWeak<dyn XfrmSock> = whole.clone();
        insert(&sock, NS, XFRM_POLICY_OUT, Some(allow()));
        let encapsulates = set_udp_encap(&sock, NS, i32::from(UDP_ENCAP_ESPINUDP)).is_ok();
        *probe.open.lock() = Some(probe.clone());
        drop(probe);
        // It was asked for its port when it came into the table.
        let asked_first = seen.asked.swap(false, Ordering::AcqRel);

        let encap = encap_for(NS, AF_INET, &a4(ADDR), PORT);
        let asked_encap = seen.asked.swap(false, Ordering::AcqRel);
        if let Some(probe) = whole.upgrade() {
            probe.close.store(true, Ordering::Release);
        }
        let found = sock_policy(NS, XFRM_POLICY_OUT, &packet(IPPROTO_UDP), 0).is_some();
        super::super::remove_namespace(NS);

        if !encapsulates || encap != Some(UDP_ENCAP_ESPINUDP) || !found {
            return TestResult::Fail("a packet did not find the socket it belongs to");
        }
        if !asked_first
            || !asked_encap
            || !seen.asked.load(Ordering::Acquire)
            || !seen.closed.load(Ordering::Acquire)
        {
            return TestResult::Fail("the socket was not asked, or did not close");
        }
        if seen.locked.load(Ordering::Acquire) {
            return TestResult::Fail("a socket was asked or closed with the table locked");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/ipsec",
        smoke_xfrm_sockets_are_asked_without_the_table_lock
    );

    /// A packet takes no reference to a socket that it cannot belong to: one of
    /// another namespace or of another protocol, or one without a binding, as
    /// every TCP socket is.
    fn smoke_xfrm_packet_leaves_other_sockets_alone() -> TestResult {
        const OTHER_NS: u64 = NS + 1;
        let mine = Arc::new(Seen::default());
        let others = Arc::new(Seen::default());
        let probes = [
            (NS, Probe::new(&mine, Some(IPPROTO_UDP))),
            (NS, Probe::new(&others, Some(IPPROTO_TCP))),
            (NS, Probe::new(&others, None)),
            (OTHER_NS, Probe::new(&others, Some(IPPROTO_UDP))),
        ];
        let forget = || [NS, OTHER_NS].map(super::super::remove_namespace);
        forget();
        let mut encapsulates = true;
        for (ns, probe) in &probes {
            let sock: TcbArc<dyn XfrmSock> = probe.clone();
            let sock = TcbArc::downgrade(&sock);
            insert(&sock, *ns, XFRM_POLICY_OUT, Some(allow()));
            encapsulates &= set_udp_encap(&sock, *ns, i32::from(UDP_ENCAP_ESPINUDP)).is_ok();
        }
        let entries = SOCKS
            .lock()
            .entries
            .values()
            .filter(|e| [NS, OTHER_NS].contains(&e.net_ns_id))
            .count();
        for seen in [&mine, &others] {
            seen.asked.store(false, Ordering::Release);
        }
        let found = sock_policy(NS, XFRM_POLICY_OUT, &packet(IPPROTO_UDP), 0).is_some();
        let encap = encap_for(NS, AF_INET, &a4(ADDR), PORT);
        let asked = others.asked.load(Ordering::Acquire);
        forget();

        if !encapsulates || entries != probes.len() {
            return TestResult::Fail("the sockets are not in the table");
        }
        if !found || encap != Some(UDP_ENCAP_ESPINUDP) || !mine.asked.load(Ordering::Acquire) {
            return TestResult::Fail("a packet did not find the socket it belongs to");
        }
        if asked {
            return TestResult::Fail("a packet asked a socket that it cannot belong to");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ipsec", smoke_xfrm_packet_leaves_other_sockets_alone);

    /// Among many sockets a packet finds the one of its port, also after that
    /// got another port, and none that has closed or has no port.
    fn smoke_xfrm_sockets_are_found_by_port() -> TestResult {
        /// A socket bound to what is in it.
        struct Bound(AtomicU16);
        impl XfrmSock for Bound {
            fn xfrm_proto(&self) -> Option<u8> {
                Some(IPPROTO_UDP)
            }
            fn xfrm_binding(&self) -> Option<SockBinding> {
                Some(SockBinding {
                    net_ns_id: NS,
                    family: AF_INET,
                    proto: IPPROTO_UDP,
                    addr: XAddr::default(),
                    port: self.0.load(Ordering::Acquire),
                })
            }
        }
        const FIRST: u16 = 20_000;
        super::super::remove_namespace(NS);
        let socks: Vec<TcbArc<Bound>> = (0..200)
            .map(|i| TcbArc::new(Bound(AtomicU16::new(FIRST + i))))
            .collect();
        let weak = |at: usize| -> TcbWeak<dyn XfrmSock> {
            let sock: TcbArc<dyn XfrmSock> = socks[at].clone();
            TcbArc::downgrade(&sock)
        };
        let set_port = |at: usize, port: u16| {
            socks[at].0.store(port, Ordering::Release);
            port_changed(&weak(at), port);
        };
        let encap = |port: u16| encap_for(NS, AF_INET, &a4(ADDR), port);
        let read = |port: u16| SOCKS.lock().with_port(NS, IPPROTO_UDP, port).count();
        let mut failed = false;
        for at in 0..socks.len() {
            let ty = i32::from(UDP_ENCAP_ESPINUDP);
            failed |= set_udp_encap(&weak(at), NS, ty).is_err();
            insert(&weak(at), NS, XFRM_POLICY_OUT, Some(allow()));
        }
        for port in FIRST..FIRST + 200 {
            failed |= encap(port) != Some(UDP_ENCAP_ESPINUDP) || read(port) != 1;
        }
        failed |= encap(FIRST + 200).is_some() || policy_counts(NS)[1] != 200;
        let index = socket_policies(NS).first().map_or(0, |(_, p)| p.index());
        failed |= index == 0 || !index_in_use(index);

        set_port(7, FIRST + 300);
        failed |= encap(FIRST + 7).is_some() || encap(FIRST + 300).is_none();
        set_port(8, 0);
        failed |= encap(FIRST + 8).is_some() || encap(0).is_some();
        forget(&weak(9));
        failed |= encap(FIRST + 9).is_some() || udp_encap(&weak(9)) != 0;
        super::super::remove_namespace(NS);
        failed |= encap(FIRST).is_some() || index_in_use(index);
        failed |= SOCKS.lock().ports.iter().any(|(ns, ..)| *ns == NS);
        if failed {
            return TestResult::Fail("a packet did not find just the sockets of its port");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/ipsec", smoke_xfrm_sockets_are_found_by_port);
}
