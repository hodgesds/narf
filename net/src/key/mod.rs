// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux sources for portions of this file:
// - net/key/af_key.c (GPL-2.0-or-later)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.3-rc4/net/key/af_key.c
//   Original authors: Maxim Giryaev, David S. Miller, Alexey Kuznetsov, Kunihiro Ishiguro, Kazunori MIYAZAWA / USAGI Project, Derek Atkins
//   (`pfkey_broadcast`, `pfkey_sendmsg` / `pfkey_process` / `pfkey_error`,
//   `pfkey_recvmsg`, the dump state machine `pfkey_do_dump`, and the key
//   manager callbacks `pfkey_send_notify`, `pfkey_send_policy_notify`,
//   `pfkey_send_acquire`, `pfkey_send_new_mapping` and
//   `pfkey_send_migrate`)
// Modified for NARF. Attribution updated 2026-12-16.
// License texts are in the repository LICENSES directory.

//! PF_KEY v2 (`AF_KEY`, RFC 2367 with the KAME/Linux `SADB_X_*`
//! extensions): the key-management socket `setkey`, racoon and older
//! IKE daemons use. It drives the same SAD and SPD as `NETLINK_XFRM`
//! ([`crate::xfrm`]), and is a second key manager: every SA and policy
//! change, expire, ACQUIRE, NAT-T mapping change and MIGRATE reaches
//! PF_KEY sockets as well as netlink listeners, whichever interface made
//! it. PF_KEY knows only main-type policies (`XFRM_POLICY_TYPE_MAIN`):
//! its requests act on them and sub-policy events are not reported.
//!
//! - [`PfkeySock`]: one socket — its receive queue, `SADB_REGISTER`ed
//!   SA types, promiscuous flag and dump in progress. The socket layer
//!   owns the file; this owns what Linux's `struct pfkey_sock` holds.
//! - [`msg`]: message validation and the SA / policy messages.
//! - `ops`: one handler per message type.
//! - [`policy`]: `sadb_x_policy` + `sadb_x_ipsecrequest` parsing, used by
//!   `SADB_X_SPDADD` and by `IP_IPSEC_POLICY` / `IPV6_IPSEC_POLICY`
//!   ([`compile_policy`]).
//! - [`algs`]: the algorithm ids PF_KEY can name.
//!
//! Creating the socket needs `CAP_NET_ADMIN` over its network namespace;
//! the socket layer checks it (`pfkey_create`). `SADB_X_MIGRATE` is
//! there, as with `CONFIG_NET_KEY_MIGRATE`.

pub mod algs;
pub mod msg;
mod ops;
pub mod policy;
pub mod uapi;

#[cfg(any(test, feature = "kernel-test"))]
mod tests;

use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbVec;

use narf_lib::readiness::Readiness;
use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};
use narf_lib::tcb_map::TcbQueue;
use zeroize::Zeroize;

use self::msg::{proto2satype, set_hdr, Hdr};
use self::uapi::*;
use crate::xfrm::policy::{XfrmPolicy, XfrmTmpl};
use crate::xfrm::selector::prefix_match;
use crate::xfrm::state::XfrmState;
use crate::xfrm::state::{proto_match, KM_DEAD};
use crate::xfrm::uapi::{
    Selector, UserKmaddress, UserMigrate, XAddr, AF_INET, AF_INET6, XFRM_MSG_DELPOLICY,
    XFRM_MSG_DELSA, XFRM_MSG_NEWPOLICY, XFRM_MSG_NEWSA, XFRM_MSG_UPDPOLICY, XFRM_MSG_UPDSA,
    XFRM_POLICY_MAX, XFRM_POLICY_TYPE_MAIN,
};
use crate::xfrm::NetXfrm;

pub use self::policy::compile_policy;

/// Linux errno values PF_KEY returns.
pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const ESRCH: i32 = 3;
pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 11;
pub const EBUSY: i32 = 16;
pub const EEXIST: i32 = 17;
pub const EINVAL: i32 = 22;
pub const ENOSYS: i32 = 38;
pub const ELOOP: i32 = 40;
pub const EMSGSIZE: i32 = 90;
pub const EOPNOTSUPP: i32 = 95;
pub const ENOBUFS: i32 = 105;

/// `recvmsg` / `sendmsg` flags PF_KEY looks at.
pub const MSG_OOB: u32 = 0x01;
pub const MSG_PEEK: u32 = 0x02;
pub const MSG_TRUNC: u32 = 0x20;
pub const MSG_DONTWAIT: u32 = 0x40;
pub const MSG_CMSG_COMPAT: u32 = 0x8000_0000;

/// Poll bits of the readiness cell.
pub const POLL_IN: u32 = 0x0001;
pub const POLL_OUT: u32 = 0x0004;

/// `pfkey_broadcast` targets.
const BROADCAST_ALL: u32 = 0;
const BROADCAST_ONE: u32 = 1;
const BROADCAST_REGISTERED: u32 = 2;
const BROADCAST_PROMISC_ONLY: u32 = 4;

/// One queued message's charge against `sk_rcvbuf` (`skb->truesize`).
fn truesize(len: usize) -> usize {
    len + crate::raw_sock::SKB_TRUESIZE_OVERHEAD
}

/// What a dump still has to send (`pfk->dump`).
enum DumpItem {
    Sa(Arc<XfrmState>),
    Sp(u8, Arc<XfrmPolicy>),
}

/// `SADB_X_EXT_FILTER`: source and destination prefixes and the family.
pub(super) type SaFilter = ([u8; 16], [u8; 16], u16, u8, u8);

/// Where a dump walks, a batch at a time (`xfrm_state_walk` /
/// `xfrm_policy_walk`): its place in the table, and no copy of it.
enum DumpSource {
    Sa {
        net: Arc<NetXfrm>,
        proto: u8,
        filter: Option<SaFilter>,
        /// The number of the last SA looked at; older ones are next.
        last: u64,
    },
    Sp {
        net: Arc<NetXfrm>,
        net_ns_id: u64,
        place: SpPlace,
    },
}

/// A place in an `SADB_X_SPDDUMP`: the policy table, then the socket
/// policies behind the one at the place.
enum SpPlace {
    Table(u64),
    Sockets(Option<crate::xfrm::sock::PolicyPlace>),
}

struct Dump {
    src: DumpSource,
    /// The next few to send, in walk order.
    batch: VecDeque<DumpItem>,
    /// Entries sent so far (`walk->seq`).
    count: u32,
    /// The last message built, held back so the final one goes out with
    /// sequence 0 (`dump.skb`).
    held: Option<Vec<u8>>,
    version: u8,
    pid: u32,
}

struct Inner {
    queue: TcbQueue<Vec<u8>>,
    /// `sk_rmem_alloc`.
    rmem: usize,
    rcvbuf: usize,
    sndbuf: usize,
    /// `SADB_REGISTER`ed SA types, one bit each.
    registered: u32,
    promisc: bool,
}

/// A PF_KEY socket (`struct pfkey_sock`).
pub struct PfkeySock {
    net_ns_id: u64,
    inner: IrqSafeSpinLock<Inner>,
    dump: IrqSafeSpinLock<Option<Dump>>,
    /// POLL_IN while a message is queued; POLL_OUT always.
    readiness: Readiness,
}

impl core::fmt::Debug for PfkeySock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PfkeySock")
            .field("net_ns_id", &self.net_ns_id)
            .finish_non_exhaustive()
    }
}

/// Every PF_KEY socket (`net_pfkey->table`, all namespaces).
static SOCKS: IrqSafeSpinLock<TcbVec<Weak<PfkeySock>>> = IrqSafeSpinLock::new(TcbVec::new());

/// The live PF_KEY sockets of `net_ns_id`.
fn socks_in(net_ns_id: u64) -> Vec<Arc<PfkeySock>> {
    SOCKS.lock().retain(|w| w.strong_count() != 0);
    let mut live: Vec<Arc<PfkeySock>> = narf_lib::sync::snapshot_pre_reserved(
        || SOCKS.lock(),
        |socks| socks.len(),
        |socks, live| live.extend(socks.iter().filter_map(Weak::upgrade)),
    );
    // Without the lock: this may drop a socket's last reference.
    live.retain(|s| s.net_ns_id == net_ns_id);
    live
}

/// `pfkey_broadcast`: deliver `msg` to the sockets of `net_ns_id` that
/// `flags` selects, then to `one`. Promiscuous sockets get a copy of
/// everything. For `BROADCAST_REGISTERED` the result is whether a
/// registered socket took it (`-ESRCH` when none did); with `one` it is
/// that delivery's.
fn broadcast(
    net_ns_id: u64,
    msg: &[u8],
    flags: u32,
    one: Option<&Arc<PfkeySock>>,
) -> Result<(), i32> {
    let mut err = Err(ESRCH);
    for sk in socks_in(net_ns_id) {
        let (promisc, registered) = {
            let g = sk.inner.lock();
            (g.promisc, g.registered != 0)
        };
        if promisc {
            let _ = sk.deliver(msg);
        }
        if one.is_some_and(|o| Arc::ptr_eq(o, &sk)) {
            continue;
        }
        if flags != BROADCAST_ALL {
            if flags & BROADCAST_PROMISC_ONLY != 0 {
                continue;
            }
            if flags & BROADCAST_REGISTERED != 0 && !registered {
                continue;
            }
            if flags & BROADCAST_ONE != 0 {
                continue;
            }
        }
        let r = sk.deliver(msg);
        if flags & BROADCAST_REGISTERED != 0 && err.is_err() {
            err = r;
        }
    }
    if let Some(o) = one {
        err = o.deliver(msg);
    }
    err
}

impl PfkeySock {
    /// `pfkey_create` past its checks: a socket in `net_ns_id` with the
    /// socket's `SO_RCVBUF` / `SO_SNDBUF`.
    pub fn create(net_ns_id: u64, rcvbuf: usize, sndbuf: usize) -> Arc<Self> {
        let sock = Arc::new(Self {
            net_ns_id,
            inner: IrqSafeSpinLock::new(Inner {
                queue: TcbQueue::new(),
                rmem: 0,
                rcvbuf,
                sndbuf,
                registered: 0,
                promisc: false,
            }),
            dump: IrqSafeSpinLock::new(None),
            readiness: Readiness::new(POLL_OUT),
        });
        let mut v = lock_with_spare(|| SOCKS.lock(), 1);
        v.retain(|w| w.strong_count() != 0);
        v.push(Arc::downgrade(&sock));
        sock
    }

    pub fn net_ns_id(&self) -> u64 {
        self.net_ns_id
    }

    /// The socket's durable readiness cell.
    #[must_use]
    pub fn readiness(&self) -> &Readiness {
        &self.readiness
    }

    /// `datagram_poll`: POLL_IN while a message is queued, POLL_OUT
    /// always (nothing is ever queued for transmit).
    #[must_use]
    pub fn poll_mask(&self) -> u32 {
        if self.inner.lock().queue.is_empty() {
            POLL_OUT
        } else {
            POLL_OUT | POLL_IN
        }
    }

    /// Bytes of the next message (0 when none).
    #[must_use]
    pub fn inq(&self) -> usize {
        self.inner.lock().queue.front().map_or(0, Vec::len)
    }

    /// The SA types `SADB_REGISTER`ed on this socket, one bit each.
    #[must_use]
    pub fn registered(&self) -> u32 {
        self.inner.lock().registered
    }

    /// `SO_RCVBUF` / `SO_SNDBUF` changed.
    pub fn set_bufs(&self, rcvbuf: usize, sndbuf: usize) {
        let mut g = self.inner.lock();
        g.rcvbuf = rcvbuf;
        g.sndbuf = sndbuf;
    }

    /// `pfkey_release` + `pfkey_sock_destruct`: leave the namespace's
    /// table, end a dump, wipe what is queued.
    pub fn release(self: &Arc<Self>) {
        SOCKS
            .lock()
            .retain(|w| w.strong_count() != 0 && !core::ptr::eq(w.as_ptr(), Arc::as_ptr(self)));
        let d = self.dump.lock().take();
        if let Some(mut d) = d {
            if let Some(h) = d.held.as_mut() {
                h.zeroize();
            }
        }
        let mut g = self.inner.lock();
        for m in g.queue.iter_mut() {
            m.zeroize();
        }
        g.queue.clear();
        g.rmem = 0;
        g.registered = 0;
        g.promisc = false;
        self.readiness.set(0, POLL_IN);
    }

    /// `pfkey_broadcast_one`: queue `msg` unless the receive buffer is
    /// already over `sk_rcvbuf` (`-ENOBUFS`).
    fn deliver(&self, msg: &[u8]) -> Result<(), i32> {
        let message = msg.to_vec();
        {
            let mut g = self.inner.lock();
            if g.rmem > g.rcvbuf {
                return Err(ENOBUFS);
            }
            g.rmem += truesize(msg.len());
            g.queue.push_back(message);
            // `sk->sk_data_ready`: the level under the queue lock, so a
            // concurrent receive cannot leave POLL_IN set on an empty queue.
            self.readiness.set(POLL_IN, 0);
        }
        self.readiness.notify(POLL_IN);
        crate::readiness::notify(0);
        Ok(())
    }

    fn set_promisc(&self, on: bool) {
        self.inner.lock().promisc = on;
    }

    /// `pfkey_sendmsg`: one PF_KEY message. A header that is not PF_KEY
    /// v2 (`-EINVAL`) or whose length disagrees with the datagram
    /// (`-EMSGSIZE`) fails the call; any later error comes back to this
    /// socket as a header-only message with `sadb_msg_errno` set, and the
    /// call succeeds.
    pub fn sendmsg(self: &Arc<Self>, data: &[u8], flags: u32) -> Result<usize, i32> {
        if flags & MSG_OOB != 0 {
            return Err(EOPNOTSUPP);
        }
        let sndbuf = self.inner.lock().sndbuf;
        if data.len() > sndbuf.saturating_sub(32) {
            return Err(EMSGSIZE);
        }
        let hdr = msg::get_base_msg(data)?;
        if let Err(e) = self.process(data, &hdr) {
            self.error(&hdr, e);
        }
        Ok(data.len())
    }

    /// `pfkey_process`: promiscuous listeners see the request first.
    fn process(self: &Arc<Self>, data: &[u8], hdr: &Hdr) -> Result<(), i32> {
        let _ = broadcast(self.net_ns_id, data, BROADCAST_PROMISC_ONLY, None);
        let exts = msg::parse_exthdrs(data)?;
        ops::dispatch(self, data, hdr, &exts)
    }

    /// `pfkey_error`: the request's header back with the errno.
    fn error(self: &Arc<Self>, orig: &Hdr, err: i32) {
        let err = if err >= 512 { EINVAL } else { err };
        let h = Hdr {
            errno: err as u8,
            len: (SADB_MSG_LEN / 8) as u16,
            ..*orig
        };
        let _ = broadcast(self.net_ns_id, &h.to_bytes(), BROADCAST_ONE, Some(self));
    }

    /// `pfkey_recvmsg`, minus the copy to user memory: the next message
    /// into `buf`. Returns the bytes copied and the message's length (the
    /// caller reports `MSG_TRUNC` when they differ). `-EAGAIN` when the
    /// queue is empty; the caller sleeps on [`Self::readiness`].
    pub fn recv(self: &Arc<Self>, buf: &mut [u8], flags: u32) -> Result<(usize, usize), i32> {
        if flags & !(MSG_PEEK | MSG_DONTWAIT | MSG_TRUNC | MSG_CMSG_COMPAT) != 0 {
            return Err(EINVAL);
        }
        let (copied, full, resume) = {
            let mut g = self.inner.lock();
            let peek = flags & MSG_PEEK != 0;
            let Some(m) = g.queue.front_mut() else {
                return Err(EAGAIN);
            };
            let full = m.len();
            let copied = full.min(buf.len());
            buf[..copied].copy_from_slice(&m[..copied]);
            // Checked while the message still counts, as Linux does before
            // `skb_free_datagram`.
            let resume = 3 * g.rmem <= g.rcvbuf;
            if !peek {
                let mut m = g.queue.pop_front().unwrap_or_default();
                m.zeroize();
                g.rmem = g.rmem.saturating_sub(truesize(full));
            }
            if g.queue.is_empty() {
                self.readiness.set(POLL_OUT, POLL_IN);
            }
            (copied, full, resume)
        };
        if resume && self.dump.lock().is_some() {
            let _ = self.do_dump();
        }
        Ok((copied, full))
    }

    /// `pfkey_can_dump`: under two thirds of the receive buffer used.
    fn can_dump(&self) -> bool {
        let g = self.inner.lock();
        3 * g.rmem <= 2 * g.rcvbuf
    }

    fn dump_active(&self) -> bool {
        self.dump.lock().is_some()
    }

    /// Start a dump (`-EBUSY` while one runs) and send what fits.
    fn start_dump(self: &Arc<Self>, src: DumpSource, version: u8, pid: u32) -> Result<(), i32> {
        {
            let mut d = self.dump.lock();
            if d.is_some() {
                return Err(EBUSY);
            }
            *d = Some(Dump {
                src,
                batch: VecDeque::new(),
                count: 0,
                held: None,
                version,
                pid,
            });
        }
        self.do_dump()
    }

    /// `pfkey_do_dump`: send dump messages while the receive buffer has
    /// room; the last one goes out with sequence 0 and the walk's errno.
    fn do_dump(self: &Arc<Self>) -> Result<(), i32> {
        let mut slot = self.dump.lock();
        let Some(d) = slot.as_mut() else {
            return Ok(());
        };
        let rc = self.dump_walk(d);
        if rc == Err(ENOBUFS) {
            return Ok(());
        }
        if let Some(mut last) = d.held.take() {
            if !self.can_dump() {
                d.held = Some(last);
                return Ok(());
            }
            // Linux stores the negative errno in the u8 field.
            msg::Hdr {
                seq: 0,
                errno: rc.err().map_or(0, |e| e.wrapping_neg() as u8),
                ..Hdr::parse(&last)
            }
            .write(&mut last);
            let _ = broadcast(self.net_ns_id, &last, BROADCAST_ONE, Some(self));
            last.zeroize();
        }
        *slot = None;
        rc
    }

    /// The next batch from where the dump stopped; `false` behind the
    /// last entry. The place moves past every entry looked at, matching
    /// or not, so a sparse filter is not rescanned.
    fn refill(d: &mut Dump) -> bool {
        match &mut d.src {
            DumpSource::Sa {
                net,
                proto,
                filter,
                last,
            } => {
                let older = net.states_before(*last);
                let Some((at, _)) = older.last() else {
                    return false;
                };
                *last = *at;
                for (_, x) in older {
                    if x.km_state() == KM_DEAD || !proto_match(x.proto, *proto) {
                        continue;
                    }
                    if let Some((saddr, daddr, family, splen, dplen)) = filter {
                        if (*family == AF_INET || *family == AF_INET6) && x.family != *family {
                            continue;
                        }
                        // `addr_match` over the whole 128-bit address.
                        if !prefix_match(&x.saddr, saddr, *splen, AF_INET6)
                            || !prefix_match(&x.daddr, daddr, *dplen, AF_INET6)
                        {
                            continue;
                        }
                    }
                    d.batch.push_back(DumpItem::Sa(x));
                }
                true
            }
            DumpSource::Sp {
                net,
                net_ns_id,
                place,
            } => match place {
                SpPlace::Table(last) => {
                    let older = net.policies_before(*last);
                    if older.is_empty() {
                        *place = SpPlace::Sockets(None);
                        return Self::refill(d);
                    }
                    *last = older.last().map_or(*last, |(at, ..)| *at);
                    for (_, dir, p) in older {
                        if p.ptype == XFRM_POLICY_TYPE_MAIN {
                            d.batch.push_back(DumpItem::Sp(dir, p));
                        }
                    }
                    true
                }
                SpPlace::Sockets(last) => {
                    let behind = crate::xfrm::sock::socket_policies_behind(*net_ns_id, *last);
                    let Some((at, ..)) = behind.last() else {
                        return false;
                    };
                    *last = Some(*at);
                    for (_, dir, p) in behind {
                        d.batch.push_back(DumpItem::Sp(XFRM_POLICY_MAX + dir, p));
                    }
                    true
                }
            },
        }
    }

    /// `xfrm_state_walk` / `xfrm_policy_walk` with `dump_sa` / `dump_sp`.
    fn dump_walk(self: &Arc<Self>, d: &mut Dump) -> Result<(), i32> {
        loop {
            while d.batch.is_empty() {
                if !Self::refill(d) {
                    if d.count == 0 {
                        return Err(ENOENT);
                    }
                    return Ok(());
                }
            }
            let item = d.batch.front().expect("batch refilled");
            let dead = match item {
                DumpItem::Sa(x) => x.km_state() == KM_DEAD,
                DumpItem::Sp(_, p) => p.is_dead(),
            };
            if dead {
                d.batch.pop_front();
                continue;
            }
            if !self.can_dump() {
                return Err(ENOBUFS);
            }
            let mut m = match item {
                DumpItem::Sa(x) => {
                    let mut m = msg::state_msg(x, true, 3)?;
                    set_hdr(
                        &mut m,
                        d.version,
                        SADB_DUMP,
                        proto2satype(x.proto),
                        0,
                        d.pid,
                    );
                    m
                }
                DumpItem::Sp(dir, p) => {
                    let mut m = msg::policy_msg(p, *dir, msg::refs(p))?;
                    set_hdr(
                        &mut m,
                        d.version,
                        SADB_X_SPDDUMP,
                        SADB_SATYPE_UNSPEC,
                        0,
                        d.pid,
                    );
                    m
                }
            };
            m[8..12].copy_from_slice(&(d.count + 1).to_ne_bytes());
            if let Some(mut prev) = d.held.take() {
                let _ = broadcast(self.net_ns_id, &prev, BROADCAST_ONE, Some(self));
                prev.zeroize();
            }
            d.held = Some(m);
            d.batch.pop_front();
            d.count += 1;
        }
    }
}

// ── the key manager (`struct xfrm_mgr pfkeyv2_mgr`) ─────────────────
//
// `crate::xfrm::netlink` calls these next to its own multicasts, so a
// change made through either interface reaches both kinds of listener.

/// `key_notify_sa`: NEWSA / UPDSA / DELSA as `SADB_ADD` / `SADB_UPDATE`
/// / `SADB_DELETE` (with keys) to every socket of the namespace.
pub(crate) fn km_notify_sa(net_ns_id: u64, x: &XfrmState, event: u16, seq: u32, pid: u32) {
    let ty = match event {
        XFRM_MSG_NEWSA => SADB_ADD,
        XFRM_MSG_UPDSA => SADB_UPDATE,
        XFRM_MSG_DELSA => SADB_DELETE,
        _ => return,
    };
    if socks_in(net_ns_id).is_empty() {
        return;
    }
    let Ok(mut m) = msg::state_msg(x, true, 3) else {
        return;
    };
    set_hdr(&mut m, PF_KEY_V2, ty, proto2satype(x.proto), seq, pid);
    let _ = broadcast(net_ns_id, &m, BROADCAST_ALL, None);
    m.zeroize();
}

/// `key_notify_sa_expire`: `SADB_EXPIRE` (hard or soft lifetime, no
/// keys) to the registered sockets.
pub(crate) fn km_expire(net_ns_id: u64, x: &XfrmState, hard: bool) {
    if socks_in(net_ns_id).is_empty() {
        return;
    }
    let Ok(mut m) = msg::state_msg(x, false, if hard { 2 } else { 1 }) else {
        return;
    };
    set_hdr(&mut m, PF_KEY_V2, SADB_EXPIRE, proto2satype(x.proto), 0, 0);
    let _ = broadcast(net_ns_id, &m, BROADCAST_REGISTERED, None);
}

/// A header-only notification.
fn bare(ty: u8, satype: u8, seq: u32, pid: u32) -> [u8; SADB_MSG_LEN] {
    Hdr {
        version: PF_KEY_V2,
        ty,
        errno: 0,
        satype,
        len: (SADB_MSG_LEN / 8) as u16,
        reserved: 0,
        seq,
        pid,
    }
    .to_bytes()
}

/// `key_notify_sa_flush`: `SADB_FLUSH` to every socket.
pub(crate) fn km_flush_sa(net_ns_id: u64, proto: u8, seq: u32, pid: u32) {
    if socks_in(net_ns_id).is_empty() {
        return;
    }
    let m = bare(SADB_FLUSH, proto2satype(proto), seq, pid);
    let _ = broadcast(net_ns_id, &m, BROADCAST_ALL, None);
}

/// `key_notify_policy`: a main-type policy added, updated or deleted, as
/// `SADB_X_SPDADD` / `SPDUPDATE` / `SPDDELETE` (`SPDDELETE2` when deleted
/// by index).
pub(crate) fn km_notify_policy(
    net_ns_id: u64,
    pol: &XfrmPolicy,
    dir: u8,
    event: u16,
    byid: bool,
    seq: u32,
    pid: u32,
) {
    if pol.ptype != XFRM_POLICY_TYPE_MAIN {
        return;
    }
    let ty = match event {
        XFRM_MSG_NEWPOLICY => SADB_X_SPDADD,
        XFRM_MSG_UPDPOLICY => SADB_X_SPDUPDATE,
        XFRM_MSG_DELPOLICY if byid => SADB_X_SPDDELETE2,
        XFRM_MSG_DELPOLICY => SADB_X_SPDDELETE,
        _ => return,
    };
    if socks_in(net_ns_id).is_empty() {
        return;
    }
    // Only a borrow reaches here: report one reference.
    let Ok(mut m) = msg::policy_msg(pol, dir, 1) else {
        return;
    };
    set_hdr(&mut m, PF_KEY_V2, ty, SADB_SATYPE_UNSPEC, seq, pid);
    let _ = broadcast(net_ns_id, &m, BROADCAST_ALL, None);
}

/// `key_notify_policy_flush`: `SADB_X_SPDFLUSH` to every socket.
pub(crate) fn km_flush_policy(net_ns_id: u64, ptype: u8, seq: u32, pid: u32) {
    if ptype != XFRM_POLICY_TYPE_MAIN || socks_in(net_ns_id).is_empty() {
        return;
    }
    let m = bare(SADB_X_SPDFLUSH, SADB_SATYPE_UNSPEC, seq, pid);
    let _ = broadcast(net_ns_id, &m, BROADCAST_ALL, None);
}

/// `pfkey_send_acquire`: `SADB_ACQUIRE` for the larval SA `x` that the
/// template `t` of `pol` needs, to the registered sockets. Whether one
/// took it.
///
/// The message carries the larval state's own ACQUIRE sequence (the one
/// `XFRM_MSG_ACQUIRE` carries too), so a `SADB_GETSPI` or `SADB_ADD`
/// that echoes it finds the state; Linux's PF_KEY numbers ACQUIREs from
/// a counter of its own and overwrites the state's.
pub(crate) fn km_acquire(net_ns_id: u64, x: &XfrmState, t: &XfrmTmpl, pol: &XfrmPolicy) -> bool {
    // `pfkey_broadcast(BROADCAST_REGISTERED)` with no registered socket
    // is `-ESRCH`; skip building the proposal.
    if !socks_in(net_ns_id).iter().any(|s| s.registered() != 0) {
        return false;
    }
    let Ok(m) = msg::acquire_msg(x, t, pol) else {
        return false;
    };
    broadcast(net_ns_id, &m, BROADCAST_REGISTERED, None).is_ok()
}

/// `pfkey_send_new_mapping`: `SADB_X_NAT_T_NEW_MAPPING` for an ESP-in-UDP
/// SA whose peer moved to `new_addr`:`new_sport` (host order).
pub(crate) fn km_new_mapping(net_ns_id: u64, x: &XfrmState, new_addr: &XAddr, new_sport: u16) {
    if socks_in(net_ns_id).is_empty() {
        return;
    }
    let Ok(m) = msg::new_mapping_msg(x, new_addr, new_sport) else {
        return;
    };
    let _ = broadcast(net_ns_id, &m, BROADCAST_REGISTERED, None);
}

/// `pfkey_send_migrate`: SADB_X_MIGRATE to every socket for a move of a
/// main-type policy and its SAs (`km_migrate`).
pub(crate) fn km_migrate(
    net_ns_id: u64,
    sel: &Selector,
    dir: u8,
    ptype: u8,
    m: &[UserMigrate],
    k: Option<&UserKmaddress>,
) {
    if ptype != XFRM_POLICY_TYPE_MAIN || socks_in(net_ns_id).is_empty() {
        return;
    }
    let Ok(msg) = msg::migrate_msg(sel, dir, m, k) else {
        return;
    };
    let _ = broadcast(net_ns_id, &msg, BROADCAST_ALL, None);
}
