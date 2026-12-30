// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The connections that have each local port, from their first segment until
//! nothing is left of them, TIME-WAIT included: the connections' part of Linux
//! `struct inet_bind_bucket` (net/ipv4/inet_hashtables.c). bind() of another
//! socket asks here whether it may have the port, and connect() whether a bind
//! had it first.
//!
//! The locks are leaves: nobody locks a connection or a table under one.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use narf_lib::sync::IrqSafeSpinLock;

use super::core::Tcb;
use super::state_machine::TcpState;
use narf_lib::tcb_arena::TcbArc;

/// What decides whether two sockets may share a port (`sk_reuse`,
/// `sk_reuseport`, `sk_uid`). A passive child has its listener's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortSharing {
    pub reuseaddr: bool,
    pub reuseport: bool,
    pub uid: u32,
}

/// The local address of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

/// One connection, as bind() sees it.
#[derive(Clone, Copy, Debug)]
pub struct PortUser {
    pub addr: LocalAddr,
    /// `ipv6_only_sock`.
    pub v6only: bool,
    /// `sk->sk_bound_dev_if`.
    pub oif: u32,
    pub sharing: PortSharing,
    pub time_wait: bool,
}

impl PortUser {
    pub(super) fn of(t: &Tcb) -> Self {
        Self {
            addr: if t.is_ipv6 {
                LocalAddr::V6(t.local_addr6)
            } else {
                LocalAddr::V4(t.local_addr)
            },
            v6only: t.v6only,
            oif: t.oif,
            sharing: t.port_sharing,
            time_wait: t.state == TcpState::TimeWait,
        }
    }
}

type SharedTcb = TcbArc<IrqSafeSpinLock<Tcb>>;

/// Who has the port.
#[derive(Clone)]
enum Holder {
    Connection(SharedTcb),
    /// What is left of one ([`super::tw`]), which does not change any more.
    Waiting(PortUser),
}

struct User {
    holder: Holder,
    /// The port came from a bind() and not from the choice of connect().
    bound: bool,
    reuseaddr: bool,
}

/// The connections that have one port of a namespace.
#[derive(Default)]
struct Bucket {
    /// By the number of the connection. What is left of one has another.
    users: BTreeMap<u64, User>,
    /// How many have a port that a bind() took: `tb->fastreuse >= 0` if any.
    bound: usize,
    /// How many do not set SO_REUSEADDR: `tb->fastreuse > 0` if none.
    strict: usize,
}

type Buckets = BTreeMap<(u64, u16), Bucket>;

/// Number of [`USERS`] shards (power of two), one of which has all of a port.
const SHARDS: usize = 32;

static USERS: [IrqSafeSpinLock<Buckets>; SHARDS] =
    [const { IrqSafeSpinLock::new(BTreeMap::new()) }; SHARDS];

fn shard(port: u16) -> &'static IrqSafeSpinLock<Buckets> {
    &USERS[usize::from(port) & (SHARDS - 1)]
}

/// Give connection `id` its local port: from now on it is among those that
/// [`any`] looks at.
pub(super) fn insert(net_ns_id: u64, port: u16, id: u32, bound: bool, tcb: &SharedTcb) {
    let user = User {
        holder: Holder::Connection(tcb.clone()),
        bound,
        reuseaddr: tcb.lock().port_sharing.reuseaddr,
    };
    add(net_ns_id, port, u64::from(id), user);
}

/// The same for what is left of a connection, with a `number` past every connection's.
pub(super) fn insert_waiting(net_ns_id: u64, port: u16, number: u64, bound: bool, user: PortUser) {
    let user = User {
        holder: Holder::Waiting(user),
        bound,
        reuseaddr: user.sharing.reuseaddr,
    };
    add(net_ns_id, port, number, user);
}

fn add(net_ns_id: u64, port: u16, id: u64, user: User) {
    let mut buckets = shard(port).lock();
    let bucket = buckets.entry((net_ns_id, port)).or_default();
    bucket.bound += usize::from(user.bound);
    bucket.strict += usize::from(!user.reuseaddr);
    bucket.users.insert(id, user);
}

pub(super) fn remove(net_ns_id: u64, port: u16, id: u64) {
    let mut buckets = shard(port).lock();
    let Some(bucket) = buckets.get_mut(&(net_ns_id, port)) else {
        return;
    };
    let user = bucket.users.remove(&id);
    if let Some(user) = &user {
        bucket.bound -= usize::from(user.bound);
        bucket.strict -= usize::from(!user.reuseaddr);
    }
    if bucket.users.is_empty() {
        buckets.remove(&(net_ns_id, port));
    }
    // The connection is dropped without the lock.
    drop(buckets);
    drop(user);
}

/// SO_REUSEADDR of connection `id` is on or off now. The caller has that
/// connection locked, so the last change is the one that stays.
pub(super) fn set_reuseaddr(net_ns_id: u64, port: u16, id: u32, reuseaddr: bool) {
    let mut buckets = shard(port).lock();
    let Some(bucket) = buckets.get_mut(&(net_ns_id, port)) else {
        return;
    };
    if let Some(user) = bucket.users.get_mut(&u64::from(id)) {
        bucket.strict -= usize::from(!user.reuseaddr);
        bucket.strict += usize::from(!reuseaddr);
        user.reuseaddr = reuseaddr;
    }
}

pub(super) fn clear() {
    for shard in &USERS {
        let buckets = core::mem::take(&mut *shard.lock());
        drop(buckets);
    }
}

/// Whether a connection has `port` that a bind() took. connect() passes over
/// such a port, whatever its destination (`__inet_hash_connect`).
pub fn is_bound(net_ns_id: u64, port: u16) -> bool {
    let buckets = shard(port).lock();
    let bucket = buckets.get(&(net_ns_id, port));
    bucket.is_some_and(|bucket| bucket.bound != 0)
}

/// Whether every connection that has `port` sets SO_REUSEADDR. A bind() that
/// names the port and sets it too then needs no look at each
/// (`tb->fastreuse > 0` in `inet_csk_get_port`).
pub fn all_reuse_address(net_ns_id: u64, port: u16) -> bool {
    let buckets = shard(port).lock();
    let bucket = buckets.get(&(net_ns_id, port));
    bucket.is_none_or(|bucket| bucket.strict == 0)
}

/// Whether `test` holds for a connection that has `port` (the walk of
/// `inet_csk_bind_conflict`).
pub fn any(net_ns_id: u64, port: u16, mut test: impl FnMut(PortUser) -> bool) -> bool {
    /// How many to look at before others may have the lock.
    const BATCH: usize = 64;
    let mut from = 0;
    loop {
        let batch: Vec<(u64, Holder)> = shard(port)
            .lock()
            .get(&(net_ns_id, port))
            .into_iter()
            .flat_map(|bucket| bucket.users.range(from..))
            .take(BATCH)
            .map(|(id, user)| (*id, user.holder.clone()))
            .collect();
        for (_, holder) in &batch {
            let user = match holder {
                Holder::Connection(tcb) => PortUser::of(&tcb.lock()),
                Holder::Waiting(user) => *user,
            };
            if test(user) {
                return true;
            }
        }
        match batch.last().and_then(|(id, _)| id.checked_add(1)) {
            Some(next) if batch.len() == BATCH => from = next,
            _ => return false,
        }
    }
}
