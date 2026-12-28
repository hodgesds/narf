// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv4/inet_connection_sock.c (inet_csk_listen_start),
// net/ipv4/inet_hashtables.c (inet_lhash2_lookup).
// Linux kernel credits: see LICENSES.md.

//! The TCP sockets that listen on a port, for AF_INET and AF_INET6. Which of
//! them may share it is for `tcp_port` to say.

use super::{SockError, SocketFile};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbQueue;

/// The listening sockets by (network namespace, address, port): several with
/// SO_REUSEPORT, or bound to different devices.
pub(super) type ListenerMap<A> = BTreeMap<(u64, A, u16), Vec<Arc<SocketFile>>>;

/// `inet_lhash2_lookup`: the listener of `port` that takes a connection which
/// arrives on device `dev`, on the first of `addrs` that has one. One bound to
/// the device comes before one that is not bound to any, and those of an
/// SO_REUSEPORT group share the connections (`reuseport_select_sock`).
pub(super) fn listener_for<A: Ord + Copy>(
    map: Option<&ListenerMap<A>>,
    ns: u64,
    addrs: [A; 2],
    port: u16,
    dev: u32,
) -> Option<Arc<SocketFile>> {
    let map = map?;
    // Whether it is bound to `dev`, or `None` if it is to another device.
    let takes = |listener: &Arc<SocketFile>| {
        let bound = listener.options.lock().bindtodevice_index;
        (bound == 0 || bound == dev).then_some(bound != 0)
    };
    addrs.into_iter().find_map(|addr| {
        let group = map.get(&(ns, addr, port))?;
        let best = group.iter().filter_map(takes).max()?;
        let mut equal: Vec<_> = group.iter().filter(|&l| takes(l) == Some(best)).collect();
        let pick = match equal.len() {
            0 => return None,
            1 => 0,
            n => usize::from(narf_net::ip_output::get_random_u16()) % n,
        };
        Some(equal.swap_remove(pick).clone())
    })
}

/// `sk_acceptq_is_full`: a listener holds one connection more than its backlog,
/// which `listen` limits to `net.core.somaxconn`.
pub(super) fn accept_queue_is_full(pending: &TcbQueue<Arc<SocketFile>>, backlog: u32) -> bool {
    pending.len() > narf_lib::sysctl::ipv4::clamp_backlog(backlog as usize)
}

impl SocketFile {
    /// Join the listeners of `(addr, port)`, which this socket holds, unless
    /// another socket began to listen there since the bind: EADDRINUSE
    /// (`inet_csk_listen_start`). The caller holds this socket's state lock
    /// until it is a listener, so a connect that finds it here waits for that.
    pub(super) fn start_listening<A: Ord>(
        self: &Arc<Self>,
        listeners: &IrqSafeSpinLock<Option<ListenerMap<A>>>,
        addr: A,
        port: u16,
    ) -> Result<(), SockError> {
        if !self.tcp_start_listening() {
            return Err(SockError::AddrInUse);
        }
        listeners
            .lock()
            .get_or_insert_with(BTreeMap::new)
            .entry((self.net_ns_id(), addr, port))
            .or_default()
            .push(self.clone());
        Ok(())
    }

    /// Take this socket out of the listeners of `(addr, port)`, if it is one.
    pub(super) fn leave_listeners<A: Ord>(
        &self,
        listeners: &IrqSafeSpinLock<Option<ListenerMap<A>>>,
        addr: A,
        port: u16,
    ) {
        let mut listeners = listeners.lock();
        let Some(map) = listeners.as_mut() else {
            return;
        };
        let key = (self.net_ns_id(), addr, port);
        if let Some(group) = map.get_mut(&key) {
            group.retain(|l| !core::ptr::eq(Arc::as_ptr(l), self));
            if group.is_empty() {
                map.remove(&key);
            }
        }
    }
}
