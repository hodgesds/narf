// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/netlink/af_netlink.c (netlink_insert,
// netlink_autobind).
// Linux kernel credits: see LICENSES.md.

//! The port ids of AF_NETLINK sockets: unique per protocol and network
//! namespace, and the process id for the first socket that does not ask for
//! one.

use super::{live_sockets, SocketFile, NETLINK_SOCKETS};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, Ordering};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

/// The largest id of `netlink_autobind`'s search, below every process id.
const ROVER_TOP: i32 = -4097;

/// Where that search goes on; above [`ROVER_TOP`] before the first one.
static ROVER: AtomicI32 = AtomicI32::new(0);

/// The next id that `netlink_autobind` tries on a collision. The first is a
/// random one.
fn next_rover() -> u32 {
    let mut random = [0u8; 4];
    narf_net::ip_output::get_random_bytes(&mut random);
    let start = i32::MIN + (u32::from_ne_bytes(random) % (i32::MIN.abs_diff(ROVER_TOP) + 1)) as i32;
    let after = |id: i32| if id == i32::MIN { ROVER_TOP } else { id - 1 };
    let taken = ROVER
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |rover| {
            Some(after(if rover > ROVER_TOP { start } else { rover }))
        })
        .unwrap_or_else(|rover| rover);
    (if taken > ROVER_TOP { start } else { taken }) as u32
}

/// Every open netlink socket. The caller lets go of them without the lock: a
/// reference may turn out to be the last one, and what closes with that socket
/// may tell the others.
pub(super) fn netlink_sockets() -> Vec<TcbArc<SocketFile>> {
    live_sockets(&NETLINK_SOCKETS)
}

impl SocketFile {
    /// `netlink_getsockbyportid`: the socket of this one's protocol and network
    /// namespace that has `portid`, unless it is connected to another one.
    pub(super) fn netlink_peer(&self, portid: u32) -> Option<TcbArc<Self>> {
        let target = netlink_sockets().into_iter().find(|socket| {
            socket.protocol == self.protocol
                && socket.net_ns_id() == self.net_ns_id()
                && socket.netlink_portid.load(Ordering::Acquire) == portid
        })?;
        let mine = !target.netlink_connected.load(Ordering::Acquire)
            || target.netlink_peer_portid.load(Ordering::Acquire)
                == self.netlink_portid.load(Ordering::Acquire);
        mine.then_some(target)
    }

    /// `netlink_autobind`: the port id of this socket, which gets one now if it
    /// has none.
    pub(super) fn ensure_netlink_portid(&self) -> u32 {
        let current = self.netlink_portid.load(Ordering::Acquire);
        if current != 0 {
            return current;
        }
        // `task_tgid_vnr(current)`.
        let task = crate::handlers::current_task_id();
        let outer = crate::handlers::task_to_pid_raw(task).unwrap_or(task);
        let mut portid = crate::handlers::report_pid_to(task, outer) as u32;
        loop {
            if let Some(portid) = self.claim_netlink_portid(portid) {
                return portid;
            }
            portid = next_rover();
        }
    }

    /// `netlink_insert`: take `portid`. `None` if it is 0, or another socket of
    /// this one's protocol and network namespace has it. A socket that got a
    /// port id in the meantime keeps that one.
    pub(super) fn claim_netlink_portid(&self, portid: u32) -> Option<u32> {
        if portid == 0 {
            return None;
        }
        // Declared before the lock, so dropped after it ([`netlink_sockets`]).
        let mut held: Vec<TcbArc<Self>> = Vec::new();
        let sockets = loop {
            let mut sockets = NETLINK_SOCKETS.lock();
            sockets.retain(|weak| weak.strong_count() != 0);
            let most = sockets.len();
            if most <= held.capacity() {
                break sockets;
            }
            drop(sockets);
            held.reserve(most);
        };
        held.extend(sockets.iter().filter_map(TcbWeak::upgrade));
        let in_use = held.iter().any(|socket| {
            !core::ptr::eq(TcbArc::as_ptr(socket), self)
                && socket.protocol == self.protocol
                && socket.net_ns_id() == self.net_ns_id()
                && socket.netlink_portid.load(Ordering::Acquire) == portid
        });
        if in_use {
            return None;
        }
        // Still under the lock, so no other socket takes it at the same time.
        match self
            .netlink_portid
            .compare_exchange(0, portid, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Some(portid),
            Err(own) => Some(own),
        }
    }
}
