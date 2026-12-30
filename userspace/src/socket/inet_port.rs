// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The local addresses that keep sockets off each other's ports, and the UDP
//! ports in use.
//!
//! IPv4 and IPv6 have receive tables of their own, but Linux gives out their
//! ports from one bind space, as an IPv6 socket can also receive IPv4. In Linux
//! both `udp_v4_get_port` and `udp_v6_get_port` enter `udp_lib_get_port`
//! (`net/ipv4/udp.c`), which holds the common primary `udp_hslot::lock` across
//! conflict scan and RCU hash insertion, then briefly nests the secondary
//! `hslot2->lock` in that fixed order. NARF decides here, under the one
//! reservation lock, for both families. Family receive locks may call into it,
//! but this module never enters a family table, establishing the fixed order
//! `family table -> state -> RESERVATIONS -> options` and excluding an IPv4/IPv6
//! ABBA cycle.

use narf_net::local_ports::{LocalPorts, PortSet};

use super::*;

/// The local address of a socket, as far as it matters to another bind.
#[derive(Clone, Copy)]
pub(super) enum BindAddr {
    V4(u32),
    V6 { addr: [u8; 16], v6only: bool },
}

impl BindAddr {
    /// The IPv4 address that the socket receives on, 0 for any. An AF_INET6
    /// one receives IPv4 on a v4-mapped address, and on `::` unless it is
    /// `v6only` (`ipv6_only_sock`).
    fn v4(self) -> Option<u32> {
        match self {
            Self::V4(addr) => Some(addr),
            Self::V6 { addr, v6only } => match inet6_dgram::mapped_v4(&addr) {
                Some(mapped) => Some(u32::from_be_bytes(mapped)),
                None => (addr == [0; 16] && !v6only).then_some(0),
            },
        }
    }

    /// The IPv6 address that the socket receives on, `::` for any.
    fn v6(self) -> Option<[u8; 16]> {
        match self {
            Self::V6 { addr, .. } if inet6_dgram::mapped_v4(&addr).is_none() => Some(addr),
            _ => None,
        }
    }

    /// `inet_rcv_saddr_equal`, for a socket that binds to `self` where one on
    /// `other` is: whether a packet can come to both, because the addresses of
    /// one family are equal or either is the unspecified one. An AF_INET socket
    /// on any address meets every AF_INET6 one without IPV6_V6ONLY, also when
    /// connect() has given that an IPv6 address (`LOOPBACK4_IPV6`): it is on
    /// `::` again once it is disconnected.
    pub(super) fn overlaps(self, other: Self) -> bool {
        fn meet<A: PartialEq + Default>(ours: Option<A>, theirs: Option<A>) -> bool {
            let any = A::default();
            matches!((ours, theirs), (Some(a), Some(b)) if a == b || a == any || b == any)
        }
        meet(self.v4(), other.v4())
            || meet(self.v6(), other.v6())
            || matches!((self, other), (Self::V4(0), Self::V6 { v6only: false, .. }))
    }
}

/// What the binds of two UDP sockets are compared by.
struct Binding {
    net_ns_id: u64,
    addr: BindAddr,
    /// `sk->sk_bound_dev_if`.
    dev: u32,
    reuseaddr: bool,
    reuseport: bool,
    uid: u32,
}

impl Binding {
    fn of(sock: &SocketFile, addr: BindAddr) -> Self {
        let (dev, reuseaddr, reuseport) = {
            let options = sock.options.lock();
            (
                options.bindtodevice_index,
                options.reuseaddr,
                options.reuseport,
            )
        };
        Self {
            net_ns_id: sock.net_ns_id(),
            addr,
            dev,
            reuseaddr,
            reuseport,
            uid: sock.sk_uid,
        }
    }

    /// Whether a packet can come to this socket and to `other`, if they have one
    /// port: their addresses overlap, and they are not bound to different
    /// devices.
    fn meets(&self, other: &Self) -> bool {
        other.net_ns_id == self.net_ns_id
            && (other.dev == 0 || self.dev == 0 || other.dev == self.dev)
            && self.addr.overlaps(other.addr)
    }

    /// Whether `other` keeps this socket off the port that it asks for
    /// (`udp_lib_lport_inuse` without a bitmap): they meet, unless both set
    /// SO_REUSEADDR, or both SO_REUSEPORT and have one uid.
    fn conflicts(&self, other: &Self) -> bool {
        self.meets(other)
            && !(other.reuseaddr && self.reuseaddr)
            && !(other.reuseport && self.reuseport && other.uid == self.uid)
    }
}

/// The port of one UDP socket. The owner is weak: a socket dropped without
/// `release` holds nothing any more.
struct Reservation {
    port: u16,
    binding: Binding,
    owner: TcbWeak<SocketFile>,
}

static RESERVATIONS: IrqSafeSpinLock<TcbChunks<Reservation>> =
    IrqSafeSpinLock::new(TcbChunks::new());

/// Take `port` at `addr` for `sock` (`udp_lib_get_port`).
pub(super) fn reserve(
    sock: &TcbArc<SocketFile>,
    port: u16,
    addr: BindAddr,
) -> Result<(), SockError> {
    let mut reservations = RESERVATIONS.lock();
    let binding = Binding::of(sock, addr);
    reservations.retain(|entry| entry.owner.strong_count() != 0);
    if reservations
        .iter()
        .any(|entry| entry.port == port && binding.conflicts(&entry.binding))
    {
        return Err(SockError::AddrInUse);
    }
    reservations.push(Reservation {
        port,
        binding,
        owner: TcbArc::downgrade(sock),
    });
    Ok(())
}

/// The port of an unbound UDP socket (`udp_lib_get_port` with port 0): one of
/// the namespace's `ip_local_port_range` that no socket it meets has, whatever
/// options allow them to share one (`udp_lib_lport_inuse` with a bitmap),
/// reserved at once. `None` when there is none left, which bind() reports as
/// EADDRINUSE and an autobind as EAGAIN (`inet_autobind`).
pub(super) fn pick_and_reserve(sock: &TcbArc<SocketFile>, addr: BindAddr) -> Option<u16> {
    let range = sock.options.lock().ext.ip_local_port_range;
    let ports = LocalPorts::of(sock.net_ns_id(), range);
    let mut reservations = RESERVATIONS.lock();
    let binding = Binding::of(sock, addr);
    reservations.retain(|entry| entry.owner.strong_count() != 0);
    // One pass over the reservations for the whole walk.
    let mut taken = PortSet::default();
    for entry in reservations.iter() {
        if binding.meets(&entry.binding) {
            taken.insert(entry.port);
        }
    }
    let port = ports.udp_port(|p| taken.contains(p))?;
    reservations.push(Reservation {
        port,
        binding,
        owner: TcbArc::downgrade(sock),
    });
    Some(port)
}

pub(super) fn release(sock: &SocketFile, port: u16) {
    RESERVATIONS
        .lock()
        .retain(|entry| !(entry.port == port && core::ptr::eq(entry.owner.as_ptr(), sock)));
}

/// The bound socket `sock` receives on `addr` from now on: connect() gave it
/// the address of the route, or a disconnect took that back
/// (`udp_v4_rehash`, `__udp_disconnect`).
pub(super) fn set_address(sock: &SocketFile, addr: BindAddr) {
    for entry in RESERVATIONS.lock().iter_mut() {
        if core::ptr::eq(entry.owner.as_ptr(), sock) {
            entry.binding.addr = addr;
        }
    }
    sock.rehashed();
}

/// The options of `sock` that binds are compared by have changed.
fn update(sock: &SocketFile) {
    for entry in RESERVATIONS.lock().iter_mut() {
        if core::ptr::eq(entry.owner.as_ptr(), sock) {
            entry.binding = Binding::of(sock, entry.binding.addr);
        }
    }
}

impl SocketFile {
    /// SO_REUSEADDR, SO_REUSEPORT or the device of this socket has changed, by
    /// which the binds of other sockets are compared with its own.
    pub(super) fn update_bind(&self) {
        match self.kind {
            SOCK_STREAM => self.tcp_update_bind(),
            SOCK_DGRAM if self.is_ping() => self.ping_changed(),
            SOCK_DGRAM => update(self),
            SOCK_RAW => self.raw6_moved(),
            _ => {}
        }
    }
}
