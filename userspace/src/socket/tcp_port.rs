// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The TCP ports that sockets of either family are bound to, each socket from
//! its bind(2), listen(2) or connect(2) until it is released, whether or not
//! it listens (Linux `struct inet_bind_bucket`, net/ipv4/inet_hashtables.c and
//! net/ipv4/inet_connection_sock.c). The connections that the TCP stack runs
//! are in `narf_net::tcp::port_users`, where they outlive their socket, and a
//! bind looks at both.
//!
//! Under the lock come only the socket options, those of
//! `narf_net::tcp::port_users` and the connections in TIME-WAIT. A socket's state lock may be held around it,
//! never the other way round.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use narf_net::local_ports::{LocalPorts, PortSet};
use narf_net::tcp::port_users::{self, LocalAddr, PortSharing};
use narf_net::tcp::within_host;

use super::inet_port::BindAddr;
use super::*;

/// The address of one end.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TcpAddr {
    V4(u32),
    V6([u8; 16]),
}

impl TcpAddr {
    fn is_any(self) -> bool {
        match self {
            Self::V4(addr) => addr == 0,
            Self::V6(addr) => addr == [0; 16],
        }
    }
}

impl From<TcpAddr> for IpAddr {
    fn from(addr: TcpAddr) -> Self {
        match addr {
            TcpAddr::V4(addr) => Ipv4Addr::from(addr).into(),
            TcpAddr::V6(addr) => Ipv6Addr::from(addr).into(),
        }
    }
}

/// What two binds are compared by.
#[derive(Clone, Copy)]
struct Binding {
    ns: u64,
    addr: TcpAddr,
    /// `sk->sk_ipv6only`.
    v6only: bool,
    /// `sk->sk_bound_dev_if`.
    oif: u32,
    sharing: PortSharing,
}

/// One socket's bind. The owner is weak: a socket dropped without
/// `unregister` holds nothing any more.
struct TcpBind {
    owner: TcbWeak<SocketFile>,
    binding: Binding,
    /// 0 with an address alone (IP_BIND_ADDRESS_NO_PORT).
    port: u16,
    /// The caller named the port (SOCK_BINDPORT_LOCK), so it outlives a
    /// connection.
    named: bool,
    listening: bool,
    /// The end that a listener accepts of a connection within the host, which
    /// has the listener's port (`__inet_inherit_port`).
    accepted: bool,
    /// The far end, when `connect()` chose the port rather than a bind: other
    /// connections may then have the same port towards other ends
    /// (`tb->fastreuse == -1`).
    peer: Option<(TcpAddr, u16)>,
}

static BINDS: IrqSafeSpinLock<TcbChunks<TcpBind>> = IrqSafeSpinLock::new(TcbChunks::new());

impl TcpBind {
    fn is_of(&self, socket: &SocketFile) -> bool {
        core::ptr::eq(self.owner.as_ptr(), socket)
    }

    fn is_live(&self) -> bool {
        self.owner.strong_count() != 0
    }
}

impl Binding {
    /// What a socket of `ns` is compared by when it binds to `addr`.
    fn of(socket: &SocketFile, ns: u64, addr: TcpAddr) -> Self {
        let o = socket.options.lock();
        Self {
            ns,
            addr,
            v6only: o.ipv6_v6only,
            oif: o.bindtodevice_index,
            sharing: socket.sharing(&o),
        }
    }

    /// The addresses that a socket with this binding receives on.
    fn receives_on(&self) -> BindAddr {
        match self.addr {
            TcpAddr::V4(addr) => BindAddr::V4(addr),
            TcpAddr::V6(addr) => BindAddr::V6 {
                addr,
                v6only: self.v6only,
            },
        }
    }

    /// `inet_bind_conflict`: whether `other` keeps a socket with this binding
    /// off its port. Two binds, of whichever family, overlap when one address
    /// can come to both, and their devices are the same or either has none.
    /// They still share the port when both set SO_REUSEPORT and have one uid,
    /// or both set SO_REUSEADDR and `other` is not `listening`.
    ///
    /// A bind that names its port has `named` set. Where the kernel picks the
    /// port, SO_REUSEPORT does not count, and SO_REUSEADDR does only with
    /// `relax` (`ip_autobind_reuse`).
    fn conflicts(&self, other: &Self, listening: bool, named: bool, relax: bool) -> bool {
        let overlap = self.ns == other.ns
            && self.receives_on().overlaps(other.receives_on())
            && (self.oif == 0 || other.oif == 0 || self.oif == other.oif);
        let (ours, theirs) = (&self.sharing, &other.sharing);
        let reuseport = ours.reuseport && theirs.reuseport && ours.uid == theirs.uid;
        let shared = if ours.reuseaddr && theirs.reuseaddr && !listening {
            named || (relax && !reuseport)
        } else {
            named && reuseport
        };
        overlap && !shared
    }

    /// [`Self::conflicts`] with a connection of the TCP stack that has `port`.
    /// One in TIME-WAIT has no owner any more, whose uid would count.
    fn conflicts_with_connection(&self, port: u16, named: bool, relax: bool) -> bool {
        if named && self.sharing.reuseaddr && port_users::all_reuse_address(self.ns, port) {
            return false;
        }
        port_users::any(self.ns, port, |user| {
            let mut sharing = user.sharing;
            if user.time_wait {
                sharing.uid = self.sharing.uid;
            }
            let other = Self {
                ns: self.ns,
                addr: match user.addr {
                    LocalAddr::V4(addr) => TcpAddr::V4(u32::from_be_bytes(addr)),
                    LocalAddr::V6(addr) => TcpAddr::V6(addr),
                },
                v6only: user.v6only,
                oif: user.oif,
                sharing,
            };
            self.conflicts(&other, false, named, relax)
        })
    }
}

/// The ports of namespace `ns` that a bind (or a `listen()`) took, in either
/// family. `connect()` never chooses one of them, whatever its destination
/// (`tb->fastreuse >= 0` in `__inet_hash_connect`).
pub(crate) fn bound_ports(ns: u64) -> PortSet {
    let mut ports = PortSet::default();
    for held in BINDS.lock().iter() {
        if held.binding.ns == ns && held.peer.is_none() && held.is_live() {
            ports.insert(held.port);
        }
    }
    ports
}

impl SocketFile {
    /// Reserve `port` of `addr` for this TCP socket (`inet_csk_get_port`).
    ///
    /// Port 0 leaves the choice to the kernel, which never shares a port among
    /// binds: `inet_csk_find_open_port`, or with `peer`, the far end of an
    /// active open, `__inet_hash_connect`.
    pub(super) fn tcp_claim_port(
        self: &TcbArc<Self>,
        addr: TcpAddr,
        port: u16,
        peer: Option<(TcpAddr, u16)>,
    ) -> Result<u16, SockError> {
        let ns = self.net_ns_id();
        let mut binds = BINDS.lock();
        let mut binding = Binding::of(self, ns, addr);
        if let (TcpAddr::V6(addr), None) = (addr, peer) {
            // The option is set once the bind has succeeded.
            binding.v6only |= inet6_dgram::ipv6_only_address(&addr);
        }
        let range = self.options.lock().ext.ip_local_port_range;
        binds.retain(TcpBind::is_live);
        let chosen = if port != 0 {
            let conflict = binds.iter().any(|held| {
                held.port == port && binding.conflicts(&held.binding, held.listening, true, true)
            });
            (!conflict && !binding.conflicts_with_connection(port, true, true)).then_some(port)
        } else if let Some((dst, dport)) = peer {
            let mut taken = PortSet::default();
            for held in binds.iter().filter(|held| {
                held.binding.ns == ns
                    && (held.peer.is_none() || (held.binding.addr == addr && held.peer == peer))
            }) {
                taken.insert(held.port);
            }
            let to = SocketAddr::new(dst.into(), dport);
            connect_port(ns, range, addr, dst, dport, |p| {
                let from = SocketAddr::new(addr.into(), p);
                taken.contains(p)
                    || port_users::is_bound(ns, p)
                    || within_host::flow_waits(ns, from, to, binding.oif)
            })
        } else {
            let mut taken = PortSet::default();
            // What is taken still with `ip_autobind_reuse`.
            let mut kept = PortSet::default();
            for held in binds.iter().filter(|held| held.binding.ns == ns) {
                if binding.conflicts(&held.binding, held.listening, false, false) {
                    taken.insert(held.port);
                }
                if binding.conflicts(&held.binding, held.listening, false, true) {
                    kept.insert(held.port);
                }
            }
            LocalPorts::of(ns, range).bind_port(binding.sharing.reuseaddr, |p, relax| {
                let held = if relax { &kept } else { &taken };
                held.contains(p) || binding.conflicts_with_connection(p, false, relax)
            })
        };
        // `inet_csk_find_open_port` exhausting the range is EADDRINUSE too.
        let chosen = chosen.ok_or(SockError::AddrInUse)?;
        // A bind takes the place of one that had an address alone. A connect
        // keeps it: the address is the socket's when the connection has ended.
        if peer.is_none() {
            binds.retain(|held| !held.is_of(self));
        }
        binds.push(TcpBind {
            owner: TcbArc::downgrade(self),
            binding,
            port: chosen,
            named: port != 0,
            listening: false,
            accepted: false,
            peer,
        });
        Ok(chosen)
    }

    /// bind(2) of this TCP socket. Port 0 with IP_BIND_ADDRESS_NO_PORT binds
    /// the address and leaves the port to listen(2) or connect(2)
    /// (`__inet_bind`).
    pub(super) fn tcp_bind_port(
        self: &TcbArc<Self>,
        addr: TcpAddr,
        port: u16,
    ) -> Result<u16, SockError> {
        if port != 0 || !self.options.lock().ext.ip_bind_address_no_port {
            return self.tcp_claim_port(addr, port, None);
        }
        let mut binds = BINDS.lock();
        binds.retain(|held| held.is_live() && !held.is_of(self));
        binds.push(TcpBind {
            owner: TcbArc::downgrade(self),
            binding: Binding::of(self, self.net_ns_id(), addr),
            port: 0,
            named: false,
            listening: false,
            accepted: false,
            peer: None,
        });
        Ok(0)
    }

    /// Give back everything this socket is bound to (`inet_put_port`).
    pub(super) fn tcp_release_port(&self) {
        BINDS
            .lock()
            .retain(|held| held.is_live() && !held.is_of(self));
    }

    /// Give back the port that a connect of this socket claimed and then had
    /// no use for.
    pub(super) fn tcp_unclaim_port(&self, port: u16) {
        BINDS.lock().retain(|held| {
            held.is_live() && !(held.is_of(self) && held.port == port && held.peer.is_some())
        });
    }

    /// Whether this socket has a port of its own to give back. One that was
    /// accepted has none: the listener's port is held until the last reference
    /// to it is gone.
    pub(super) fn tcp_holds_port(&self) -> bool {
        let binds = BINDS.lock();
        let held = binds.iter().find(|held| held.is_of(self));
        held.is_some_and(|held| !held.accepted)
    }

    /// SOCK_BINDPORT_LOCK: whether this socket named its port. What was accepted has
    /// not (`sk_clone_lock`).
    pub(super) fn tcp_named_port(&self) -> bool {
        let binds = BINDS.lock();
        let held = binds.iter().find(|held| held.is_of(self));
        held.is_some_and(|held| held.named && !held.accepted)
    }

    /// `tb->fastreuse >= 0`: whether a bind or a listener took the port of this socket,
    /// and not the choice of connect().
    pub(super) fn tcp_port_is_bound(&self) -> bool {
        let binds = BINDS.lock();
        let mut held = binds.iter().filter(|held| held.is_of(self));
        held.any(|held| held.port != 0)
            && binds
                .iter()
                .all(|held| !held.is_of(self) || held.peer.is_none())
    }

    /// Give this end of a connection within the host the port of `listener`,
    /// at whose address `addr` it was made.
    pub(super) fn tcp_inherit_port(
        self: &TcbArc<Self>,
        listener: &SocketFile,
        addr: TcpAddr,
        port: u16,
    ) {
        // `sk_clone_lock`.
        let (reuseaddr, reuseport) = {
            let o = listener.options.lock();
            (o.reuseaddr, o.reuseport)
        };
        {
            let mut o = self.options.lock();
            (o.reuseaddr, o.reuseport) = (reuseaddr, reuseport);
        }
        let mut binds = BINDS.lock();
        let Some(held) = binds.iter().find(|held| held.is_of(listener)) else {
            return;
        };
        let binding = Binding {
            addr,
            oif: self.options.lock().bindtodevice_index,
            ..held.binding
        };
        binds.push(TcpBind {
            owner: TcbArc::downgrade(self),
            binding,
            port,
            named: false,
            listening: false,
            accepted: true,
            peer: None,
        });
    }

    /// `inet_csk_listen_start` asks for the port once more, now that this
    /// socket is to listen: SO_REUSEADDR shares a port among sockets of which
    /// one listens, not two, and the options may have changed since bind(2).
    /// One that listens already only gets another backlog
    /// (`__inet_listen_sk`). False is EADDRINUSE.
    pub(super) fn tcp_start_listening(&self) -> bool {
        let mut binds = BINDS.lock();
        let Some(own) = binds.iter().position(|held| held.is_of(self)) else {
            return true;
        };
        if binds[own].listening {
            return true;
        }
        let (binding, port) = (binds[own].binding, binds[own].port);
        let conflict = binds.iter().any(|held| {
            held.port == port
                && !held.is_of(self)
                && held.is_live()
                && binding.conflicts(&held.binding, held.listening, true, true)
        }) || binding.conflicts_with_connection(port, true, true);
        binds[own].listening = !conflict;
        !conflict
    }

    pub(super) fn tcp_stop_listening(&self) {
        for held in BINDS.lock().iter_mut().filter(|held| held.is_of(self)) {
            held.listening = false;
        }
    }

    /// The options that binds are compared by have changed.
    pub(super) fn tcp_update_bind(&self) {
        if self.kind != SOCK_STREAM {
            return;
        }
        for held in BINDS.lock().iter_mut().filter(|held| held.is_of(self)) {
            let uid = held.binding.sharing.uid;
            held.binding = Binding::of(self, held.binding.ns, held.binding.addr);
            if held.accepted {
                held.binding.sharing.uid = uid;
            }
        }
        self.update_tcb(|id, opts| {
            let _ = narf_net::tcp::core::set_port_sharing(id, self.sharing(opts));
        });
    }

    /// Tell the TCP stack who may share the port of the connection or listener
    /// `id` of this socket.
    pub(super) fn tcp_share_port(&self, id: u32) {
        let _ = narf_net::tcp::core::set_port_sharing(id, self.tcp_port_sharing());
    }

    /// Who may share the port of this socket.
    pub(super) fn tcp_port_sharing(&self) -> PortSharing {
        self.sharing(&self.options.lock())
    }

    pub(super) fn sharing(&self, options: &SockOptions) -> PortSharing {
        PortSharing {
            reuseaddr: options.reuseaddr,
            reuseport: options.reuseport,
            uid: self.sk_uid(),
        }
    }

    /// What this socket is once its connection has ended
    /// (`tcp_set_state(TCP_CLOSE)`, `tcp_disconnect`): bound as before to a
    /// port the caller named and to an address it named, and to nothing the
    /// kernel chose.
    pub(super) fn tcp_closed_state(&self) -> SocketState {
        let mut binds = BINDS.lock();
        binds.retain_mut(|held| {
            if !held.is_of(self) {
                return held.is_live();
            }
            if !held.named {
                held.port = 0;
            }
            held.peer.is_none() && !held.accepted && (held.port != 0 || !held.binding.addr.is_any())
        });
        match binds
            .iter()
            .find(|held| held.is_of(self))
            .map(|held| (held.binding.addr, held.port))
        {
            Some((TcpAddr::V4(addr), port)) => SocketState::InetListener {
                addr,
                port,
                backlog: 0,
                pending: AcceptQueue::default(),
                listen_id: None,
                listening: false,
            },
            Some((TcpAddr::V6(addr), port)) => SocketState::Inet6Listener {
                addr,
                port,
                backlog: 0,
                pending: AcceptQueue::default(),
                listen_id: None,
                listening: false,
            },
            None => SocketState::Fresh,
        }
    }
}

/// The port of a connection from `addr` to `dst` and `dport`.
fn connect_port(
    ns: u64,
    range: u32,
    addr: TcpAddr,
    dst: TcpAddr,
    dport: u16,
    taken: impl FnMut(u16) -> bool,
) -> Option<u16> {
    match (addr, dst) {
        (TcpAddr::V4(addr), TcpAddr::V4(dst)) => narf_net::tcp::core::connect_port4(
            ns,
            range,
            addr.to_be_bytes(),
            dst.to_be_bytes(),
            dport,
            taken,
        ),
        (TcpAddr::V6(addr), TcpAddr::V6(dst)) => {
            narf_net::tcp::core::connect_port6(ns, range, addr, dst, dport, taken)
        }
        _ => None,
    }
}
