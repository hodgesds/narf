// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The TCP ports that sockets of either family are bound to, each socket from
//! its bind(2), listen(2) or connect(2) until it is released, whether or not
//! it listens (Linux `struct inet_bind_bucket`, net/ipv4/inet_hashtables.c and
//! net/ipv4/inet_connection_sock.c).
//!
//! The lock is a leaf but for the socket options: a socket's state lock may be
//! held around it, never the other way round.

use narf_net::local_ports::{LocalPorts, PortSet};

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

    fn same_family(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::V4(_), Self::V4(_)) | (Self::V6(_), Self::V6(_))
        )
    }
}

/// What two binds are compared by.
#[derive(Clone, Copy)]
struct Binding {
    ns: u64,
    addr: TcpAddr,
    /// `sk->sk_bound_dev_if`.
    oif: u32,
    reuseaddr: bool,
    reuseport: bool,
    uid: u32,
}

/// One socket's bind. The owner is weak: a socket dropped without
/// `unregister` holds nothing any more.
struct TcpBind {
    owner: Weak<SocketFile>,
    binding: Binding,
    /// 0 with an address alone (IP_BIND_ADDRESS_NO_PORT).
    port: u16,
    /// The caller named the port (SOCK_BINDPORT_LOCK), so it outlives a
    /// connection.
    named: bool,
    listening: bool,
    /// The far end, when `connect()` chose the port rather than a bind: other
    /// connections may then have the same port towards other ends
    /// (`tb->fastreuse == -1`).
    peer: Option<(TcpAddr, u16)>,
}

static BINDS: IrqSafeSpinLock<Vec<TcpBind>> = IrqSafeSpinLock::new(Vec::new());

impl TcpBind {
    fn is_of(&self, socket: &SocketFile) -> bool {
        core::ptr::eq(self.owner.as_ptr(), socket)
    }

    fn is_live(&self) -> bool {
        self.owner.strong_count() != 0
    }
}

impl Binding {
    /// `inet_bind_conflict`: whether `held` keeps a socket with this binding
    /// off its port. Two binds of one family overlap when their addresses are
    /// equal or either is the unspecified one, and their devices are the same
    /// or either has none. They still share the port when both set
    /// SO_REUSEPORT and have one uid, or both set SO_REUSEADDR and `held` does
    /// not listen.
    ///
    /// A bind that names its port has `named` set. Where the kernel picks the
    /// port, SO_REUSEPORT does not count, and SO_REUSEADDR does only with
    /// `relax` (`ip_autobind_reuse`).
    fn conflicts(&self, held: &TcpBind, named: bool, relax: bool) -> bool {
        let other = &held.binding;
        let overlap = self.ns == other.ns
            && self.addr.same_family(other.addr)
            && (self.addr == other.addr || self.addr.is_any() || other.addr.is_any())
            && (self.oif == 0 || other.oif == 0 || self.oif == other.oif);
        let reuseport = self.reuseport && other.reuseport && self.uid == other.uid;
        let shared = if self.reuseaddr && other.reuseaddr && !held.listening {
            named || (relax && !reuseport)
        } else {
            named && reuseport
        };
        overlap && !shared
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
        self: &Arc<Self>,
        addr: TcpAddr,
        port: u16,
        peer: Option<(TcpAddr, u16)>,
    ) -> Result<u16, SockError> {
        let ns = self.net_ns_id();
        let mut binds = BINDS.lock();
        let (binding, range) = {
            let o = self.options.lock();
            let binding = Binding {
                ns,
                addr,
                oif: o.bindtodevice_index,
                reuseaddr: o.reuseaddr,
                reuseport: o.reuseport,
                uid: self.sk_uid,
            };
            (binding, o.ext.ip_local_port_range)
        };
        binds.retain(TcpBind::is_live);
        let chosen = if port != 0 {
            let conflict = binds
                .iter()
                .any(|held| held.port == port && binding.conflicts(held, true, true));
            (!conflict).then_some(port)
        } else if let Some((dst, dport)) = peer {
            let mut taken = PortSet::default();
            for held in binds.iter().filter(|held| {
                held.binding.ns == ns
                    && (held.peer.is_none() || (held.binding.addr == addr && held.peer == peer))
            }) {
                taken.insert(held.port);
            }
            connect_port(ns, range, addr, dst, dport, |p| taken.contains(p))
        } else {
            let mut taken = PortSet::default();
            // What is taken still with `ip_autobind_reuse`.
            let mut kept = PortSet::default();
            for held in binds.iter().filter(|held| held.binding.ns == ns) {
                // The other family's ports are left out where Linux would
                // compare addresses that both can receive on.
                let other_family =
                    !addr.same_family(held.binding.addr) && (held.peer.is_none() || addr.is_any());
                if other_family || binding.conflicts(held, false, false) {
                    taken.insert(held.port);
                }
                if other_family || binding.conflicts(held, false, true) {
                    kept.insert(held.port);
                }
            }
            LocalPorts::of(ns, range).bind_port(binding.reuseaddr, |p, relax| {
                if relax {
                    kept.contains(p)
                } else {
                    taken.contains(p)
                }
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
            owner: Arc::downgrade(self),
            binding,
            port: chosen,
            named: port != 0,
            listening: false,
            peer,
        });
        Ok(chosen)
    }

    /// bind(2) of this TCP socket. Port 0 with IP_BIND_ADDRESS_NO_PORT binds
    /// the address and leaves the port to listen(2) or connect(2)
    /// (`__inet_bind`).
    pub(super) fn tcp_bind_port(
        self: &Arc<Self>,
        addr: TcpAddr,
        port: u16,
    ) -> Result<u16, SockError> {
        if port != 0 || !self.options.lock().ext.ip_bind_address_no_port {
            return self.tcp_claim_port(addr, port, None);
        }
        let mut binds = BINDS.lock();
        binds.retain(|held| held.is_live() && !held.is_of(self));
        binds.push(TcpBind {
            owner: Arc::downgrade(self),
            binding: Binding {
                ns: self.net_ns_id(),
                addr,
                oif: 0,
                reuseaddr: false,
                reuseport: false,
                uid: self.sk_uid,
            },
            port: 0,
            named: false,
            listening: false,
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

    pub(super) fn tcp_holds_port(&self) -> bool {
        BINDS.lock().iter().any(|held| held.is_of(self))
    }

    /// `inet_csk_listen_start` asks for the port once more, now that this
    /// socket is to listen: SO_REUSEADDR shares a port among sockets of which
    /// one listens, not two. False is EADDRINUSE.
    pub(super) fn tcp_start_listening(&self) -> bool {
        let mut binds = BINDS.lock();
        let Some(own) = binds.iter().position(|held| held.is_of(self)) else {
            return true;
        };
        let (binding, port) = (binds[own].binding, binds[own].port);
        let conflict = binds.iter().any(|held| {
            held.port == port
                && !held.is_of(self)
                && held.is_live()
                && binding.conflicts(held, true, true)
        });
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
        let mut binds = BINDS.lock();
        for held in binds.iter_mut().filter(|held| held.is_of(self)) {
            let o = self.options.lock();
            held.binding.oif = o.bindtodevice_index;
            held.binding.reuseaddr = o.reuseaddr;
            held.binding.reuseport = o.reuseport;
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
            held.peer.is_none() && (held.port != 0 || !held.binding.addr.is_any())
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
                pending: VecDeque::new(),
                listen_id: None,
                listening: false,
            },
            Some((TcpAddr::V6(addr), port)) => SocketState::Inet6Listener {
                addr,
                port,
                backlog: 0,
                pending: VecDeque::new(),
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
