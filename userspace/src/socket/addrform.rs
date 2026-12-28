// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/ipv6/ipv6_sockglue.c (do_ipv6_setsockopt,
// IPV6_ADDRFORM).
// Linux kernel credits: see LICENSES.md.

//! `IPV6_ADDRFORM`: an AF_INET6 socket that is connected to an IPv4 address
//! becomes an AF_INET one, for good.

use super::inet6_dgram::{mapped_v4, INET6_DGRAM_BOUND};
use super::inet_dgram::{DGRAM_TRUESIZE_OVERHEAD, INET_DGRAM_BOUND};
use super::*;

/// The IPv4 address in the v4-mapped `addr`. A socket has it for its peer only
/// without IPV6_V6ONLY, and EADDRNOTAVAIL is for one with an IPv6 peer.
fn in_inet(addr: &[u8; 16]) -> Result<u32, SockError> {
    let v4 = mapped_v4(addr).ok_or(SockError::AddrNotAvail)?;
    Ok(u32::from_be_bytes(v4))
}

impl SocketFile {
    /// `sk->sk_family`: what socket(2) was asked for, but AF_INET for an
    /// AF_INET6 socket that `IPV6_ADDRFORM` has changed.
    pub(crate) fn family(&self) -> u16 {
        if self.addrform.load(Ordering::Acquire) {
            AF_INET
        } else {
            self.domain
        }
    }

    /// `setsockopt(IPV6_ADDRFORM)` with AF_INET.
    #[inline(never)]
    pub(super) fn ipv6_addrform(&self) -> Result<(), SockError> {
        match self.kind {
            SOCK_DGRAM if self.is_udp() => {
                self.udp_cork_in_inet()?;
                self.udp_in_inet()?;
            }
            SOCK_STREAM if matches!(self.protocol, 0 | IPPROTO_TCP) => self.tcp_in_inet()?,
            _ => return Err(SockError::NoProtoOpt),
        }
        self.release_groups6();
        Ok(())
    }

    fn tcp_in_inet(&self) -> Result<(), SockError> {
        // `sk->sk_prot != &tcpv6_prot`.
        if self.has_ulp() || self.psock().is_some() {
            return Err(SockError::Busy);
        }
        if !self.tcp_established() {
            return Err(SockError::NotConnected);
        }
        let mut state = self.state.lock();
        let next = match &*state {
            SocketState::Inet6Wired {
                tcb_id,
                peer_addr,
                peer_port,
            } => {
                let peer_addr = in_inet(peer_addr)?;
                if let Some(tcb) = narf_net::tcp_stack::lookup_tcb(*tcb_id) {
                    tcb.lock().v4_mapped = false;
                }
                SocketState::InetWired {
                    tcb_id: *tcb_id,
                    peer_addr,
                    peer_port: *peer_port,
                }
            }
            SocketState::Inet6Connected {
                tx,
                rx,
                peer_addr,
                peer_port,
                local_addr,
                local_port,
            } => SocketState::InetConnected {
                tx: tx.clone(),
                rx: rx.clone(),
                peer_addr: in_inet(peer_addr)?,
                peer_port: *peer_port,
                local_addr: in_inet(local_addr)?,
                local_port: *local_port,
            },
            _ => return Err(SockError::NotConnected),
        };
        *state = next;
        self.tcp_bind_in_inet();
        self.addrform.store(true, Ordering::Release);
        drop(state);
        proc_sockets::now_inet(self);
        Ok(())
    }

    /// The datagram that this socket has corked goes to an IPv4 address, which
    /// it names as an AF_INET one does. EBUSY if that is an IPv6 one
    /// (`up->pending == AF_INET6`).
    fn udp_cork_in_inet(&self) -> Result<(), SockError> {
        let mut options = self.options.lock();
        if let Some(to) = &mut options.ext.udp_cork_addr {
            if let Ok((ip, port)) = inet6_sockaddr(to) {
                *to = make_sockaddr_in(in_inet(&ip).map_err(|_| SockError::Busy)?, port);
            }
        }
        Ok(())
    }

    /// Both tables stay locked until this socket has gone from the one to the
    /// other. They are taken in this order here, and nowhere else together. One
    /// that is being closed may have left the first: it gets into neither, see
    /// [`Self::inet6_dgram_unregister`].
    fn udp_in_inet(&self) -> Result<(), SockError> {
        // Dropped after the tables are released.
        let this = self.self_weak.upgrade().ok_or(SockError::NotConnected)?;
        let ns = self.net_ns_id();
        let mut inet6 = INET6_DGRAM_BOUND.lock();
        let mut inet = INET_DGRAM_BOUND.lock();
        let mut state = self.state.lock();
        let (local, peer, port) = match &*state {
            SocketState::Inet6Dgram {
                local_addr,
                local_port,
                peer: Some((peer, peer_port, _)),
                ..
            } => {
                let peer = (in_inet(peer)?, *peer_port);
                (in_inet(local_addr)?, peer, *local_port)
            }
            _ => return Err(SockError::NotConnected),
        };
        let mut emptied = false;
        let old = core::mem::replace(&mut *state, SocketState::Fresh);
        *state = match old {
            SocketState::Inet6Dgram {
                inbox,
                addr_locked,
                port_locked,
                mut rmem,
                ..
            } => {
                let had_data = !inbox.is_empty();
                let inbox = inbox_in_inet(inbox, &mut rmem);
                emptied = had_data && inbox.is_empty();
                SocketState::InetDgram {
                    local_addr: local,
                    local_port: port,
                    inbox,
                    peer: Some(peer),
                    addr_locked,
                    port_locked,
                    rmem,
                }
            }
            other => other,
        };
        // As a receive that empties the queue. One that is shut down stays
        // readable.
        if emptied && self.sk_shutdown() & inet_dgram::RCV_SHUTDOWN == 0 {
            self.dgram_readiness.set(0, narf_filesystem::POLL_IN);
        }
        inet_port::set_address(self, inet_port::BindAddr::V4(local));
        self.addrform.store(true, Ordering::Release);
        let bound = inet6
            .as_mut()
            .is_some_and(|map| inet_dgram::unhash(map, ns, port, self));
        if bound {
            inet_dgram::hash(inet.get_or_insert_with(BTreeMap::new), ns, port, &this);
        }
        Ok(())
    }
}

/// The datagrams that wait in `inbox`, as an AF_INET socket reads them. One that
/// came over IPv6, before the connect, has no name there and is dropped.
fn inbox_in_inet(inbox: VecDeque<DgramPacket6>, rmem: &mut UdpRmem) -> VecDeque<DgramPacket> {
    let mut kept = VecDeque::with_capacity(inbox.len());
    for packet in inbox {
        match (packet.inet4_rx, mapped_v4(&packet.peer_addr)) {
            (Some(rx), Some(peer)) => kept.push_back(DgramPacket {
                peer_unix: None,
                sender_cred: None,
                peer_addr: u32::from_be_bytes(peer),
                peer_port: packet.peer_port,
                payload: packet.payload,
                fds: Default::default(),
                _wmem: None,
                inet4_rx: Some(rx),
            }),
            _ => rmem.release(packet.payload.len() + DGRAM_TRUESIZE_OVERHEAD),
        }
    }
    kept
}
