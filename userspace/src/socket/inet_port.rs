// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Cross-family UDP port reservations.
//!
//! IPv4 and IPv6 retain separate receive-demux tables, but Linux allocates
//! their ports from one effective bind space whenever an IPv6 socket can
//! also receive IPv4. In Linux both `udp_v4_get_port` and
//! `udp_v6_get_port` enter `udp_lib_get_port` (`net/ipv4/udp.c`), which holds
//! the common primary `udp_hslot::lock` across conflict scan and RCU hash
//! insertion, then briefly nests the secondary `hslot2->lock` in that fixed
//! order. NARF mirrors the atomic cross-family decision with this one
//! reservation lock. Family demux locks may call into it, but this module
//! never enters a family table, establishing the fixed order
//! `family table -> RESERVATIONS` and excluding an IPv4/IPv6 ABBA cycle.

use narf_net::local_ports::{LocalPorts, PortSet};

use super::*;

#[derive(Clone, Copy)]
pub(super) enum BindAddr {
    V4(u32),
    V6 { addr: [u8; 16], v6only: bool },
}

struct Reservation {
    net_ns_id: u64,
    port: u16,
    addr: BindAddr,
    reuseaddr: bool,
    reuseport: bool,
    uid: u32,
    owner: Weak<SocketFile>,
}

static RESERVATIONS: IrqSafeSpinLock<TcbChunks<Reservation>> =
    IrqSafeSpinLock::new(TcbChunks::new());

fn mapped_v4(addr: &[u8; 16]) -> Option<u32> {
    (addr[..10] == [0; 10] && addr[10..12] == [0xff, 0xff])
        .then(|| u32::from_be_bytes([addr[12], addr[13], addr[14], addr[15]]))
}

fn cross_family_overlap(a: BindAddr, b: BindAddr) -> bool {
    let (v4, v6) = match (a, b) {
        (BindAddr::V4(v4), BindAddr::V6 { addr, v6only })
        | (BindAddr::V6 { addr, v6only }, BindAddr::V4(v4)) => {
            if v6only {
                return false;
            }
            (v4, addr)
        }
        // Same-family conflicts remain owned by the existing family table.
        _ => return false,
    };
    if v6 == [0; 16] {
        return true;
    }
    mapped_v4(&v6).is_some_and(|mapped| v4 == 0 || mapped == 0 || mapped == v4)
}

/// What a bind of one socket is compared by.
struct Binding {
    net_ns_id: u64,
    addr: BindAddr,
    reuseaddr: bool,
    reuseport: bool,
    uid: u32,
}

impl Binding {
    fn of(sock: &SocketFile, addr: BindAddr) -> Self {
        let (reuseaddr, reuseport) = {
            let options = sock.options.lock();
            (options.reuseaddr, options.reuseport)
        };
        Self {
            net_ns_id: sock.net_ns_id(),
            addr,
            reuseaddr,
            reuseport,
            uid: sock.local_cred.lock().uid,
        }
    }

    /// Whether `entry` keeps this socket off its port.
    fn conflicts(&self, entry: &Reservation) -> bool {
        entry.net_ns_id == self.net_ns_id
            && cross_family_overlap(entry.addr, self.addr)
            && !(entry.reuseaddr && self.reuseaddr)
            && !(entry.reuseport && self.reuseport && entry.uid == self.uid)
    }
}

pub(super) fn reserve(sock: &Arc<SocketFile>, port: u16, addr: BindAddr) -> Result<(), SockError> {
    let binding = Binding::of(sock, addr);
    let mut reservations = RESERVATIONS.lock();
    reservations.retain(|entry| entry.owner.strong_count() != 0);
    if reservations
        .iter()
        .any(|entry| entry.port == port && binding.conflicts(entry))
    {
        return Err(SockError::AddrInUse);
    }
    reservations.push(Reservation {
        net_ns_id: binding.net_ns_id,
        port,
        addr,
        reuseaddr: binding.reuseaddr,
        reuseport: binding.reuseport,
        uid: binding.uid,
        owner: Arc::downgrade(sock),
    });
    Ok(())
}

/// The port of an unbound UDP socket (`udp_lib_get_port` with port 0): one
/// that is free in the socket's own family, says `taken`, and in the other,
/// reserved at once. `None` when there is none left.
pub(super) fn pick_and_reserve(
    sock: &Arc<SocketFile>,
    addr: BindAddr,
    mut taken: impl FnMut(u16) -> bool,
) -> Option<u16> {
    let binding = Binding::of(sock, addr);
    let ports = LocalPorts::of(
        binding.net_ns_id,
        sock.options.lock().ext.ip_local_port_range,
    );
    loop {
        // One pass over the reservations for the whole walk.
        let mut other_family = PortSet::default();
        for entry in RESERVATIONS.lock().iter() {
            if entry.owner.strong_count() != 0 && binding.conflicts(entry) {
                other_family.insert(entry.port);
            }
        }
        let port = ports.udp_port(|p| other_family.contains(p) || taken(p))?;
        // The other family can have come first since; look again then.
        if reserve(sock, port, addr).is_ok() {
            return Some(port);
        }
    }
}

pub(super) fn release(sock: &SocketFile, port: u16) {
    RESERVATIONS.lock().retain(|entry| {
        // Not upgraded: what is upgraded may be the last reference by the time it
        // is let go of, and a socket that goes takes this lock.
        entry.port != port || !core::ptr::eq(entry.owner.as_ptr(), sock)
    });
}
