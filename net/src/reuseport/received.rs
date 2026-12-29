// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/sock_reuseport.c (run_bpf_filter).
// Linux kernel credits: see LICENSES.md.

//! The headers of a packet as they were received, for the programs of `SO_REUSEPORT`
//! groups: `run_bpf_filter` gives a program the packet itself, whose headers it finds by
//! `SKF_LL_OFF` and `SKF_NET_OFF`.
//!
//! The protocol handlers get the transport header alone. While they run for a packet, its
//! headers are here for the CPU, as in [`crate::rx_headers`], but only while a group has a
//! program.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::IpAddr;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_lib::percpu::{current_cpu, MAX_CPUS};
use narf_lib::sync::IrqSafeSpinLock;

use super::Packet;
use crate::pkt::{EthHeader, ETH_HDR_LEN, IP_PROTO_TCP, IP_PROTO_UDP};
use crate::pkt_ipv6::IPV6_HDR_LEN;
use crate::raw_sock::SkFilter;

/// How many groups have a program. While none has, nobody asks for headers.
static PROGRAMS: AtomicUsize = AtomicUsize::new(0);

/// The program of a group (`reuse->prog`), counted while the group has it.
#[derive(Debug)]
pub(super) struct Installed(SkFilter);

impl Installed {
    pub(super) fn new(program: SkFilter) -> Self {
        PROGRAMS.fetch_add(1, Ordering::Relaxed);
        Self(program)
    }

    pub(super) fn program(&self) -> SkFilter {
        self.0.clone()
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        PROGRAMS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The headers of a packet.
#[derive(Clone, Debug)]
pub(crate) struct Headers {
    /// The link header, the IP header with its options or extension headers, and the header
    /// of the transport protocol.
    pub(super) bytes: Arc<[u8]>,
    /// Where the IP header begins: 0 for a device without link headers.
    pub(super) network: usize,
    /// Where the header of the transport protocol begins.
    transport: usize,
}

type LinkHeader = Option<[u8; ETH_HDR_LEN]>;

/// A value of each CPU for the time that it receives something.
type PerCpu<T> = [IrqSafeSpinLock<Option<T>>; MAX_CPUS];

/// The link header of the frame, `None` inside for a device that has none.
static LINK: PerCpu<LinkHeader> = [const { IrqSafeSpinLock::new(None) }; MAX_CPUS];

/// The headers of the packet that the protocol handlers run for.
static HEADERS: PerCpu<Headers> = [const { IrqSafeSpinLock::new(None) }; MAX_CPUS];

fn of_this_cpu<T: 'static>(all: &'static PerCpu<T>) -> &'static IrqSafeSpinLock<Option<T>> {
    &all[current_cpu().min(MAX_CPUS - 1)]
}

/// While alive, the CPU that made it has a value in one of the tables.
#[derive(Debug)]
pub(crate) struct Scope<T: 'static> {
    slot: &'static IrqSafeSpinLock<Option<T>>,
    before: Option<T>,
}

impl<T: 'static> Scope<T> {
    fn enter(all: &'static PerCpu<T>, value: T) -> Self {
        let slot = of_this_cpu(all);
        let before = slot.lock().replace(value);
        Self { slot, before }
    }
}

impl<T: 'static> Drop for Scope<T> {
    fn drop(&mut self) {
        let before = self.before.take();
        let value = core::mem::replace(&mut *self.slot.lock(), before);
        // Freed without the lock.
        drop(value);
    }
}

/// This CPU receives a frame with the link header `eth` from `device`. That of a tunnel
/// without a link layer is the stack's own and not of the packet.
#[must_use]
#[inline(never)]
pub(crate) fn frame(eth: &EthHeader, device: Option<&str>) -> Option<Scope<LinkHeader>> {
    if PROGRAMS.load(Ordering::Relaxed) == 0 {
        return None;
    }
    if device.is_some_and(crate::iface::flags::is_headerless) {
        return Some(Scope::enter(&LINK, None));
    }
    let mut link = [0; ETH_HDR_LEN];
    link[..6].copy_from_slice(&eth.dst);
    link[6..12].copy_from_slice(&eth.src);
    link[12..].copy_from_slice(&eth.ethertype.to_be_bytes());
    Some(Scope::enter(&LINK, Some(link)))
}

/// This CPU runs the handler of `protocol` for `packet`, an IP packet with the header of
/// that protocol at `transport`.
#[must_use]
#[inline(never)]
pub(crate) fn packet(packet: &[u8], transport: usize, protocol: u8) -> Option<Scope<Headers>> {
    if PROGRAMS.load(Ordering::Relaxed) == 0 {
        return None;
    }
    let header = packet.get(transport..)?;
    let len = match protocol {
        // `__tcp_hdrlen`.
        IP_PROTO_TCP => usize::from(*header.get(12)? >> 4) * 4,
        IP_PROTO_UDP => 8,
        _ => return None,
    };
    let headers = packet.get(..transport + len)?;
    let link = of_this_cpu(&LINK).lock().flatten();
    let link = link.as_ref().map_or(&[][..], |link| &link[..]);
    let mut bytes = Vec::with_capacity(link.len() + headers.len());
    bytes.extend_from_slice(link);
    bytes.extend_from_slice(headers);
    let received = Headers {
        bytes: bytes.into(),
        network: link.len(),
        transport: link.len() + transport,
    };
    Some(Scope::enter(&HEADERS, received))
}

/// The headers of the packet that this CPU runs the protocol handlers for, if that is
/// `packet` and not one that is delivered within the host meanwhile.
pub(super) fn headers_of(packet: &Packet<'_>) -> Option<Headers> {
    let headers = of_this_cpu(&HEADERS).lock().clone()?;
    headers.are_of(packet).then_some(headers)
}

impl Headers {
    /// Whether they have the addresses and ports of `packet`.
    fn are_of(&self, packet: &Packet<'_>) -> bool {
        let ip = &self.bytes[self.network..];
        let addresses = match (packet.src, packet.dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                ip[0] >> 4 == 4
                    && ip.get(12..20) == Some(&[src.octets(), dst.octets()].concat()[..])
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                ip[0] >> 4 == 6
                    && ip.get(8..IPV6_HDR_LEN) == Some(&[src.octets(), dst.octets()].concat()[..])
            }
            _ => false,
        };
        let ports = self.bytes.get(self.transport..self.transport + 4);
        addresses && ports.is_some() && ports == packet.header.get(..4)
    }
}
