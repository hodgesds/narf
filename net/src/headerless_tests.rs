// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/net/tun.c (tun_net_initialize), net/packet/af_packet.c
// (packet_rcv, packet_snd, packet_parse_headers).
// Linux kernel credits: see LICENSES.md.

//! Tests for devices of the type `ARPHRD_NONE`.

use alloc::vec::Vec;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::iface;
use crate::netlink_route::link_event_tests::heard;
use crate::netlink_route::{find_attr, IFLA_ADDRESS, IFLA_BROADCAST};
use crate::raw_sock::{
    self, PacketRecord, PacketSock, ARPHRD_ETHER, ARPHRD_NONE, ETH_P_ALL, PACKET_HOST,
    PACKET_OUTGOING, SOCK_DGRAM, SOCK_RAW,
};
use crate::tun_pi::{tun_detach, tun_read, tun_set_iff, TunCaller, IFF_NO_PI, IFF_TAP, IFF_TUN};

const DEV: &str = "hdrless0";
const EINVAL: i32 = 22;

fn no_group(_gid: u32) -> bool {
    false
}

fn create(kind: u16) -> Result<u64, &'static str> {
    let caller = TunCaller {
        net_ns_id: 0,
        net_admin: true,
        euid: 0,
        in_egroup: &no_group,
    };
    let made = tun_set_iff(DEV, kind | IFF_NO_PI, &caller);
    made.map(|(id, _)| id).map_err(|_| "no device")
}

/// An IPv4 packet that nothing else sends.
fn packet() -> Vec<u8> {
    let mut packet = alloc::vec![0u8; 28];
    packet[0] = 0x45;
    packet[3] = 28;
    packet[8] = 64;
    packet[9] = 253;
    packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
    packet[16..20].copy_from_slice(&[192, 0, 2, 2]);
    packet[20..].copy_from_slice(b"headless");
    packet
}

/// `struct sockaddr_ll` with a protocol, an interface and no address.
fn sockaddr(protocol: u16, ifindex: u32) -> [u8; 20] {
    let mut sll = [0u8; 20];
    sll[..2].copy_from_slice(&17u16.to_ne_bytes());
    sll[2..4].copy_from_slice(&protocol.to_be_bytes());
    sll[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    sll
}

struct Socks(Vec<alloc::sync::Arc<PacketSock>>);

impl Socks {
    fn open(ifindex: u32) -> Result<Self, &'static str> {
        let mut socks = Self(Vec::new());
        for kind in [SOCK_RAW, SOCK_DGRAM] {
            let sock = PacketSock::create(0, kind, 0, 212_992);
            socks.0.push(sock.clone());
            sock.bind(None, ifindex as i32, ETH_P_ALL.to_be())
                .map_err(|_| "a packet socket was not bound")?;
        }
        Ok(socks)
    }

    /// Whether each of `socks` has heard `packet` as `pkttype`.
    fn heard(socks: &[alloc::sync::Arc<PacketSock>], packet: &[u8], pkttype: u8) -> bool {
        let is_it = |record: &PacketRecord| {
            record.data == packet
                && record.origlen as usize == packet.len()
                && record.pkttype == pkttype
                && record.hatype == ARPHRD_NONE
                && (record.halen, record.addr, record.net_off) == (0, [0; 8], 0)
                && record.protocol == crate::pkt::ETHERTYPE_IPV4
        };
        socks.iter().all(|sock| {
            let mut records = core::iter::from_fn(|| sock.recv(false).ok());
            records.any(|record| is_it(&record))
        })
    }
}

impl Drop for Socks {
    fn drop(&mut self) {
        for sock in &self.0 {
            sock.release();
        }
    }
}

/// Linux: `tun_net_initialize` makes a tun device one of the type `ARPHRD_NONE`, with no
/// link-layer header and no address, and a tap device an Ethernet device. A link message
/// has the type, and an address only if the device has one.
fn smoke_headerless_link() -> TestResult {
    let shown = |kind| {
        let (made, messages) = heard(DEV, || create(kind));
        let dev = iface::lookup(DEV);
        if let Ok(id) = made {
            tun_detach(id);
        }
        let (dev, message) = (dev?, messages.first()?.clone());
        let has = |attr| find_attr(&message, 16, attr).is_some();
        let hatype = u16::from_ne_bytes([message[18], message[19]]);
        Some((
            dev.hatype() == hatype,
            hatype,
            dev.address().len(),
            has(IFLA_ADDRESS),
            has(IFLA_BROADCAST),
        ))
    };
    if shown(IFF_TUN) != Some((true, ARPHRD_NONE, 0, false, false)) {
        return TestResult::Fail("a tun device is an Ethernet device");
    }
    if shown(IFF_TAP) != Some((true, ARPHRD_ETHER, 6, true, true)) {
        return TestResult::Fail("a tap device is no Ethernet device");
    }
    TestResult::Pass
}
kernel_test_in!("net/headerless", smoke_headerless_link);

fn packets() -> Result<(), &'static str> {
    let id = create(IFF_TUN)?;
    let result = with_device(id);
    tun_detach(id);
    result
}

fn with_device(id: u64) -> Result<(), &'static str> {
    if !iface::set_link_state(DEV, true) {
        return Err("the device did not open");
    }
    let dev = iface::lookup(DEV).ok_or("the device is gone")?;
    let socks = Socks::open(dev.ifindex)?;
    let [raw, dgram] = &socks.0[..] else {
        return Err("there are not two sockets");
    };
    let packet = packet();

    // `packet_rcv`: the packet and nothing before it.
    let mut frame = Vec::from(dev.mac);
    frame.extend_from_slice(&[2, 0, 0, 0, 0, 1, 8, 0]);
    frame.extend_from_slice(&packet);
    raw_sock::netif_receive(&dev, &frame);
    if !Socks::heard(&socks.0, &packet, PACKET_HOST) {
        return Err("a packet socket does not get the packet as the device had it");
    }

    // `packet_snd`: what is sent is the packet, and its protocol is that of the
    // address, or for SOCK_RAW that of the packet.
    let taken = |packet: &[u8]| {
        let mut got = [0u8; 2048];
        let mut reads =
            core::iter::from_fn(|| tun_read(id, &mut got).ok().map(|n| got[..n].to_vec()));
        reads.any(|read| read == packet)
    };
    let to = |protocol| sockaddr(protocol, dev.ifindex);
    for (from, other, protocol) in [
        (raw, dgram, 0),
        (raw, dgram, ETH_P_ALL),
        (dgram, raw, crate::pkt::ETHERTYPE_IPV4),
    ] {
        if from.sendmsg(&packet, Some(&to(protocol))) != Ok(packet.len()) || !taken(&packet) {
            return Err("the device did not send the packet as it was");
        }
        if !Socks::heard(core::slice::from_ref(other), &packet, PACKET_OUTGOING) {
            return Err("another socket does not see the packet that was sent");
        }
    }
    // `dev_validate_header` asks for no header, but `skb->len` must not be 0.
    if raw.sendmsg(&[0x45], Some(&to(0))) != Ok(1) || !taken(&[0x45]) {
        return Err("a short packet was not sent");
    }
    if raw.sendmsg(&[], Some(&to(0))) != Err(EINVAL) {
        return Err("an empty packet was sent");
    }
    // `packet_getname`: `dev->addr_len` bytes of an address.
    let admin = crate::stack::kernel_admin(DEV).ok_or("nobody administers the device")?;
    if admin.set_mac([2, 0, 0, 0, 0, 9]).is_ok() {
        return Err("the device was given an address");
    }
    let (_, _, hatype, halen, address, _) = raw.getname();
    if (hatype, halen, address) != (ARPHRD_NONE, 0, [0; 6]) {
        return Err("getsockname shows an address");
    }
    Ok(())
}

/// Linux: packet sockets on a device without a link-layer header (`dev_has_header`) get
/// and send its packets as they are, with SOCK_RAW and with SOCK_DGRAM.
fn smoke_headerless_packet_sockets() -> TestResult {
    packets().map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
kernel_test_in!("net/headerless", smoke_headerless_packet_sockets);
