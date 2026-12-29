// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/net/tun.c, drivers/net/tun_vnet.h,
// include/linux/virtio_net.h, net/ipv4/tcp_offload.c, net/ipv4/udp_offload.c,
// net/ipv6/udp_offload.c (v7.4).
// Linux kernel credits: see LICENSES.md.

//! What a tun device does with checksums and segmentation that are still to be
//! done, for its readers and its writers; and with `IFF_NAPI`, the carrier and
//! files that give their queue up.

use alloc::{sync::Arc, vec, vec::Vec};
use narf_kernel_test::{kernel_test_in, TestResult};

use crate::gso::{complete_checksum, headers_at, headers_of, PartialCsum};
use crate::pkt::{
    ip_checksum, ones_complement_sum, ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETH_HDR_LEN, IP_PROTO_TCP,
    IP_PROTO_UDP,
};
use crate::tun_pi::*;
use crate::vnet_hdr::{
    VnetHdr, F_DATA_VALID, F_NEEDS_CSUM, GSO_ECN, GSO_TCPV4, GSO_TCPV6, GSO_UDP_L4, HDR_LEN,
    TUNNEL_HDR_LEN,
};
use crate::{iface, raw_sock, TxMeta};

const EPERM: i32 = 1;
const EIO: i32 = 5;
const EAGAIN: i32 = 11;
const EBUSY: i32 = 16;
const EINVAL: i32 = 22;
const EMSGSIZE: i32 = 90;

pub(crate) const FROM: [u8; 6] = [2, 0, 0, 0, 0x76, 1];
pub(crate) const TO: [u8; 6] = [2, 0, 0, 0, 0x76, 2];
pub(crate) const TAP: u16 = IFF_TAP | IFF_NO_PI | IFF_VNET_HDR;
const CWR: u8 = 0x80;
pub(crate) const ACK_PSH: u8 = 0x18;
/// Longer than any packet with its header.
pub(crate) const ANY: usize = 70_000;

pub(crate) fn admin() -> TunCaller<'static> {
    TunCaller {
        net_ns_id: 0,
        net_admin: true,
        init_net_admin: true,
        euid: 0,
        in_egroup: &|_| false,
        ifindex: 0,
        fasync: None,
    }
}

/// `read` of the next packet into a buffer of `max` bytes.
pub(crate) fn tun_recv(file: u64, max: usize) -> Result<Vec<u8>, i32> {
    let mut buf = vec![0xaa; max];
    let len = tun_read(file, &mut buf)?;
    buf.truncate(len);
    Ok(buf)
}

pub(crate) fn attach(name: &str, flags: u16) -> Result<u64, &'static str> {
    tun_set_iff(name, flags, &admin())
        .map(|(file, _)| file)
        .map_err(|_| "TUNSETIFF")
}

pub(crate) fn with(names: &[&str], case: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    let result = case();
    for name in names {
        let _ = tun_delete(name);
    }
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

pub(crate) fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|n| (n / 3) as u8).collect()
}

/// An IP packet with `len` bytes of payload whose checksum is still to be done.
pub(crate) fn ip_packet(v6: bool, proto: u8, flags: u8, len: usize) -> Vec<u8> {
    let mut l4 = if proto == IP_PROTO_TCP {
        vec![
            3, 232, 7, 208, 1, 2, 3, 4, 0, 0, 0, 1, 0x50, flags, 4, 0, 0, 0, 0, 0,
        ]
    } else {
        let mut udp = vec![3, 232, 7, 208, 0, 0, 0, 0];
        udp[4..6].copy_from_slice(&((8 + len) as u16).to_be_bytes());
        udp
    };
    let field = if proto == IP_PROTO_TCP { 16 } else { 6 };
    l4.extend_from_slice(&payload(len));
    let l4_len = (l4.len() as u16).to_be_bytes();
    let mut ip = if v6 {
        let mut ip = vec![0u8; 40];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&l4_len);
        (ip[6], ip[7]) = (proto, 64);
        (ip[8], ip[23]) = (0xfd, 1);
        (ip[24], ip[39]) = (0xfd, 2);
        ip
    } else {
        let total = (20 + l4.len()) as u16;
        let mut ip = vec![0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0, 64, proto, 0, 0];
        ip.extend_from_slice(&[198, 51, 100, 1, 198, 51, 100, 2]);
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        let sum = ip_checksum(&ip);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        ip
    };
    let mut pseudo = ip[if v6 { 8 } else { 12 }..].to_vec();
    pseudo.extend_from_slice(&[0, proto, l4_len[0], l4_len[1]]);
    l4[field..field + 2].copy_from_slice(&ones_complement_sum(&pseudo).to_be_bytes());
    ip.extend_from_slice(&l4);
    ip
}

pub(crate) fn ethernet(v6: bool, ip: &[u8]) -> Vec<u8> {
    let ethertype = if v6 { ETHERTYPE_IPV6 } else { ETHERTYPE_IPV4 };
    [&TO[..], &FROM, &ethertype.to_be_bytes(), ip].concat()
}

pub(crate) fn frame(v6: bool, proto: u8, flags: u8, len: usize) -> Vec<u8> {
    ethernet(v6, &ip_packet(v6, proto, flags, len))
}

/// Whether the lengths and checksums of a packet are right, and its payload.
pub(crate) fn sound(packet: &[u8], l3: usize, protocol: u16) -> Option<&[u8]> {
    let at = headers_at(packet, l3, protocol)?;
    let (ip, l4) = (&packet[at.l3..], &packet[at.l4..]);
    let len = l4.len() as u16;
    let (addresses, whole) = if at.v6 {
        let whole = ip[4..6] == ((ip.len() - 40) as u16).to_be_bytes();
        (&ip[8..40], whole)
    } else {
        let header = &packet[at.l3..at.l4];
        let whole = ip[2..4] == (ip.len() as u16).to_be_bytes() && ip_checksum(header) == 0;
        (&ip[12..20], whole)
    };
    let mut sum = addresses.to_vec();
    sum.extend_from_slice(&[0, at.proto]);
    sum.extend_from_slice(&len.to_be_bytes());
    sum.extend_from_slice(l4);
    let header = if at.proto == IP_PROTO_TCP { 20 } else { 8 };
    let whole = whole && (header == 20 || l4[4..6] == len.to_be_bytes());
    (whole && ip_checksum(&sum) == 0).then_some(&l4[header..])
}

pub(crate) fn sound_frame(frame: &[u8]) -> Option<&[u8]> {
    sound(frame, ETH_HDR_LEN, raw_sock::tx_protocol(frame))
}

/// Where the frame inside a frame from [`in_vxlan`] starts: past its headers,
/// the UDP header at 34 and VXLAN's.
pub(crate) const INNER: usize = ETH_HDR_LEN + 20 + 8 + 8;

/// `inner` in a VXLAN tunnel, whose UDP header has no checksum yet.
pub(crate) fn in_vxlan(inner: &[u8]) -> Vec<u8> {
    let mut outer = frame(false, IP_PROTO_UDP, 0, 8 + inner.len());
    outer.truncate(INNER);
    outer[40..42].fill(0);
    outer.extend_from_slice(inner);
    outer
}

/// The header for a frame from [`frame`] with everything left to do.
pub(crate) fn header(frame: &[u8], gso_type: u8, gso_size: u16) -> VnetHdr {
    let Some(at) = headers_of(frame) else {
        return VnetHdr::default();
    };
    let (csum_offset, l4_len) = match at.proto {
        IP_PROTO_TCP => (16, 20),
        _ => (6, 8),
    };
    VnetHdr {
        flags: F_NEEDS_CSUM,
        gso_type,
        hdr_len: (at.l4 + l4_len) as u16,
        gso_size,
        csum_start: at.l4 as u16,
        csum_offset,
        ..VnetHdr::default()
    }
}

/// The packets that wait for the file.
pub(crate) fn read_all(file: u64) -> Vec<Vec<u8>> {
    core::iter::from_fn(|| tun_recv(file, ANY).ok()).collect()
}

/// What `case` has the stack receive from [`FROM`] on the device `name`.
pub(crate) fn received(
    name: &str,
    case: impl FnOnce() -> Result<(), &'static str>,
) -> Result<Vec<Vec<u8>>, &'static str> {
    if !iface::set_link_state(name, true) {
        return Err("the device did not come up");
    }
    let index = iface::ifindex_of(name).ok_or("no device")?;
    let sock = raw_sock::PacketSock::create(0, raw_sock::SOCK_RAW, 0, 1 << 22);
    let result = sock
        .bind(None, index as i32, raw_sock::ETH_P_ALL.to_be())
        .map_err(|_| "bind")
        .and_then(|()| case());
    let mut frames = Vec::new();
    while let Ok(record) = sock.recv(false) {
        if record.data.get(6..12) == Some(&FROM[..]) {
            frames.push(record.data.to_vec());
        }
    }
    sock.release();
    result.map(|()| frames)
}

/// A reader is given what it said that it can do, with the header that says so,
/// and whole segments with their checksums otherwise.
fn smoke_tun_reader_offloads() -> TestResult {
    const NAME: &str = "tunvnet0";
    with(&[NAME], || {
        let file = attach(NAME, TAP)?;
        let send = |frame: &[u8], meta: TxMeta| -> Result<Vec<Vec<u8>>, &'static str> {
            let dev = iface::lookup(NAME).ok_or("no device")?;
            dev.xmit_meta(frame, meta)
                .map_err(|()| "the frame was dropped")?;
            Ok(read_all(file))
        };
        let tso = TxMeta::with_tso(1000);
        let sum = TxMeta::with_csum(crate::L4CsumKind::Tcp);
        let big = frame(false, IP_PROTO_TCP, ACK_PSH, 2500);
        let small = frame(false, IP_PROTO_TCP, ACK_PSH, 100);

        // Nothing was said.
        let got = send(&big, tso)?;
        let parts: Option<Vec<&[u8]>> = got.iter().map(|p| sound_frame(&p[HDR_LEN..])).collect();
        if got.len() != 3
            || got.iter().any(|p| p[..HDR_LEN] != [0; HDR_LEN])
            || parts.map(|parts| parts.concat()) != Some(payload(2500))
        {
            return Err("a reader without offloads did not get whole segments");
        }
        let got = send(&small, sum)?;
        if got.len() != 1
            || got[0][..HDR_LEN] != [0; HDR_LEN]
            || sound_frame(&got[0][HDR_LEN..]) != Some(&payload(100)[..])
        {
            return Err("a reader without TUN_F_CSUM was left a checksum");
        }

        let caps = || iface::lookup(NAME).map(|dev| dev.offloads);
        if tun_set_offload(file, TUN_F_CSUM | TUN_F_TSO4) != Ok(())
            || !caps().is_some_and(|caps| caps.tx_checksum && caps.max_tso_bytes != 0)
        {
            return Err("TUNSETOFFLOAD did not reach the stack");
        }
        let whole = |frame: &[u8], gso_type: u8, size: u16| {
            let hdr = header(frame, gso_type, size).encode(true);
            vec![[&hdr[..], frame].concat()]
        };
        if send(&big, tso)? != whole(&big, GSO_TCPV4, 1000) {
            return Err("a reader with TUN_F_TSO4 did not get the frame and its header");
        }
        // What fits one segment is none (`skb_is_gso`), and has no hdr_len.
        let mut hdr = header(&small, 0, 0);
        hdr.hdr_len = 0;
        if send(&small, tso)? != vec![[&hdr.encode(true)[..], &small].concat()] {
            return Err("a frame of one segment");
        }
        // It did not ask for these.
        let big6 = frame(true, IP_PROTO_TCP, ACK_PSH, 2500);
        let marked = frame(false, IP_PROTO_TCP, ACK_PSH | CWR, 2500);
        let cut = send(&marked, tso)?;
        let flags: Vec<u8> = cut.iter().map(|p| p[HDR_LEN + 34 + 13]).collect();
        if flags != [0x10 | CWR, 0x10, 0x18]
            || cut.iter().any(|p| sound_frame(&p[HDR_LEN..]).is_none())
        {
            return Err("CWR is not on the first segment alone, or PSH on the last");
        }
        if send(&big6, tso)?.len() != 3 {
            return Err("an IPv6 frame for a reader of IPv4 ones was not cut");
        }
        let all = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN;
        if tun_set_offload(file, all) != Ok(())
            || send(&big6, tso)? != whole(&big6, GSO_TCPV6, 1000)
            || send(&marked, tso)? != whole(&marked, GSO_TCPV4 | GSO_ECN, 1000)
        {
            return Err("TUN_F_TSO6 or TUN_F_TSO_ECN");
        }
        // A tag that the device is to insert moves what the header counts.
        let tagged = TxMeta {
            vlan_tag: Some(5),
            ..sum
        };
        let mut hdr = header(&small, 0, 0);
        (hdr.hdr_len, hdr.csum_start) = (0, hdr.csum_start + 4);
        let with_tag = crate::vlan_reinsert(&small, 5);
        if send(&small, tagged)? != vec![[&hdr.encode(true)[..], &with_tag].concat()] {
            return Err("a frame with a VLAN tag");
        }
        // The program that cuts a frame cuts what is left to do for it.
        if tun_set_offload(file, 0) != Ok(()) || caps() != Some(Default::default()) {
            return Err("TUNSETOFFLOAD(0) did not take the offloads back");
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_reader_offloads);

/// `set_offload`: every bit is known and has what it needs, or -EINVAL.
fn smoke_tun_offload_bits() -> TestResult {
    const NAME: &str = "tunvnet1";
    with(&[NAME], || {
        let file = attach(NAME, TAP)?;
        let tunnels = TUN_F_UDP_TUNNEL_GSO | TUN_F_UDP_TUNNEL_GSO_CSUM;
        let good = [
            0,
            TUN_F_CSUM,
            TUN_F_CSUM | TUN_F_UFO,
            TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO_ECN,
            TUN_F_CSUM | TUN_F_USO4 | TUN_F_USO6,
            TUN_F_CSUM | TUN_F_TSO6 | tunnels,
        ];
        let bad = [
            TUN_F_TSO4,
            TUN_F_CSUM | TUN_F_TSO_ECN,
            TUN_F_CSUM | TUN_F_USO4,
            TUN_F_CSUM | tunnels,
            TUN_F_CSUM | TUN_F_TSO4 | TUN_F_UDP_TUNNEL_GSO_CSUM,
            TUN_F_CSUM | 0x200,
            1 << 40,
        ];
        if good
            .iter()
            .any(|bits| tun_set_offload(file, *bits) != Ok(()))
        {
            return Err("offloads that go together were refused");
        }
        if bad
            .iter()
            .any(|bits| tun_set_offload(file, *bits) != Err(EINVAL))
        {
            return Err("offloads that are unknown or lack another were taken");
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_offload_bits);

/// The length and byte order of the header, and buffers that are too short.
fn smoke_tun_header_layout() -> TestResult {
    const NAME: &str = "tunvnet2";
    const TUN: &str = "tunvnet3";
    with(&[NAME, TUN], || {
        let file = attach(NAME, TAP)?;
        let size = |size| tun_set_vnet(file, TUNSETVNETHDRSZ, size);
        for bad in [-1, 0, HDR_LEN as i32 - 1] {
            if size(bad) != Err(EINVAL) {
                return Err("a header length that cannot be was taken");
            }
        }
        if tun_get_vnet(file, TUNGETVNETHDRSZ) != Ok(HDR_LEN as i32)
            || size(i32::MAX) != Ok(())
            || tun_get_vnet(file, TUNGETVNETHDRSZ) != Ok(i32::MAX)
            || size(12) != Ok(())
        {
            return Err("TUNGETVNETHDRSZ or TUNSETVNETHDRSZ");
        }
        let small = frame(false, IP_PROTO_TCP, ACK_PSH, 100);
        let send = || {
            let dev = iface::lookup(NAME).ok_or("no device")?;
            dev.xmit_meta(&small, TxMeta::with_csum(crate::L4CsumKind::Tcp))
                .map_err(|()| "the frame was dropped")
        };
        tun_set_offload(file, TUN_F_CSUM).map_err(|_| "TUNSETOFFLOAD")?;
        let mut hdr = header(&small, 0, 0);
        hdr.hdr_len = 0;
        // Big-endian only if that is asked for and little-endian is not.
        for (le, be, little) in [(0, 0, true), (0, 1, false), (1, 1, true), (1, 0, true)] {
            if tun_set_vnet(file, TUNSETVNETLE, le) != Ok(())
                || tun_set_vnet(file, TUNSETVNETBE, be) != Ok(())
                || tun_get_vnet(file, TUNGETVNETLE) != Ok(le)
                || tun_get_vnet(file, TUNGETVNETBE) != Ok(be)
            {
                return Err("TUNSETVNETLE or TUNSETVNETBE");
            }
            send()?;
            let want = [&hdr.encode(little)[..], &[0, 0], &small].concat();
            if tun_recv(file, ANY) != Ok(want) {
                return Err("a header of 12 bytes, or its byte order");
            }
        }
        send()?;
        send()?;
        if tun_recv(file, 0) != Ok(Vec::new())
            || tun_recv(file, 11) != Err(EINVAL)
            || tun_recv(file, 20).map(|packet| packet.len()) != Ok(20)
            || tun_recv(file, ANY) != Err(EAGAIN)
        {
            return Err("a buffer that is too short");
        }

        let tun = attach(TUN, IFF_TUN | IFF_VNET_HDR)?;
        let dev = iface::lookup(TUN).ok_or("no device")?;
        for (max, flags) in [(ANY, 0), (40, TUN_PKT_STRIP)] {
            dev.xmit(&small).map_err(|()| "the packet was dropped")?;
            let got = tun_recv(tun, max).map_err(|_| "no packet")?;
            let pi = PacketInfo {
                flags,
                proto: ETHERTYPE_IPV4,
            };
            let want = [&pi.encode()[..], &[0; HDR_LEN], &small[ETH_HDR_LEN..]].concat();
            if got[..] != want[..want.len().min(max)] {
                return Err("struct tun_pi before the header, or its TUN_PKT_STRIP");
            }
        }
        dev.xmit(&small).map_err(|()| "the packet was dropped")?;
        if tun_recv(tun, 3) != Err(EINVAL) || tun_recv(tun, ANY) != Err(EAGAIN) {
            return Err("a buffer without room for struct tun_pi");
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_header_layout);

/// `virtio_net_hdr_to_skb`: a header that does not fit its packet is -EINVAL,
/// and nothing of the packet reaches the stack.
fn smoke_tun_writer_headers_are_checked() -> TestResult {
    const NAME: &str = "tunvnet4";
    with(&[NAME], || {
        let file = attach(NAME, TAP)?;
        let tcp = frame(false, IP_PROTO_TCP, ACK_PSH, 2500);
        let udp = frame(false, IP_PROTO_UDP, 0, 2500);
        let good = header(&tcp, GSO_TCPV4, 1000);
        let uso = header(&udp, GSO_UDP_L4, 1000);
        let bare = VnetHdr { flags: 0, ..good };
        let end = tcp.len() as u16;
        let bad: &[(&str, &[u8], VnetHdr)] = &[
            (
                "no size",
                &tcp,
                VnetHdr {
                    gso_size: 0,
                    ..good
                },
            ),
            (
                "GSO_BY_FRAGS",
                &tcp,
                VnetHdr {
                    gso_size: 0xffff,
                    ..good
                },
            ),
            (
                "a kind that is none",
                &tcp,
                VnetHdr {
                    gso_type: 2,
                    ..good
                },
            ),
            (
                "ECN of nothing",
                &tcp,
                VnetHdr {
                    gso_type: GSO_ECN,
                    ..good
                },
            ),
            (
                "hdr_len past the end",
                &tcp,
                VnetHdr {
                    hdr_len: end + 1,
                    ..good
                },
            ),
            (
                "hdr_len in the link header",
                &tcp,
                VnetHdr { hdr_len: 8, ..bare },
            ),
            (
                "a checksum past the end",
                &tcp,
                VnetHdr {
                    csum_start: end,
                    ..good
                },
            ),
            (
                "a checksum that wraps",
                &tcp,
                VnetHdr {
                    csum_start: 0xffff,
                    csum_offset: 0xffff,
                    ..good
                },
            ),
            (
                "a checksum in the link header",
                &tcp,
                VnetHdr {
                    csum_start: 10,
                    ..good
                },
            ),
            (
                "another field than TCP's",
                &tcp,
                VnetHdr {
                    csum_offset: 6,
                    ..good
                },
            ),
            (
                "IPv6 of an IPv4 packet",
                &tcp,
                VnetHdr {
                    gso_type: GSO_TCPV6,
                    ..bare
                },
            ),
            (
                "UDP of a TCP packet",
                &tcp,
                VnetHdr {
                    gso_type: 3,
                    ..bare
                },
            ),
            ("USO without a checksum", &udp, VnetHdr { flags: 0, ..uso }),
            (
                "USO with ECN",
                &udp,
                VnetHdr {
                    gso_type: GSO_UDP_L4 | GSO_ECN,
                    ..uso
                },
            ),
            (
                "more than 128 datagrams",
                &udp,
                VnetHdr {
                    gso_size: 19,
                    ..uso
                },
            ),
            (
                "a tunnel in a short header",
                &tcp,
                VnetHdr {
                    gso_type: GSO_TCPV4 | 0x20,
                    ..good
                },
            ),
        ];
        let frames = received(NAME, || {
            for &(what, frame, hdr) in bad {
                let packet = [&hdr.encode(true)[..], frame].concat();
                if tun_write(file, &packet) != Err(EINVAL) {
                    return Err(what);
                }
            }
            for short in [0, HDR_LEN - 1, HDR_LEN, HDR_LEN + ETH_HDR_LEN - 1] {
                if tun_write(file, &vec![0; short]) != Err(EINVAL) {
                    return Err("a write without a whole header and link header");
                }
            }
            if tun_write(file, &vec![0; HDR_LEN + 65_535 + 23]) != Err(EMSGSIZE) {
                return Err("a frame that no packet can be");
            }
            Ok(())
        })?;
        if !frames.is_empty() {
            return Err("a frame with a header that was refused was received");
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_writer_headers_are_checked);

/// What a writer leaves to be done is done before the stack has the packet.
fn smoke_tun_writer_offloads() -> TestResult {
    const NAME: &str = "tunvnet5";
    with(&[NAME], || {
        let file = attach(NAME, TAP)?;
        let write = |frame: &[u8], hdr: VnetHdr| {
            let packet = [&hdr.encode(true)[..], frame].concat();
            received(NAME, || match tun_write(file, &packet) {
                Ok(len) if len == packet.len() => Ok(()),
                _ => Err("a packet with a good header was refused"),
            })
        };
        let whole = |frames: &[Vec<u8>], count: usize, len: usize| {
            let parts: Option<Vec<&[u8]>> = frames.iter().map(|f| sound_frame(f)).collect();
            frames.len() == count && parts.map(|parts| parts.concat()) == Some(payload(len))
        };

        let small = frame(false, IP_PROTO_TCP, ACK_PSH, 101);
        if !whole(&write(&small, header(&small, 0, 0))?, 1, 101) {
            return Err("a checksum was not completed");
        }
        for (v6, proto, gso_type) in [
            (false, IP_PROTO_TCP, GSO_TCPV4),
            (true, IP_PROTO_TCP, GSO_TCPV6),
            (false, IP_PROTO_UDP, GSO_UDP_L4),
            (true, IP_PROTO_UDP, GSO_UDP_L4),
        ] {
            let big = frame(v6, proto, ACK_PSH, 2500);
            let hdr = header(&big, gso_type, 1000);
            if !whole(&write(&big, hdr)?, 3, 2500) {
                return Err("a packet was not cut into whole segments");
            }
            // TCP does not have to say where its header is.
            let bare = VnetHdr { flags: 0, ..hdr };
            if proto == IP_PROTO_TCP && !whole(&write(&big, bare)?, 3, 2500) {
                return Err("a packet without VIRTIO_NET_HDR_F_NEEDS_CSUM");
            }
        }
        // The segments are apart, and one ID follows the other.
        let big = frame(false, IP_PROTO_TCP, ACK_PSH, 2500);
        let frames = write(&big, header(&big, GSO_TCPV4, 1000))?;
        let fields = frames
            .iter()
            .map(|f| (f[18..20].to_vec(), f[38..42].to_vec()));
        let want = (0..3u32).map(|n| {
            let seq = 0x0102_0304 + n * 1000;
            (
                (0x1234 + n as u16).to_be_bytes().to_vec(),
                seq.to_be_bytes().to_vec(),
            )
        });
        if !fields.eq(want) {
            return Err("the sequence numbers or the IPv4 IDs");
        }
        // A wrong IP header stays wrong for all of it.
        let mut wrong = big.clone();
        wrong[24] ^= 1;
        if !write(&wrong, header(&big, GSO_TCPV4, 1000))?.is_empty() {
            return Err("a wrong IP header checksum was made right");
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_writer_offloads);

/// `VIRTIO_NET_HDR_GSO_UDP`: one datagram, in IP fragments.
fn smoke_tun_writer_udp_fragments() -> TestResult {
    const NAME: &str = "tunvnet6";
    with(&[NAME], || {
        let file = attach(NAME, TAP)?;
        for v6 in [false, true] {
            let big = frame(v6, IP_PROTO_UDP, 0, 2500);
            let packet = [&header(&big, 3, 1001).encode(true)[..], &big].concat();
            let frames = received(NAME, || {
                tun_write(file, &packet)
                    .map(|_| ())
                    .map_err(|_| "UFO was refused")
            })?;
            let l3_len = if v6 { 40 } else { 20 };
            let mut datagram = Vec::new();
            for (n, frame) in frames.iter().enumerate() {
                let ip = &frame[ETH_HDR_LEN..];
                let (word, header) = if v6 {
                    if (ip[6], ip[40]) != (44, IP_PROTO_UDP) || ip[44..48] != frames[0][58..62] {
                        return Err("the fragment header");
                    }
                    (u16::from_be_bytes([ip[42], ip[43]]), l3_len + 8)
                } else {
                    if ip_checksum(&ip[..20]) != 0 || ip[4..6] != [0x12, 0x34] {
                        return Err("the IPv4 header of a fragment");
                    }
                    let word = u16::from_be_bytes([ip[6], ip[7]]);
                    (((word & 0x1fff) << 3) | (word >> 13), header_len(ip))
                };
                let more = u16::from(n + 1 != frames.len());
                if usize::from(word & !7) != datagram.len() || word & 7 != more {
                    return Err("the offset of a fragment, or whether more follow");
                }
                datagram.extend_from_slice(&ip[header..]);
            }
            let mut again = big[..ETH_HDR_LEN + l3_len].to_vec();
            again.extend_from_slice(&datagram);
            if frames.len() != 3 || sound_frame(&again) != Some(&payload(2500)[..]) {
                return Err("the fragments are not the datagram with its checksum");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_writer_udp_fragments);

fn header_len(ip: &[u8]) -> usize {
    usize::from(ip[0] & 0x0f) * 4
}

/// `VIRTIO_NET_HDR_GSO_UDP_TUNNEL_IPV4`: TCP in VXLAN, with and without a
/// checksum on the outside, and offsets that do not fit the frame.
fn smoke_tun_writer_udp_tunnel() -> TestResult {
    const NAME: &str = "tunvnet7";
    with(&[NAME], || {
        let file = attach(NAME, TAP)?;
        tun_set_vnet(file, TUNSETVNETHDRSZ, TUNNEL_HDR_LEN as i32)
            .map_err(|_| "TUNSETVNETHDRSZ")?;
        let inner = frame(false, IP_PROTO_TCP, ACK_PSH, 2500);
        let outer = in_vxlan(&inner);
        let hdr = |flags: u8, outer_th: u16, inner_nh: u16| {
            let inner = header(&inner, GSO_TCPV4 | 0x20, 1000);
            let hdr = VnetHdr {
                flags: F_NEEDS_CSUM | flags,
                hdr_len: inner.hdr_len + INNER as u16,
                csum_start: inner.csum_start + INNER as u16,
                ..inner
            };
            let mut raw = [0u8; TUNNEL_HDR_LEN];
            raw[..HDR_LEN].copy_from_slice(&hdr.encode(true));
            raw[20..22].copy_from_slice(&outer_th.to_le_bytes());
            raw[22..].copy_from_slice(&inner_nh.to_le_bytes());
            [&raw[..], &outer].concat()
        };
        let nh = (INNER + ETH_HDR_LEN) as u16;
        for (flags, summed) in [(8, true), (0, false)] {
            let packet = hdr(flags, 34, nh);
            let frames = received(NAME, || {
                tun_write(file, &packet)
                    .map(|_| ())
                    .map_err(|_| "a tunnel was refused")
            })?;
            let parts: Option<Vec<&[u8]>> = frames
                .iter()
                .map(|f| sound_frame(f.get(INNER..)?))
                .collect();
            if frames.len() != 3 || parts.map(|parts| parts.concat()) != Some(payload(2500)) {
                return Err("the inner segments");
            }
            for frame in &frames {
                let len = (frame.len() - 34) as u16;
                let sound = if summed {
                    sound_frame(frame).is_some()
                } else {
                    frame[38..40] == len.to_be_bytes()
                        && frame[40..42] == [0, 0]
                        && ip_checksum(&frame[14..34]) == 0
                };
                if !sound {
                    return Err("the outer headers of a segment");
                }
            }
        }
        for (outer_th, inner_nh) in [(33, nh), (38, nh), (34, 41), (34, nh + 1), (0, 0)] {
            if tun_write(file, &hdr(8, outer_th, inner_nh)) != Err(EINVAL) {
                return Err("offsets of a tunnel that is not there were taken");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_writer_udp_tunnel);

/// `IFF_NAPI`: GRO makes one packet of the segments again. `IFF_NAPI_FRAGS`:
/// who may, and the layout of a write.
fn smoke_tun_napi() -> TestResult {
    const NAME: &str = "tunvnet8";
    const FRAGS: &str = "tunvnet9";
    with(&[NAME, FRAGS], || {
        let napi = TAP | IFF_NAPI;
        let file = attach(NAME, napi)?;
        let big = frame(false, IP_PROTO_TCP, ACK_PSH, 2500);
        let packet = [&header(&big, GSO_TCPV4, 1000).encode(true)[..], &big].concat();
        let write = || {
            received(NAME, || {
                tun_write(file, &packet).map(|_| ()).map_err(|_| "write")
            })
        };
        let frames = write()?;
        if frames.len() != 1 || sound_frame(&frames[0]) != Some(&payload(2500)[..]) {
            return Err("GRO did not merge what a file with IFF_NAPI wrote");
        }
        if !iface::set_software_gro(NAME, false) || write()?.len() != 3 {
            return Err("GRO merged on a device that has it turned off");
        }

        let nobody = TunCaller {
            init_net_admin: false,
            ..admin()
        };
        let frags = napi | IFF_NAPI_FRAGS;
        if tun_set_iff(FRAGS, frags, &nobody).err() != Some(EPERM)
            || tun_set_iff(FRAGS, frags & !IFF_NAPI, &admin()).err() != Some(EINVAL)
            || tun_set_iff(FRAGS, IFF_TUN | IFF_NAPI | IFF_NAPI_FRAGS, &admin()).err()
                != Some(EINVAL)
        {
            return Err("IFF_NAPI_FRAGS without CAP_NET_ADMIN, IFF_NAPI or IFF_TAP");
        }
        let file = attach(FRAGS, frags)?;
        let gap = tun_write_layout(file).map_err(|_| "no layout")?;
        if gap != (HDR_LEN, 0) {
            return Err("a header of ten bytes has a part that means nothing");
        }
        let parts = |parts: &[usize]| {
            let len = parts.iter().sum::<usize>() - HDR_LEN;
            let mut packet = vec![0u8; HDR_LEN];
            packet.extend_from_slice(&[&TO[..], &FROM, &[0x88, 0xb5]].concat());
            packet.resize(HDR_LEN + len, 0);
            tun_write_parts(file, gap, &packet, parts)
        };
        let mut many = vec![HDR_LEN, 60];
        many.resize(2 + 17, 1);
        let frames = received(FRAGS, || {
            let taken = parts(&many) == Ok(HDR_LEN + 77)
                && parts(&[HDR_LEN + 5000]) == Ok(HDR_LEN + 5000)
                && parts(&[HDR_LEN + 60, 4096]) == Ok(HDR_LEN + 4156);
            if !taken {
                return Err("a frame of fragments was refused");
            }
            many.push(1);
            if parts(&many) != Err(EMSGSIZE) || parts(&[HDR_LEN + 65_472]) != Err(EMSGSIZE) {
                return Err("too many fragments, or too long a frame");
            }
            if parts(&[HDR_LEN + 60, 0, 1]) != Err(EINVAL)
                || parts(&[HDR_LEN + 60, 4097]) != Err(EINVAL)
            {
                return Err("a fragment that is empty or longer than a page");
            }
            Ok(())
        })?;
        if frames.iter().map(Vec::len).ne([77, 5000, 4156]) {
            return Err("the frames of fragments did not reach the stack");
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_napi);

/// `TUNSETQUEUE`: a file without a queue gets nothing and keeps the device.
fn smoke_tun_queues_detach_and_attach() -> TestResult {
    const NAME: &str = "tunvnetq0";
    const ONE: &str = "tunvnetq1";
    with(&[NAME, ONE], || {
        let multi = IFF_TAP | IFF_NO_PI | IFF_MULTI_QUEUE;
        let first = attach(NAME, multi)?;
        let second = attach(NAME, multi | IFF_NAPI)?;
        let single = attach(ONE, IFF_TAP | IFF_NO_PI)?;
        if tun_set_queue(single, IFF_DETACH_QUEUE) != Err(EINVAL)
            || tun_set_queue(first, 0) != Err(EINVAL)
            || tun_set_queue(first, IFF_ATTACH_QUEUE) != Err(EINVAL)
        {
            return Err("TUNSETQUEUE with nothing to change");
        }
        let small = frame(false, IP_PROTO_TCP, ACK_PSH, 10);
        let send = || iface::lookup(NAME).is_some_and(|dev| dev.xmit(&small).is_ok());
        let count = |file| read_all(file).len();
        // What waits for the file goes with its queue.
        let mut before = 0;
        while before < 4 && send() {
            before += 1;
        }
        let kept = by_queue(first, second, &small);
        if tun_set_queue(second, IFF_DETACH_QUEUE) != Ok(())
            || tun_set_queue(second, IFF_DETACH_QUEUE) != Err(EINVAL)
            || before != 4
            || !tun_flags(second).is_some_and(|flags| flags & IFF_DETACH_QUEUE != 0)
            || tun_flags(first).is_none_or(|flags| flags & IFF_DETACH_QUEUE != 0)
        {
            return Err("IFF_DETACH_QUEUE");
        }
        if count(second) != 0 || count(first) != kept || !send() || !send() {
            return Err("the queue that is left");
        }
        if count(first) != 2 || tun_poll(second) != Some((false, false)) {
            return Err("a file without a queue got a packet");
        }
        if !iface::set_link_state(NAME, true)
            || tun_write(second, &small) != Err(EBUSY)
            || tun_write(first, &small) != Ok(small.len())
            || !iface::set_link_state(NAME, false)
        {
            return Err("a write with IFF_NAPI from a file without a queue");
        }
        // With no queue at all frames are dropped, and the device stays.
        let _ = read_all(first);
        if tun_set_queue(first, IFF_DETACH_QUEUE) != Ok(()) || send() {
            return Err("a device without a queue took a frame");
        }
        tun_detach(first);
        if iface::lookup(NAME).is_none() || tun_set_carrier(second, true) != Err(EPERM) {
            return Err("a device went before its last file, or has a carrier without a queue");
        }
        if tun_set_queue(second, IFF_ATTACH_QUEUE) != Ok(())
            || !send()
            || count(second) != 1
            || tun_flags(second).is_none_or(|flags| flags & IFF_DETACH_QUEUE != 0)
        {
            return Err("IFF_ATTACH_QUEUE");
        }
        let _ = tun_set_queue(second, IFF_DETACH_QUEUE);
        tun_detach(second);
        if iface::lookup(NAME).is_some() {
            return Err("a device outlived its last file, which had no queue");
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_queues_detach_and_attach);

/// Of four frames `frame` that were sent, those that wait for `first`: the
/// flow has one queue, so all of them or none. They are sent again.
fn by_queue(first: u64, second: u64, frame: &[u8]) -> usize {
    let (at_first, at_second) = (read_all(first).len(), read_all(second).len());
    let name = tun_name(first).unwrap_or_default();
    if let Some(dev) = iface::lookup(&name) {
        for _ in 0..at_first + at_second {
            let _ = dev.xmit(frame);
        }
    }
    at_first
}

/// `IFF_NO_CARRIER`, `TUNSETCARRIER`, and a device that is down.
fn smoke_tun_carrier_and_link() -> TestResult {
    const NAME: &str = "tunvnetc0";
    with(&[NAME], || {
        let carrier = || iface::lookup(NAME).map(|dev| dev.carrier);
        let flags = IFF_TAP | IFF_NO_PI;
        let file = attach(NAME, flags | IFF_NO_CARRIER)?;
        if carrier() != Some(false)
            || tun_set_carrier(file, true) != Ok(())
            || carrier() != Some(true)
            || tun_set_carrier(file, false) != Ok(())
            || carrier() != Some(false)
        {
            return Err("IFF_NO_CARRIER or TUNSETCARRIER");
        }
        tun_set_persist(file, true).map_err(|_| "TUNSETPERSIST")?;
        tun_detach(file);
        let file = attach(NAME, flags)?;
        if carrier() != Some(true) {
            return Err("a file without IFF_NO_CARRIER did not bring the carrier");
        }
        let small = frame(false, IP_PROTO_TCP, ACK_PSH, 10);
        if tun_poll(file) != Some((false, false)) || tun_write(file, &small) != Err(EIO) {
            return Err("a device that is down took a frame");
        }
        if !iface::set_link_state(NAME, true)
            || tun_poll(file).map(|(_, writable)| writable) != Some(true)
            || tun_write(file, &small) != Ok(small.len())
        {
            return Err("a device that is up did not take a frame");
        }
        let _ = tun_delete(NAME);
        if tun_poll(file).is_some() || tun_write(file, &small) != Err(77) {
            return Err("a file whose device is gone is not EBADFD");
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_carrier_and_link);

/// `sk_data_ready`: the first packet of an empty ring tells the readers.
fn smoke_tun_packets_wake_readers() -> TestResult {
    const NAME: &str = "tunvnetw0";
    with(&[NAME], || {
        let file = attach(NAME, IFF_TAP | IFF_NO_PI)?;
        let small = frame(false, IP_PROTO_TCP, ACK_PSH, 10);
        let dev = iface::lookup(NAME).ok_or("no device")?;
        let before = crate::readiness::generation();
        dev.xmit(&small).map_err(|()| "the frame was dropped")?;
        if crate::readiness::generation() == before || tun_poll(file) != Some((true, false)) {
            return Err("a packet for an empty ring woke nobody");
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_packets_wake_readers);

/// Whether `packet`, as read, is a frame that carries `len` bytes from
/// [`payload`] whole, with a header that leaves its checksum and, for a
/// `gso_type`, its segments of `gso_size` bytes to the reader.
pub(crate) fn left_whole(packet: &[u8], gso_type: u8, gso_size: u16, len: usize) -> bool {
    let (raw, frame) = packet.split_at(HDR_LEN);
    let Some(at) = headers_of(frame) else {
        return false;
    };
    let mut hdr = header(frame, gso_type, gso_size);
    if gso_type == 0 {
        hdr.hdr_len = 0;
    }
    let mut done = frame.to_vec();
    let csum = PartialCsum {
        start: at.l4,
        offset: usize::from(hdr.csum_offset),
    };
    complete_checksum(&mut done, csum);
    raw == hdr.encode(true) && sound_frame(&done) == Some(&payload(len)[..])
}

/// A bridge gives another tap the segments that GRO merged: one by one if its
/// reader said nothing of TSO, and otherwise in one frame. A frame that came
/// alone has a checksum that nobody has to look at again.
fn smoke_tun_merged_frames_for_a_bridge() -> TestResult {
    use crate::netlink_route::link_ops::LinkReq;
    const BRIDGE: &str = "tunvnetbr0";
    const IN: &str = "tunvnetb1";
    const OUT: &str = "tunvnetb2";
    let result = with(&[IN, OUT], || {
        let bridge = LinkReq {
            ifname: Some(BRIDGE),
            ..LinkReq::default()
        };
        (crate::bridge::BRIDGE_LINK_OPS.newlink)(&bridge, None).map_err(|_| "no bridge")?;
        let writer = attach(IN, TAP | IFF_NAPI)?;
        let reader = attach(OUT, TAP)?;
        for port in [IN, OUT] {
            crate::bridge::add_port(BRIDGE, port).map_err(|_| "not a port")?;
        }
        for name in [IN, OUT, BRIDGE] {
            iface::set_link_state(name, true);
        }
        let _ = read_all(reader);
        let forwarded = |frame: &[u8], hdr: VnetHdr| -> Result<Vec<Vec<u8>>, &'static str> {
            let packet = [&hdr.encode(true)[..], frame].concat();
            tun_write(writer, &packet).map_err(|_| "write")?;
            let mut got = read_all(reader);
            got.retain(|p| p.get(HDR_LEN + 6..HDR_LEN + 12) == Some(&FROM[..]));
            Ok(got)
        };
        let big = frame(false, IP_PROTO_TCP, ACK_PSH, 2500);
        let big_hdr = header(&big, GSO_TCPV4, 1000);
        let got = forwarded(&big, big_hdr)?;
        let parts: Option<Vec<&[u8]>> = got.iter().map(|p| sound_frame(&p[HDR_LEN..])).collect();
        if got.len() != 3 || parts.map(|parts| parts.concat()) != Some(payload(2500)) {
            return Err("the other port did not get the three segments");
        }
        let small = frame(false, IP_PROTO_TCP, ACK_PSH, 100);
        let valid = VnetHdr {
            flags: F_DATA_VALID,
            ..VnetHdr::default()
        };
        match forwarded(&small, header(&small, 0, 0))?.as_slice() {
            [got]
                if got[..HDR_LEN] == valid.encode(true)
                    && sound_frame(&got[HDR_LEN..]) == Some(&payload(100)[..]) => {}
            _ => return Err("a frame that came alone is not VIRTIO_NET_HDR_F_DATA_VALID"),
        }
        if tun_set_offload(reader, TUN_F_CSUM | TUN_F_TSO4) != Ok(())
            || !iface::lookup(BRIDGE).is_some_and(|dev| dev.offloads.max_tso_bytes != 0)
        {
            return Err("the bridge does not take what its port can do");
        }
        match forwarded(&big, big_hdr)?.as_slice() {
            [got] if left_whole(got, GSO_TCPV4, 1000, 2500) => Ok(()),
            _ => Err("a port that cuts frames did not get the merged one"),
        }
    });
    if let Some(dellink) = crate::bridge::BRIDGE_LINK_OPS.dellink {
        let _ = dellink(BRIDGE);
    }
    result
}
kernel_test_in!("net/tun", smoke_tun_merged_frames_for_a_bridge);

/// A filter that shortens a frame takes with it what no longer applies.
fn smoke_tun_shortened_frames_keep_no_offload() -> TestResult {
    #[derive(Debug)]
    struct Keep(u32);
    impl raw_sock::SkFilterProg for Keep {
        fn run(&self, _: &raw_sock::SkFilterSkb<'_>) -> u32 {
            self.0
        }
    }
    const NAME: &str = "tunvnetf0";
    with(&[NAME], || {
        let file = attach(NAME, TAP)?;
        tun_set_offload(file, TUN_F_CSUM | TUN_F_TSO4).map_err(|_| "TUNSETOFFLOAD")?;
        let big = frame(false, IP_PROTO_TCP, ACK_PSH, 2500);
        let gso = header(&big, GSO_TCPV4, 1000);
        let mut csum = header(&big, 0, 0);
        csum.hdr_len = 0;
        for (keep, hdr) in [(1100, gso), (1054, csum), (51, VnetHdr::default())] {
            let prog = narf_lib::sync::shared_arc(Keep(keep));
            tun_set_ebpf(file, false, Some(prog as Arc<dyn raw_sock::SkFilterProg>))
                .map_err(|_| "TUNSETFILTEREBPF")?;
            let dev = iface::lookup(NAME).ok_or("no device")?;
            dev.xmit_meta(&big, TxMeta::with_tso(1000))
                .map_err(|()| "the frame was dropped")?;
            let want = [&hdr.encode(true)[..], &big[..keep as usize]].concat();
            if tun_recv(file, ANY) != Ok(want) {
                return Err("the header does not fit the shortened frame");
            }
        }
        Ok(())
    })
}
kernel_test_in!("net/tun", smoke_tun_shortened_frames_keep_no_offload);
