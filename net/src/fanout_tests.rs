// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! PACKET_FANOUT (`net/packet/af_packet.c`: `fanout_add`,
//! `packet_rcv_fanout`, `fanout_demux_*`, `ip_check_defrag`).
//!
//! Expected values are Linux's: the `fanout_add` errno ladder, the demux of
//! each mode (`HASH` by `__skb_get_hash_symmetric`, `LB` starting at
//! `atomic_inc_return` = 1, `QM` by `skb_get_queue_mapping` = RX queue + 1,
//! `CBPF` by the program's return), `ROLLOVER` moving off a socket without
//! room, `PACKET_FANOUT_FLAG_DEFRAG` reassembling fragments for the group,
//! and the getsockopt encodings.

#![allow(dead_code)]

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use narf_kernel_test::{kernel_test_in, TestResult};

use crate::iface;
use crate::raw_sock::{
    PacketSock, ETH_P_ALL, PACKET_FANOUT_CBPF, PACKET_FANOUT_FLAG_DEFRAG,
    PACKET_FANOUT_FLAG_ROLLOVER, PACKET_FANOUT_FLAG_UNIQUEID, PACKET_FANOUT_HASH, PACKET_FANOUT_LB,
    PACKET_FANOUT_QM, PACKET_FANOUT_ROLLOVER, SOCK_RAW,
};

const IFACE: &str = "fanout0";
const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x7c, 0x01];
const A: [u8; 4] = [10, 0, 125, 1];
const B: [u8; 4] = [10, 0, 125, 2];

fn discard(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
    Ok(())
}

fn setup() -> i32 {
    iface::register(IFACE, MAC, discard);
    iface::set_link_state(IFACE, true);
    iface::ifindex_of(IFACE).map_or(0, |i| i as i32)
}

fn open(ifindex: i32, rcvbuf: usize) -> TcbArc<PacketSock> {
    let s = PacketSock::create(0, SOCK_RAW, ETH_P_ALL.to_be(), rcvbuf);
    let _ = s.bind(None, ifindex, ETH_P_ALL.to_be());
    s
}

fn count(s: &PacketSock) -> usize {
    let mut n = 0;
    while s.recv(false).is_ok() {
        n += 1;
    }
    n
}

fn rx(frame: &[u8], queue: Option<u16>) {
    if let Some(dev) = iface::lookup(IFACE) {
        crate::raw_sock::netif_receive_meta(&dev, frame, &crate::RxMeta::default(), queue);
    }
}

fn udp_frame(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
    let mut f = crate::vlan_tests::syn_to(MAC, src, dst, sport, dport);
    f[crate::pkt::ETH_HDR_LEN + 9] = crate::pkt::IP_PROTO_UDP;
    f
}

fn release(socks: &[&TcbArc<PacketSock>]) {
    for s in socks {
        s.release();
    }
}

/// `fanout_add`'s errno ladder and the getsockopt encodings.
fn smoke_fanout_add_errnos() -> TestResult {
    let ifindex = setup();
    let a = open(ifindex, 212_992);
    let b = open(ifindex, 212_992);
    let unbound = PacketSock::create(0, SOCK_RAW, 0, 212_992);
    let r = (|| {
        if a.fanout_add(8, 7, 0) != Err(22) {
            return TestResult::Fail("an unknown mode must be -EINVAL");
        }
        if a.fanout_add(
            u16::from(PACKET_FANOUT_ROLLOVER) | PACKET_FANOUT_FLAG_ROLLOVER,
            7,
            0,
        ) != Err(22)
        {
            return TestResult::Fail("ROLLOVER with FLAG_ROLLOVER must be -EINVAL");
        }
        if a.fanout_add(PACKET_FANOUT_FLAG_UNIQUEID, 7, 0) != Err(22) {
            return TestResult::Fail("UNIQUEID with an id must be -EINVAL");
        }
        if a.fanout_add(0, 7, (1 << 16) + 1) != Err(22) {
            return TestResult::Fail("more than PACKET_FANOUT_MAX members must be -EINVAL");
        }
        if unbound.fanout_add(0, 7, 0) != Err(22) {
            return TestResult::Fail("a socket without a protocol must be -EINVAL");
        }
        if a.fanout_add(0, 7, 1).is_err() {
            return TestResult::Fail("joining group 7 failed");
        }
        if a.fanout_info() != 7 {
            return TestResult::Fail("PACKET_FANOUT does not read id | type << 16 | flags << 24");
        }
        if a.fanout_add(0, 7, 0) != Err(114) {
            return TestResult::Fail("a second join must be -EALREADY");
        }
        if b.fanout_add(PACKET_FANOUT_FLAG_DEFRAG, 7, 0) != Err(22) {
            return TestResult::Fail("other flags for an existing group must be -EINVAL");
        }
        if b.fanout_add(0, 7, 2) != Err(22) {
            return TestResult::Fail("another max_num_members must be -EINVAL");
        }
        if b.fanout_add(0, 7, 0) != Err(28) {
            return TestResult::Fail("a full group must be -ENOSPC");
        }
        if a.bind(None, ifindex, ETH_P_ALL.to_be()) != Err(22) {
            return TestResult::Fail("rebinding a fanout member must be -EINVAL");
        }
        if b.fanout_add(
            PACKET_FANOUT_FLAG_UNIQUEID | u16::from(PACKET_FANOUT_LB),
            0,
            0,
        )
        .is_err()
        {
            return TestResult::Fail("UNIQUEID did not create a group");
        }
        let info = b.fanout_info();
        if info >> 16 != u32::from(PACKET_FANOUT_LB) {
            return TestResult::Fail("UNIQUEID stayed in the group's flags");
        }
        if a.rollover_stats() != Err(22) {
            return TestResult::Fail("rollover stats without rollover must be -EINVAL");
        }
        TestResult::Pass
    })();
    release(&[&a, &b, &unbound]);
    iface::set_link_state(IFACE, false);
    r
}
kernel_test_in!("net/fanout", smoke_fanout_add_errnos);

/// HASH keeps a flow (both directions) on one member; LB starts at member
/// 1 and alternates; QM picks `(queue + 1) % num`.
fn smoke_fanout_demux_modes() -> TestResult {
    let ifindex = setup();
    let mk = |kind: u8, id: u16| {
        let a = open(ifindex, 212_992);
        let b = open(ifindex, 212_992);
        let _ = a.fanout_add(u16::from(kind), id, 0);
        let _ = b.fanout_add(u16::from(kind), id, 0);
        (a, b)
    };
    let (ha, hb) = mk(PACKET_FANOUT_HASH, 31);
    let fwd = udp_frame(A, B, 5000, 6000);
    let rev = udp_frame(B, A, 6000, 5000);
    for _ in 0..4 {
        rx(&fwd, None);
        rx(&rev, None);
    }
    let (h1, h2) = (count(&ha), count(&hb));
    release(&[&ha, &hb]);
    if !((h1 == 8 && h2 == 0) || (h1 == 0 && h2 == 8)) {
        return TestResult::Fail("HASH split one flow across members");
    }
    let (la, lb) = mk(PACKET_FANOUT_LB, 32);
    rx(&fwd, None);
    let first_b = count(&lb) == 1 && count(&la) == 0;
    rx(&fwd, None);
    let second_a = count(&la) == 1 && count(&lb) == 0;
    release(&[&la, &lb]);
    if !first_b || !second_a {
        return TestResult::Fail("LB did not start at member 1 and alternate");
    }
    let (qa, qb) = mk(PACKET_FANOUT_QM, 33);
    rx(&fwd, Some(0));
    let q0 = (count(&qa), count(&qb));
    rx(&fwd, Some(1));
    let q1 = (count(&qa), count(&qb));
    rx(&fwd, None);
    let qn = (count(&qa), count(&qb));
    release(&[&qa, &qb]);
    iface::set_link_state(IFACE, false);
    if q0 != (0, 1) || q1 != (1, 0) || qn != (1, 0) {
        return TestResult::Fail("QM did not use skb_get_queue_mapping (RX queue + 1)");
    }
    TestResult::Pass
}
kernel_test_in!("net/fanout", smoke_fanout_demux_modes);

/// CBPF: the program's return picks the member (`% num`); without a
/// program member 0; `PACKET_FANOUT_DATA` on another mode is `-EINVAL`.
fn smoke_fanout_cbpf() -> TestResult {
    let ifindex = setup();
    let a = open(ifindex, 212_992);
    let b = open(ifindex, 212_992);
    let _ = a.fanout_add(u16::from(PACKET_FANOUT_CBPF), 41, 0);
    let _ = b.fanout_add(u16::from(PACKET_FANOUT_CBPF), 41, 0);
    let fwd = udp_frame(A, B, 5001, 6001);
    rx(&fwd, None);
    let no_prog = (count(&a), count(&b));
    // `ret #3`: 3 % 2 = member 1.
    let mut image = Vec::new();
    image.extend_from_slice(&0x06u16.to_ne_bytes());
    image.extend_from_slice(&[0, 0]);
    image.extend_from_slice(&3u32.to_ne_bytes());
    let prog = crate::cbpf::Program::from_bytes(&image).map(Arc::new);
    let set = prog.map(|p| a.fanout_set_data_cbpf(p));
    rx(&fwd, None);
    let with_prog = (count(&a), count(&b));
    let other = open(ifindex, 212_992);
    let _ = other.fanout_add(u16::from(PACKET_FANOUT_HASH), 42, 0);
    let refused =
        crate::cbpf::Program::from_bytes(&image).map(|p| other.fanout_set_data_cbpf(Arc::new(p)));
    release(&[&a, &b, &other]);
    iface::set_link_state(IFACE, false);
    if no_prog != (1, 0) {
        return TestResult::Fail("a CBPF group without a program did not pick member 0");
    }
    if set != Some(Ok(())) || with_prog != (0, 1) {
        return TestResult::Fail("the CBPF program's return did not pick the member");
    }
    if refused != Some(Err(22)) {
        return TestResult::Fail("PACKET_FANOUT_DATA for a HASH group must be -EINVAL");
    }
    TestResult::Pass
}
kernel_test_in!("net/fanout", smoke_fanout_cbpf);

/// ROLLOVER moves a frame off a member without room (`ROOM_NORMAL` is more
/// than a quarter of `sk_rcvbuf` free) and counts it; FLAG_ROLLOVER keeps
/// the chosen member while it has room.
fn smoke_fanout_rollover() -> TestResult {
    let ifindex = setup();
    // Room for no frame at all on `tight`.
    let tight = open(ifindex, 64);
    let roomy = open(ifindex, 212_992);
    let _ = tight.fanout_add(u16::from(PACKET_FANOUT_ROLLOVER), 51, 0);
    let _ = roomy.fanout_add(u16::from(PACKET_FANOUT_ROLLOVER), 51, 0);
    let fwd = udp_frame(A, B, 5002, 6002);
    rx(&fwd, None);
    let got = (count(&tight), count(&roomy));
    let stats = tight.rollover_stats();
    release(&[&tight, &roomy]);
    // FLAG_ROLLOVER over LB: member 1 first, with room, keeps it.
    let a = open(ifindex, 212_992);
    let b = open(ifindex, 212_992);
    let flags = u16::from(PACKET_FANOUT_LB) | PACKET_FANOUT_FLAG_ROLLOVER;
    let _ = a.fanout_add(flags, 52, 0);
    let _ = b.fanout_add(flags, 52, 0);
    rx(&fwd, None);
    let kept = (count(&a), count(&b));
    let b_stats = b.rollover_stats();
    release(&[&a, &b]);
    iface::set_link_state(IFACE, false);
    if got != (0, 1) {
        return TestResult::Fail("ROLLOVER did not move off the member without room");
    }
    match stats {
        Ok((all, _, failed)) if all == 1 && failed == 0 => {}
        _ => return TestResult::Fail("the rollover was not counted on the first member"),
    }
    if kept != (0, 1) || b_stats != Ok((0, 0, 0)) {
        return TestResult::Fail("FLAG_ROLLOVER moved a frame off a member with room");
    }
    TestResult::Pass
}
kernel_test_in!("net/fanout", smoke_fanout_rollover);

/// `PACKET_FANOUT_FLAG_DEFRAG`: the group sees one reassembled datagram
/// (behind the first fragment's MAC header) instead of its fragments; a
/// whole datagram passes; sockets outside the group still see fragments.
fn smoke_fanout_defrag() -> TestResult {
    let ifindex = setup();
    crate::ip_fragment::__reset_for_test();
    let a = open(ifindex, 212_992);
    let plain = open(ifindex, 212_992);
    let _ = a.fanout_add(
        u16::from(PACKET_FANOUT_HASH) | PACKET_FANOUT_FLAG_DEFRAG,
        61,
        0,
    );
    // One UDP datagram of 8 + 40 bytes in two fragments of 24 + 24.
    let eth = crate::pkt::ETH_HDR_LEN;
    let mut l4 = alloc::vec![0u8; 48];
    l4[..2].copy_from_slice(&5003u16.to_be_bytes());
    l4[2..4].copy_from_slice(&6003u16.to_be_bytes());
    let frag = |off: usize, len: usize, more: bool| {
        let mut f = alloc::vec![0u8; eth + 20 + len];
        crate::pkt::write_eth_header(&mut f, MAC, [2, 0, 0, 0, 0x7c, 2], 0x0800);
        f[eth] = 0x45;
        f[eth + 2..eth + 4].copy_from_slice(&((20 + len) as u16).to_be_bytes());
        f[eth + 4..eth + 6].copy_from_slice(&0x4242u16.to_be_bytes());
        let word = ((off / 8) as u16) | if more { 0x2000 } else { 0 };
        f[eth + 6..eth + 8].copy_from_slice(&word.to_be_bytes());
        f[eth + 8] = 64;
        f[eth + 9] = crate::pkt::IP_PROTO_UDP;
        f[eth + 12..eth + 16].copy_from_slice(&A);
        f[eth + 16..eth + 20].copy_from_slice(&B);
        crate::pkt::set_ipv4_checksum(&mut f[eth..eth + 20]);
        f[eth + 20..].copy_from_slice(&l4[off..off + len]);
        f
    };
    rx(&frag(0, 24, true), None);
    let after_first = count(&a);
    rx(&frag(24, 24, false), None);
    let mut whole = None;
    while let Ok(r) = a.recv(false) {
        whole = Some(r);
    }
    let fragments_seen = count(&plain);
    rx(&udp_frame(A, B, 5004, 6004), None);
    let passed = count(&a);
    release(&[&a, &plain]);
    iface::set_link_state(IFACE, false);
    if after_first != 0 {
        return TestResult::Fail("a fragment of an incomplete datagram reached the group");
    }
    match whole {
        Some(r) if r.data.len() == eth + 20 + 48 && r.data[eth + 20..] == l4[..] => {}
        Some(_) => return TestResult::Fail("the reassembled datagram is wrong"),
        None => return TestResult::Fail("the group did not get the reassembled datagram"),
    }
    if fragments_seen != 2 {
        return TestResult::Fail("a socket outside the group lost the fragments");
    }
    if passed != 1 {
        return TestResult::Fail("a whole datagram did not pass PACKET_FANOUT_FLAG_DEFRAG");
    }
    TestResult::Pass
}
kernel_test_in!("net/fanout", smoke_fanout_defrag);

/// `dev_add_pack` adds at the head of its list (`list_add_rcu`), so
/// `__netif_receive_skb_core` runs the newest hook first: the namespace's
/// unbound `ETH_P_ALL` hooks, then the device's, sockets and fanout groups
/// interleaved by registration (`__fanout_link` registers the group's hook
/// with its first member). A bind that changes the device or protocol
/// re-registers the hook at the head; one that changes neither leaves it
/// (`packet_do_bind`'s `need_rehook`).
fn smoke_fanout_hooks_run_newest_first() -> TestResult {
    let ifindex = setup();
    let id = |s: &TcbArc<PacketSock>| (false, TcbArc::as_ptr(s) as usize);
    let a = PacketSock::create(0, SOCK_RAW, ETH_P_ALL.to_be(), 212_992);
    let b = open(ifindex, 212_992);
    let c = PacketSock::create(0, SOCK_RAW, ETH_P_ALL.to_be(), 212_992);
    let d = open(ifindex, 212_992);
    let r = (|| {
        if d.fanout_add(u16::from(PACKET_FANOUT_LB), 0x5a5a, 0)
            .is_err()
        {
            return TestResult::Fail("joining the fanout group failed");
        }
        let group = (true, 0x5a5a);
        let walk = || -> Vec<(bool, usize)> {
            crate::raw_sock::__ptype_all_order_for_test(0, ifindex as u32)
                .into_iter()
                .filter(|h| [id(&a), id(&b), id(&c), group].contains(h))
                .collect()
        };
        if walk() != [id(&c), id(&a), group, id(&b)] {
            return TestResult::Fail("the hooks are not walked newest first, namespace list first");
        }
        // `packet_do_bind`: the same device and protocol need no rehook
        // (`need_rehook` false), so the hook keeps its place.
        if b.bind(None, ifindex, ETH_P_ALL.to_be()).is_err()
            || walk() != [id(&c), id(&a), group, id(&b)]
        {
            return TestResult::Fail("a bind to the same device and protocol re-registered");
        }
        // A new protocol unregisters the hook and `register_prot_hook`
        // adds it again (`dev_add_pack`: the head of the IPv4 list); back
        // to ETH_P_ALL it is the newest hook of the device's list.
        if b.bind(None, ifindex, 0x0800u16.to_be()).is_err()
            || walk() != [id(&c), id(&a), group]
            || b.bind(None, ifindex, ETH_P_ALL.to_be()).is_err()
        {
            return TestResult::Fail("rebinding to another protocol failed");
        }
        if walk() != [id(&c), id(&a), id(&b), group] {
            return TestResult::Fail("a rebound hook did not move to the head of its list");
        }
        TestResult::Pass
    })();
    release(&[&a, &b, &c, &d]);
    r
}
kernel_test_in!("net/fanout", smoke_fanout_hooks_run_newest_first);

/// A socket filter program for the tests: keeps `keep` bytes of IPv4
/// frames, drops anything else (or, as a fanout demux, answers `pick`).
#[derive(Debug)]
struct Filter {
    keep: u32,
    pick: u32,
    seen: narf_lib::sync::IrqSafeSpinLock<Vec<(usize, u16, u8)>>,
}
impl crate::raw_sock::SkFilterProg for Filter {
    fn run(&self, skb: &crate::raw_sock::SkFilterSkb<'_>) -> u32 {
        self.seen
            .lock()
            .push((skb.data.len(), skb.protocol, skb.pkt_type));
        if self.pick != 0 {
            return self.pick;
        }
        if skb.protocol == 0x0800 {
            self.keep
        } else {
            0
        }
    }
}

/// `run_filter` with an eBPF `sk_filter` (`SO_ATTACH_BPF`): the program
/// sees the frame from the MAC header for `SOCK_RAW`, its return is the
/// snap length (0 drops); `fanout_demux_bpf` for a `PACKET_FANOUT_EBPF`
/// group picks `ret % num` over the skb from its network header, and
/// `fanout_set_data_ebpf` is `-EINVAL` for another mode.
fn smoke_fanout_ebpf_filter_and_demux() -> TestResult {
    use crate::raw_sock::{SkFilter, PACKET_FANOUT_EBPF};
    let ifindex = setup();
    let s = open(ifindex, 212_992);
    let a = open(ifindex, 212_992);
    let b = open(ifindex, 212_992);
    let r = (|| {
        let filter = Arc::new(Filter {
            keep: 20,
            pick: 0,
            seen: narf_lib::sync::IrqSafeSpinLock::new(Vec::new()),
        });
        s.set_sk_filter(Some(SkFilter::Ebpf(filter.clone())));
        let f = udp_frame(A, B, 1000, 2000);
        rx(&f, None);
        let mut arp = f.clone();
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        rx(&arp, None);
        let got = s.recv(false);
        if !got
            .as_ref()
            .is_ok_and(|r| r.data.len() == 20 && r.origlen == f.len() as u32)
        {
            return TestResult::Fail("an eBPF filter's return was not the snap length");
        }
        if s.recv(false).is_ok() {
            return TestResult::Fail("an eBPF filter's 0 did not drop the frame");
        }
        if filter.seen.lock().first() != Some(&(f.len(), 0x0800, crate::raw_sock::PACKET_HOST)) {
            return TestResult::Fail("the eBPF filter did not see the frame from its MAC header");
        }
        let demux = Arc::new(Filter {
            keep: 0,
            pick: 3,
            seen: narf_lib::sync::IrqSafeSpinLock::new(Vec::new()),
        });
        if a.fanout_add(u16::from(PACKET_FANOUT_LB), 0x77, 0).is_err()
            || a.fanout_set_data_ebpf(demux.clone()) != Err(22)
        {
            return TestResult::Fail("PACKET_FANOUT_DATA eBPF on an LB group must be -EINVAL");
        }
        if b.fanout_add(u16::from(PACKET_FANOUT_EBPF), 0x78, 0)
            .is_err()
            || s.fanout_add(u16::from(PACKET_FANOUT_EBPF), 0x78, 0)
                .is_err()
            || b.fanout_set_data_ebpf(demux.clone()).is_err()
        {
            return TestResult::Fail("could not set an eBPF demux on an EBPF group");
        }
        let _ = (count(&a), count(&b), count(&s));
        rx(&f, None);
        // `3 % 2` = member 1: `s`, which joined second; its own filter still
        // runs in `packet_rcv`.
        if count(&b) != 0 || count(&s) != 1 {
            return TestResult::Fail("the eBPF demux did not pick member ret % num");
        }
        if demux.seen.lock().first().map(|v| v.0) != Some(f.len() - crate::pkt::ETH_HDR_LEN) {
            return TestResult::Fail("the eBPF demux did not see the skb from its network header");
        }
        TestResult::Pass
    })();
    release(&[&s, &a, &b]);
    r
}
kernel_test_in!("net/fanout", smoke_fanout_ebpf_filter_and_demux);
