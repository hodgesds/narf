// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: net/core/sock_reuseport.c, net/ipv4/inet_hashtables.c
// (compute_score, inet_lhash2_lookup, inet_lookup_reuseport), net/ipv4/udp.c
// (udp4_lib_lookup2).
// Linux kernel credits: see LICENSES.md.

//! Which of the sockets on one port a packet is for: the groups of
//! `SO_REUSEPORT` with their programs (`SO_ATTACH_REUSEPORT_CBPF`,
//! `SO_ATTACH_REUSEPORT_EBPF`), and the walk over a hash chain, which TCP
//! listeners and UDP sockets have in common.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::IpAddr;
use core::sync::atomic::{AtomicI64, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;

use crate::cbpf;
use crate::ip_output::{siphash24, OnceKey};
use crate::pkt::ETH_HDR_LEN;
use crate::raw_sock::{SkFilter, SkFilterSkb};

pub(crate) mod received;

/// One socket of a group (`reuse->socks[]`).
#[derive(Clone, Copy, Debug)]
struct Member {
    /// What the owner of the sockets knows it by.
    key: u64,
    /// `sk->sk_incoming_cpu`, -1 for any.
    incoming_cpu: i32,
    /// `sk->sk_state == TCP_ESTABLISHED`: it takes its peer's packets alone.
    connected: bool,
}

#[derive(Debug, Default)]
struct State {
    members: TcbChunks<Member>,
    program: Option<received::Installed>,
    has_conns: bool,
}

/// `struct sock_reuseport`: sockets of one user that share a port, an address
/// and a device.
#[derive(Debug)]
pub struct Group(IrqSafeSpinLock<State>);

impl Group {
    /// `reuseport_alloc`: a group of its own for the socket `key`.
    pub fn of(key: u64, incoming_cpu: i32) -> Arc<Self> {
        let group = Arc::new(Self(IrqSafeSpinLock::new(State::default())));
        group.add(key, incoming_cpu);
        group
    }

    /// `reuseport_add_sock`: `key` is the last one of the group.
    pub fn add(&self, key: u64, incoming_cpu: i32) {
        self.0.lock().members.push(Member {
            key,
            incoming_cpu,
            connected: false,
        });
    }

    /// `reuseport_detach_sock`: the last one takes the place of `key`.
    pub fn remove(&self, key: u64) {
        let mut state = self.0.lock();
        let members = &mut state.members;
        let Some(at) = members.iter().position(|member| member.key == key) else {
            return;
        };
        if let Some(last) = members.pop() {
            if at < members.len() {
                members[at] = last;
            }
        }
    }

    /// `reuseport_update_incoming_cpu`.
    pub fn set_incoming_cpu(&self, key: u64, cpu: i32) {
        for member in self.0.lock().members.iter_mut() {
            if member.key == key {
                member.incoming_cpu = cpu;
            }
        }
    }

    /// The socket `key` has a peer, or none any more. That one had a peer stays
    /// true for the group (`reuseport_has_conns_set`).
    pub fn set_connected(&self, key: u64, connected: bool) {
        let mut state = self.0.lock();
        state.has_conns |= connected;
        for member in state.members.iter_mut() {
            if member.key == key {
                member.connected = connected;
            }
        }
    }

    /// `reuseport_has_conns`.
    pub fn has_conns(&self) -> bool {
        self.0.lock().has_conns
    }

    /// `reuse->prog`: put `program` in the place of the one that is returned.
    pub fn set_program(&self, program: Option<SkFilter>) -> Option<SkFilter> {
        let program = program.map(received::Installed::new);
        let before = core::mem::replace(&mut self.0.lock().program, program);
        before.map(|before| before.program())
    }

    /// `reuseport_select_sock`: the socket that takes a packet of a flow with
    /// `hash`. The program gives its number in the group. Without a program, or
    /// for a number that no socket has, the hash decides, among those with a
    /// `SO_INCOMING_CPU` for the ones of this CPU first.
    pub fn select(&self, hash: u32, packet: Option<&Packet<'_>>) -> Option<u64> {
        let program = self.0.lock().program.as_ref().map(|now| now.program());
        // Not under the lock: a program may run long.
        let number = program
            .zip(packet)
            .map(|(program, packet)| packet.run(&program));
        let state = self.0.lock();
        let members = &state.members;
        if let Some(chosen) = number.and_then(|number| members.get(number as usize)) {
            return Some(chosen.key);
        }
        by_hash(members, hash, narf_lib::percpu::current_cpu() as i32)
    }
}

/// `reuseport_select_sock_by_hash`.
fn by_hash(members: &TcbChunks<Member>, hash: u32, cpu: i32) -> Option<u64> {
    let count = members.len();
    // `reciprocal_scale`.
    let start = ((u64::from(hash) * count as u64) >> 32) as usize;
    let any_cpu = members.iter().all(|member| member.incoming_cpu < 0);
    let mut open = members
        .iter()
        .skip(start)
        .chain(members.iter().take(start))
        .filter(|member| !member.connected);
    let first = open.clone().next()?;
    if any_cpu {
        return Some(first.key);
    }
    let here = open.find(|member| member.incoming_cpu == cpu);
    Some(here.unwrap_or(first).key)
}

/// A packet as a program of a group gets it. One that this CPU received has the headers
/// that it came with ([`received`]). Within the host there are none, and they are made from
/// what is here.
#[derive(Clone, Copy, Debug)]
pub struct Packet<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// `IPPROTO_TCP` or `IPPROTO_UDP`.
    pub protocol: u8,
    /// Its TTL or hop limit, and its type of service or traffic class.
    pub ttl: u8,
    pub tos: u8,
    pub ifindex: u32,
    /// The header of the transport protocol, which programs find by
    /// `SKF_NET_OFF` alone.
    pub header: &'a [u8],
    /// Where `skb->data` is when the program runs (`run_bpf_filter`).
    pub payload: &'a [u8],
}

impl Packet<'_> {
    /// The headers of the packet, and where its IP header is in them.
    fn headers(&self) -> (Vec<u8>, usize) {
        match received::headers_of(self) {
            Some(headers) => (headers.bytes.to_vec(), headers.network),
            None => (self.made_headers(), ETH_HDR_LEN),
        }
    }

    /// Those of a packet that a socket of this host sent to another one: an Ethernet header
    /// without addresses, as on `lo`, and an IP header without options.
    fn made_headers(&self) -> Vec<u8> {
        let len = self.header.len() + self.payload.len();
        let mut frame = Vec::with_capacity(ETH_HDR_LEN + 40 + self.header.len());
        frame.resize(ETH_HDR_LEN - 2, 0);
        frame.extend_from_slice(&self.ethertype().to_be_bytes());
        match (self.src, self.dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let mut ip = [0; 20];
                ip[..2].copy_from_slice(&[0x45, self.tos]);
                ip[2..4].copy_from_slice(&((20 + len) as u16).to_be_bytes());
                ip[6..10].copy_from_slice(&[0x40, 0, self.ttl, self.protocol]);
                ip[12..16].copy_from_slice(&src.octets());
                ip[16..].copy_from_slice(&dst.octets());
                // `ip_send_check`.
                let sum = crate::pkt::ip_checksum(&ip);
                ip[10..12].copy_from_slice(&sum.to_be_bytes());
                frame.extend_from_slice(&ip);
            }
            (src, dst) => {
                let octets = |ip: IpAddr| match ip {
                    IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
                    IpAddr::V6(ip) => ip.octets(),
                };
                frame.extend_from_slice(&[0x60 | (self.tos >> 4), self.tos << 4, 0, 0]);
                frame.extend_from_slice(&(len as u16).to_be_bytes());
                frame.extend_from_slice(&[self.protocol, self.ttl]);
                frame.extend_from_slice(&octets(src));
                frame.extend_from_slice(&octets(dst));
            }
        }
        frame.extend_from_slice(self.header);
        frame
    }

    fn ethertype(&self) -> u16 {
        if self.src.is_ipv4() && self.dst.is_ipv4() {
            0x0800
        } else {
            0x86dd
        }
    }

    /// `run_bpf_filter`.
    fn run(&self, program: &SkFilter) -> u32 {
        match program {
            SkFilter::Classic(program) => {
                let (mut frame, net_off) = self.headers();
                let data_off = frame.len();
                frame.extend_from_slice(self.payload);
                cbpf::run(
                    program,
                    &cbpf::SkbView {
                        frame: &frame,
                        data_off,
                        len: self.payload.len(),
                        mac_off: 0,
                        net_off,
                        protocol: self.ethertype(),
                        pkt_type: 0,
                        ifindex: self.ifindex,
                        hatype: 1,
                        vlan: None,
                        queue_mapping: 0,
                        hash: 0,
                    },
                )
            }
            SkFilter::Ebpf(program) => program.run(&SkFilterSkb {
                data: self.payload,
                protocol: self.ethertype(),
                pkt_type: 0,
                ifindex: self.ifindex,
            }),
        }
    }
}

/// `inet_ehashfn`, `inet6_ehashfn`: by a key of this boot, so that nobody
/// outside knows which flows go together.
pub fn flow_hash(net_ns_id: u64, from: (IpAddr, u16), to: (IpAddr, u16)) -> u32 {
    static SECRET: OnceKey = OnceKey::new();
    let halves = |ip: IpAddr| {
        let wide = match ip {
            IpAddr::V4(ip) => u128::from(u32::from(ip)),
            IpAddr::V6(ip) => u128::from(ip),
        };
        [(wide >> 64) as u64, wide as u64]
    };
    let ([a, b], [c, d]) = (halves(from.0), halves(to.0));
    let ports = (u64::from(from.1) << 16) | u64::from(to.1);
    siphash24(&SECRET.get(), &[net_ns_id, a, b, c, d, ports]) as u32
}

/// The place of a socket in its hash chain: the higher, the earlier a lookup
/// comes to it. One goes to the head (`hlist_add_head_rcu`), but for an AF_INET6
/// one with SO_REUSEPORT, which goes to the tail (`inet_hash`,
/// `udp_lib_get_port`).
pub fn next_place(at_tail: bool) -> i64 {
    static HEAD: AtomicI64 = AtomicI64::new(0);
    static TAIL: AtomicI64 = AtomicI64::new(0);
    if at_tail {
        TAIL.fetch_sub(1, Ordering::Relaxed) - 1
    } else {
        HEAD.fetch_add(1, Ordering::Relaxed) + 1
    }
}

/// A socket that can take a packet, as a lookup sees it.
#[derive(Clone, Debug)]
pub struct Candidate<T> {
    /// It is on the very address of the packet and not on any.
    pub exact: bool,
    /// `compute_score`.
    pub score: u32,
    /// [`next_place`].
    pub place: i64,
    /// It is a UDP socket with a peer.
    pub connected: bool,
    /// Its group, if it has SO_REUSEPORT.
    pub group: Option<Arc<Group>>,
    /// Its key there.
    pub key: u64,
    pub socket: T,
}

/// The socket for a packet of the flow `hash`: of those on its very address, and
/// if there is none of those on any (`__inet_lookup_listener`,
/// `__udp4_lib_lookup`).
pub fn lookup<T: Clone>(
    sockets: impl IntoIterator<Item = Candidate<T>>,
    hash: u32,
    packet: Option<&Packet<'_>>,
) -> Option<T> {
    let mut sockets: Vec<_> = sockets.into_iter().collect();
    sockets.sort_by_key(|socket| core::cmp::Reverse((socket.exact, socket.place)));
    let exact = sockets.iter().take_while(|socket| socket.exact).count();
    let (exact, any) = sockets.split_at(exact);
    in_chain(exact, hash, packet).or_else(|| in_chain(any, hash, packet))
}

/// `inet_lhash2_lookup`, `udp4_lib_lookup2`: the first one with the highest
/// score, or whom its group chooses. A group without a connected socket ends the
/// walk.
fn in_chain<T: Clone>(chain: &[Candidate<T>], hash: u32, packet: Option<&Packet<'_>>) -> Option<T> {
    let mut best: Option<(u32, &Candidate<T>)> = None;
    for socket in chain {
        if best.is_some_and(|(score, _)| socket.score <= score) {
            continue;
        }
        let group = socket.group.as_ref().filter(|_| !socket.connected);
        let chosen = group.and_then(|group| {
            let key = group.select(hash, packet)?;
            let chosen = chain.iter().find(|other| other.key == key)?;
            Some((group, chosen))
        });
        best = match chosen {
            None => Some((socket.score, socket)),
            Some((group, chosen)) if !group.has_conns() => return Some(chosen.socket.clone()),
            Some((_, chosen)) => Some((socket.score.max(chosen.score), chosen)),
        };
    }
    best.map(|(_, socket)| socket.socket.clone())
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use core::net::Ipv4Addr;

    use narf_kernel_test::{kernel_test_in, kt_assert, kt_assert_eq, TestResult};

    use super::*;

    fn candidate(key: u64, score: u32, place: i64) -> Candidate<u64> {
        Candidate {
            exact: false,
            score,
            place,
            connected: false,
            group: None,
            key,
            socket: key,
        }
    }

    /// `inet_lhash2_lookup`: a socket on the very address goes first, then the
    /// highest score, and of equal ones the first of the chain. The first group
    /// that the walk comes to takes the packet, whatever comes behind it.
    fn a_chain_gives_its_first_best_socket() -> TestResult {
        let chain = [candidate(1, 2, 1), candidate(2, 2, 2), candidate(3, 1, 3)];
        kt_assert_eq!(lookup(chain.to_vec(), 0, None), Some(2));
        let mut exact = chain.clone();
        exact[2].exact = true;
        kt_assert_eq!(lookup(exact.to_vec(), 0, None), Some(3));
        let mut grouped = chain;
        grouped[2].group = Some(Group::of(3, -1));
        kt_assert_eq!(lookup(grouped.to_vec(), 0, None), Some(3));
        kt_assert_eq!(lookup(Vec::<Candidate<u64>>::new(), 0, None), None);
        TestResult::Pass
    }
    kernel_test_in!("net/reuseport", a_chain_gives_its_first_best_socket);

    /// `udp4_lib_lookup2`: a socket with a peer goes before its group, and a
    /// group that has one does not end the walk.
    fn a_connected_socket_goes_before_its_group() -> TestResult {
        let group = Group::of(1, -1);
        group.add(2, -1);
        group.set_connected(2, true);
        let chain = [(1, 2, 3), (2, 10, 2), (3, 6, 1)].map(|(key, score, place)| Candidate {
            connected: key == 2,
            group: (key != 3).then(|| group.clone()),
            ..candidate(key, score, place)
        });
        kt_assert_eq!(lookup(chain.to_vec(), u32::MAX, None), Some(2));
        let others = [chain[0].clone(), chain[2].clone()];
        kt_assert_eq!(lookup(others.to_vec(), u32::MAX, None), Some(3));
        TestResult::Pass
    }
    kernel_test_in!("net/reuseport", a_connected_socket_goes_before_its_group);

    /// `reuseport_select_sock_by_hash`, `reuseport_detach_sock`: each socket has
    /// an equal part of the hashes, the last one takes the place of one that
    /// leaves, and SO_INCOMING_CPU counts first.
    fn a_group_shares_flows_by_hash() -> TestResult {
        const HALF: u32 = 1 << 31;
        let group = Group::of(1, -1);
        group.add(2, -1);
        let pick = |hash| group.select(hash, None);
        kt_assert_eq!(
            [pick(0), pick(HALF - 1), pick(HALF), pick(u32::MAX)],
            [Some(1), Some(1), Some(2), Some(2)]
        );
        group.add(3, -1);
        group.remove(1);
        kt_assert_eq!([pick(0), pick(HALF)], [Some(3), Some(2)]);
        let members = |cpus: [i32; 3]| -> TcbChunks<Member> {
            let member = |key| Member {
                key: key as u64,
                incoming_cpu: cpus[key],
                connected: false,
            };
            (0..3).map(member).collect()
        };
        kt_assert_eq!(by_hash(&members([-1, 5, 7]), 0, 7), Some(2));
        kt_assert_eq!(by_hash(&members([-1, 5, 7]), 0, 6), Some(0));
        kt_assert_eq!(by_hash(&TcbChunks::new(), 0, 0), None);
        TestResult::Pass
    }
    kernel_test_in!("net/reuseport", a_group_shares_flows_by_hash);

    /// `run_bpf_filter`: the number that a program gives is that of the socket.
    /// The program starts at the payload and finds the IP header by
    /// `SKF_NET_OFF`. A number that no socket has leaves it to the hash.
    fn a_program_chooses_the_socket() -> TestResult {
        const LD_B: u16 = 0x30;
        const RET_A: u16 = 0x16;
        let load = |offset: i32| {
            let mut image = Vec::new();
            for (code, k) in [(LD_B, offset as u32), (RET_A, 0)] {
                image.extend_from_slice(&u16::to_ne_bytes(code));
                image.extend_from_slice(&[0, 0]);
                image.extend_from_slice(&k.to_ne_bytes());
            }
            cbpf::Program::from_bytes(&image).map(|program| SkFilter::Classic(Arc::new(program)))
        };
        let group = Group::of(10, -1);
        group.add(11, -1);
        group.add(12, -1);
        let ip = |last| IpAddr::V4(Ipv4Addr::new(192, 0, 2, last));
        let pick = |payload: &[u8]| {
            let packet = Packet {
                src: ip(1),
                dst: ip(2),
                protocol: 17,
                ttl: 64,
                tos: 0,
                ifindex: 1,
                header: &[0; 8],
                payload,
            };
            group.select(0, Some(&packet))
        };
        let (Some(first_byte), Some(last_of_destination)) = (load(0), load(cbpf::SKF_NET_OFF + 19))
        else {
            return TestResult::Fail("setup: a program was refused");
        };
        group.set_program(Some(first_byte));
        kt_assert_eq!(
            [pick(&[1]), pick(&[2]), pick(&[3]), pick(&[])],
            [Some(11), Some(12), Some(10), Some(10)]
        );
        group.set_program(Some(last_of_destination));
        kt_assert_eq!(pick(&[]), Some(12));
        kt_assert!(group.set_program(None).is_some(), "the program is gone");
        kt_assert_eq!(pick(&[1]), Some(10));
        TestResult::Pass
    }
    kernel_test_in!("net/reuseport", a_program_chooses_the_socket);
}
