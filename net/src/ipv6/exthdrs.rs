// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Extension headers of packets that come in (net/ipv6/exthdrs.c and exthdrs_core.c of
//! v7.4): the options for every hop and for the destination, how many and how long of
//! them `net.ipv6.max_*_opts_*` allow, and the source routes that `net.ipv6.conf` has the
//! host follow.

use alloc::borrow::Cow;
use alloc::boxed::Box;
use core::net::IpAddr;

use narf_lib::sysctl::ipv6::{self as conf6, Key};
use narf_lib::sysctl::ipv6_net::{self as net6, NetKey};

use super::addrs;
use super::forward::{forward, Fate, Transit};
use super::mib::{self, Ip6};
use super::{anycast, ioam6, rpl, seg6};
use crate::ipv6_stack::{self, Icmp6ErrorKind, L2Dst};
use crate::netfilter::{self, HookPoint};
use crate::pkt::IP_PROTO_TCP;
use crate::pkt_ipv6::IPV6_HDR_LEN;
use crate::xfrm::{self, input::SecPath};

pub(crate) const NEXTHDR_HOP: u8 = 0;
pub(crate) const NEXTHDR_ROUTING: u8 = 43;
pub(crate) const NEXTHDR_FRAGMENT: u8 = 44;
const NEXTHDR_AUTH: u8 = 51;
pub(crate) const NEXTHDR_NONE: u8 = 59;
pub(crate) const NEXTHDR_DEST: u8 = 60;

const TLV_PAD1: u8 = 0;
const TLV_PADN: u8 = 1;
const TLV_ROUTER_ALERT: u8 = 5;
const TLV_CALIPSO: u8 = 7;
const TLV_IOAM: u8 = 49;
const TLV_JUMBO: u8 = 194;
const TLV_HOME_ADDRESS: u8 = 201;

/// `IPV6_SRCRT_TYPE_2`, `IPV6_SRCRT_TYPE_4`.
const ROUTING_MOBILE: u8 = 2;
const ROUTING_SEGMENTS: u8 = 4;

/// Codes of Parameter Problem: `ICMPV6_HDR_FIELD`, `ICMPV6_UNK_OPTION`.
pub(crate) const HEADER_FIELD: u8 = 0;
const UNKNOWN_OPTION: u8 = 2;
/// `ICMPV6_HDR_INCOMP`: the first fragment has not all headers (RFC 8200 §4.5).
pub(crate) const HEADERS_CUT: u8 = 3;

/// Where the addresses of the IPv6 header are.
pub(super) const SRC_AT: usize = 8;
const DST_AT: usize = 24;

/// `ipv6_skip_exthdr` from the IPv6 header of `packet` on: the first header that is no
/// extension header, where it is, and the offset field of a Fragment header. Behind that of
/// a fragment that is not the first one, the headers are not known. `None` for a chain that
/// is cut off, or that ends without a payload.
pub(crate) fn skip(packet: &[u8]) -> Option<(u8, usize, u16)> {
    let (mut next, mut at, mut offset) = (*packet.get(6)?, 40, 0);
    loop {
        let header = match next {
            NEXTHDR_NONE => return None,
            NEXTHDR_HOP | NEXTHDR_ROUTING | NEXTHDR_FRAGMENT | NEXTHDR_AUTH | NEXTHDR_DEST => {
                packet.get(at..at + 2)?
            }
            _ => return Some((next, at, offset)),
        };
        let len = match next {
            NEXTHDR_FRAGMENT => {
                let field = packet.get(at + 2..at + 4)?;
                offset = u16::from_be_bytes([field[0], field[1]]);
                if offset & !7 != 0 {
                    return Some((next, at, offset));
                }
                8
            }
            NEXTHDR_AUTH => (usize::from(header[1]) + 2) * 4,
            _ => (usize::from(header[1]) + 1) * 8,
        };
        next = header[0];
        at += len;
    }
}

/// A packet whose headers are looked at one after another, as they change it.
pub(crate) struct Chain<'a> {
    pub(crate) net_ns_id: u64,
    pub(crate) iface: &'a str,
    /// It, whole, from its IPv6 header on.
    pub(crate) packet: Cow<'a, [u8]>,
    pub(crate) l2_dst: L2Dst,
    /// Where the number of the next header is (`IP6CB(skb)->nhoff`), and where that header
    /// is.
    pub(crate) nhoff: usize,
    pub(crate) at: usize,
    /// Where the source as it was on the wire is, which has changed places with the home
    /// address of a mobile node (`opt->dsthao`).
    pub(crate) care_of: Option<usize>,
    /// What IPsec's states for mobility say of it, if it met any.
    pub(crate) sec_path: Option<Box<SecPath>>,
    /// The mark that the hooks left it with (`skb->mark`).
    pub(crate) mark: u32,
    /// A routing header has been done with (`opt->srcrt`).
    routed: bool,
}

/// What comes after a header was looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// The next one.
    Next,
    /// Nothing: the packet was dropped, answered, or sent on to another host.
    Done,
}

/// Why a header is refused: with what to tell the sender, if it is told.
type Refused = Option<Icmp6ErrorKind>;

pub(super) fn is_group(addr: &[u8; 16]) -> bool {
    addr[0] == 0xff
}

impl<'a> Chain<'a> {
    /// `packet`, which has come in on `iface`, from the first header behind the IPv6 one on.
    pub(crate) fn new(
        net_ns_id: u64,
        iface: &'a str,
        packet: Cow<'a, [u8]>,
        l2_dst: L2Dst,
    ) -> Self {
        Self {
            net_ns_id,
            iface,
            packet,
            l2_dst,
            nhoff: 6,
            at: IPV6_HDR_LEN,
            care_of: None,
            sec_path: None,
            mark: 0,
            routed: false,
        }
    }

    /// The number of the header that is next.
    pub(crate) fn next_header(&self) -> u8 {
        self.packet[self.nhoff]
    }

    pub(super) fn addr(&self, at: usize) -> [u8; 16] {
        let mut addr = [0; 16];
        addr.copy_from_slice(&self.packet[at..at + 16]);
        addr
    }

    pub(crate) fn src(&self) -> [u8; 16] {
        self.addr(SRC_AT)
    }

    pub(crate) fn dst(&self) -> [u8; 16] {
        self.addr(DST_AT)
    }

    pub(super) fn count(&self, what: Ip6) {
        mib::of(self.net_ns_id, self.iface).ip(what, 1);
    }

    /// The length of the header that is next (`ipv6_optlen`), `None` if the packet has not
    /// all of it.
    fn header_len(&self) -> Option<usize> {
        let len = (usize::from(*self.packet.get(self.at + 1)?) + 1) * 8;
        (self.at + len <= self.packet.len()).then_some(len)
    }

    /// The header that was next, of `len` bytes, is done with.
    pub(crate) fn pass(&mut self, len: usize) {
        self.nhoff = self.at;
        self.at += len;
    }

    /// [`Self::pass`] for a routing header.
    pub(super) fn pass_route(&mut self, len: usize) {
        self.routed = true;
        self.pass(len);
    }

    pub(super) fn set_dst(&mut self, dst: &[u8; 16]) {
        self.packet.to_mut()[DST_AT..DST_AT + 16].copy_from_slice(dst);
    }

    /// Two addresses in the packet change places.
    fn swap(&mut self, a: usize, b: usize) {
        let (first, second) = (self.addr(a), self.addr(b));
        let packet = self.packet.to_mut();
        packet[a..a + 16].copy_from_slice(&second);
        packet[b..b + 16].copy_from_slice(&first);
    }

    /// The packet as its sender sent it (`mip6_addr_swap`), for an error to quote.
    pub(crate) fn as_sent(&self) -> Cow<'_, [u8]> {
        as_sent(&self.packet, self.care_of)
    }

    /// `icmpv6_send`.
    pub(crate) fn tell(&self, kind: Icmp6ErrorKind) {
        ipv6_stack::answer_error(
            self.net_ns_id,
            self.iface,
            self.l2_dst,
            kind,
            &self.as_sent(),
            self.mark,
        );
    }

    /// Run `body` with what IPsec's states for mobility say of the packet.
    pub(crate) fn within_sec_path<R>(
        sec_path: Option<Box<SecPath>>,
        body: impl FnOnce() -> R,
    ) -> R {
        match sec_path {
            Some(sec_path) => xfrm::input::with_sec_path(sec_path, body),
            None => body(),
        }
    }

    /// `ip6_parse_tlv`: look at the options of a header of `len` bytes. No more than `most`
    /// are taken, and with a number below 0 none that is not known.
    fn options(&mut self, hop_by_hop: bool, len: usize, most: i32) -> Result<(), Refused> {
        let known_alone = most < 0;
        let most = most.unsigned_abs();
        let (mut at, end) = (self.at + 2, self.at + len);
        let (mut count, mut padding) = (0u32, 0usize);
        while at < end {
            let kind = self.packet[at];
            if kind == TLV_PAD1 {
                padding += 1;
                if padding > 7 {
                    return Err(None);
                }
                at += 1;
                continue;
            }
            if end - at < 2 {
                return Err(None);
            }
            let size = usize::from(self.packet[at + 1]) + 2;
            if size > end - at {
                return Err(None);
            }
            if kind == TLV_PADN {
                // RFC 4942 §2.1.9.5: it aligns to eight bytes, and says nothing.
                padding += size;
                if padding > 7 || self.packet[at + 2..at + size].iter().any(|b| *b != 0) {
                    return Err(None);
                }
                at += size;
                continue;
            }
            count += 1;
            if count > most {
                return Err(None);
            }
            match kind {
                TLV_ROUTER_ALERT if hop_by_hop => {
                    if size != 4 {
                        return Err(None);
                    }
                }
                TLV_JUMBO if hop_by_hop => return Err(self.jumbo(at)),
                TLV_CALIPSO if hop_by_hop => {
                    // `ipv6_hop_calipso`, without a label that anybody maps.
                    let fits = size >= 10 && usize::from(self.packet[at + 6]) * 4 + 10 <= size;
                    if !fits {
                        return Err(None);
                    }
                }
                TLV_IOAM if hop_by_hop => {
                    if !ioam6::receive(self, at) {
                        return Err(None);
                    }
                }
                TLV_HOME_ADDRESS if !hop_by_hop => self.home_address(at)?,
                _ => self.unknown_option(at, known_alone)?,
            }
            padding = 0;
            at += size;
        }
        Ok(())
    }

    /// `ip6_tlvopt_unknown`: the upper two bits of its number say what is done about an
    /// option that is not known.
    fn unknown_option(&self, at: usize, known_alone: bool) -> Result<(), Refused> {
        let problem = Icmp6ErrorKind::ParameterProblem(UNKNOWN_OPTION, at as u32);
        match self.packet[at] >> 6 {
            _ if known_alone => Err(None),
            0 => Ok(()),
            2 => Err(Some(problem)),
            3 if !is_group(&self.dst()) => Err(Some(problem)),
            _ => Err(None),
        }
    }

    /// `ipv6_hop_jumbo`: no link here carries a packet that needs the option, so that it
    /// says something wrong, or the packet has not all that it says.
    fn jumbo(&self, at: usize) -> Refused {
        if self.packet[at + 1] != 4 || at & 3 != 2 {
            return None;
        }
        let len = u32::from_be_bytes([
            self.packet[at + 2],
            self.packet[at + 3],
            self.packet[at + 4],
            self.packet[at + 5],
        ]);
        if len <= u32::from(u16::MAX) {
            return Some(Icmp6ErrorKind::ParameterProblem(
                HEADER_FIELD,
                at as u32 + 2,
            ));
        }
        if self.packet[4..6] != [0, 0] {
            return Some(Icmp6ErrorKind::ParameterProblem(HEADER_FIELD, at as u32));
        }
        self.count(Ip6::InTruncatedPkts);
        None
    }

    /// `ipv6_dest_hao`: a mobile node sends from its care-of address, and says its home
    /// address, which IPsec has a state for. That is the source from here on.
    fn home_address(&mut self, at: usize) -> Result<(), Refused> {
        if self.care_of.is_some() || self.packet[at + 1] != 16 {
            return Err(None);
        }
        let home = self.addr(at + 2);
        if home == [0; 16] || is_group(&home) {
            return Err(None);
        }
        let (dst, care_of) = (self.dst(), self.src());
        self.mobile(&dst, &home, NEXTHDR_DEST, &care_of)?;
        self.swap(SRC_AT, at + 2);
        self.care_of = Some(at + 2);
        Ok(())
    }

    /// `xfrm6_input_addr`: there is a state for packets to `dst` from `src` by the header
    /// `proto`, for the care-of address `care_of`.
    fn mobile(
        &mut self,
        dst: &[u8; 16],
        src: &[u8; 16],
        proto: u8,
        care_of: &[u8; 16],
    ) -> Result<(), Refused> {
        let so_far = self.sec_path.take();
        let len = self.packet.len();
        let sec_path = xfrm::mobility::input_addr6(
            self.net_ns_id,
            so_far,
            len,
            xfrm::mobility::Mobile {
                dst,
                src,
                proto,
                care_of,
            },
        );
        self.sec_path = Some(sec_path.ok_or(Refused::None)?);
        Ok(())
    }

    /// `ipv6_destopt_rcv`.
    pub(crate) fn destination_options(&mut self) -> Step {
        let Some(len) = self.header_len() else {
            self.count(Ip6::InHdrErrors);
            return Step::Done;
        };
        if exceeds(self.net_ns_id, NetKey::MaxDstOptsLength, len) {
            return Step::Done;
        }
        let most = net6::int(self.net_ns_id, NetKey::MaxDstOptsNumber);
        if let Err(why) = self.options(false, len, most) {
            if let Some(kind) = why {
                self.tell(kind);
            }
            self.count(Ip6::InHdrErrors);
            return Step::Done;
        }
        self.pass(len);
        Step::Next
    }

    /// `ipv6_rthdr_rcv`: what is left of a source route is followed for the types that this
    /// host is told to take, and none of them is type 0 (RFC 5095).
    pub(crate) fn routing(&mut self) -> Step {
        let Some(len) = self.header_len() else {
            self.count(Ip6::InHdrErrors);
            return Step::Done;
        };
        if is_group(&self.dst()) || self.l2_dst == L2Dst::Multicast {
            self.count(Ip6::InAddrErrors);
            return Step::Done;
        }
        let kind = self.packet[self.at + 2];
        match kind {
            ROUTING_SEGMENTS => return seg6::receive(self, len),
            rpl::TYPE => return rpl::receive(self, len),
            _ => {}
        }
        let mut swapped = false;
        while self.packet[self.at + 3] != 0 {
            let taken = kind == ROUTING_MOBILE
                && least(self.net_ns_id, self.iface, Key::AcceptSourceRoute) >= 0;
            if !taken {
                self.count(Ip6::InHdrErrors);
                let at = self.at as u32 + 2;
                self.tell(Icmp6ErrorKind::ParameterProblem(HEADER_FIELD, at));
                return Step::Done;
            }
            if self.home_route(len).is_err() || !self.go_on() {
                return Step::Done;
            }
            swapped = true;
        }
        if kind == ROUTING_MOBILE && !swapped {
            // One that has nothing left is of no use to its home address.
            self.count(Ip6::InAddrErrors);
            return Step::Done;
        }
        self.pass_route(len);
        Step::Next
    }

    /// The type 2 routing header (RFC 6275 §6.4): the packet came to the care-of address of
    /// this host, and is for the home address in it.
    fn home_route(&mut self, len: usize) -> Result<(), Refused> {
        if len != 24 || self.packet[self.at + 3] != 1 {
            self.count(Ip6::InHdrErrors);
            return Err(None);
        }
        let home_at = self.at + 8;
        let home = self.addr(home_at);
        let (src, care_of) = (self.src(), self.dst());
        let known = self
            .mobile(&home, &src, NEXTHDR_ROUTING, &care_of)
            .is_ok_and(|()| addrs::is_home_address(self.net_ns_id, &home));
        if !known || is_group(&home) {
            self.count(Ip6::InAddrErrors);
            return Err(None);
        }
        let left = self.at + 3;
        self.packet.to_mut()[left] = 0;
        self.swap(DST_AT, home_at);
        Ok(())
    }

    /// `ip6_route_input` for a packet whose destination a routing header has changed.
    /// Returns whether it is for this host again, with one hop less, or for a node that this
    /// host answers for; else it is on its way, or dropped.
    pub(super) fn go_on(&mut self) -> bool {
        let dst = self.dst();
        // `::1` is no address that a packet from a link comes to, whatever the table of
        // addresses has.
        if dst == addrs::LOOPBACK {
            self.count(Ip6::InAddrErrors);
            return false;
        }
        if addrs::is_local_in(self.net_ns_id, &dst)
            || anycast::is_for(self.net_ns_id, self.iface, &dst)
        {
            if self.packet[7] <= 1 {
                self.count(Ip6::InHdrErrors);
                self.tell(Icmp6ErrorKind::TimeExceeded(0));
                return false;
            }
            self.packet.to_mut()[7] -= 1;
            return true;
        }
        let transit = Transit {
            net_ns_id: self.net_ns_id,
            iface_in: self.iface,
            packet: &self.packet,
            ct: None,
            mark: self.mark,
            source_routed: self.routed,
            rx: Default::default(),
        };
        let fate = Self::within_sec_path(self.sec_path.clone(), || forward(transit));
        fate == Fate::Input && self.comes_in()
    }

    /// `ip6_input` for a packet that a routing header has brought to a node that this host
    /// answers for: it goes on with that header, with as many hops as before. Returns
    /// whether the hook lets it in.
    fn comes_in(&self) -> bool {
        let hook = [HookPoint::LocalIn];
        let (net_ns_id, iface, packet) = (self.net_ns_id, self.iface, &self.packet);
        netfilter::ipv6_hooks(net_ns_id, &hook, iface, "", packet, false, None).is_some()
    }
}

/// `ipv6_frag_rcv`: whether the Fragment header at `at` in `packet` is that of a packet in one
/// piece: neither an offset nor more fragments (RFC 6946).
pub(crate) fn is_whole(packet: &[u8], at: usize) -> bool {
    let header = packet.get(at..at + 8);
    header.is_some_and(|h| u16::from_be_bytes([h[2], h[3]]) & !6 == 0)
}

/// `ipv6frag_thdr_truncated`: whether `packet`, a first fragment whose headers of type `next`
/// and on begin at `at`, ends before the header of the protocol above IPv6 does.
pub(crate) fn upper_header_is_cut(packet: &[u8], mut at: usize, mut next: u8) -> bool {
    const TCP: u8 = 6;
    const UDP: u8 = 17;
    const FRAGMENT: u8 = 44;
    const AUTH: u8 = 51;
    const ICMPV6: u8 = 58;
    // `ipv6_skip_exthdr`: a header that is cut itself is another matter.
    while matches!(next, 0 | 43 | FRAGMENT | AUTH | 59 | 60) {
        let Some(&[following, len]) = packet.get(at..).and_then(<[u8]>::first_chunk::<2>) else {
            return false;
        };
        at += match next {
            59 => return false,
            FRAGMENT => match packet.get(at + 2..at + 4) {
                Some(&[high, low]) if u16::from_be_bytes([high, low]) & !7 == 0 => 8,
                _ => return false,
            },
            AUTH => (usize::from(len) + 2) * 4,
            _ => (usize::from(len) + 1) * 8,
        };
        next = following;
    }
    let len = match next {
        TCP => 20,
        UDP | ICMPV6 => 8,
        _ => 1,
    };
    at + len > packet.len()
}

/// [`Chain::as_sent`].
pub(crate) fn as_sent(packet: &[u8], care_of: Option<usize>) -> Cow<'_, [u8]> {
    let Some(at) = care_of else {
        return Cow::Borrowed(packet);
    };
    let mut sent = packet.to_vec();
    let mut home = [0; 16];
    home.copy_from_slice(&sent[SRC_AT..SRC_AT + 16]);
    sent.copy_within(at..at + 16, SRC_AT);
    sent[at..at + 16].copy_from_slice(&home);
    Cow::Owned(sent)
}

/// Whether `len` is above the most that `key` allows, which none is where that is below 0.
fn exceeds(net_ns_id: u64, key: NetKey, len: usize) -> bool {
    i64::try_from(len).is_ok_and(|len| len > net6::get(net_ns_id, key))
}

/// The smaller of the values of `conf.all` and of the device.
pub(super) fn least(net_ns_id: u64, iface: &str, key: Key) -> i32 {
    conf6::all(net_ns_id, key).min(conf6::device_in(net_ns_id, iface, key))
}

/// `ipv6_parse_hopopts`: the hop-by-hop options of `packet`, which has just come in on
/// `iface`, are looked at before anything else is. `None` if the packet is dropped, and it
/// if it has none or goes on.
pub(crate) fn hop_by_hop<'a>(
    net_ns_id: u64,
    iface: &'a str,
    packet: &'a [u8],
    l2_dst: L2Dst,
) -> Option<Cow<'a, [u8]>> {
    if packet.get(6) != Some(&NEXTHDR_HOP) {
        return Some(Cow::Borrowed(packet));
    }
    let mut chain = Chain::new(net_ns_id, iface, Cow::Borrowed(packet), l2_dst);
    let looked_at = chain.header_len().is_some_and(|len| {
        if exceeds(net_ns_id, NetKey::MaxHbhLength, len) {
            return false;
        }
        let most = net6::int(net_ns_id, NetKey::MaxHbhOptsNumber);
        match chain.options(true, len, most) {
            Ok(()) => true,
            Err(why) => {
                if let Some(kind) = why {
                    chain.tell(kind);
                }
                false
            }
        }
    });
    if !looked_at {
        chain.count(Ip6::InHdrErrors);
        return None;
    }
    Some(chain.packet)
}

/// Whether the TCP segment for `destination` in `packet`, which this host sends to itself on
/// `lo`, gets to its socket: the extension headers are looked at as those of any packet are.
pub(crate) fn reaches_tcp(net_ns_id: u64, packet: &[u8], destination: IpAddr) -> bool {
    const LO: &str = "lo";
    let Some(packet) = hop_by_hop(net_ns_id, LO, packet, L2Dst::Unicast) else {
        return false;
    };
    let mut chain = Chain::new(net_ns_id, LO, packet, L2Dst::Unicast);
    loop {
        let step = match chain.next_header() {
            NEXTHDR_HOP => match chain.header_len() {
                Some(len) => {
                    chain.pass(len);
                    Step::Next
                }
                None => Step::Done,
            },
            NEXTHDR_DEST => chain.destination_options(),
            NEXTHDR_ROUTING => chain.routing(),
            next => return next == IP_PROTO_TCP && destination == IpAddr::from(chain.dst()),
        };
        if step == Step::Done {
            return false;
        }
    }
}

/// `find_prev_fhdr`: where the number and the header of the Fragment header of `packet`
/// are, if it has one.
pub(crate) fn fragment_header(packet: &[u8]) -> Option<(usize, usize)> {
    let (mut nhoff, mut at) = (6, IPV6_HDR_LEN);
    loop {
        let len = |unit: usize, more: usize| {
            let units = usize::from(*packet.get(at + 1)?) + more;
            Some(units * unit)
        };
        let len = match *packet.get(nhoff)? {
            NEXTHDR_FRAGMENT => return Some((nhoff, at)),
            NEXTHDR_AUTH => len(4, 2)?,
            NEXTHDR_HOP | NEXTHDR_ROUTING | NEXTHDR_DEST => len(8, 1)?,
            _ => return None,
        };
        nhoff = at;
        at += len;
    }
}
