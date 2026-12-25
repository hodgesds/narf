// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `NETLINK_NETFILTER` (`net/netfilter/nfnetlink.c`): requests, batches and
//! their answers, and the conntrack subsystem's `IPCTNL_MSG_CT_GET`.
//! `netlink_nft` has the messages of nf_tables.
//!
//! `conntrack -L` sends an `IPCTNL_MSG_CT_GET` dump. Replies are
//! `IPCTNL_MSG_CT_NEW` records sourced from the canonical conntrack snapshot,
//! followed by `NLMSG_DONE`.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use narf_lib::mutex::{Mutex, MutexGuard};

use crate::netfilter::conntrack::{self, ConntrackSnapshot, TcpSnapshot};
use crate::netfilter::filter::{Filter, Ruleset};
use crate::netfilter::{
    Address, L4Proto, NetfilterAdminHandle, NetfilterRights, Tuple, NFPROTO_IPV4, NFPROTO_IPV6,
    NFPROTO_UNSPEC,
};
use crate::netlink_nft::{
    self, Message, Transaction, EINVAL, EMLINK, ENOENT, ENOMEM, EOPNOTSUPP, EPERM,
};

const NLMSG_HDRLEN: usize = 16;
/// Types below are netlink's own (`NLMSG_MIN_TYPE`).
const NLMSG_MIN_TYPE: u16 = 0x10;
const NLMSG_ERROR: u16 = 2;
pub(crate) const NLMSG_DONE: u16 = 3;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;
pub(crate) const NLM_F_REQUEST: u16 = 1;
pub(crate) const NLM_F_MULTI: u16 = 2;
pub(crate) const NLM_F_ACK: u16 = 4;
pub(crate) const NLM_F_ECHO: u16 = 8;
pub(crate) const NLM_F_DUMP_INTR: u16 = 0x10;
pub(crate) const NLM_F_DUMP: u16 = 0x300;
const NLM_F_CAPPED: u16 = 0x100;
pub(crate) const NLM_F_REPLACE: u16 = 0x100;
pub(crate) const NLM_F_EXCL: u16 = 0x200;
pub(crate) const NLM_F_NONREC: u16 = 0x100;
pub(crate) const NLM_F_CREATE: u16 = 0x400;
pub(crate) const NLM_F_APPEND: u16 = 0x800;
const NLA_F_NESTED: u16 = 1 << 15;
/// `NFNL_SUBSYS_COUNT`.
const NFNL_SUBSYS_COUNT: u16 = 13;
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
pub(crate) const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_BATCH_GENID: u16 = 1;
const IPCTNL_MSG_CT_NEW: u16 = 0;
const IPCTNL_MSG_CT_GET: u16 = 1;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_STATUS: u16 = 3;
const CTA_PROTOINFO: u16 = 4;
const CTA_TIMEOUT: u16 = 7;
const CTA_USE: u16 = 11;
const CTA_ID: u16 = 12;
const CTA_PROTOINFO_TCP: u16 = 1;
const CTA_PROTOINFO_TCP_STATE: u16 = 1;
const CTA_PROTOINFO_TCP_WSCALE_ORIGINAL: u16 = 2;
const CTA_PROTOINFO_TCP_WSCALE_REPLY: u16 = 3;
const CTA_PROTOINFO_TCP_FLAGS_ORIGINAL: u16 = 4;
const CTA_PROTOINFO_TCP_FLAGS_REPLY: u16 = 5;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;
const CTA_PROTO_ICMP_ID: u16 = 4;
const CTA_PROTO_ICMPV6_ID: u16 = 7;
const IPS_SEEN_REPLY: u32 = 1 << 1;
const IPS_ASSURED: u32 = 1 << 2;
const IPS_CONFIRMED: u32 = 1 << 3;
const ERANGE: i32 = 34;
const ERESTART: i32 = 85;
const NLA_TYPE_MASK: u16 = !(3 << 14);
/// About as many bytes, and as many messages, of a dump are made at a time.
const DUMP_BYTES: usize = 16 * 1024;
const DUMP_MESSAGES: usize = 64;

/// What a request does in the name of the task that sent it.
pub trait Sender {
    /// `cond_resched`, between two messages. True when a fatal signal waits for
    /// the task, which will hear no answer.
    fn rest(&self) -> bool;

    /// `mutex_lock`.
    fn lock<'a>(&self, mutex: &'a Mutex<()>) -> MutexGuard<'a, ()>;

    /// `task_pid_nr` and `get_task_comm`.
    fn task(&self) -> (u32, String);

    /// `NETLINK_CB(skb).portid`.
    fn portid(&self) -> u32;

    /// `nfnetlink_has_listeners` in the namespace of the request.
    fn has_listeners(&self, group: u32) -> bool;

    /// `nfnetlink_send`: queue `datagrams` for the members of `group` there and
    /// those that are marked as an echo for the sender, a member or not.
    fn notify(&self, group: u32, datagrams: &[(bool, Vec<u8>)]);

    /// `nfnetlink_set_err` with `ENOBUFS`: messages to `group` were lost.
    fn lost(&self, group: u32);
}

pub(crate) fn align(len: usize) -> usize {
    (len + 3) & !3
}

pub(crate) fn frame(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
    let len = NLMSG_HDRLEN + payload.len();
    let mut out = Vec::with_capacity(align(len));
    out.extend_from_slice(&(len as u32).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(align(len), 0);
    out
}

/// `netlink_ack`: an error quotes the whole request, an acknowledgement its
/// header.
fn ack(errno: i32, request: &Request<'_>) -> Vec<u8> {
    let (flags, quoted) = if errno == 0 {
        (NLM_F_CAPPED, &request.bytes[..NLMSG_HDRLEN])
    } else {
        (0, request.bytes)
    };
    let mut payload = Vec::with_capacity(4 + quoted.len());
    payload.extend_from_slice(&(-errno).to_ne_bytes());
    payload.extend_from_slice(quoted);
    frame(NLMSG_ERROR, flags, request.seq, &payload)
}

pub(crate) fn push_attr(body: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    body.extend_from_slice(&len.to_ne_bytes());
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(payload);
    body.resize(align(body.len()), 0);
}

pub(crate) fn push_string_attr(body: &mut Vec<u8>, kind: u16, value: &str) {
    let mut bytes = value.as_bytes().to_vec();
    bytes.push(0);
    push_attr(body, kind, &bytes);
}

/// The attribute type of the source address in `CTA_TUPLE_IP`; the
/// destination's is the next.
fn address_attr<A: Address>() -> u16 {
    if A::FAMILY.1 == NFPROTO_IPV6 {
        CTA_IP_V6_SRC
    } else {
        CTA_IP_V4_SRC
    }
}

/// The attribute type of the identifier in `CTA_TUPLE_PROTO` for ICMP and
/// ICMPv6; those of the message's type and code are the next.
fn icmp_attr(proto_num: u8) -> Option<u16> {
    match proto_num {
        1 => Some(CTA_PROTO_ICMP_ID),
        58 => Some(CTA_PROTO_ICMPV6_ID),
        _ => None,
    }
}

/// Whether a tuple of protocol `proto_num` has ports. One without a tracker of its
/// own has only its number.
fn has_ports(proto_num: u8) -> bool {
    matches!(L4Proto::from_u8(proto_num), L4Proto::Tcp | L4Proto::Udp)
}

/// `ctnetlink_dump_tuples`. An ICMP tuple has the type and code of the message
/// in place of the source port and the identifier in place of the other.
fn tuple<A: Address + AsRef<[u8]>>(
    src: A,
    dst: A,
    sport: u16,
    dport: u16,
    proto_num: u8,
) -> Vec<u8> {
    let mut ip = Vec::new();
    push_attr(&mut ip, address_attr::<A>(), src.as_ref());
    push_attr(&mut ip, address_attr::<A>() + 1, dst.as_ref());
    let mut proto = Vec::new();
    push_attr(&mut proto, CTA_PROTO_NUM, &[proto_num]);
    if let Some(id) = icmp_attr(proto_num) {
        let [kind, code] = sport.to_be_bytes();
        push_attr(&mut proto, id, &dport.to_be_bytes());
        push_attr(&mut proto, id + 1, &[kind]);
        push_attr(&mut proto, id + 2, &[code]);
    } else if has_ports(proto_num) {
        push_attr(&mut proto, CTA_PROTO_SRC_PORT, &sport.to_be_bytes());
        push_attr(&mut proto, CTA_PROTO_DST_PORT, &dport.to_be_bytes());
    }
    let mut out = Vec::new();
    push_attr(&mut out, CTA_TUPLE_IP | NLA_F_NESTED, &ip);
    push_attr(&mut out, CTA_TUPLE_PROTO | NLA_F_NESTED, &proto);
    out
}

/// `tcp_to_nlattr`.
fn tcp_protoinfo(tcp: &TcpSnapshot) -> Vec<u8> {
    let mut info = Vec::new();
    push_attr(&mut info, CTA_PROTOINFO_TCP_STATE, &[tcp.state]);
    let scales = [
        CTA_PROTOINFO_TCP_WSCALE_ORIGINAL,
        CTA_PROTOINFO_TCP_WSCALE_REPLY,
    ];
    for (kind, scale) in scales.into_iter().zip(tcp.scale) {
        push_attr(&mut info, kind, &[scale]);
    }
    let flags = [
        CTA_PROTOINFO_TCP_FLAGS_ORIGINAL,
        CTA_PROTOINFO_TCP_FLAGS_REPLY,
    ];
    for (kind, flags) in flags.into_iter().zip(tcp.flags) {
        // `struct nf_ct_tcp_flags`, whose mask is for changes.
        push_attr(&mut info, kind, &[flags, 0]);
    }
    let mut out = Vec::new();
    push_attr(&mut out, CTA_PROTOINFO_TCP | NLA_F_NESTED, &info);
    out
}

fn encode_entry<A: Address + AsRef<[u8]>>(
    entry: &ConntrackSnapshot<A>,
    seq: u32,
    multipart: bool,
) -> Vec<u8> {
    let mut body = alloc::vec![A::FAMILY.1, 0, 0, 0]; // struct nfgenmsg
    let original = tuple(
        entry.orig_src,
        entry.orig_dst,
        entry.orig_sport,
        entry.orig_dport,
        entry.l4proto_num,
    );
    push_attr(&mut body, CTA_TUPLE_ORIG | NLA_F_NESTED, &original);
    let reply = tuple(
        entry.reply_src,
        entry.reply_dst,
        entry.reply_sport,
        entry.reply_dport,
        entry.l4proto_num,
    );
    push_attr(&mut body, CTA_TUPLE_REPLY | NLA_F_NESTED, &reply);
    let mut status = IPS_CONFIRMED;
    if entry.seen_reply {
        status |= IPS_SEEN_REPLY;
    }
    if entry.assured {
        status |= IPS_ASSURED;
    }
    push_attr(&mut body, CTA_STATUS, &status.to_be_bytes());
    push_attr(&mut body, CTA_TIMEOUT, &entry.timeout.to_be_bytes());
    if let Some(tcp) = &entry.tcp {
        push_attr(&mut body, CTA_PROTOINFO | NLA_F_NESTED, &tcp_protoinfo(tcp));
    }
    push_attr(&mut body, CTA_ID, &(entry.id as u32).to_be_bytes());
    // A query holds the flow that it found; a dump goes through the table and
    // holds none.
    let users = entry.use_count.saturating_sub(u32::from(multipart));
    push_attr(&mut body, CTA_USE, &users.to_be_bytes());
    frame(
        (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW,
        if multipart { NLM_F_MULTI } else { 0 },
        seq,
        &body,
    )
}

fn find_attr(attrs: &[u8], requested_kind: u16) -> Option<&[u8]> {
    let mut offset = 0;
    while offset + 4 <= attrs.len() {
        let len = u16::from_ne_bytes(attrs[offset..offset + 2].try_into().ok()?) as usize;
        let kind =
            u16::from_ne_bytes(attrs[offset + 2..offset + 4].try_into().ok()?) & NLA_TYPE_MASK;
        if len < 4 || offset + len > attrs.len() {
            return None;
        }
        if kind == requested_kind {
            return Some(&attrs[offset + 4..offset + len]);
        }
        offset += align(len);
    }
    None
}

/// `ctnetlink_parse_tuple` of `CTA_TUPLE_ORIG` or `CTA_TUPLE_REPLY`.
fn parse_tuple<A>(tuple: &[u8]) -> Option<Tuple<A>>
where
    A: Address + for<'a> TryFrom<&'a [u8]>,
{
    let ip = find_attr(tuple, CTA_TUPLE_IP)?;
    let proto = find_attr(tuple, CTA_TUPLE_PROTO)?;
    let src_ip = A::try_from(find_attr(ip, address_attr::<A>())?).ok()?;
    let dst_ip = A::try_from(find_attr(ip, address_attr::<A>() + 1)?).ok()?;
    let proto_num = *find_attr(proto, CTA_PROTO_NUM)?.first()?;
    let word = |kind: u16| -> Option<u16> {
        let raw = <[u8; 2]>::try_from(find_attr(proto, kind)?).ok()?;
        Some(u16::from_be_bytes(raw))
    };
    let (src_port, dst_port) = if let Some(id) = icmp_attr(proto_num) {
        let kind = *find_attr(proto, id + 1)?.first()?;
        let code = *find_attr(proto, id + 2)?.first()?;
        (u16::from_be_bytes([kind, code]), word(id)?)
    } else if has_ports(proto_num) {
        (word(CTA_PROTO_SRC_PORT)?, word(CTA_PROTO_DST_PORT)?)
    } else {
        (0, 0)
    };
    Some(Tuple {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        proto: proto_num,
    })
}

/// One netlink message.
#[derive(Clone, Copy)]
struct Request<'a> {
    kind: u16,
    flags: u16,
    seq: u32,
    /// All `nlmsg_len` bytes of it.
    bytes: &'a [u8],
}

impl<'a> Request<'a> {
    /// The message at the start of `rest`, if there is a whole one.
    fn read(rest: &'a [u8]) -> Option<Self> {
        let header = rest.first_chunk::<NLMSG_HDRLEN>()?;
        let [l0, l1, l2, l3, k0, k1, f0, f1, s0, s1, s2, s3, ..] = *header;
        let len = u32::from_ne_bytes([l0, l1, l2, l3]) as usize;
        if len < NLMSG_HDRLEN {
            return None;
        }
        Some(Self {
            kind: u16::from_ne_bytes([k0, k1]),
            flags: u16::from_ne_bytes([f0, f1]),
            seq: u32::from_ne_bytes([s0, s1, s2, s3]),
            bytes: rest.get(..len)?,
        })
    }

    /// What follows it in `rest`, where it was read.
    fn skip<'b>(&self, rest: &'b [u8]) -> &'b [u8] {
        rest.get(align(self.bytes.len())..).unwrap_or(&[])
    }

    fn subsystem(&self) -> u16 {
        self.kind >> 8
    }

    /// `struct nfgenmsg` and what follows it. `None` when it is cut short.
    fn body(&self) -> Option<([u8; 4], &'a [u8])> {
        let (header, attrs) = self.bytes[NLMSG_HDRLEN..].split_first_chunk::<4>()?;
        Some((*header, attrs))
    }

    fn message(&self) -> Option<Message<'a>> {
        let ([family, ..], attrs) = self.body()?;
        Some(Message {
            kind: self.kind & 0xff,
            flags: self.flags,
            seq: self.seq,
            family,
            attrs,
        })
    }
}

/// The ruleset of namespace `net_ns_id` as it is now, to list it. That makes
/// no state for a namespace that has none.
fn current_ruleset(net_ns_id: u64) -> Ruleset {
    if net_ns_id == 0 {
        return crate::netfilter::filter::filter().fork().1;
    }
    match crate::netfilter::namespace::lookup(net_ns_id) {
        Some(namespace) => namespace.filter.fork().1,
        None => Ruleset::new(),
    }
}

/// Run `f` on the ruleset of namespace `net_ns_id`, to change it.
fn with_ruleset<R>(net_ns_id: u64, f: impl FnOnce(&Filter) -> R) -> R {
    if net_ns_id == 0 {
        return f(crate::netfilter::filter::filter());
    }
    f(&crate::netfilter::namespace::get(net_ns_id).filter)
}

/// `ctnetlink_get_conntrack` of one flow, by its tuple in either direction.
fn get_conntrack(net_ns_id: u64, message: Message<'_>, seq: u32) -> Result<Vec<u8>, i32> {
    let tuple = find_attr(message.attrs, CTA_TUPLE_ORIG)
        .or_else(|| find_attr(message.attrs, CTA_TUPLE_REPLY))
        .ok_or(EINVAL)?;
    match message.family {
        NFPROTO_IPV4 => {
            let tuple = parse_tuple(tuple).ok_or(EINVAL)?;
            let flow = conntrack::find_in(net_ns_id, &tuple).ok_or(ENOENT)?;
            Ok(encode_entry(&flow, seq, false))
        }
        NFPROTO_IPV6 => {
            let tuple = parse_tuple(tuple).ok_or(EINVAL)?;
            let flow = conntrack::find6_in(net_ns_id, &tuple).ok_or(ENOENT)?;
            Ok(encode_entry(&flow, seq, false))
        }
        _ => Err(EOPNOTSUPP),
    }
}

/// What a [`Dump`] lists.
enum Listed {
    /// The ruleset of a namespace.
    Nftables {
        net_ns_id: u64,
        dump: netlink_nft::Dump,
    },
    /// The IPv4 flows of a namespace, then the IPv6 ones: which are left, and
    /// the number of the next.
    Flows {
        net_ns_id: u64,
        ipv4: bool,
        ipv6: bool,
        next: u64,
    },
}

/// A listing whose reader has not seen its end (`struct netlink_callback`). It
/// is made as it is read, so that it takes no more memory than its reader has
/// room for, and keeps nothing else for a reader that does not come back.
pub struct Dump {
    seq: u32,
    listed: Listed,
    ended: bool,
}

impl core::fmt::Debug for Dump {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Dump")
            .field("seq", &self.seq)
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

impl Dump {
    /// `netlink_dump`: the next messages, `NLMSG_DONE` behind the last.
    pub fn fill(&mut self, sender: &dyn Sender) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut bytes = 0;
        while !self.ended && bytes < DUMP_BYTES && out.len() < DUMP_MESSAGES {
            let made = out.len();
            self.more(&mut out);
            bytes += out[made..].iter().map(Vec::len).sum::<usize>();
            sender.rest();
        }
        out
    }

    /// Whether [`Self::fill`] has given the last message.
    pub fn ended(&self) -> bool {
        self.ended
    }

    /// Add a few messages, or none, to `out`.
    fn more(&mut self, out: &mut Vec<Vec<u8>>) {
        let seq = self.seq;
        let mut flags = NLM_F_MULTI;
        let mut errno = 0;
        match &mut self.listed {
            Listed::Nftables { net_ns_id, dump } => {
                let ruleset = current_ruleset(*net_ns_id);
                match dump.next_of(&ruleset) {
                    Ok(Some(message)) => {
                        out.push(message);
                        return;
                    }
                    Ok(None) => {}
                    Err(error) => errno = error,
                }
                flags |= dump.interrupted(&ruleset);
            }
            Listed::Flows {
                net_ns_id,
                ipv4,
                ipv6,
                next,
            } => {
                if *ipv4 {
                    match conntrack::page_in(*net_ns_id, next) {
                        Some(flows) => {
                            out.extend(flows.iter().map(|flow| encode_entry(flow, seq, true)));
                        }
                        None => (*ipv4, *next) = (false, 0),
                    }
                    return;
                }
                if *ipv6 {
                    match conntrack::page6_in(*net_ns_id, next) {
                        Some(flows) => {
                            out.extend(flows.iter().map(|flow| encode_entry(flow, seq, true)));
                        }
                        None => *ipv6 = false,
                    }
                    return;
                }
            }
        }
        self.ended = true;
        // `netlink_dump_done`.
        let result: i32 = -errno;
        out.push(frame(NLMSG_DONE, flags, seq, &result.to_ne_bytes()));
    }
}

/// The answer to a request.
#[derive(Debug)]
pub enum Answer {
    /// These messages.
    Messages(Vec<Vec<u8>>),
    /// The sender may not ask: this, and nothing for the rest of the datagram.
    Refused(Vec<Vec<u8>>),
    /// A listing to start, unless the socket still has one.
    Dump(alloc::boxed::Box<Dump>),
}

impl Answer {
    fn dump(seq: u32, listed: Listed) -> Self {
        Self::Dump(alloc::boxed::Box::new(Dump {
            seq,
            listed,
            ended: false,
        }))
    }
}

/// `nfnetlink_rcv_msg`: the answer to a message outside a batch.
fn answer_message(
    net_ns_id: u64,
    request: &Request<'_>,
    sender: &dyn Sender,
) -> Result<Answer, i32> {
    let Some(message) = request.message() else {
        return Ok(Answer::Messages(Vec::new()));
    };
    match request.subsystem() {
        // Changes are taken in a batch only (`NFNL_CB_BATCH`).
        NFNL_SUBSYS_NFTABLES => {
            let ruleset = current_ruleset(net_ns_id);
            let answer = netlink_nft::get(&ruleset, message, request.seq, sender)?;
            Ok(match answer {
                netlink_nft::Answer::Messages(messages) => Answer::Messages(messages),
                netlink_nft::Answer::Dump(dump) => {
                    Answer::dump(request.seq, Listed::Nftables { net_ns_id, dump })
                }
            })
        }
        NFNL_SUBSYS_CTNETLINK if message.kind == IPCTNL_MSG_CT_GET => {
            if message.flags & NLM_F_DUMP != 0 {
                let of = |family| message.family == family || message.family == NFPROTO_UNSPEC;
                let listed = Listed::Flows {
                    net_ns_id,
                    ipv4: of(NFPROTO_IPV4),
                    ipv6: of(NFPROTO_IPV6),
                    next: 0,
                };
                return Ok(Answer::dump(request.seq, listed));
            }
            let flow = get_conntrack(net_ns_id, message, request.seq)?;
            Ok(Answer::Messages(alloc::vec![flow]))
        }
        NFNL_SUBSYS_CTNETLINK => Err(EOPNOTSUPP),
        // No such subsystem.
        _ => Err(EINVAL),
    }
}

/// How `nfnetlink_rcv_batch` came to the end of a batch.
enum End<'a> {
    /// `NFNL_BATCH_DONE`, by this message.
    Done(Request<'a>),
    /// The datagram ended, which only asks whether the changes could be made
    /// (`nft -c`): nothing is applied (`NFNL_ABORT_VALIDATE`).
    Check,
    /// A message failed: nothing is applied, and the answers are sent.
    Failed,
    /// A message cannot be read, or another batch begins in this one: nothing
    /// is applied or answered.
    Malformed,
    /// There is no memory for a message: that is the only answer.
    NoMemory,
    /// The sender is being killed: nothing is applied or answered.
    Killed,
}

/// The table that a message which adds a rule or an element adds it to: family
/// and `NFTA_RULE_TABLE`, or `NFTA_SET_ELEM_LIST_TABLE`, which is the same.
fn adds_to<'a>(message: &Message<'a>) -> Option<(u8, &'a [u8])> {
    let adds = matches!(
        message.kind,
        netlink_nft::NFT_MSG_NEWRULE | netlink_nft::NFT_MSG_NEWSETELEM
    );
    let table = find_attr(message.attrs, netlink_nft::NFTA_RULE_TABLE as u16);
    table.filter(|_| adds).map(|table| (message.family, table))
}

/// Read the messages of a batch behind its first and apply them to
/// `transaction`. Behind the message number `too_far`, the first after which
/// the jumps go too far, whatever is added to its table goes too far as well
/// (`NFT_VALIDATE_DO`).
fn read_batch<'a>(
    mut rest: &'a [u8],
    transaction: &mut Transaction,
    too_far: Option<usize>,
    replies: &mut Vec<Vec<u8>>,
    sender: &dyn Sender,
) -> End<'a> {
    let mut failed = false;
    let mut number = 0;
    let mut too_far_in = None;
    while rest.len() >= NLMSG_HDRLEN {
        if sender.rest() {
            return End::Killed;
        }
        let Some((request, message)) =
            Request::read(rest).and_then(|request| Some((request, request.message()?)))
        else {
            return End::Malformed;
        };
        let result = if request.flags & NLM_F_REQUEST == 0 {
            Err(EINVAL)
        } else if request.kind == NFNL_MSG_BATCH_BEGIN {
            return End::Malformed;
        } else if request.kind == NFNL_MSG_BATCH_END {
            return if failed {
                End::Failed
            } else {
                End::Done(request)
            };
        } else if request.kind < NLMSG_MIN_TYPE || request.subsystem() != NFNL_SUBSYS_NFTABLES {
            Err(EINVAL)
        } else {
            let mut result = transaction.change(message);
            if too_far == Some(number) {
                too_far_in = adds_to(&message);
                result = Err(EMLINK);
            } else if too_far_in.is_some() && too_far_in == adds_to(&message) {
                result = result.and(Err(EMLINK));
            }
            number += 1;
            result
        };
        if result == Err(ENOMEM) {
            return End::NoMemory;
        }
        // After an error the rest is read all the same, so that the program
        // hears of all errors.
        failed |= result.is_err();
        if result.is_err() || request.flags & NLM_F_ACK != 0 {
            replies.push(ack(result.err().unwrap_or(0), &request));
        }
        rest = request.skip(rest);
    }
    if failed {
        End::Failed
    } else {
        End::Check
    }
}

/// Which message of a batch, all of which `ruleset` takes, is the first after
/// which the jumps go too far. Linux looks at them after each message
/// (`NFT_VALIDATE_DO`); here the batch is run in part some times over, since a
/// look at them takes longer than a message.
fn first_too_far(ruleset: &Ruleset, rest: &[u8], sender: &dyn Sender) -> usize {
    let mut messages = Vec::new();
    let mut left = rest;
    while let Some(request) = Request::read(left) {
        if request.kind == NFNL_MSG_BATCH_END {
            break;
        }
        messages.extend(request.message());
        left = request.skip(left);
    }
    // After `fine` messages they do not, after `bad` they do.
    let (mut fine, mut bad) = (0, messages.len());
    while bad - fine > 1 {
        let half = fine + (bad - fine) / 2;
        let mut transaction = Transaction::new(ruleset.clone());
        for message in &messages[..half] {
            let _ = transaction.change(*message);
            if sender.rest() {
                return 0;
            }
        }
        let rest = || {
            sender.rest();
        };
        if transaction.jumps_end(&rest) {
            fine = half;
        } else {
            bad = half;
        }
    }
    fine
}

/// `nfnetlink_rcv_skb_batch` and `nfnetlink_rcv_batch`: the messages behind
/// `begin` change a private copy of the ruleset, which replaces the ruleset at
/// the batch's end. Without that end, or after any error, nothing is changed.
/// The answers are errors and acknowledgements only; what changed is told by
/// way of [`Sender::notify`].
fn run_batch(
    net_ns_id: u64,
    begin: &Request<'_>,
    rest: &[u8],
    sender: &dyn Sender,
) -> Vec<Vec<u8>> {
    let Some((header, attrs)) = begin.body() else {
        return Vec::new();
    };
    // Old programs give the subsystem in the host's byte order.
    let resource = [header[2], header[3]];
    let nftables = NFNL_SUBSYS_NFTABLES.to_ne_bytes() == resource
        || NFNL_SUBSYS_NFTABLES.to_be_bytes() == resource;
    if !nftables {
        let known = u16::from_be_bytes(resource) < NFNL_SUBSYS_COUNT;
        return alloc::vec![ack(if known { EOPNOTSUPP } else { EINVAL }, begin)];
    }
    let expected = match find_attr(attrs, NFNL_BATCH_GENID).map(<[u8]>::first_chunk::<4>) {
        None => 0,
        Some(Some(generation)) => u32::from_be_bytes(*generation),
        Some(None) => return alloc::vec![ack(ERANGE, begin)],
    };
    with_ruleset(net_ns_id, |live| {
        // `nf_tables_valid_genid` takes it, and `nf_tables_commit` or
        // `nf_tables_abort` gives it back.
        let _turn = sender.lock(&live.commit_mutex);
        change_ruleset(live, expected, begin, rest, sender)
    })
}

/// [`run_batch`] with the namespace's `commit_mutex` held.
fn change_ruleset(
    live: &Filter,
    expected: u32,
    begin: &Request<'_>,
    rest: &[u8],
    sender: &dyn Sender,
) -> Vec<Vec<u8>> {
    let mut too_far = None;
    loop {
        let (generation, ruleset) = live.fork();
        if expected != 0 && expected != generation {
            return alloc::vec![ack(ERESTART, begin)];
        }
        let mut replies = Vec::new();
        if begin.flags & NLM_F_ACK != 0 {
            replies.push(ack(0, begin));
        }
        let mut transaction = Transaction::of(ruleset.clone(), sender);
        let end = match read_batch(rest, &mut transaction, too_far, &mut replies, sender) {
            End::Done(end) => Some(end),
            End::Check => None,
            End::Failed => return replies,
            End::Malformed | End::Killed => return Vec::new(),
            End::NoMemory => return alloc::vec![ack(ENOMEM, begin)],
        };
        let jumps_end = transaction.jumps_end(&|| {
            sender.rest();
        });
        if !jumps_end && too_far.is_none() {
            // `NFNL_BATCH_REPLAY`, to say which message is wrong.
            too_far = Some(first_too_far(&ruleset, rest, sender));
            continue;
        }
        if !jumps_end {
            replies.insert(0, ack(EMLINK, begin));
            return replies;
        }
        let Some(end) = end else {
            return replies;
        };
        let (ruleset, notice) = match transaction.finish() {
            Ok(finished) => finished,
            Err(errno) => {
                replies.insert(0, ack(errno, begin));
                return replies;
            }
        };
        let changed = ruleset.is_changed();
        let committed = live.commit(generation, ruleset, &|| {
            sender.rest();
        });
        if committed {
            // Before the acknowledgements.
            if changed {
                notice.send(begin.flags, begin.seq, sender);
            }
            if end.flags & NLM_F_ACK != 0 {
                replies.push(ack(0, &end));
            }
            return replies;
        }
        // A rule that comes from inside the kernel went in meanwhile.
    }
}

/// `nfnetlink_rcv`: the answer to the first message of `request`, or to the
/// batch that it begins, sent in namespace `net_ns_id`. Without authority over
/// it, to list or to change, that is `EPERM`. What is no whole message is
/// passed over.
pub fn answer(
    net_ns_id: u64,
    request: &[u8],
    admin: Option<&NetfilterAdminHandle>,
    sender: &dyn Sender,
) -> Answer {
    let Some(first) = Request::read(request) else {
        return Answer::Messages(Vec::new());
    };
    let is_batch = first.kind == NFNL_MSG_BATCH_BEGIN;
    let resets = first.kind == (NFNL_SUBSYS_NFTABLES << 8) | netlink_nft::NFT_MSG_GETRULE_RESET;
    let needed = if is_batch || resets {
        NetfilterRights::RULESET
    } else {
        NetfilterRights::READ
    };
    let allowed =
        admin.is_some_and(|admin| admin.net_ns_id() == net_ns_id && admin.check(needed).is_ok());
    if !allowed {
        return Answer::Refused(alloc::vec![ack(EPERM, &first)]);
    }
    if is_batch {
        return Answer::Messages(run_batch(net_ns_id, &first, first.skip(request), sender));
    }
    // `netlink_rcv_skb`.
    let mut replies = Vec::new();
    if first.flags & NLM_F_REQUEST != 0 && first.kind >= NLMSG_MIN_TYPE {
        match answer_message(net_ns_id, &first, sender) {
            Ok(Answer::Messages(messages)) => replies = messages,
            // It ends with NLMSG_DONE, not with an acknowledgement
            // (`netlink_dump_start`).
            Ok(dump) => return dump,
            Err(errno) => {
                replies.push(ack(errno, &first));
                return Answer::Messages(replies);
            }
        }
    }
    if first.flags & NLM_F_ACK != 0 {
        replies.push(ack(0, &first));
    }
    Answer::Messages(replies)
}

/// A sender whose task nothing else waits for.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) struct Alone;

#[cfg(any(test, feature = "kernel-test"))]
impl Sender for Alone {
    fn rest(&self) -> bool {
        false
    }

    fn lock<'a>(&self, mutex: &'a Mutex<()>) -> MutexGuard<'a, ()> {
        loop {
            if let Some(guard) = mutex.try_lock() {
                return guard;
            }
            core::hint::spin_loop();
        }
    }

    fn task(&self) -> (u32, String) {
        (7, String::from("alone"))
    }

    fn portid(&self) -> u32 {
        0
    }

    fn has_listeners(&self, _group: u32) -> bool {
        false
    }

    fn notify(&self, _group: u32, _datagrams: &[(bool, Vec<u8>)]) {}

    fn lost(&self, _group: u32) {}
}

/// The answers to all requests of a datagram, listings to their end.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn build_replies_authorized(
    net_ns_id: u64,
    datagram: &[u8],
    admin: Option<&NetfilterAdminHandle>,
) -> Vec<Vec<u8>> {
    let mut replies = Vec::new();
    let mut rest = datagram;
    while let Some(request) = Request::read(rest) {
        match answer(net_ns_id, rest, admin, &Alone) {
            Answer::Messages(mut messages) => replies.append(&mut messages),
            Answer::Refused(mut messages) => {
                replies.append(&mut messages);
                break;
            }
            Answer::Dump(mut dump) => {
                while !dump.ended() {
                    replies.append(&mut dump.fill(&Alone));
                }
            }
        }
        if request.kind == NFNL_MSG_BATCH_BEGIN {
            break;
        }
        rest = request.skip(rest);
    }
    replies
}

#[cfg(any(test, feature = "kernel-test"))]
mod tests {
    use super::*;

    /// The replies to a request in the initial namespace.
    fn build_replies(datagram: &[u8]) -> Vec<Vec<u8>> {
        let admin = NetfilterAdminHandle::for_request(0);
        build_replies_authorized(0, datagram, Some(&admin))
    }

    fn request() -> Vec<u8> {
        frame(
            (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET,
            1 | NLM_F_DUMP,
            55,
            &[NFPROTO_IPV4, 0, 0, 0],
        )
    }

    fn empty_conntrack_dump_terminates() -> narf_kernel_test::TestResult {
        crate::netfilter::conntrack::__reset_for_test();
        let replies = build_replies(&request());
        narf_kernel_test::kt_assert_eq!(replies.len(), 1);
        narf_kernel_test::kt_assert_eq!(
            u16::from_ne_bytes(replies[0][4..6].try_into().unwrap()),
            NLMSG_DONE
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", empty_conntrack_dump_terminates);

    /// `nfnetlink_rcv_msg`: a subsystem that is not there is `EINVAL`.
    fn unsupported_subsystem_returns_error() -> narf_kernel_test::TestResult {
        let mut request = request();
        request[4..6].copy_from_slice(&0x0201u16.to_ne_bytes());
        let replies = build_replies(&request);
        narf_kernel_test::kt_assert_eq!(
            i32::from_ne_bytes(
                replies[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                    .try_into()
                    .unwrap()
            ),
            -EINVAL
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", unsupported_subsystem_returns_error);

    /// Requests in one datagram are answered in turn. A dump ends with
    /// `NLMSG_DONE` and has no acknowledgement behind it, although one was
    /// asked for (`netlink_dump_start` returns `-EINTR`).
    fn requests_in_one_datagram_keep_their_sequences() -> narf_kernel_test::TestResult {
        crate::netfilter::conntrack::__reset_for_test();
        let first = request();
        let mut second = request();
        second[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP | NLM_F_ACK).to_ne_bytes());
        second[8..12].copy_from_slice(&56u32.to_ne_bytes());
        let mut datagram = first;
        datagram.extend_from_slice(&second);
        // Netlink's own NLMSG_NOOP is not looked at, only acknowledged.
        datagram.extend_from_slice(&frame(1, NLM_F_REQUEST | NLM_F_ACK, 57, &[]));
        let replies = build_replies(&datagram);
        let seen: Vec<(u16, u32)> = replies
            .iter()
            .filter_map(|reply| Request::read(reply))
            .map(|reply| (reply.kind, reply.seq))
            .collect();
        let expected = [(NLMSG_DONE, 55), (NLMSG_DONE, 56), (NLMSG_ERROR, 57)];
        narf_kernel_test::kt_assert_eq!(seen.as_slice(), expected.as_slice());
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/netlink_netfilter",
        requests_in_one_datagram_keep_their_sequences
    );

    fn point_query_finds_canonical_tuple_and_omits_multi_flag() -> narf_kernel_test::TestResult {
        crate::netfilter::conntrack::__reset_for_test();
        let tracked = crate::netfilter::Tuple {
            src_ip: [192, 0, 2, 1],
            dst_ip: [198, 51, 100, 2],
            src_port: 4242,
            dst_port: 443,
            proto: 6,
        };
        let now = narf_scheduler::narf_time::monotonic_ns();
        narf_kernel_test::kt_assert!(crate::netfilter::conntrack::ct()
            .insert_new(tracked, now)
            .is_some());

        let mut body = alloc::vec![NFPROTO_IPV4, 0, 0, 0];
        let attrs = tuple(
            tracked.src_ip,
            tracked.dst_ip,
            tracked.src_port,
            tracked.dst_port,
            tracked.proto,
        );
        push_attr(&mut body, CTA_TUPLE_ORIG | NLA_F_NESTED, &attrs);
        let query = frame(
            (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET,
            NLM_F_REQUEST,
            77,
            &body,
        );
        let replies = build_replies(&query);
        narf_kernel_test::kt_assert_eq!(replies.len(), 1);
        narf_kernel_test::kt_assert_eq!(
            u16::from_ne_bytes(replies[0][4..6].try_into().unwrap()),
            (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW
        );
        narf_kernel_test::kt_assert_eq!(
            u16::from_ne_bytes(replies[0][6..8].try_into().unwrap()) & NLM_F_MULTI,
            0
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!(
        "net/netlink_netfilter",
        point_query_finds_canonical_tuple_and_omits_multi_flag
    );

    /// The record of the flow that `packet` begins, as a point query for it
    /// returns it, without the headers.
    fn record_of(packet: &mut [u8], attrs: &[u8]) -> Option<Vec<u8>> {
        use crate::netfilter::{HookPoint, PktCtx, Verdict};
        conntrack::__reset_for_test();
        let verdict = conntrack::conntrack_hook(&mut PktCtx::new_ipv4(
            HookPoint::LocalOut,
            "",
            "eth0",
            packet,
        ));
        let mut body = alloc::vec![NFPROTO_IPV4, 0, 0, 0];
        push_attr(&mut body, CTA_TUPLE_ORIG | NLA_F_NESTED, attrs);
        let kind = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET;
        let replies = build_replies(&frame(kind, NLM_F_REQUEST, 79, &body));
        conntrack::__reset_for_test();
        let reply = replies.into_iter().next()?;
        let is_record =
            reply[4..6] == ((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW).to_ne_bytes();
        (verdict == Verdict::Accept && is_record).then(|| reply[NLMSG_HDRLEN + 4..].to_vec())
    }

    /// `ctnetlink_fill_info`: the record of a connection says how it stands,
    /// and that of a ping has the ICMP fields in its tuple.
    fn records_say_what_is_tracked() -> narf_kernel_test::TestResult {
        let (us, them) = ([192, 0, 2, 1], [198, 51, 100, 2]);
        let datagram = |proto: u8, l4: &[u8]| {
            let mut packet = alloc::vec![0u8; 20];
            packet[0] = 0x45;
            packet[3] = 20 + l4.len() as u8;
            packet[9] = proto;
            packet[12..16].copy_from_slice(&us);
            packet[16..20].copy_from_slice(&them);
            packet.extend_from_slice(l4);
            packet
        };
        // A SYN from port 4242 to port 443 that offers to scale by 7.
        let mut syn = [0u8; 24];
        syn[..2].copy_from_slice(&4242u16.to_be_bytes());
        syn[2..4].copy_from_slice(&443u16.to_be_bytes());
        syn[12] = 0x60;
        syn[13] = 0x02;
        syn[14] = 4;
        syn[20..].copy_from_slice(&[3, 3, 7, 1]);
        let attrs = tuple(us, them, 4242, 443, 6);
        let Some(record) = record_of(&mut datagram(6, &syn), &attrs) else {
            return narf_kernel_test::TestResult::Fail("no record of the connection");
        };
        narf_kernel_test::kt_assert_eq!(
            find_attr(&record, CTA_STATUS),
            Some(&IPS_CONFIRMED.to_be_bytes()[..])
        );
        let info =
            find_attr(&record, CTA_PROTOINFO).and_then(|info| find_attr(info, CTA_PROTOINFO_TCP));
        let of = |kind: u16| info.and_then(|info| find_attr(info, kind));
        narf_kernel_test::kt_assert_eq!(of(CTA_PROTOINFO_TCP_STATE), Some(&[1][..]));
        narf_kernel_test::kt_assert_eq!(of(CTA_PROTOINFO_TCP_WSCALE_ORIGINAL), Some(&[7][..]));
        narf_kernel_test::kt_assert_eq!(of(CTA_PROTOINFO_TCP_WSCALE_REPLY), Some(&[0][..]));
        narf_kernel_test::kt_assert_eq!(of(CTA_PROTOINFO_TCP_FLAGS_ORIGINAL), Some(&[1, 0][..]));
        narf_kernel_test::kt_assert_eq!(of(CTA_PROTOINFO_TCP_FLAGS_REPLY), Some(&[0, 0][..]));

        let mut ping = [8, 0, 0, 0, 0x12, 0x34, 0, 1];
        let sum = crate::pkt::ip_checksum(&ping);
        ping[2..4].copy_from_slice(&sum.to_be_bytes());
        let attrs = tuple(us, them, 0x0800, 0x1234, 1);
        let Some(record) = record_of(&mut datagram(1, &ping), &attrs) else {
            return narf_kernel_test::TestResult::Fail("no record of the ping");
        };
        narf_kernel_test::kt_assert!(find_attr(&record, CTA_PROTOINFO).is_none());
        narf_kernel_test::kt_assert_eq!(find_attr(&record, CTA_USE), Some(&2u32.to_be_bytes()[..]));
        let answer = find_attr(&record, CTA_TUPLE_REPLY)
            .and_then(|tuple| find_attr(tuple, CTA_TUPLE_PROTO))
            .unwrap_or(&[]);
        narf_kernel_test::kt_assert_eq!(find_attr(answer, CTA_PROTO_ICMP_ID + 1), Some(&[0][..]));
        narf_kernel_test::kt_assert_eq!(
            find_attr(answer, CTA_PROTO_ICMP_ID),
            Some(&[0x12, 0x34][..])
        );
        narf_kernel_test::kt_assert!(find_attr(answer, CTA_PROTO_SRC_PORT).is_none());
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", records_say_what_is_tracked);

    /// `ctnetlink_dump_tuples_ip` and `icmpv6_tuple_to_nlattr`: an ICMPv6 flow
    /// is listed in its own family and in all, and found by its tuple.
    fn ipv6_flows_are_listed() -> narf_kernel_test::TestResult {
        use crate::netfilter::{conntrack::conntrack_hook, namespace, HookPoint, PktCtx};
        const NS: u64 = 0x7566_7720;
        namespace::remove(NS);
        let mut echo = alloc::vec![0u8; 48];
        echo[0] = 0x60;
        (echo[5], echo[6], echo[7]) = (8, 58, 64);
        (echo[8], echo[23]) = (0xfd, 1);
        (echo[24], echo[39]) = (0xfd, 2);
        (echo[40], echo[45]) = (128, 7);
        let ctx = PktCtx::new_ipv6_ref(HookPoint::LocalOut, "", "", &echo);
        let _ = conntrack_hook(&mut ctx.with_net_ns(NS));

        let admin = NetfilterAdminHandle::for_request(NS);
        let ask = |family: u8, flags: u16, attrs: &[u8]| {
            let body = [&[family, 0, 0, 0][..], attrs].concat();
            let kind = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET;
            let request = frame(kind, NLM_F_REQUEST | flags, 9, &body);
            build_replies_authorized(NS, &request, Some(&admin))
        };
        for (family, flows) in [(NFPROTO_UNSPEC, 1), (NFPROTO_IPV6, 1), (NFPROTO_IPV4, 0)] {
            let listed = ask(family, NLM_F_DUMP, &[]).len();
            narf_kernel_test::kt_assert_eq!(listed, flows + 1);
        }
        let mut src = [0u8; 16];
        src.copy_from_slice(&echo[8..24]);
        let mut dst = [0u8; 16];
        dst.copy_from_slice(&echo[24..40]);
        let named = |id: u16| {
            let mut attrs = Vec::new();
            let tuple = tuple(src, dst, 128 << 8, id, 58);
            push_attr(&mut attrs, CTA_TUPLE_ORIG | NLA_F_NESTED, &tuple);
            ask(NFPROTO_IPV6, 0, &attrs)
        };
        let found = named(7);
        namespace::remove(NS);
        narf_kernel_test::kt_assert_eq!(found.len(), 1);
        let attrs = &found[0][20..];
        narf_kernel_test::kt_assert_eq!(found[0][16], NFPROTO_IPV6);
        let original = find_attr(attrs, CTA_TUPLE_ORIG).unwrap_or(&[]);
        let addresses = find_attr(original, CTA_TUPLE_IP).unwrap_or(&[]);
        narf_kernel_test::kt_assert_eq!(find_attr(addresses, 3), Some(&src[..]));
        narf_kernel_test::kt_assert_eq!(find_attr(addresses, 4), Some(&dst[..]));
        let reply = find_attr(attrs, CTA_TUPLE_REPLY).unwrap_or(&[]);
        let proto = find_attr(reply, CTA_TUPLE_PROTO).unwrap_or(&[]);
        narf_kernel_test::kt_assert_eq!(find_attr(proto, 7), Some(&[0u8, 7][..]));
        narf_kernel_test::kt_assert_eq!(find_attr(proto, 8), Some(&[129u8][..]));
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", ipv6_flows_are_listed);

    /// `nfnetlink_rcv`: a listing needs the same capability as a change, and
    /// one answer refuses all of a datagram. Authority over one namespace, or
    /// of one kind, is none over another.
    fn every_request_needs_authority() -> narf_kernel_test::TestResult {
        let two = [request(), request()].concat();
        let reader = NetfilterAdminHandle::mint(0, NetfilterRights::READ);
        let writer = NetfilterAdminHandle::mint(0, NetfilterRights::RULESET);
        let other = NetfilterAdminHandle::for_request(1);
        for admin in [None, Some(&writer), Some(&other)] {
            let replies = build_replies_authorized(0, &two, admin);
            narf_kernel_test::kt_assert_eq!(replies.len(), 1);
            narf_kernel_test::kt_assert_eq!(&replies[0][16..20], &(-EPERM).to_ne_bytes());
        }
        let replies = build_replies_authorized(0, &two, Some(&reader));
        narf_kernel_test::kt_assert!(replies.len() >= 2);
        // A listing that takes the counters back changes the ruleset.
        let kind = (NFNL_SUBSYS_NFTABLES << 8) | netlink_nft::NFT_MSG_GETRULE_RESET;
        let reset = frame(
            kind,
            NLM_F_REQUEST | NLM_F_DUMP,
            1,
            &[NFPROTO_IPV4, 0, 0, 0],
        );
        let replies = build_replies_authorized(0, &reset, Some(&reader));
        narf_kernel_test::kt_assert_eq!(&replies[0][16..20], &(-EPERM).to_ne_bytes());
        let batch = crate::netlink_nft_tests::batch(&[]);
        let replies = build_replies_authorized(0, &batch, Some(&reader));
        narf_kernel_test::kt_assert_eq!(replies.len(), 1);
        narf_kernel_test::kt_assert!(build_replies_authorized(0, &batch, Some(&writer)).is_empty());
        reader.revoke();
        writer.revoke();
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", every_request_needs_authority);

    /// `ctnetlink_get_conntrack` asks for a tuple: the number of a flow alone
    /// is `EINVAL`, a tuple that no flow has `ENOENT`.
    fn missing_point_query_returns_enoent() -> narf_kernel_test::TestResult {
        crate::netfilter::conntrack::__reset_for_test();
        let mut by_id = Vec::new();
        push_attr(&mut by_id, CTA_ID, &99u32.to_be_bytes());
        let mut by_tuple = Vec::new();
        let unknown = tuple([192, 0, 2, 1], [192, 0, 2, 2], 1, 2, 17);
        push_attr(&mut by_tuple, CTA_TUPLE_REPLY | NLA_F_NESTED, &unknown);
        for (attrs, errno) in [(by_id, EINVAL), (by_tuple, ENOENT)] {
            let body = [&[NFPROTO_IPV4, 0, 0, 0][..], &attrs].concat();
            let query = frame(
                (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET,
                NLM_F_REQUEST,
                78,
                &body,
            );
            let replies = build_replies(&query);
            narf_kernel_test::kt_assert_eq!(&replies[0][16..20], &(-errno).to_ne_bytes());
        }
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", missing_point_query_returns_enoent);
}
