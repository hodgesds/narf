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

use alloc::vec::Vec;

use crate::netfilter::conntrack::{self, ConntrackSnapshot};
use crate::netfilter::filter::Filter;
use crate::netfilter::{
    Address, NetfilterAdminHandle, NetfilterRights, Tuple, NFPROTO_IPV4, NFPROTO_IPV6,
    NFPROTO_UNSPEC,
};
use crate::netlink_nft::{
    self, Message, Refused, Transaction, EINVAL, ENOENT, ENOMEM, EOPNOTSUPP, EPERM,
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
const CTA_TIMEOUT: u16 = 7;
const CTA_ID: u16 = 12;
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
/// ICMPv6; those of the message's type and code are the next. Other protocols
/// have ports.
fn icmp_attr(proto_num: u8) -> Option<u16> {
    match proto_num {
        1 => Some(CTA_PROTO_ICMP_ID),
        58 => Some(CTA_PROTO_ICMPV6_ID),
        _ => None,
    }
}

/// `ctnetlink_dump_tuples`. The "ports" of an ICMP flow are the type and code
/// and the identifier.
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
    } else {
        push_attr(&mut proto, CTA_PROTO_SRC_PORT, &sport.to_be_bytes());
        push_attr(&mut proto, CTA_PROTO_DST_PORT, &dport.to_be_bytes());
    }
    let mut out = Vec::new();
    push_attr(&mut out, CTA_TUPLE_IP | NLA_F_NESTED, &ip);
    push_attr(&mut out, CTA_TUPLE_PROTO | NLA_F_NESTED, &proto);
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
    if entry.state != "NEW" {
        status |= IPS_SEEN_REPLY;
    }
    if entry.assured {
        status |= IPS_ASSURED;
    }
    push_attr(&mut body, CTA_STATUS, &status.to_be_bytes());
    push_attr(&mut body, CTA_TIMEOUT, &entry.timeout.to_be_bytes());
    push_attr(&mut body, CTA_ID, &(entry.id as u32).to_be_bytes());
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

/// `ctnetlink_parse_tuple` of `CTA_TUPLE_ORIG`.
fn requested_tuple<A>(attrs: &[u8]) -> Option<Tuple<A>>
where
    A: Address + for<'a> TryFrom<&'a [u8]>,
{
    let tuple = find_attr(attrs, CTA_TUPLE_ORIG)?;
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
    } else {
        (word(CTA_PROTO_SRC_PORT)?, word(CTA_PROTO_DST_PORT)?)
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
            family,
            attrs,
        })
    }
}

/// Run `f` on the ruleset of namespace `net_ns_id`.
fn with_ruleset<R>(net_ns_id: u64, f: impl FnOnce(&Filter) -> R) -> R {
    if net_ns_id == 0 {
        return f(crate::netfilter::filter::filter());
    }
    f(&crate::netfilter::namespace::get(net_ns_id).filter)
}

/// `ctnetlink_get_conntrack`.
fn get_conntrack(net_ns_id: u64, message: Message<'_>, seq: u32) -> Result<Vec<Vec<u8>>, i32> {
    if message.flags & NLM_F_DUMP != 0 {
        let mut replies = Vec::new();
        if matches!(message.family, NFPROTO_UNSPEC | NFPROTO_IPV4) {
            let flows = conntrack::snapshot_in(net_ns_id);
            replies.extend(flows.iter().map(|entry| encode_entry(entry, seq, true)));
        }
        if matches!(message.family, NFPROTO_UNSPEC | NFPROTO_IPV6) {
            let flows = conntrack::snapshot6_in(net_ns_id);
            replies.extend(flows.iter().map(|entry| encode_entry(entry, seq, true)));
        }
        replies.push(frame(NLMSG_DONE, NLM_F_MULTI, seq, &0i32.to_ne_bytes()));
        return Ok(replies);
    }
    match message.family {
        NFPROTO_IPV4 => find_conntrack(&conntrack::snapshot_in(net_ns_id), message.attrs, seq),
        NFPROTO_IPV6 => find_conntrack(&conntrack::snapshot6_in(net_ns_id), message.attrs, seq),
        _ => Err(EINVAL),
    }
}

/// The one of `flows` that `attrs` names by its number or its tuple.
fn find_conntrack<A>(
    flows: &[ConntrackSnapshot<A>],
    attrs: &[u8],
    seq: u32,
) -> Result<Vec<Vec<u8>>, i32>
where
    A: Address + AsRef<[u8]> + for<'a> TryFrom<&'a [u8]>,
{
    let requested_id = find_attr(attrs, CTA_ID)
        .and_then(|raw| <[u8; 4]>::try_from(raw).ok())
        .map(|raw| u64::from(u32::from_be_bytes(raw)));
    let requested_tuple = requested_tuple::<A>(attrs);
    if requested_id.is_none() && requested_tuple.is_none() {
        return Err(EINVAL);
    }
    let found = flows.iter().find(|entry| {
        requested_id == Some(entry.id)
            || requested_tuple.is_some_and(|tuple| {
                tuple.src_ip == entry.orig_src
                    && tuple.dst_ip == entry.orig_dst
                    && tuple.src_port == entry.orig_sport
                    && tuple.dst_port == entry.orig_dport
                    && tuple.proto == entry.l4proto_num
            })
    });
    let entry = found.ok_or(ENOENT)?;
    Ok(alloc::vec![encode_entry(entry, seq, false)])
}

/// `nfnetlink_rcv_msg`: the answer to a message outside a batch.
fn answer(net_ns_id: u64, request: &Request<'_>) -> Result<Vec<Vec<u8>>, i32> {
    let Some(message) = request.message() else {
        return Ok(Vec::new());
    };
    match request.subsystem() {
        // Changes are taken in a batch only (`NFNL_CB_BATCH`).
        NFNL_SUBSYS_NFTABLES => {
            let (_, ruleset) = with_ruleset(net_ns_id, Filter::fork);
            netlink_nft::get(&ruleset, message, request.seq)
        }
        NFNL_SUBSYS_CTNETLINK if message.kind == IPCTNL_MSG_CT_GET => {
            get_conntrack(net_ns_id, message, request.seq)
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
    /// The datagram ended, or a message failed: nothing is applied, and the
    /// answers so far are sent.
    Abort,
    /// A message cannot be read, or another batch begins in this one: nothing
    /// is applied or answered.
    Malformed,
    /// There is no memory for a message: that is the only answer.
    NoMemory,
}

/// Read the messages of a batch behind its first and apply them to
/// `transaction`.
fn read_batch<'a>(
    mut rest: &'a [u8],
    transaction: &mut Transaction,
    replies: &mut Vec<Vec<u8>>,
) -> End<'a> {
    let mut failed = false;
    while rest.len() >= NLMSG_HDRLEN {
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
                End::Abort
            } else {
                End::Done(request)
            };
        } else if request.kind < NLMSG_MIN_TYPE || request.subsystem() != NFNL_SUBSYS_NFTABLES {
            Err(EINVAL)
        } else {
            transaction.change(message)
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
    End::Abort
}

/// `nfnetlink_rcv_skb_batch` and `nfnetlink_rcv_batch`: the messages behind
/// `begin` change a private copy of the ruleset, which replaces the ruleset at
/// the batch's end. Without that end, or after any error, nothing is changed.
/// The answers are errors and acknowledgements only.
fn run_batch(net_ns_id: u64, begin: &Request<'_>, rest: &[u8]) -> Vec<Vec<u8>> {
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
    let mut strict = false;
    loop {
        let (generation, ruleset) = with_ruleset(net_ns_id, Filter::fork);
        if expected != 0 && expected != generation {
            return alloc::vec![ack(ERESTART, begin)];
        }
        let mut replies = Vec::new();
        if begin.flags & NLM_F_ACK != 0 {
            replies.push(ack(0, begin));
        }
        let mut transaction = Transaction::new(ruleset, strict);
        let end = match read_batch(rest, &mut transaction, &mut replies) {
            End::Done(end) => end,
            End::Abort => return replies,
            End::Malformed => return Vec::new(),
            End::NoMemory => return alloc::vec![ack(ENOMEM, begin)],
        };
        let ruleset = match transaction.finish() {
            Ok(ruleset) => ruleset,
            Err(Refused::Jumps(_)) if !strict => {
                strict = true;
                continue;
            }
            Err(Refused::Jumps(errno) | Refused::Batch(errno)) => {
                replies.insert(0, ack(errno, begin));
                return replies;
            }
        };
        if with_ruleset(net_ns_id, |live| live.commit(generation, ruleset)) {
            if end.flags & NLM_F_ACK != 0 {
                replies.push(ack(0, &end));
            }
            return replies;
        }
        // `NFNL_BATCH_REPLAY`: the ruleset has changed since.
    }
}

/// `nfnetlink_rcv`: the replies to one datagram sent in namespace
/// `net_ns_id`. Without authority over it, to list or to change, nothing in the
/// datagram is looked at and its first message is answered with `EPERM`. What
/// is no whole message is passed over.
pub fn build_replies_authorized(
    net_ns_id: u64,
    datagram: &[u8],
    admin: Option<&NetfilterAdminHandle>,
) -> Vec<Vec<u8>> {
    let Some(first) = Request::read(datagram) else {
        return Vec::new();
    };
    let is_batch = first.kind == NFNL_MSG_BATCH_BEGIN;
    let needed = if is_batch {
        NetfilterRights::RULESET
    } else {
        NetfilterRights::READ
    };
    let allowed =
        admin.is_some_and(|admin| admin.net_ns_id() == net_ns_id && admin.check(needed).is_ok());
    if !allowed {
        return alloc::vec![ack(EPERM, &first)];
    }
    if is_batch {
        return run_batch(net_ns_id, &first, first.skip(datagram));
    }
    // `netlink_rcv_skb`.
    let mut replies = Vec::new();
    let mut rest = datagram;
    while let Some(request) = Request::read(rest) {
        rest = request.skip(rest);
        let mut acknowledge = request.flags & NLM_F_ACK != 0;
        if request.flags & NLM_F_REQUEST != 0 && request.kind >= NLMSG_MIN_TYPE {
            match answer(net_ns_id, &request) {
                Ok(mut answers) => {
                    // A dump ends with NLMSG_DONE, not with an
                    // acknowledgement (`netlink_dump_start`).
                    let ended = answers
                        .last()
                        .is_some_and(|last| last.get(4..6) == Some(&NLMSG_DONE.to_ne_bytes()[..]));
                    acknowledge &= !ended;
                    replies.append(&mut answers);
                }
                Err(errno) => {
                    replies.push(ack(errno, &request));
                    acknowledge = false;
                }
            }
        }
        if acknowledge {
            replies.push(ack(0, &request));
        }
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
        let batch = crate::netlink_nft_tests::batch(&[]);
        let replies = build_replies_authorized(0, &batch, Some(&reader));
        narf_kernel_test::kt_assert_eq!(replies.len(), 1);
        narf_kernel_test::kt_assert!(build_replies_authorized(0, &batch, Some(&writer)).is_empty());
        reader.revoke();
        writer.revoke();
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", every_request_needs_authority);

    fn missing_point_query_returns_enoent() -> narf_kernel_test::TestResult {
        crate::netfilter::conntrack::__reset_for_test();
        let mut body = alloc::vec![NFPROTO_IPV4, 0, 0, 0];
        push_attr(&mut body, CTA_ID, &99u32.to_be_bytes());
        let query = frame(
            (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET,
            NLM_F_REQUEST,
            78,
            &body,
        );
        let replies = build_replies(&query);
        narf_kernel_test::kt_assert_eq!(
            i32::from_ne_bytes(
                replies[0][NLMSG_HDRLEN..NLMSG_HDRLEN + 4]
                    .try_into()
                    .unwrap()
            ),
            -ENOENT
        );
        narf_kernel_test::TestResult::Pass
    }
    narf_kernel_test::kernel_test_in!("net/netlink_netfilter", missing_point_query_returns_enoent);
}
