// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! rtnetlink dump dispatch, request validation, and `netlink_dump` error
//! delivery, following Linux exactly.
//!
//! Linux splits a `NLM_F_DUMP` request's life in two:
//!
//! * `rtnetlink_rcv_msg` (net/core/rtnetlink.c) looks up the dumpit for
//!   `(family, type)`, falling back to `PF_UNSPEC`. Only a missing dumpit
//!   fails here, and it fails with `NLMSG_ERROR(-EOPNOTSUPP)` via
//!   `netlink_ack`. A dump that starts is never ACKed (`__netlink_dump_start`
//!   returns `-EINTR`, which `netlink_rcv_skb` skips).
//! * The dumpit itself validates the request (strictly when the socket set
//!   `NETLINK_GET_STRICT_CHK`). Its negative return becomes the payload of the
//!   terminating `NLMSG_DONE` (`netlink_dump` / `netlink_dump_done`,
//!   net/netlink/af_netlink.c), with `NLM_F_MULTI | cb->answer_flags` and,
//!   under `NETLINK_EXT_ACK`, the extack message / offending-attribute offset.
//!
//! A dump is made in pieces ([`crate::netlink_dump`]): each pass runs the dumpit
//! again, as in Linux, from the place where the one before it stopped.
//!
//! Every validator below names the Linux function it mirrors; the check order
//! and errno of each branch are taken from that function.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use super::addr_groups::{self, RTM_GETANYCAST, RTM_GETMULTICAST};
use super::addrlabel;
use super::devices::{self, Device, Numbers};
use super::link_ops::{LinkNet, LinkNets};
use super::mcaddr4;
use super::mdb;
use super::nsid::{self, net_by_id_capable};
use super::{
    build_error, build_ifaddr6, build_newaddr, build_newaddr_v6, build_newlink, build_newneigh,
    build_newroute, build_qdisc_messages, build_route_v6, build_tclass_messages,
    builtin_loopback_ipv6, frame_message, nlmsg_align, parse_hdr, prepend_attr, push_rtattr,
    rta_align, rule, Hop6, LinkInfo, NeighInfo, Node6, AF_INET, AF_INET6, EAFNOSUPPORT, EINVAL,
    ENODEV, ENOENT, EOPNOTSUPP, NLMSG_HDRLEN, NLM_F_MULTI, NTF_ROUTER, NUD_DELAY, NUD_INCOMPLETE,
    NUD_PROBE, NUD_REACHABLE, NUD_STALE, RTM_GETACTION, RTM_GETADDR, RTM_GETADDRLABEL, RTM_GETLINK,
    RTM_GETMDB, RTM_GETNEIGH, RTM_GETNEXTHOP, RTM_GETNEXTHOPBUCKET, RTM_GETNSID, RTM_GETQDISC,
    RTM_GETROUTE, RTM_GETRULE, RTM_GETTCLASS, RTM_GETTFILTER, RTM_NEWNEXTHOP, RTN_UNICAST,
};

use super::neightbl::{self, RTM_GETNEIGHTBL};
use super::netconf::{self, RTM_GETNETCONF};
use super::netconf4;
use super::stats::{self, RTM_GETSTATS};
use super::via_nexthop;
use crate::fib_rules;
use crate::iface::walk::{base_seq, Counted};
use crate::ipv6::conf;
use crate::netlink_dump::{self, Callback, Reader, Skb, Walk};
use crate::nexthop::Gateway;
use crate::prefix_trie as trie;
use narf_lib::sysctl::ipv4_conf::Target;

pub use crate::netlink_dump::ExtAck;

pub const ERANGE: i32 = 34;
pub const NLM_F_DUMP_FILTERED: u16 = 0x20;
pub const AF_BRIDGE: u8 = 7;
pub const RTNL_FAMILY_IPMR: u8 = 128;
pub const RTNL_FAMILY_IP6MR: u8 = 129;
pub const RT_TABLE_DEFAULT: u32 = 253;

const NLA_HDRLEN: usize = 4;
const NLA_F_NESTED: u16 = 1 << 15;
const NLA_F_NET_BYTEORDER: u16 = 1 << 14;
const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | NLA_F_NET_BYTEORDER);

// `enum netlink_validation` (include/net/netlink.h).
pub const NL_VALIDATE_LIBERAL: u32 = 0;
const NL_VALIDATE_TRAILING: u32 = 1 << 0;
const NL_VALIDATE_MAXTYPE: u32 = 1 << 1;
const NL_VALIDATE_UNSPEC: u32 = 1 << 2;
const NL_VALIDATE_STRICT_ATTRS: u32 = 1 << 3;
const NL_VALIDATE_NESTED: u32 = 1 << 4;
pub const NL_VALIDATE_DEPRECATED_STRICT: u32 = NL_VALIDATE_TRAILING | NL_VALIDATE_MAXTYPE;
pub(super) const NL_VALIDATE_STRICT: u32 = NL_VALIDATE_TRAILING
    | NL_VALIDATE_MAXTYPE
    | NL_VALIDATE_UNSPEC
    | NL_VALIDATE_STRICT_ATTRS
    | NL_VALIDATE_NESTED;

// rtmsg flags (include/uapi/linux/rtnetlink.h).
const RTM_F_CLONED: u32 = 0x200;
const RTM_F_PREFIX: u32 = 0x800;
// ndmsg flags (include/uapi/linux/neighbour.h).
const NTF_PROXY: u8 = 0x08;

// ── attribute policy validation (lib/nlattr.c) ──────────────────────────

/// One `struct nla_policy` entry, reduced to what `validate_nla` inspects.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Pol {
    /// `NLA_UNSPEC` with `.len` as the minimum payload length.
    Unspec(usize),
    U8,
    U16,
    U32,
    S32,
    /// `NLA_POLICY_MIN(NLA_U32, min)`.
    MinU32(u32),
    /// `NLA_POLICY_MIN(NLA_S32, min)`.
    MinS32(i32),
    /// `NLA_POLICY_MAX(NLA_U32, max)`.
    MaxU32(u32),
    /// `NLA_POLICY_MIN(NLA_BE16, min)`.
    MinBe16(u16),
    /// `NLA_POLICY_MASK(NLA_U32, mask)`.
    MaskU32(u32),
    Flag,
    /// `NLA_STRING` with `.len` (0 = unbounded).
    Str(usize),
    /// `NLA_NUL_STRING` with `.len` (0 = unbounded).
    NulStr(usize),
    /// `NLA_BINARY` with `.len` (0 = unbounded).
    Binary(usize),
    /// `NLA_NESTED` without a nested policy.
    Nested,
    /// `NLA_POLICY_BITFIELD32(valid)`.
    Bitfield32(u32),
    Reject,
}

impl Pol {
    /// `nla_attr_len[]`: the exact size of fixed-width integer types.
    fn exact_len(self) -> usize {
        match self {
            Pol::U8 => 1,
            Pol::U16 | Pol::MinBe16(_) => 2,
            Pol::U32 | Pol::S32 | Pol::MinU32(_) | Pol::MinS32(_) => 4,
            Pol::MaxU32(_) | Pol::MaskU32(_) => 4,
            _ => 0,
        }
    }
}

/// A Linux attribute policy table: `maxtype`, `policy[0].strict_start_type`,
/// and the per-type entries (types absent from the table are
/// `Pol::Unspec(0)`, as a zero-initialised C entry is).
pub struct Policy {
    pub maxtype: u16,
    pub strict_start: u16,
    pub entry: fn(u16) -> Pol,
}

/// `tb[]`: for each attribute type, the (payload offset, payload length)
/// of the last attribute of that type, offsets relative to the request.
pub type Tb = Vec<Option<(usize, usize)>>;

fn read_u32(req: &[u8], off: usize) -> u32 {
    req.get(off..off + 4)
        .and_then(|raw| raw.try_into().ok())
        .map(u32::from_ne_bytes)
        .unwrap_or(0)
}

fn read_u16(req: &[u8], off: usize) -> u16 {
    req.get(off..off + 2)
        .and_then(|raw| raw.try_into().ok())
        .map(u16::from_ne_bytes)
        .unwrap_or(0)
}

fn byte(req: &[u8], off: usize) -> u8 {
    req.get(off).copied().unwrap_or(0)
}

/// `nla_get_u32` of a parsed attribute.
pub fn attr_u32(req: &[u8], attr: (usize, usize)) -> u32 {
    read_u32(req, attr.0)
}

/// `nla_data` / `nla_len` of a parsed attribute.
pub(super) fn attr_payload(req: &[u8], attr: (usize, usize)) -> &[u8] {
    req.get(attr.0..attr.0 + attr.1).unwrap_or(&[])
}

/// `validate_nla`.
fn validate_nla(
    req: &[u8],
    attr_off: usize,
    policy: &Policy,
    mut validate: u32,
    extack: &mut ExtAck,
) -> Result<(), i32> {
    let nla_len = read_u16(req, attr_off) as usize;
    let raw_type = read_u16(req, attr_off + 2);
    let ty = raw_type & NLA_TYPE_MASK;
    let attrlen = nla_len - NLA_HDRLEN;
    let data = &req[attr_off + NLA_HDRLEN..attr_off + nla_len];

    if policy.strict_start != 0 && ty >= policy.strict_start {
        validate |= NL_VALIDATE_STRICT;
    }
    if ty == 0 || ty > policy.maxtype {
        return Ok(());
    }
    let pt = (policy.entry)(ty);

    let exact = pt.exact_len();
    if exact != 0 && attrlen != exact && validate & NL_VALIDATE_STRICT_ATTRS != 0 {
        extack.set_attr("invalid attribute length", attr_off);
        return Err(EINVAL);
    }
    if validate & NL_VALIDATE_NESTED != 0 {
        if pt == Pol::Nested && raw_type & NLA_F_NESTED == 0 {
            extack.set_attr("NLA_F_NESTED is missing", attr_off);
            return Err(EINVAL);
        }
        if pt != Pol::Nested && !matches!(pt, Pol::Unspec(_)) && raw_type & NLA_F_NESTED != 0 {
            extack.set_attr("NLA_F_NESTED not expected", attr_off);
            return Err(EINVAL);
        }
    }

    // `goto out_err`: the policy-validation failure with the given errno.
    let mut fail = |err: i32| {
        extack.set_attr("Attribute failed policy validation", attr_off);
        Err(err)
    };
    match pt {
        Pol::Reject => return fail(EINVAL),
        Pol::Flag => {
            if attrlen > 0 {
                return fail(ERANGE);
            }
        }
        Pol::Bitfield32(valid) => {
            if attrlen != 8 {
                return fail(ERANGE);
            }
            // `validate_nla_bitfield32`: struct nla_bitfield32 { value; selector; }.
            let value = read_u32(data, 0);
            let selector = read_u32(data, 4);
            if valid == 0 || selector & !valid != 0 || value & !valid != 0 || value & !selector != 0
            {
                return fail(EINVAL);
            }
        }
        Pol::NulStr(max) | Pol::Str(max) => {
            if let Pol::NulStr(_) = pt {
                let minlen = if max != 0 {
                    attrlen.min(max + 1)
                } else {
                    attrlen
                };
                if minlen == 0 || !data[..minlen].contains(&0) {
                    return fail(EINVAL);
                }
            }
            if attrlen < 1 {
                return fail(ERANGE);
            }
            if max != 0 {
                let mut len = attrlen;
                if data[len - 1] == 0 {
                    len -= 1;
                }
                if len > max {
                    return fail(ERANGE);
                }
            }
        }
        Pol::Binary(max) => {
            if max != 0 && attrlen > max {
                return fail(ERANGE);
            }
        }
        Pol::Nested => {
            // Empty is allowed; otherwise at least one attribute header.
            if attrlen != 0 && attrlen < NLA_HDRLEN {
                return fail(ERANGE);
            }
        }
        Pol::Unspec(min) => {
            if validate & NL_VALIDATE_UNSPEC != 0 {
                extack.set_attr("Unsupported attribute", attr_off);
                return Err(EINVAL);
            }
            if attrlen < min {
                return fail(ERANGE);
            }
        }
        Pol::U8 | Pol::U16 | Pol::U32 | Pol::S32 | Pol::MinU32(_) | Pol::MinS32(_) => {
            if attrlen < exact {
                return fail(ERANGE);
            }
        }
        Pol::MaxU32(_) | Pol::MaskU32(_) | Pol::MinBe16(_) => {
            if attrlen < exact {
                return fail(ERANGE);
            }
        }
    }

    // `pt->validation_type`.
    match pt {
        Pol::MinU32(min) if read_u32(data, 0) < min => {
            extack.set_attr("integer out of range", attr_off);
            Err(ERANGE)
        }
        Pol::MinS32(min) if (read_u32(data, 0) as i32) < min => {
            extack.set_attr("integer out of range", attr_off);
            Err(ERANGE)
        }
        Pol::MaxU32(max) if read_u32(data, 0) > max => {
            extack.set_attr("integer out of range", attr_off);
            Err(ERANGE)
        }
        Pol::MinBe16(min) if u16::from_be(read_u16(data, 0)) < min => {
            extack.set_attr("integer out of range", attr_off);
            Err(ERANGE)
        }
        Pol::MaskU32(mask) if read_u32(data, 0) & !mask != 0 => {
            extack.set_attr("reserved bit set", attr_off);
            Err(EINVAL)
        }
        _ => Ok(()),
    }
}

/// `__nla_validate_parse` over `len` bytes of attributes starting at `head`.
pub(super) fn nla_parse(
    req: &[u8],
    head: usize,
    len: isize,
    policy: &Policy,
    validate: u32,
    extack: &mut ExtAck,
) -> Result<Tb, i32> {
    let mut tb: Tb = vec![None; policy.maxtype as usize + 1];
    let mut pos = head;
    let mut rem = len;
    // `nla_for_each_attr` / `nla_ok`.
    while rem >= NLA_HDRLEN as isize {
        let nla_len = read_u16(req, pos) as usize;
        if nla_len < NLA_HDRLEN || nla_len as isize > rem {
            break;
        }
        let ty = read_u16(req, pos + 2) & NLA_TYPE_MASK;
        if ty == 0 || ty > policy.maxtype {
            if validate & NL_VALIDATE_MAXTYPE != 0 {
                extack.set_attr("Unknown attribute type", pos);
                return Err(EINVAL);
            }
        } else {
            validate_nla(req, pos, policy, validate, extack)?;
            tb[ty as usize] = Some((pos + NLA_HDRLEN, nla_len - NLA_HDRLEN));
        }
        let total = rta_align(nla_len);
        pos += total;
        rem -= total as isize;
    }
    if rem > 0 {
        extack.set("bytes leftover after parsing attributes");
        if validate & NL_VALIDATE_TRAILING != 0 {
            return Err(EINVAL);
        }
    }
    Ok(tb)
}

/// `__nlmsg_parse`: attributes follow a `hdrlen`-byte family header.
pub fn nlmsg_parse(
    req: &[u8],
    hdrlen: usize,
    policy: &Policy,
    validate: u32,
    extack: &mut ExtAck,
) -> Result<Tb, i32> {
    if req.len() < NLMSG_HDRLEN + hdrlen {
        extack.set("Invalid header length");
        return Err(EINVAL);
    }
    let head = NLMSG_HDRLEN + nlmsg_align(hdrlen);
    nla_parse(
        req,
        head,
        req.len() as isize - head as isize,
        policy,
        validate,
        extack,
    )
}

/// `nla_parse_nested` of the attribute `attr`, whose flag the policy of the outer ones
/// has checked.
pub(super) fn nla_parse_nested(
    req: &[u8],
    (head, len): (usize, usize),
    policy: &Policy,
    extack: &mut ExtAck,
) -> Result<Tb, i32> {
    nla_parse(req, head, len as isize, policy, NL_VALIDATE_STRICT, extack)
}

/// `nlmsg_payload(nlh, len) != NULL`.
fn has_payload(req: &[u8], len: usize) -> bool {
    req.len() >= NLMSG_HDRLEN + len
}

/// `nlmsg_attrlen(nlh, hdrlen) != 0`.
fn has_attrs(req: &[u8], hdrlen: usize) -> bool {
    req.len() != NLMSG_HDRLEN + nlmsg_align(hdrlen)
}

// ── policies ────────────────────────────────────────────────────────────

/// `ifla_policy` (net/core/rtnetlink.c).
pub const IFLA_POLICY: Policy = Policy {
    maxtype: 69,      // IFLA_MAX
    strict_start: 65, // IFLA_DPLL_PIN
    entry: ifla_entry,
};

/// `MAX_TCP_HEADER + 1` for `IFLA_GSO{,_IPV4}_MAX_SIZE`: L1_CACHE_ALIGN(128 +
/// MAX_HEADER) with the x86_64 distro LL_MAX_HEADER (128) plus tunnels (+48).
const GSO_MAX_SIZE_MIN: u32 = 321;

fn ifla_entry(ty: u16) -> Pol {
    match ty {
        3 => Pol::Str(15),                                    // IFLA_IFNAME, IFNAMSIZ-1
        1 | 2 => Pol::Binary(32), // IFLA_ADDRESS/BROADCAST, MAX_ADDR_LEN
        14 => Pol::Unspec(32),    // IFLA_MAP, rtnl_link_ifmap
        4 | 5 | 10 | 13 | 15 | 19 | 28 | 29 => Pol::U32, // MTU LINK MASTER TXQLEN WEIGHT NET_NS_PID NET_NS_FD EXT_MASK
        33 | 16 | 17 | 39 => Pol::U8,                    // CARRIER OPERSTATE LINKMODE PROTO_DOWN
        18 | 22 | 24 | 25 | 26 | 43 | 52 | 55 => Pol::Nested, // LINKINFO VFINFO_LIST VF_PORTS PORT_SELF AF_SPEC XDP PROP_LIST PROTO_DOWN_REASON
        20 => Pol::Binary(255),                               // IFLA_IFALIAS, IFALIASZ-1
        30 | 31 | 32 | 40 | 35 | 44 | 27 | 47 | 48 | 50 | 51 | 58 | 64 => Pol::U32,
        41 | 63 => Pol::MinU32(GSO_MAX_SIZE_MIN), // GSO_MAX_SIZE, GSO_IPV4_MAX_SIZE
        34 | 36 => Pol::Binary(32),               // PHYS_PORT_ID, PHYS_SWITCH_ID
        37 | 46 => Pol::S32,                      // LINK_NETNSID, TARGET_NETNSID
        53 => Pol::Str(127),                      // IFLA_ALT_IFNAME, ALTIFNAMSIZ-1
        49 => Pol::MinS32(1),                     // IFLA_NEW_IFINDEX
        56 => Pol::NulStr(0),                     // IFLA_PARENT_DEV_NAME
        54 | 59 | 60 | 61 | 66..=69 => Pol::Reject, // PERM_ADDRESS TSO_MAX_* ALLMULTI PACING_OFFLOAD_HORIZON NETNS_IMMUTABLE HEADROOM TAILROOM
        _ => Pol::Unspec(0),
    }
}

/// `ifa_ipv4_policy` (net/ipv4/devinet.c).
const IFA_IPV4_POLICY: Policy = Policy {
    maxtype: 11, // IFA_MAX
    strict_start: 0,
    entry: |ty| match ty {
        1 | 2 | 4 | 8 | 9 => Pol::U32, // LOCAL ADDRESS BROADCAST FLAGS RT_PRIORITY
        3 => Pol::Str(15),             // IFA_LABEL
        6 => Pol::Unspec(16),          // IFA_CACHEINFO
        10 => Pol::S32,                // IFA_TARGET_NETNSID
        11 => Pol::U8,                 // IFA_PROTO
        _ => Pol::Unspec(0),
    },
};

/// `ifa_ipv6_policy` (net/ipv6/addrconf.c).
pub const IFA_IPV6_POLICY: Policy = Policy {
    maxtype: 11,
    strict_start: 0,
    entry: |ty| match ty {
        1 | 2 | 6 => Pol::Unspec(16), // ADDRESS LOCAL CACHEINFO
        8 | 9 => Pol::Unspec(4),      // FLAGS RT_PRIORITY
        10 => Pol::S32,
        11 => Pol::U8,
        _ => Pol::Unspec(0),
    },
};

/// `nda_policy` (net/core/neighbour.c).
const NDA_POLICY: Policy = Policy {
    maxtype: 17,      // NDA_MAX
    strict_start: 13, // NDA_NH_ID
    entry: |ty| match ty {
        1 | 2 => Pol::Binary(32),       // DST LLADDR
        3 => Pol::Unspec(16),           // CACHEINFO
        4 | 7 | 8 | 9 | 13 => Pol::U32, // PROBES VNI IFINDEX MASTER NH_ID
        5 | 6 => Pol::U16,              // VLAN PORT
        12 => Pol::U8,                  // PROTOCOL
        14 => Pol::Nested,              // FDB_EXT_ATTRS
        15 => Pol::MaskU32(0x5),        // FLAGS_EXT: NTF_EXT_MASK
        _ => Pol::Unspec(0),
    },
};

/// `rtm_ipv4_policy` (net/ipv4/fib_frontend.c).
pub const RTM_IPV4_POLICY: Policy = Policy {
    maxtype: 31,      // RTA_MAX
    strict_start: 30, // RTA_DPORT + 1
    entry: |ty| match ty {
        1..=7 | 11 | 15 | 16 | 25 | 30 => Pol::U32, // DST SRC IIF OIF GATEWAY PRIORITY PREFSRC FLOW TABLE MARK UID NH_ID
        8 | 22 => Pol::Nested,                      // METRICS ENCAP
        9 => Pol::Unspec(8),                        // MULTIPATH, rtnexthop
        21 | 28 | 29 => Pol::U16,                   // ENCAP_TYPE SPORT DPORT
        27 => Pol::U8,                              // IP_PROTO
        _ => Pol::Unspec(0),
    },
};

/// `rtm_ipv6_policy` (net/ipv6/route.c).
pub const RTM_IPV6_POLICY: Policy = Policy {
    maxtype: 31,      // RTA_MAX
    strict_start: 30, // RTA_DPORT + 1
    entry: |ty| match ty {
        5 | 7 => Pol::Unspec(16),                            // GATEWAY PREFSRC
        3 | 4 | 6 | 15 | 16 | 23 | 25 | 30 | 31 => Pol::U32, // IIF OIF PRIORITY TABLE MARK EXPIRES UID NH_ID FLOWLABEL
        8 | 22 => Pol::Nested,                               // METRICS ENCAP
        9 => Pol::Unspec(8),                                 // MULTIPATH, rtnexthop
        21 | 28 | 29 => Pol::U16,                            // ENCAP_TYPE SPORT DPORT
        20 | 27 => Pol::U8,                                  // PREF IP_PROTO
        _ => Pol::Unspec(0),
    },
};

/// `rtm_nh_policy_dump` (net/ipv4/nexthop.c); maxtype is
/// `ARRAY_SIZE(rtm_nh_policy_dump) - 1` = NHA_OP_FLAGS.
const RTM_NH_POLICY_DUMP: Policy = Policy {
    maxtype: 14,
    strict_start: 0,
    entry: |ty| match ty {
        5 | 10 => Pol::U32,      // NHA_OIF NHA_MASTER
        9 | 11 => Pol::Flag,     // NHA_GROUPS NHA_FDB
        14 => Pol::MaskU32(0x3), // NHA_OP_FLAGS: NHA_OP_FLAGS_DUMP_ALL
        _ => Pol::Unspec(0),
    },
};

/// `rtm_tca_policy` (net/sched/sch_api.c).
const RTM_TCA_POLICY: Policy = Policy {
    maxtype: 16, // TCA_MAX
    strict_start: 0,
    entry: |ty| match ty {
        1 => Pol::Str(0),         // TCA_KIND
        5 => Pol::Binary(2),      // TCA_RATE, tc_estimator
        8 => Pol::Nested,         // TCA_STAB
        10 => Pol::Flag,          // TCA_DUMP_INVISIBLE
        11 | 13 | 14 => Pol::U32, // CHAIN INGRESS_BLOCK EGRESS_BLOCK
        _ => Pol::Unspec(0),
    },
};

/// `tcf_tfilter_dump_policy` (net/sched/cls_api.c).
const TCF_TFILTER_DUMP_POLICY: Policy = Policy {
    maxtype: 16,
    strict_start: 0,
    entry: |ty| match ty {
        11 => Pol::U32,           // TCA_CHAIN
        15 => Pol::Bitfield32(1), // TCA_DUMP_FLAGS: TCA_DUMP_FLAGS_TERSE
        _ => Pol::Unspec(0),
    },
};

/// `tcaa_policy` (net/sched/act_api.c).
const TCAA_POLICY: Policy = Policy {
    maxtype: 5, // TCA_ROOT_MAX
    strict_start: 0,
    entry: |ty| match ty {
        2 => Pol::Bitfield32(0x3), // TCA_ROOT_FLAGS: LARGE_DUMP_ON | TERSE_DUMP
        4 => Pol::U32,             // TCA_ROOT_TIME_DELTA
        _ => Pol::Unspec(0),
    },
};

// ── dumpit dispatch (rtnetlink_rcv_msg) ─────────────────────────────────

/// The dumpit functions Linux registers for the request types NARF answers.
#[derive(Clone, Copy)]
enum Table {
    /// `rtnl_dump_ifinfo`.
    Link,
    /// `inet6_dump_ifinfo`.
    LinkInet6,
    /// `rtnl_bridge_getlink`.
    LinkBridge,
    /// `ipmr_rtm_dumplink`.
    LinkIpmr,
    /// `inet_dump_ifaddr`.
    Addr4,
    /// `inet6_dump_ifaddr`.
    Addr6,
    /// `inet_dump_ifmcaddr`.
    McAddr4,
    /// `inet6_dump_ifmcaddr`, `inet6_dump_ifacaddr`.
    AddrGroups(addr_groups::Kind),
    /// `inet_dump_fib`.
    Route4,
    /// `inet6_dump_fib`.
    Route6,
    /// `ipmr_rtm_dumproute`.
    Ipmr,
    /// `ip6mr_rtm_dumproute`.
    Ip6mr,
    /// `neigh_dump_info`.
    Neigh,
    /// `rtnl_fdb_dump`.
    Fdb,
    /// `fib_nl_dumprule`.
    Rule,
    /// `tc_dump_qdisc`.
    Qdisc,
    /// `tc_dump_tclass`.
    Tclass,
    /// `tc_dump_tfilter`.
    Tfilter,
    /// `tc_dump_action`.
    Action,
    /// `ip6addrlbl_dump`.
    AddrLabel,
    /// `rtnl_mdb_dump`.
    Mdb,
    /// `rtm_dump_nexthop`.
    Nexthop,
    /// `rtm_dump_nexthop_bucket`.
    NexthopBucket,
    /// `rtnl_net_dumpid`.
    Nsid,
    /// `rtnl_stats_dump`.
    Stats,
    /// `inet_netconf_dump_devconf`.
    Netconf4,
    /// `inet6_netconf_dump_devconf`.
    Netconf6,
    /// `neightbl_dump_info`.
    NeighTables,
}

/// The `rtnl_msg_handlers[family][type].dumpit` table for the families
/// registered by core, IPv4, IPv6, IPv4/IPv6 multicast routing, nexthop,
/// and the traffic-control core; with `PF_UNSPEC` for addresses and routes it is
/// `rtnl_dump_all`, which has the tables of several families. Modules NARF does
/// not model (MPLS, CAN gw, Phonet, MCTP) are treated as not loaded.
fn registered(msg_type: u16, family: u8) -> Option<&'static [Table]> {
    Some(match (msg_type, family) {
        (RTM_GETLINK, 0) => &[Table::Link],
        (RTM_GETLINK, AF_INET6) => &[Table::LinkInet6],
        (RTM_GETLINK, AF_BRIDGE) => &[Table::LinkBridge],
        (RTM_GETLINK, RTNL_FAMILY_IPMR) => &[Table::LinkIpmr],
        (RTM_GETADDR, 0) => &[Table::Addr4, Table::Addr6],
        (RTM_GETADDR, AF_INET) => &[Table::Addr4],
        (RTM_GETADDR, AF_INET6) => &[Table::Addr6],
        (RTM_GETMULTICAST, AF_INET) => &[Table::McAddr4],
        (RTM_GETMULTICAST, AF_INET6) => &[Table::AddrGroups(addr_groups::Kind::Multicast)],
        (RTM_GETANYCAST, AF_INET6) => &[Table::AddrGroups(addr_groups::Kind::Anycast)],
        (RTM_GETROUTE, 0) => &[Table::Route4, Table::Route6, Table::Ipmr, Table::Ip6mr],
        (RTM_GETROUTE, AF_INET) => &[Table::Route4],
        (RTM_GETROUTE, AF_INET6) => &[Table::Route6],
        (RTM_GETROUTE, RTNL_FAMILY_IPMR) => &[Table::Ipmr],
        (RTM_GETROUTE, RTNL_FAMILY_IP6MR) => &[Table::Ip6mr],
        (RTM_GETNEIGH, 0) => &[Table::Neigh],
        (RTM_GETNEIGH, AF_BRIDGE) => &[Table::Fdb],
        (RTM_GETRULE, 0) => &[Table::Rule],
        (RTM_GETQDISC, 0) => &[Table::Qdisc],
        (RTM_GETTCLASS, 0) => &[Table::Tclass],
        (RTM_GETTFILTER, 0) => &[Table::Tfilter],
        (RTM_GETACTION, 0) => &[Table::Action],
        (RTM_GETADDRLABEL, AF_INET6) => &[Table::AddrLabel],
        (RTM_GETMDB, AF_BRIDGE) => &[Table::Mdb],
        (RTM_GETNEXTHOP, 0 | AF_INET | AF_INET6) => &[Table::Nexthop],
        (RTM_GETNEXTHOPBUCKET, 0) => &[Table::NexthopBucket],
        (RTM_GETNSID, 0) => &[Table::Nsid],
        (RTM_GETSTATS, 0) => &[Table::Stats],
        (RTM_GETNETCONF, 0) => &[Table::Netconf4, Table::Netconf6],
        (RTM_GETNETCONF, AF_INET) => &[Table::Netconf4],
        (RTM_GETNETCONF, AF_INET6) => &[Table::Netconf6],
        (RTM_GETNEIGHTBL, 0) => &[Table::NeighTables],
        _ => return None,
    })
}

/// `rtnetlink_rcv_msg`: `rtnl_get_link(family, type)`, and on a miss (or a
/// family beyond RTNL_FAMILY_MAX) `rtnl_get_link(PF_UNSPEC, type)`.
fn lookup(msg_type: u16, family: u8) -> Option<&'static [Table]> {
    registered(msg_type, family).or_else(|| registered(msg_type, 0))
}

/// True when rtnetlink registers any dumpit for this message type.
pub fn is_dump_type(msg_type: u16) -> bool {
    matches!(
        msg_type,
        RTM_GETLINK
            | RTM_GETADDR
            | RTM_GETMULTICAST
            | RTM_GETANYCAST
            | RTM_GETROUTE
            | RTM_GETNEIGH
            | RTM_GETRULE
            | RTM_GETQDISC
            | RTM_GETTCLASS
            | RTM_GETTFILTER
            | RTM_GETACTION
            | RTM_GETADDRLABEL
            | RTM_GETMDB
            | RTM_GETNEXTHOP
            | RTM_GETNEXTHOPBUCKET
            | RTM_GETNSID
            | RTM_GETSTATS
            | RTM_GETNETCONF
            | RTM_GETNEIGHTBL
    )
}

/// A pass of a dump: the request, `cb->strict_check`, the datagram that it
/// fills, and where it goes on.
struct Dump<'a> {
    req: &'a [u8],
    family: u8,
    seq: u32,
    strict: bool,
    /// The reader's `CAP_NET_ADMIN`.
    net_admin: bool,
    /// The sender's namespace.
    net_ns_id: u64,
    /// The other namespace that the request asks about, and the sender's id for it.
    target: Option<(LinkNet, i32)>,
    skb: &'a mut Skb,
    cb: &'a mut Callback,
    reader: &'a dyn Reader,
    place: &'a mut Place,
}

/// `cb->args`: where the next pass goes on. Each table uses what it needs.
struct Place {
    devices: devices::Place,
    routes: trie::Place,
    /// Before the rule with this priority and number.
    rule: (u32, usize),
    /// Of a device's messages, or of a list: how many are done, or the number of
    /// the last one, and the last one itself.
    index: usize,
    last: Option<[u8; 16]>,
    /// A device's neighbours, or those behind `last`, are next.
    device: Option<alloc::string::String>,
    /// The last id of a namespace.
    nsid: Option<i32>,
    /// The last address label.
    label: Option<addrlabel::Place>,
    /// The next groups of a bridge.
    mdb: mdb::Place,
    /// The first part of a listing with two is done.
    begun: bool,
}

impl Default for Place {
    fn default() -> Self {
        Self {
            devices: devices::Place::default(),
            routes: trie::Place::start_of(0),
            rule: (0, 0),
            index: 0,
            last: None,
            device: None,
            nsid: None,
            label: None,
            mdb: mdb::Place::default(),
            begun: false,
        }
    }
}

impl Dump<'_> {
    fn push(&mut self, message: Vec<u8>, extra_flags: u16) -> Result<(), i32> {
        self.skb.put(&message, extra_flags)
    }

    /// [`Self::push`] of a message of a table whose generation is `cb.seq`.
    fn push_checked(&mut self, message: Vec<u8>, extra_flags: u16) -> Result<(), i32> {
        self.skb.put_checked(self.cb, &message, extra_flags)
    }

    /// Push those of `messages` that no pass before pushed.
    fn push_rest(
        &mut self,
        messages: impl Iterator<Item = Vec<u8>>,
        extra_flags: u16,
    ) -> Result<(), i32> {
        for message in messages.skip(self.place.index) {
            self.push(message, extra_flags)?;
            self.place.index += 1;
        }
        Ok(())
    }

    /// Call `f` for each device of the namespace that the dump is of, from where
    /// the pass before stopped.
    fn for_each_device(
        &mut self,
        mut f: impl FnMut(&mut Self, &Device<'_>) -> Result<(), i32>,
    ) -> Result<(), i32> {
        let (net_ns_id, reader) = (self.net(), self.reader);
        let mut place = self.place.devices;
        let result = devices::for_each(net_ns_id, &mut place, reader, |device| f(self, device));
        self.place.devices = place;
        result
    }

    /// The link that a message about `device` shows.
    fn link(&self, device: &Device<'_>) -> LinkInfo {
        let mut link = device.link();
        // The namespace that the message goes to.
        link.nets.1 = self.net_ns_id;
        link
    }

    /// `rtnl_get_net_ns_capable`: the dump is of the namespace that the sender
    /// calls `id`.
    fn set_target(&mut self, id: i32) -> Result<(), i32> {
        let net = net_by_id_capable(self.reader.nets(), self.net_ns_id, id)?;
        self.target = Some((net, id));
        Ok(())
    }

    /// The namespace that the dump is of.
    fn net(&self) -> u64 {
        self.target
            .as_ref()
            .map_or(self.net_ns_id, |(net, _)| net.net_ns_id)
    }

    /// [`Self::push_checked`] with the id of [`Self::set_target`] as attribute
    /// `kind`, which is the first.
    fn push_target(
        &mut self,
        mut message: Vec<u8>,
        extra_flags: u16,
        kind: usize,
    ) -> Result<(), i32> {
        if let Some((_, id)) = &self.target {
            // `struct ifaddrmsg` and `struct ifinfomsg`.
            let head = match kind {
                IFA_TARGET_NETNSID => IFADDRMSG_LEN,
                _ => 16,
            };
            prepend_attr(&mut message, head, kind as u16, &id.to_ne_bytes());
        }
        self.push_checked(message, extra_flags)
    }

    /// `dev_get_by_index` in the namespace that the dump is of.
    fn dev_exists(&self, ifindex: u32) -> bool {
        devices::exists(self.net(), ifindex)
    }
}

/// A dump of one table, or of the tables of several families one after another
/// (`rtnl_dump_all`), and how far it is.
struct Listing {
    net_ns_id: u64,
    req: Vec<u8>,
    family: u8,
    seq: u32,
    strict: bool,
    net_admin: bool,
    tables: &'static [Table],
    /// The number of the table in `tables`, and the place there.
    table: usize,
    place: Place,
}

impl Walk for Listing {
    fn pass(&mut self, skb: &mut Skb, cb: &mut Callback, reader: &dyn Reader) -> Result<(), i32> {
        while let Some(table) = self.tables.get(self.table) {
            table.dump(&mut Dump {
                req: &self.req,
                family: self.family,
                seq: self.seq,
                strict: self.strict,
                net_admin: self.net_admin,
                net_ns_id: self.net_ns_id,
                target: None,
                skb: &mut *skb,
                cb: &mut *cb,
                reader,
                place: &mut self.place,
            })?;
            self.table += 1;
            self.place = Place::default();
            if self.table < self.tables.len() {
                cb.next_table();
            }
        }
        Ok(())
    }

    fn min_dump_alloc(&self) -> usize {
        // The largest message of any of its tables, as each table's
        // registration in Linux says (`min_dump_alloc`).
        self.tables
            .iter()
            .map(|table| table.min_alloc())
            .max()
            .unwrap_or(0)
    }

    fn done_apart(&self) -> bool {
        !matches!(
            self.tables,
            [Table::Addr6
                | Table::Route6
                | Table::Neigh
                | Table::Rule
                | Table::Stats
                | Table::Netconf4
                | Table::Netconf6
                | Table::NeighTables
                | Table::Nexthop
                | Table::NexthopBucket]
        )
    }
}

impl Table {
    /// `min_dump_alloc` of the table's registration: room for its
    /// largest message.
    fn min_alloc(self) -> usize {
        match self {
            // A link with all its attributes and statistics, or many
            // multicast groups of a bridge.
            Self::Link | Self::LinkBridge | Self::Stats | Self::Mdb => 16384,
            Self::Qdisc | Self::Tclass | Self::Route4 | Self::Route6 => 8192,
            _ => 4096,
        }
    }

    fn dump(self, d: &mut Dump<'_>) -> Result<(), i32> {
        match self {
            Self::Link => dump_ifinfo(d),
            Self::LinkInet6 => dump_inet6_ifinfo(d),
            Self::LinkBridge => dump_bridge_getlink(d),
            Self::LinkIpmr => dump_ipmr_link(d),
            Self::Addr4 => dump_addr4(d),
            Self::Addr6 => dump_addr6(d),
            Self::McAddr4 => dump_mcaddr4(d),
            Self::AddrGroups(kind) => dump_addr_groups(d, kind),
            Self::Route4 => dump_fib4(d),
            Self::Route6 => dump_fib6(d),
            Self::Ipmr => dump_mr(d, RTNL_FAMILY_IPMR),
            Self::Ip6mr => dump_mr(d, RTNL_FAMILY_IP6MR),
            Self::Neigh => dump_neigh(d),
            Self::Fdb => dump_fdb(d),
            Self::Rule => dump_rule(d),
            Self::Qdisc => dump_qdisc(d),
            Self::Tclass => dump_tclass(d),
            Self::Tfilter => dump_tfilter(d),
            Self::Action => dump_action(d),
            Self::AddrLabel => dump_addrlabel(d),
            Self::Mdb => dump_mdb(d),
            Self::Nexthop => dump_nexthop(d),
            Self::NexthopBucket => dump_nexthop_bucket(d),
            Self::Nsid => dump_nsid(d),
            Self::Stats => dump_stats(d),
            Self::Netconf4 => dump_netconf(d, false),
            Self::Netconf6 => dump_netconf(d, true),
            Self::NeighTables => dump_neigh_tables(d),
        }
    }
}

/// The dump that `req` asks for, a whole message sent in namespace `net_ns_id`.
/// `None` where no dumpit is registered.
pub fn start(
    net_ns_id: u64,
    req: &[u8],
    strict: bool,
    net_admin: bool,
) -> Option<Box<netlink_dump::Dump>> {
    let hdr = parse_hdr(req)?;
    let family = byte(req, NLMSG_HDRLEN);
    let tables = lookup(hdr.msg_type, family)?;
    let listing = Listing {
        net_ns_id,
        req: req.to_vec(),
        family,
        seq: hdr.seq,
        strict,
        net_admin,
        tables,
        table: 0,
        place: Place::default(),
    };
    Some(netlink_dump::Dump::new(hdr.seq, Box::new(listing)))
}

/// The complete reply for a dump request of a caller that is no socket:
/// `NLMSG_ERROR(-EOPNOTSUPP)` when no dumpit is registered, otherwise the dump's
/// messages terminated by `NLMSG_DONE` carrying the dumpit's return value.
pub fn run(
    net_ns_id: u64,
    req: &[u8],
    strict: bool,
    ext_ack: bool,
    nets: Option<&dyn LinkNets>,
    net_admin: bool,
) -> Vec<Vec<u8>> {
    let Some(hdr) = parse_hdr(req) else {
        return Vec::new();
    };
    match start(net_ns_id, req, strict, net_admin) {
        Some(dump) => dump.into_messages(ext_ack, &Asks(nets)),
        None => vec![build_error(EOPNOTSUPP, hdr.seq, 0, req)],
    }
}

/// Who asks for all of a dump at once.
struct Asks<'a>(Option<&'a dyn LinkNets>);

impl Reader for Asks<'_> {
    fn cond_resched(&self) {}

    fn nets(&self) -> Option<&dyn LinkNets> {
        self.0
    }
}

// ── RTM_GETNSID ─────────────────────────────────────────────────────────

/// `rtnl_net_dumpid`.
fn dump_nsid(d: &mut Dump<'_>) -> Result<(), i32> {
    if d.strict {
        let tb = nsid::parse_dump(d.req, &mut d.cb.extack)?;
        for (i, attr) in tb.iter().enumerate() {
            let Some(attr) = *attr else { continue };
            let attr_off = attr.0 - NLA_HDRLEN;
            if i != nsid::NETNSA_TARGET_NSID {
                d.cb.extack
                    .set_attr("Unsupported attribute in dump request", attr_off);
                return Err(EINVAL);
            }
            if let Err(err) = d.set_target(attr_u32(d.req, attr) as i32) {
                d.cb.extack
                    .set_attr("Invalid target network namespace id", attr_off);
                return Err(err);
            }
        }
    }
    let target = d.target.as_ref().map(|(net, _)| net.net_ns_id);
    loop {
        let messages = nsid::dump(d.net_ns_id, target, d.seq, d.place.nsid);
        if messages.is_empty() {
            return Ok(());
        }
        for (id, message) in messages {
            d.push(message, 0)?;
            d.place.nsid = Some(id);
        }
        d.reader.cond_resched();
    }
}

// ── RTM_GETLINK ─────────────────────────────────────────────────────────

const IFINFOMSG_LEN: usize = 16;
const IFLA_MASTER: usize = 10;
const IFLA_LINKINFO: usize = 18;
pub(super) const IFLA_EXT_MASK: usize = 29;
const IFLA_TARGET_NETNSID: usize = 46;

/// Nonzero `__ifi_pad`, `ifi_type`, `ifi_flags`, or `ifi_change`.
fn ifinfo_header_dirty(req: &[u8]) -> bool {
    byte(req, NLMSG_HDRLEN + 1) != 0
        || read_u16(req, NLMSG_HDRLEN + 2) != 0
        || read_u32(req, NLMSG_HDRLEN + 8) != 0
        || read_u32(req, NLMSG_HDRLEN + 12) != 0
}

fn ifinfo_index(req: &[u8]) -> u32 {
    read_u32(req, NLMSG_HDRLEN + 4)
}

/// `rtnl_valid_dump_ifinfo_req`.
fn valid_dump_ifinfo_req(d: &mut Dump<'_>) -> Result<Tb, i32> {
    if d.strict {
        if !has_payload(d.req, IFINFOMSG_LEN) {
            d.cb.extack.set("Invalid header for link dump");
            return Err(EINVAL);
        }
        if ifinfo_header_dirty(d.req) {
            d.cb.extack
                .set("Invalid values in header for link dump request");
            return Err(EINVAL);
        }
        if ifinfo_index(d.req) != 0 {
            d.cb.extack
                .set("Filter by device index not supported for link dumps");
            return Err(EINVAL);
        }
        return nlmsg_parse(
            d.req,
            IFINFOMSG_LEN,
            &IFLA_POLICY,
            NL_VALIDATE_DEPRECATED_STRICT,
            &mut d.cb.extack,
        );
    }
    // The pre-v3.9 iproute2 hack: a request shorter than ifinfomsg carries a
    // struct rtgenmsg header instead.
    let hdrlen = if d.req.len() - NLMSG_HDRLEN < IFINFOMSG_LEN {
        1
    } else {
        IFINFOMSG_LEN
    };
    nlmsg_parse(
        d.req,
        hdrlen,
        &IFLA_POLICY,
        NL_VALIDATE_LIBERAL,
        &mut d.cb.extack,
    )
}

/// `rtnl_dump_ifinfo`.
fn dump_ifinfo(d: &mut Dump<'_>) -> Result<(), i32> {
    let mut flags = 0;
    let mut master_idx = 0i32;
    let mut kind_ops: Option<&'static str> = None;
    let mut ext_mask = 0;
    match valid_dump_ifinfo_req(d) {
        Err(err) if d.strict => return Err(err),
        Err(_) => {} // non-strict: `goto walk_entries`
        Ok(tb) => {
            for (i, attr) in tb.iter().enumerate() {
                let Some(attr) = *attr else { continue };
                match i {
                    IFLA_TARGET_NETNSID => {
                        if let Err(err) = d.set_target(attr_u32(d.req, attr) as i32) {
                            d.cb.extack.set("Invalid target network namespace id");
                            return Err(err);
                        }
                    }
                    IFLA_EXT_MASK => ext_mask = attr_u32(d.req, attr),
                    IFLA_MASTER => master_idx = attr_u32(d.req, attr) as i32,
                    // `linkinfo_to_kind_ops`: a registered kind filters the
                    // dump to its devices; an unknown one does not filter.
                    IFLA_LINKINFO => {
                        let raw = attr_payload(d.req, attr);
                        kind_ops = super::link_ops::parse_linkinfo(raw)
                            .ok()
                            .and_then(|info| info.kind)
                            .and_then(super::link_ops::rtnl_link_ops_get)
                            .map(|ops| ops.kind);
                    }
                    _ => {
                        if d.strict {
                            d.cb.extack
                                .set("Unsupported attribute in link dump request");
                            return Err(EINVAL);
                        }
                    }
                }
            }
            if master_idx != 0 || kind_ops.is_some() {
                flags |= NLM_F_DUMP_FILTERED;
            }
        }
    }
    let net = d.net();
    d.cb.seq = base_seq(net, Counted::Devices);
    let result = d.for_each_device(|d, device| {
        let link = d.link(device);
        // `link_master_filtered`: -1 selects devices without a master,
        // another index the devices whose master it is.
        if master_idx != 0 {
            let master = super::master_ifindex(&link.name);
            let filtered = if master_idx == -1 {
                master.is_some()
            } else {
                master != Some(master_idx as u32)
            };
            if filtered {
                return Ok(());
            }
        }
        // `link_kind_filtered`.
        if kind_ops.is_some_and(|kind| link.kind != Some(kind)) {
            return Ok(());
        }
        let message = build_newlink(&link, d.seq, 0, d.net_admin, ext_mask);
        if ext_mask & super::RTEXT_FILTER_NAME_ONLY != 0 {
            return d.push_checked(message, flags);
        }
        d.push_target(message, flags, IFLA_TARGET_NETNSID)
    });
    // A pass holds no lock over all devices: what changed meanwhile marks the
    // message behind it, or `NLMSG_DONE`.
    d.cb.seq = base_seq(net, Counted::Devices);
    result
}

/// `rtnl_stats_dump`.
fn dump_stats(d: &mut Dump<'_>) -> Result<(), i32> {
    let (_, filter) = stats::valid_req(d.req, d.strict, true).map_err(|(errno, msg)| {
        d.cb.extack.set(msg);
        errno
    })?;
    d.cb.seq = base_seq(d.net_ns_id, Counted::Devices);
    let result = d.for_each_device(|d, device| {
        let message = stats::fill(&d.link(device), filter, d.seq, NLM_F_MULTI);
        d.push_checked(message, 0)
    });
    // As in `dump_ifinfo`.
    d.cb.seq = base_seq(d.net_ns_id, Counted::Devices);
    result
}

/// `inet_netconf_dump_devconf`, or for `v6` `inet6_netconf_dump_devconf`: the settings of
/// each device that has the family, and then those for all and for new ones. Whether the
/// devices changed meanwhile is not told of.
fn dump_netconf(d: &mut Dump<'_>, v6: bool) -> Result<(), i32> {
    /// `sizeof(struct netconfmsg)`.
    const NETCONFMSG_LEN: usize = 1;
    if d.strict {
        let (header, data) = if v6 {
            (
                "ipv6: Invalid header for netconf dump request",
                "ipv6: Invalid data after header in netconf dump request",
            )
        } else {
            (
                "ipv4: Invalid header for netconf dump request",
                "ipv4: Invalid data after header in netconf dump request",
            )
        };
        if !has_payload(d.req, NETCONFMSG_LEN) {
            d.cb.extack.set(header);
            return Err(EINVAL);
        }
        if has_attrs(d.req, NETCONFMSG_LEN) {
            d.cb.extack.set(data);
            return Err(EINVAL);
        }
    }
    let (net_ns_id, seq) = (d.net_ns_id, d.seq);
    d.for_each_device(|d, device| {
        let (name, ifindex) = (device.name(), device.ifindex() as i32);
        let message = if v6 && conf::is_there(net_ns_id, name) {
            netconf::dumped(net_ns_id, netconf::Place::Device(name), ifindex, seq)
        } else if !v6 && netconf4::is_there(net_ns_id, name) {
            netconf4::dumped(net_ns_id, Target::Device(name), ifindex, seq)
        } else {
            return Ok(());
        };
        d.push(message, 0)
    })?;
    let (all, default) = (
        netconf::NETCONFA_IFINDEX_ALL,
        netconf::NETCONFA_IFINDEX_DEFAULT,
    );
    let messages = if v6 {
        [
            netconf::dumped(net_ns_id, netconf::Place::All, all, seq),
            netconf::dumped(net_ns_id, netconf::Place::Default, default, seq),
        ]
    } else {
        [
            netconf4::dumped(net_ns_id, Target::All, all, seq),
            netconf4::dumped(net_ns_id, Target::Default, default, seq),
        ]
    };
    d.push_rest(messages.into_iter(), 0)
}

/// `neightbl_dump_info`: each neighbour table, and behind it its values for each device.
fn dump_neigh_tables(d: &mut Dump<'_>) -> Result<(), i32> {
    // `neightbl_valid_dump_info`.
    if d.strict {
        let wrong = if !has_payload(d.req, neightbl::NDTMSG_LEN) {
            Some("Invalid header for neighbor table dump request")
        } else if d.req[NLMSG_HDRLEN + 1..NLMSG_HDRLEN + 4] != [0; 3] {
            Some("Invalid values in header for neighbor table dump request")
        } else if has_attrs(d.req, neightbl::NDTMSG_LEN) {
            Some("Invalid data after header in neighbor table dump request")
        } else {
            None
        };
        if let Some(wrong) = wrong {
            d.cb.extack.set(wrong);
            return Err(EINVAL);
        }
    }
    let (net_ns_id, seq, wanted) = (d.net_ns_id, d.seq, d.family);
    while let Some(family) = neightbl::FAMILIES.get(d.place.index).copied() {
        if wanted == 0 || wanted == family {
            if !d.place.begun {
                d.push(neightbl::of_table(net_ns_id, family, seq), 0)?;
                d.place.begun = true;
            }
            d.for_each_device(|d, device| {
                let name = device.name();
                if !neightbl::has_parms(net_ns_id, family, name) {
                    return Ok(());
                }
                let ifindex = device.ifindex();
                let message = neightbl::of_device(net_ns_id, family, name, ifindex, seq);
                d.push(message, 0)
            })?;
        }
        *d.place = Place {
            index: d.place.index + 1,
            ..Place::default()
        };
    }
    Ok(())
}

/// `inet6_valid_dump_ifinfo`, the strict-only validator of
/// `inet6_dump_ifinfo`.
fn dump_inet6_ifinfo(d: &mut Dump<'_>) -> Result<(), i32> {
    if d.strict {
        if !has_payload(d.req, IFINFOMSG_LEN) {
            d.cb.extack
                .set("ipv6: Invalid header for link dump request");
            return Err(EINVAL);
        }
        if has_attrs(d.req, IFINFOMSG_LEN) {
            d.cb.extack.set("ipv6: Invalid data after header");
            return Err(EINVAL);
        }
        if ifinfo_header_dirty(d.req) || ifinfo_index(d.req) != 0 {
            d.cb.extack
                .set("ipv6: Invalid values in header for dump request");
            return Err(EINVAL);
        }
    }
    d.for_each_device(|d, device| {
        // `__in6_dev_get`: one whose MTU is below 1280 has no IPv6.
        if !conf::is_there(d.net_ns_id, device.name()) {
            return Ok(());
        }
        let message = super::inet6_link::fill_ifinfo(&d.link(device), d.seq, NLM_F_MULTI);
        d.push(message, 0)
    })
}

/// `rtnl_bridge_getlink` / `valid_bridge_getlink_req`.
fn dump_bridge_getlink(d: &mut Dump<'_>) -> Result<(), i32> {
    let parsed = if d.strict {
        if !has_payload(d.req, IFINFOMSG_LEN) {
            d.cb.extack.set("Invalid header for bridge link dump");
            return Err(EINVAL);
        }
        if ifinfo_header_dirty(d.req) || ifinfo_index(d.req) != 0 {
            d.cb.extack
                .set("Invalid values in header for bridge link dump request");
            return Err(EINVAL);
        }
        nlmsg_parse(
            d.req,
            IFINFOMSG_LEN,
            &IFLA_POLICY,
            NL_VALIDATE_DEPRECATED_STRICT,
            &mut d.cb.extack,
        )
    } else {
        nlmsg_parse(
            d.req,
            IFINFOMSG_LEN,
            &IFLA_POLICY,
            NL_VALIDATE_LIBERAL,
            &mut d.cb.extack,
        )
    };
    let mut filter = 0;
    match parsed {
        Err(err) if d.strict => return Err(err),
        Err(_) => {}
        Ok(tb) => {
            if let Some(attr) = tb[IFLA_EXT_MASK] {
                filter = attr_u32(d.req, attr);
            }
            let unsupported = tb
                .iter()
                .enumerate()
                .any(|(i, attr)| attr.is_some() && i != IFLA_EXT_MASK);
            if unsupported && d.strict {
                d.cb.extack
                    .set("Unsupported attribute in bridge link dump request");
                return Err(EINVAL);
            }
        }
    }
    d.for_each_device(
        |d, device| match super::bridge::getlink(&d.link(device), d.seq, filter) {
            Some(message) => d.push(message, 0),
            None => Ok(()),
        },
    )
}

/// `ipmr_rtm_dumplink` / `ipmr_valid_dumplink`.
fn dump_ipmr_link(d: &mut Dump<'_>) -> Result<(), i32> {
    if d.strict {
        if !has_payload(d.req, IFINFOMSG_LEN) {
            d.cb.extack.set("ipv4: Invalid header for ipmr link dump");
            return Err(EINVAL);
        }
        if has_attrs(d.req, IFINFOMSG_LEN) {
            d.cb.extack
                .set("Invalid data after header in ipmr link dump");
            return Err(EINVAL);
        }
        if ifinfo_header_dirty(d.req) || ifinfo_index(d.req) != 0 {
            d.cb.extack
                .set("Invalid values in header for ipmr link dump request");
            return Err(EINVAL);
        }
    }
    // LINUX-GAP: Linux emits one RTNL_FAMILY_IPMR RTM_NEWLINK per multicast
    // routing table (IFLA_IPMR_* vif state); NARF has no multicast routing.
    Ok(())
}

// ── RTM_GETADDR ─────────────────────────────────────────────────────────

const IFADDRMSG_LEN: usize = 8;
const IFA_TARGET_NETNSID: usize = 10;

/// `inet_valid_dump_ifaddr_req` / `inet6_valid_dump_ifaddr_req`: returns the
/// `ifa_index` filter. `prefix` is the extack prefix the function uses.
fn valid_dump_ifaddr_req(d: &mut Dump<'_>, v6: bool) -> Result<u32, i32> {
    let (invalid_header, invalid_values, bad_netns, unsupported, policy) = if v6 {
        (
            "ipv6: Invalid header for address dump request",
            "ipv6: Invalid values in header for address dump request",
            "ipv6: Invalid target network namespace id",
            "ipv6: Unsupported attribute in dump request",
            &IFA_IPV6_POLICY,
        )
    } else {
        (
            "ipv4: Invalid header for address dump request",
            "ipv4: Invalid values in header for address dump request",
            "ipv4: Invalid target network namespace id",
            "ipv4: Unsupported attribute in dump request",
            &IFA_IPV4_POLICY,
        )
    };
    if !has_payload(d.req, IFADDRMSG_LEN) {
        d.cb.extack.set(invalid_header);
        return Err(EINVAL);
    }
    // ifa_prefixlen, ifa_flags, ifa_scope.
    if byte(d.req, NLMSG_HDRLEN + 1) != 0
        || byte(d.req, NLMSG_HDRLEN + 2) != 0
        || byte(d.req, NLMSG_HDRLEN + 3) != 0
    {
        d.cb.extack.set(invalid_values);
        return Err(EINVAL);
    }
    let ifindex = read_u32(d.req, NLMSG_HDRLEN + 4);
    if ifindex != 0 {
        d.cb.answer_flags |= NLM_F_DUMP_FILTERED;
    }
    let tb = nlmsg_parse(
        d.req,
        IFADDRMSG_LEN,
        policy,
        NL_VALIDATE_DEPRECATED_STRICT,
        &mut d.cb.extack,
    )?;
    for (i, attr) in tb.iter().enumerate() {
        let Some(attr) = *attr else { continue };
        if i == IFA_TARGET_NETNSID {
            if let Err(err) = d.set_target(attr_u32(d.req, attr) as i32) {
                d.cb.extack.set(bad_netns);
                return Err(err);
            }
        } else {
            d.cb.extack.set(unsupported);
            return Err(EINVAL);
        }
    }
    Ok(ifindex)
}

/// `inet_dump_addr(RTM_NEWADDR)`. Only a strict request filters by
/// `ifa_index`; a legacy request's header is ignored.
fn dump_addr4(d: &mut Dump<'_>) -> Result<(), i32> {
    let mut ifindex = 0;
    let mut flags = 0;
    if d.strict {
        ifindex = valid_dump_ifaddr_req(d, false)?;
        if ifindex != 0 {
            flags = NLM_F_DUMP_FILTERED;
            if !d.dev_exists(ifindex) {
                return Err(ENODEV);
            }
        }
    }
    let net = d.net();
    d.cb.seq = base_seq(net, Counted::Ipv4);
    let result = d.for_each_device(|d, device| {
        if ifindex != 0 && device.ifindex() != ifindex {
            return Ok(());
        }
        for addr in device.addrs().iter().skip(d.place.index) {
            let message = build_newaddr(addr, d.seq, 0);
            d.push_target(message, flags, IFA_TARGET_NETNSID)?;
            d.place.index += 1;
        }
        d.place.index = 0;
        Ok(())
    });
    // As in `dump_ifinfo`.
    d.cb.seq = base_seq(net, Counted::Ipv4);
    result
}

/// `inet6_dump_addr(UNICAST_ADDR)`.
fn dump_addr6(d: &mut Dump<'_>) -> Result<(), i32> {
    let mut ifindex = 0;
    let mut flags = 0;
    if d.strict {
        ifindex = valid_dump_ifaddr_req(d, true)?;
        if ifindex != 0 {
            flags = NLM_F_DUMP_FILTERED;
            if !d.dev_exists(ifindex) {
                return Err(ENODEV);
            }
        }
    }
    let net = d.net();
    d.cb.seq = base_seq(net, Counted::Ipv6);
    // `::1`, which the table does not have, is the last of the addresses of `lo`.
    let loopback = |d: &mut Dump<'_>| -> Result<(), i32> {
        if d.place.begun {
            return Ok(());
        }
        if crate::ipv6::addrs::has_built_in_loopback(net) && (ifindex == 0 || ifindex == 1) {
            let message = build_newaddr_v6(&builtin_loopback_ipv6(), 1, d.seq, 0);
            d.push_target(message, flags, IFA_TARGET_NETNSID)?;
        }
        d.place.begun = true;
        Ok(())
    };
    // `inet6_dump_addr` walks the devices of one namespace only.
    let mut numbers = Numbers::new(net);
    loop {
        let addrs = crate::ipv6::addrs::list_from(net, d.place.index, d.place.last);
        if addrs.is_empty() {
            loopback(d)?;
            // As in `dump_ifinfo`.
            d.cb.seq = base_seq(net, Counted::Ipv6);
            return Ok(());
        }
        for (at, ifa) in addrs {
            let addr = &ifa.addr;
            let number = numbers.of(&addr.iface);
            if number.is_some_and(|number| number > 1) {
                loopback(d)?;
            }
            let shown = number.filter(|number| {
                addr.state != crate::ipv6::addrs::AddrState::Invalid
                    && (ifindex == 0 || ifindex == *number)
            });
            if let Some(number) = shown {
                let message = build_ifaddr6(&ifa, number, d.seq, 0);
                d.push_target(message, flags, IFA_TARGET_NETNSID)?;
            }
            (d.place.index, d.place.last) = (at, Some(addr.addr));
        }
        d.reader.cond_resched();
    }
}

/// The device alone that a dump of addresses asks for, 0 for all of them, and the flags of
/// its messages (`inet_valid_dump_ifaddr_req`, `inet6_valid_dump_ifaddr_req`).
fn asked_device(d: &mut Dump<'_>, v6: bool) -> Result<(u32, u16), i32> {
    if !d.strict {
        return Ok((0, 0));
    }
    let only = valid_dump_ifaddr_req(d, v6)?;
    if only == 0 {
        return Ok((0, 0));
    }
    if !d.dev_exists(only) {
        return Err(ENODEV);
    }
    Ok((only, NLM_F_DUMP_FILTERED))
}

/// `inet_dump_addr` for the multicast groups of the devices.
fn dump_mcaddr4(d: &mut Dump<'_>) -> Result<(), i32> {
    let (only, flags) = asked_device(d, false)?;
    let (net, seq) = (d.net(), d.seq);
    d.cb.seq = base_seq(net, Counted::Ipv4);
    d.for_each_device(|d, device| {
        if only != 0 && only != device.ifindex() {
            return Ok(());
        }
        let entries = mcaddr4::of_device(net, device.name());
        for entry in entries.iter().skip(d.place.index) {
            d.push_target(mcaddr4::dumped(seq, entry), flags, IFA_TARGET_NETNSID)?;
            d.place.index += 1;
        }
        d.place.index = 0;
        Ok(())
    })
}

/// `inet6_dump_addr` for the multicast groups or the anycast addresses of the devices.
fn dump_addr_groups(d: &mut Dump<'_>, kind: addr_groups::Kind) -> Result<(), i32> {
    let (only, flags) = asked_device(d, true)?;
    let (net, seq) = (d.net(), d.seq);
    d.cb.seq = base_seq(net, Counted::Ipv6);
    d.for_each_device(|d, device| {
        let ifindex = device.ifindex();
        if only != 0 && only != ifindex {
            return Ok(());
        }
        let entries = addr_groups::of_device(net, kind, device.name(), ifindex);
        for entry in entries.iter().skip(d.place.index) {
            let message = addr_groups::dumped(kind, seq, entry);
            d.push_target(message, flags, IFA_TARGET_NETNSID)?;
            d.place.index += 1;
        }
        d.place.index = 0;
        Ok(())
    })
}

// ── RTM_GETROUTE ────────────────────────────────────────────────────────

const RTMSG_LEN: usize = 12;
const RTA_OIF: usize = 4;
const RTA_TABLE: usize = 15;

/// `struct fib_dump_filter`.
#[derive(Clone, Copy)]
struct FibDumpFilter {
    table_id: u32,
    dev: u32,
    protocol: u8,
    rt_type: u8,
    flags: u32,
    filter_set: bool,
    dump_routes: bool,
    dump_exceptions: bool,
}

impl FibDumpFilter {
    const fn new() -> Self {
        Self {
            table_id: 0,
            dev: 0,
            protocol: 0,
            rt_type: 0,
            flags: 0,
            filter_set: false,
            dump_routes: true,
            dump_exceptions: true,
        }
    }

    /// The entry flags `fn_trie_dump_leaf` / `rt6_dump_route` add.
    fn entry_flags(&self) -> u16 {
        if self.filter_set || !self.dump_exceptions || !self.dump_routes {
            NLM_F_DUMP_FILTERED
        } else {
            0
        }
    }

    fn matches(&self, protocol: u8, rt_type: u8, oif: u32) -> bool {
        !self.filter_set
            || !((self.rt_type != 0 && rt_type != self.rt_type)
                || (self.protocol != 0 && protocol != self.protocol)
                || (self.dev != 0 && oif != self.dev))
    }
}

/// `ip_valid_fib_dump_req` (net/ipv4/fib_frontend.c), shared by the IPv4,
/// IPv6, and multicast FIB dumps.
fn valid_fib_dump_req(d: &mut Dump<'_>, filter: &mut FibDumpFilter) -> Result<(), i32> {
    let req = d.req;
    if !has_payload(req, RTMSG_LEN) {
        d.cb.extack.set("Invalid header for FIB dump request");
        return Err(EINVAL);
    }
    // rtm_dst_len, rtm_src_len, rtm_tos, rtm_scope.
    if byte(req, NLMSG_HDRLEN + 1) != 0
        || byte(req, NLMSG_HDRLEN + 2) != 0
        || byte(req, NLMSG_HDRLEN + 3) != 0
        || byte(req, NLMSG_HDRLEN + 6) != 0
    {
        d.cb.extack
            .set("Invalid values in header for FIB dump request");
        return Err(EINVAL);
    }
    let rtm_flags = read_u32(req, NLMSG_HDRLEN + 8);
    if rtm_flags & !(RTM_F_CLONED | RTM_F_PREFIX) != 0 {
        d.cb.extack.set("Invalid flags for FIB dump request");
        return Err(EINVAL);
    }
    if rtm_flags & RTM_F_CLONED != 0 {
        filter.dump_routes = false;
    } else {
        filter.dump_exceptions = false;
    }
    filter.flags = rtm_flags;
    filter.protocol = byte(req, NLMSG_HDRLEN + 5);
    filter.rt_type = byte(req, NLMSG_HDRLEN + 7);
    filter.table_id = byte(req, NLMSG_HDRLEN + 4) as u32;

    let tb = nlmsg_parse(
        req,
        RTMSG_LEN,
        &RTM_IPV4_POLICY,
        NL_VALIDATE_DEPRECATED_STRICT,
        &mut d.cb.extack,
    )?;
    for (i, attr) in tb.iter().enumerate() {
        let Some(attr) = *attr else { continue };
        match i {
            RTA_TABLE => filter.table_id = attr_u32(req, attr),
            RTA_OIF => {
                let ifindex = attr_u32(req, attr);
                if !d.dev_exists(ifindex) {
                    return Err(ENODEV);
                }
                filter.dev = ifindex;
            }
            _ => {
                d.cb.extack.set("Unsupported attribute in dump request");
                return Err(EINVAL);
            }
        }
    }
    if filter.flags != 0
        || filter.protocol != 0
        || filter.rt_type != 0
        || filter.table_id != 0
        || filter.dev != 0
    {
        filter.filter_set = true;
        d.cb.answer_flags = NLM_F_DUMP_FILTERED;
    }
    Ok(())
}

/// The legacy (non-strict) `rtm_flags` a FIB dump still honours.
fn legacy_rtm_flags(req: &[u8]) -> u32 {
    if has_payload(req, RTMSG_LEN) {
        read_u32(req, NLMSG_HDRLEN + 8)
    } else {
        0
    }
}

/// The route to 127.0.0.0/8 of a namespace whose table has none: links and
/// addresses always show `lo`, also during early boot before net init installs the
/// canonical entry. Only the local-table entry counts: a 127/8 route on lo in
/// another table does not stand in for it.
fn missing_loopback_route(net_ns_id: u64) -> Option<crate::route::FibAlias> {
    // A namespace's own `lo` gets its local routes from `fib_add_ifaddr`:
    // `local 127.0.0.0/8` only once 127.0.0.1/8 is configured and the
    // device is up.
    if let Some(lo) = crate::iface::namespace_loopback(net_ns_id) {
        if !lo.up || !lo.ipv4.contains(&([127, 0, 0, 1], 8)) {
            return None;
        }
    }
    if crate::route::has_loopback_in(net_ns_id) {
        return None;
    }
    let route = crate::route::Route {
        net_ns_id,
        dst: crate::route::Ipv4Net {
            addr: crate::ipv4::Ipv4Addr([127, 0, 0, 0]),
            prefix_len: 8,
        },
        gateway: None,
        iface: alloc::string::String::from("lo"),
        src_hint: Some(crate::ipv4::Ipv4Addr([127, 0, 0, 1])),
        metric: 0,
        scope: crate::route::Scope::Host,
        table: crate::route::TABLE_LOCAL,
        protocol: crate::route::RTPROT_KERNEL,
    };
    Some(route.into())
}

/// `inet_dump_fib` (net/ipv4/fib_frontend.c).
fn dump_fib4(d: &mut Dump<'_>) -> Result<(), i32> {
    let mut filter = FibDumpFilter::new();
    if d.strict {
        valid_fib_dump_req(d, &mut filter)?;
    } else {
        filter.flags = legacy_rtm_flags(d.req) & (RTM_F_PREFIX | RTM_F_CLONED);
    }
    // IPv4 does not use the prefix flag.
    if filter.flags & RTM_F_PREFIX != 0 {
        return Ok(());
    }
    if filter.table_id != 0 {
        // `fib_get_table`: local and main always exist (the local table's
        // creation creates main); other tables exist from their first route
        // until the namespace ends.
        if !crate::route::table_exists_in(d.net_ns_id, filter.table_id) {
            if d.family != AF_INET {
                return Ok(());
            }
            d.cb.extack.set("ipv4: FIB table does not exist");
            return Err(ENOENT);
        }
    }
    if !filter.dump_routes || d.place.begun {
        return dump_cached4(d, &filter);
    }
    let flags = filter.entry_flags();
    let only = (filter.table_id != 0).then_some(filter.table_id);
    let mut numbers = Numbers::new(d.net_ns_id);
    loop {
        let (routes, more) = crate::route::aliases_from(d.net_ns_id, d.place.routes, only);
        for (behind, alias) in routes {
            push_alias(d, &filter, flags, &alias, &mut numbers)?;
            d.place.routes = behind;
        }
        d.reader.cond_resched();
        match more {
            Some(more) => d.place.routes = more,
            None => break,
        }
    }
    if only.is_none_or(|only| only == crate::route::TABLE_LOCAL) {
        if let Some(alias) = missing_loopback_route(d.net_ns_id) {
            push_alias(d, &filter, flags, &alias, &mut numbers)?;
        }
    }
    d.place.begun = true;
    dump_cached4(d, &filter)
}

/// `fib_dump_info_fnhe`: the destinations whose path MTU is known, each as a route of
/// its own.
fn dump_cached4(d: &mut Dump<'_>, filter: &FibDumpFilter) -> Result<(), i32> {
    /// So many destinations at a time.
    const TAKEN: usize = 32;
    if !filter.dump_exceptions {
        return Ok(());
    }
    let flags = filter.entry_flags();
    let mut numbers = Numbers::new(d.net_ns_id);
    loop {
        let found = crate::ip_pmtu::behind(d.net_ns_id, d.place.last, TAKEN);
        if found.is_empty() {
            return Ok(());
        }
        for (place, dst, known) in found {
            let cached = super::cached4::Cached::of(d.net_ns_id, dst, known)
                .filter(|cached| filter.table_id == 0 || filter.table_id == cached.table)
                .and_then(|cached| Some((numbers.of(&cached.iface)?, cached)))
                .filter(|(oif, cached)| filter.matches(cached.protocol, RTN_UNICAST, *oif));
            if let Some((oif, cached)) = cached {
                d.push(cached.message(oif, d.seq), flags)?;
            }
            d.place.last = Some(place);
        }
        d.reader.cond_resched();
    }
}

/// `fn_trie_dump_leaf` for one route, if `filter` lets it pass.
fn push_alias(
    d: &mut Dump<'_>,
    filter: &FibDumpFilter,
    flags: u16,
    alias: &crate::route::FibAlias,
    numbers: &mut Numbers,
) -> Result<(), i32> {
    let route = &alias.route;
    let ifindex = match numbers.of(&route.iface) {
        Some(ifindex) => ifindex,
        // It refuses its packets, and has no device.
        None if route.iface.is_empty() => 0,
        None => return Ok(()),
    };
    // `fib_info_nh_uses_dev`: any of its next hops will do.
    let passes = |oif: u32| filter.matches(route.protocol, alias.kind, oif);
    let mut oifs = alias
        .hops
        .iter()
        .map(|hop| numbers.of(&hop.iface).unwrap_or(0));
    let object = alias.nh.as_ref().map(|nh| nh.shape());
    let mut infos = object.iter().flat_map(|object| object.infos());
    if !passes(ifindex) && !oifs.any(passes) && !infos.any(|info| passes(info.ifindex)) {
        return Ok(());
    }
    via_nexthop::check_size(alias.nh.as_deref(), false)?;
    d.push(build_newroute(alias, ifindex, d.seq, 0), flags)
}

/// `inet6_dump_fib` (net/ipv6/ip6_fib.c).
fn dump_fib6(d: &mut Dump<'_>) -> Result<(), i32> {
    let mut filter = FibDumpFilter::new();
    if d.strict {
        valid_fib_dump_req(d, &mut filter)?;
    } else if legacy_rtm_flags(d.req) & RTM_F_PREFIX != 0 {
        filter.flags = RTM_F_PREFIX;
    }
    if filter.table_id != 0 {
        // `fib6_get_table`: main and local are created at netns init.
        if !crate::ipv6::route::table_exists_in(d.net_ns_id, filter.table_id) {
            if d.family != AF_INET6 {
                return Ok(());
            }
            d.cb.extack.set("ipv6: FIB table does not exist");
            return Err(ENOENT);
        }
    }
    let shown = |table: u32| filter.table_id == 0 || filter.table_id == table;
    // `rt6_dump_route`: RTM_F_PREFIX keeps only RTF_PREFIX_RT routes, which
    // NARF does not track, and RTM_F_CLONED only exceptions: destinations
    // that were redirected or have a path MTU of their own.
    if filter.flags & RTM_F_PREFIX != 0 {
        return Ok(());
    }
    let flags = filter.entry_flags();
    let only = (filter.table_id != 0).then_some(filter.table_id);
    let mut numbers = Numbers::new(d.net_ns_id);
    while filter.dump_routes && !d.place.begun {
        let (groups, more) = crate::ipv6::route::groups_from(d.net_ns_id, d.place.routes, only);
        for (behind, group) in groups {
            // The parts of one with many next hops, but for those that went out.
            let parts = group_messages(d.seq, &filter, &group, &mut numbers)?;
            d.push_rest(parts.into_iter(), flags)?;
            d.place.index = 0;
            d.place.routes = behind;
        }
        match more {
            Some(more) => d.place.routes = more,
            None => d.place.begun = true,
        }
        d.reader.cond_resched();
    }
    if !filter.dump_exceptions {
        return Ok(());
    }
    loop {
        let found = crate::ipv6::route::exceptions_from(d.net_ns_id, d.place.last);
        if found.is_empty() {
            return Ok(());
        }
        for (dst, exceptions) in found {
            let mut messages = Vec::new();
            for (table, route, mtu) in exceptions.iter().filter(|(table, ..)| shown(*table)) {
                let ifindex = numbers
                    .of(&route.iface)
                    .filter(|ifindex| filter.matches(route.protocol, RTN_UNICAST, *ifindex));
                let Some(ifindex) = ifindex else {
                    continue;
                };
                let exception = Node6 {
                    table: *table,
                    kind: RTN_UNICAST,
                    rtm_flags: RTM_F_CLONED,
                    metrics: Default::default(),
                    mtu: *mtu,
                    hops: &[Hop6 {
                        route,
                        ifindex,
                        weight: 1,
                        flags: 0,
                    }],
                    nh: None,
                    packets: None,
                };
                messages.push(build_route_v6(&exception, d.seq, 0));
            }
            d.push_rest(messages.into_iter(), flags)?;
            d.place.index = 0;
            d.place.last = Some(dst);
        }
        d.reader.cond_resched();
    }
}

/// `rt6_dump_route` for `group`, if `filter` lets it pass: one of several next
/// hops that does shows the whole route. `EMSGSIZE` where those of an object do not fit.
fn group_messages(
    seq: u32,
    filter: &FibDumpFilter,
    group: &crate::ipv6::route::Group,
    numbers: &mut Numbers,
) -> Result<Vec<Vec<u8>>, i32> {
    /// The next hops of one message, less than 32 KiB.
    const HOPS: usize = 1024;
    if let Some(nh) = &group.nh {
        let protocol = group.routes[0].route.protocol;
        let shape = nh.shape();
        let mut infos = shape.infos();
        if !infos.any(|info| filter.matches(protocol, group.kind, info.ifindex)) {
            return Ok(Vec::new());
        }
        via_nexthop::check_size(Some(nh), true)?;
        return Ok(vec![via_nexthop::message6(group, seq, 0)]);
    }
    let hops: Vec<Hop6<'_>> = group
        .routes
        .iter()
        .filter_map(|sibling| {
            Some(Hop6 {
                route: &sibling.route,
                ifindex: numbers.of(&sibling.route.iface)?,
                weight: sibling.weight,
                flags: sibling.flags,
            })
        })
        .collect();
    let passes = |hop: &Hop6<'_>| filter.matches(hop.route.protocol, group.kind, hop.ifindex);
    if !hops.iter().any(passes) {
        return Ok(Vec::new());
    }
    // An attribute holds 64 KiB, and programs read 32 KiB at once: a route with
    // more next hops is shown in parts.
    let part = |hops: &[Hop6<'_>]| {
        let node = Node6 {
            table: group.table,
            kind: group.kind,
            rtm_flags: 0,
            metrics: group.metrics,
            mtu: None,
            hops,
            nh: None,
            packets: None,
        };
        build_route_v6(&node, seq, 0)
    };
    Ok(hops.chunks(HOPS).map(part).collect())
}

/// `ipmr_rtm_dumproute` / `ip6mr_rtm_dumproute`: the default multicast
/// routing table (RT_TABLE_DEFAULT) exists and holds no MFC entries.
fn dump_mr(d: &mut Dump<'_>, family: u8) -> Result<(), i32> {
    let mut filter = FibDumpFilter::new();
    if d.strict {
        valid_fib_dump_req(d, &mut filter)?;
    }
    if filter.table_id != 0 && filter.table_id != RT_TABLE_DEFAULT {
        if d.family != family {
            return Ok(());
        }
        d.cb.extack.set(if family == RTNL_FAMILY_IPMR {
            "ipv4: MR table does not exist"
        } else {
            "ipv6: MR table does not exist"
        });
        return Err(ENOENT);
    }
    Ok(())
}

// ── RTM_GETNEIGH ────────────────────────────────────────────────────────

const NDMSG_LEN: usize = 12;
const NDA_IFINDEX: usize = 8;
const NDA_MASTER: usize = 9;

/// `neigh_valid_dump_req`: returns (dev_idx, master_idx).
fn valid_neigh_dump_req(d: &mut Dump<'_>) -> Result<(i32, i32), i32> {
    let tb = if d.strict {
        if !has_payload(d.req, NDMSG_LEN) {
            d.cb.extack.set("Invalid header for neighbor dump request");
            return Err(EINVAL);
        }
        // ndm_pad1, ndm_pad2, ndm_ifindex, ndm_state, ndm_type.
        if byte(d.req, NLMSG_HDRLEN + 1) != 0
            || read_u16(d.req, NLMSG_HDRLEN + 2) != 0
            || read_u32(d.req, NLMSG_HDRLEN + 4) != 0
            || read_u16(d.req, NLMSG_HDRLEN + 8) != 0
            || byte(d.req, NLMSG_HDRLEN + 11) != 0
        {
            d.cb.extack
                .set("Invalid values in header for neighbor dump request");
            return Err(EINVAL);
        }
        if byte(d.req, NLMSG_HDRLEN + 10) & !NTF_PROXY != 0 {
            d.cb.extack
                .set("Invalid flags in header for neighbor dump request");
            return Err(EINVAL);
        }
        nlmsg_parse(
            d.req,
            NDMSG_LEN,
            &NDA_POLICY,
            NL_VALIDATE_DEPRECATED_STRICT,
            &mut d.cb.extack,
        )?
    } else {
        nlmsg_parse(
            d.req,
            NDMSG_LEN,
            &NDA_POLICY,
            NL_VALIDATE_LIBERAL,
            &mut d.cb.extack,
        )?
    };
    let (mut dev_idx, mut master_idx) = (0, 0);
    for (i, attr) in tb.iter().enumerate() {
        let Some(attr) = *attr else { continue };
        match i {
            NDA_IFINDEX => dev_idx = attr_u32(d.req, attr) as i32,
            NDA_MASTER => master_idx = attr_u32(d.req, attr) as i32,
            _ => {
                if d.strict {
                    d.cb.extack
                        .set("Unsupported attribute in neighbor dump request");
                    return Err(EINVAL);
                }
            }
        }
    }
    Ok((dev_idx, master_idx))
}

/// `neigh_dump_info` (net/core/neighbour.c).
fn dump_neigh(d: &mut Dump<'_>) -> Result<(), i32> {
    let proxy = has_payload(d.req, NDMSG_LEN) && byte(d.req, NLMSG_HDRLEN + 10) == NTF_PROXY;
    let (dev_idx, master_idx) = match valid_neigh_dump_req(d) {
        Ok(filter) => filter,
        Err(err) if d.strict => return Err(err),
        Err(_) => (0, 0),
    };
    let flags = if dev_idx != 0 || master_idx != 0 {
        NLM_F_DUMP_FILTERED
    } else {
        0
    };
    // `neigh_ifindex_filtered` + `neigh_master_filtered` (no NARF device has
    // a master, so only the "no master" selector -1 matches).
    let keep = |ifindex: u32| {
        (dev_idx == 0 || ifindex as i32 == dev_idx) && (master_idx == 0 || master_idx == -1)
    };
    let family = d.family;
    let mut numbers = Numbers::new(d.net_ns_id);
    // `pneigh_dump_table`, of `arp_tbl` and then of `nd_tbl`.
    while proxy && (family == 0 || family == AF_INET) && !d.place.begun {
        let entries = crate::arp_pneigh::list_from(d.net_ns_id, d.place.index);
        if entries.is_empty() {
            (d.place.index, d.place.begun) = (0, true);
            break;
        }
        for entry in entries {
            // One for every device has the number 0, which no filter lets through.
            let ifindex = match entry.iface.as_deref() {
                Some(iface) => numbers.of(iface),
                None => Some(0),
            };
            if let Some(ifindex) = ifindex.filter(|ifindex| keep(*ifindex)) {
                d.push(super::proxy_neigh::build4(&entry, ifindex, d.seq), flags)?;
            }
            d.place.index += 1;
        }
        d.reader.cond_resched();
    }
    let wants6 = proxy && (family == 0 || family == AF_INET6);
    let ns = d.net_ns_id;
    let of_v6 = |at| crate::ipv6::pneigh::list_from(ns, at);
    let mut entries = if wants6 {
        of_v6(d.place.index)
    } else {
        Vec::new()
    };
    while !entries.is_empty() {
        for entry in core::mem::take(&mut entries) {
            if let Some(ifindex) = numbers.of(&entry.iface).filter(|ifindex| keep(*ifindex)) {
                d.push(super::proxy_neigh::build(&entry, ifindex, d.seq), flags)?;
            }
            d.place.index += 1;
        }
        d.reader.cond_resched();
        entries = of_v6(d.place.index);
    }
    if proxy {
        return Ok(());
    }
    // `neigh_dump_table` over `arp_tbl`: the table resolution uses, the
    // one `/proc/net/arp` lists. `neigh_fill_info` carries NDA_LLADDR
    // only for a NUD_VALID entry.
    while (family == 0 || family == AF_INET) && !d.place.begun {
        let last = d.place.last.map(|ip| [ip[0], ip[1], ip[2], ip[3]]);
        let device = d.place.device.as_deref();
        let next = crate::arp_cache::entries_from(d.net_ns_id, d.place.index, device, last);
        let Some((at, device, entries)) = next else {
            (d.place.index, d.place.last, d.place.begun) = (0, None, true);
            break;
        };
        let ifindex = numbers.of(&device).filter(|ifindex| keep(*ifindex));
        if d.place.device.as_deref() != Some(&*device) {
            (d.place.device, d.place.last) = (Some(device), None);
        }
        d.place.index = at;
        for entry in entries {
            use crate::arp_cache::ArpState;
            let (state, valid) = match entry.state {
                ArpState::Incomplete => (NUD_INCOMPLETE, false),
                ArpState::Reachable if entry.lasts => (super::NUD_PERMANENT, true),
                ArpState::Reachable => (NUD_REACHABLE, true),
                ArpState::Stale => (NUD_STALE, true),
                ArpState::Delay => (NUD_DELAY, true),
                ArpState::Probe => (NUD_PROBE, true),
                ArpState::Failed => (super::NUD_FAILED, false),
            };
            if let Some(ifindex) = ifindex {
                let neigh = NeighInfo {
                    family: AF_INET,
                    dst: &entry.ip,
                    mac: valid.then_some(entry.mac),
                    ifindex,
                    state,
                    flags: 0,
                    usage: entry.usage,
                };
                d.push(build_newneigh(&neigh, d.seq, 0), flags)?;
            }
            let mut last = [0; 16];
            last[..4].copy_from_slice(&entry.ip);
            d.place.last = Some(last);
        }
        d.reader.cond_resched();
    }
    if family != 0 && family != AF_INET6 {
        return Ok(());
    }
    loop {
        let entries = crate::ipv6::ndp::neigh_list_from(d.net_ns_id, d.place.index, d.place.last);
        if entries.is_empty() {
            return Ok(());
        }
        for (at, entry, usage) in entries {
            let state = match entry.state {
                crate::ipv6::ndp::NeighState::Incomplete => NUD_INCOMPLETE,
                crate::ipv6::ndp::NeighState::Reachable if entry.deadline_ns == 0 => {
                    super::NUD_PERMANENT
                }
                crate::ipv6::ndp::NeighState::Reachable => NUD_REACHABLE,
                crate::ipv6::ndp::NeighState::Stale => NUD_STALE,
                crate::ipv6::ndp::NeighState::Delay => NUD_DELAY,
                crate::ipv6::ndp::NeighState::Probe => NUD_PROBE,
                crate::ipv6::ndp::NeighState::Failed => super::NUD_FAILED,
            };
            if let Some(ifindex) = numbers.of(&entry.iface).filter(|ifindex| keep(*ifindex)) {
                let neigh = NeighInfo {
                    family: AF_INET6,
                    dst: &entry.ip,
                    mac: entry.mac,
                    ifindex,
                    state,
                    flags: if entry.is_router { NTF_ROUTER } else { 0 },
                    usage,
                };
                d.push(build_newneigh(&neigh, d.seq, 0), flags)?;
            }
            (d.place.index, d.place.last) = (at, Some(entry.ip));
        }
        d.reader.cond_resched();
    }
}

// ── RTM_GETRULE ─────────────────────────────────────────────────────────

const FIB_RULE_HDR_LEN: usize = 12;

/// `dump_rules`: the rules of `family` in their order.
fn push_rules(
    d: &mut Dump<'_>,
    family: u8,
    list: fn(u64, (u32, usize)) -> Vec<fib_rules::Shown>,
) -> Result<(), i32> {
    let reader = d.reader;
    let uid_to_user = |uid: u32| reader.nets().map_or(uid, |nets| nets.uid_to_user(uid));
    loop {
        let rules = list(d.net_ns_id, d.place.rule);
        if rules.is_empty() {
            return Ok(());
        }
        for next in rules {
            let shown = rule::Shown {
                family,
                net_ns_id: d.net_ns_id,
                followed: next.followed,
                uid_to_user: &uid_to_user,
            };
            d.push(rule::build_newrule(&next.rule, &shown, d.seq, 0), 0)?;
            d.place.rule = next.behind;
        }
        reader.cond_resched();
    }
}

/// `fib_nl_dumprule` / `fib_valid_dumprule_req` (net/core/fib_rules.c).
fn dump_rule(d: &mut Dump<'_>) -> Result<(), i32> {
    if d.strict {
        if !has_payload(d.req, FIB_RULE_HDR_LEN) {
            d.cb.extack.set("Invalid header for fib rule dump request");
            return Err(EINVAL);
        }
        // dst_len, src_len, tos, table, res1, res2, action, flags.
        if d.req[NLMSG_HDRLEN + 1..NLMSG_HDRLEN + 8]
            .iter()
            .any(|&b| b != 0)
            || read_u32(d.req, NLMSG_HDRLEN + 8) != 0
        {
            d.cb.extack
                .set("Invalid values in header for fib rule dump request");
            return Err(EINVAL);
        }
        if has_attrs(d.req, FIB_RULE_HDR_LEN) {
            d.cb.extack
                .set("Invalid data after header in fib rule dump request");
            return Err(EINVAL);
        }
    }
    match d.family {
        0 | AF_INET | AF_INET6 => {
            if d.family != AF_INET6 && !d.place.begun {
                push_rules(d, AF_INET, crate::route::fib_rules_from)?;
                (d.place.rule, d.place.begun) = ((0, 0), true);
            }
            if d.family != AF_INET {
                push_rules(d, AF_INET6, crate::ipv6::route::fib_rules_from)?;
            }
            // LINUX-GAP: an AF_UNSPEC dump also walks the IPMR and IP6MR
            // rules_ops (their default rules), which NARF does not have.
            Ok(())
        }
        // LINUX-GAP: `lookup_rules_ops` finds IPMR/IP6MR rule tables whose
        // default rules NARF does not model; the dump is empty.
        RTNL_FAMILY_IPMR | RTNL_FAMILY_IP6MR => Ok(()),
        _ => Err(EAFNOSUPPORT),
    }
}

// ── traffic control ─────────────────────────────────────────────────────

const TCMSG_LEN: usize = 20;
const TCAMSG_LEN: usize = 4;

/// Where `tcm_ifindex`, `tcm_handle` and `tcm_parent` are in a message.
const TCM_IFINDEX: usize = NLMSG_HDRLEN + 4;
const TCM_HANDLE: usize = NLMSG_HDRLEN + 8;
const TCM_PARENT: usize = NLMSG_HDRLEN + 12;

/// `tc_dump_qdisc` (net/sched/sch_api.c): no strict validator; the liberal
/// parse's failure is the dump's error. A `tcm_ifindex` asks for the qdiscs of
/// that device alone, and a `tcm_handle` for those with that handle
/// (`tc_qdisc_dump_ignore`).
fn dump_qdisc(d: &mut Dump<'_>) -> Result<(), i32> {
    nlmsg_parse(
        d.req,
        TCMSG_LEN,
        &RTM_TCA_POLICY,
        NL_VALIDATE_LIBERAL,
        &mut d.cb.extack,
    )?;
    let ifindex = read_u32(d.req, TCM_IFINDEX);
    let handle = read_u32(d.req, TCM_HANDLE);
    d.for_each_device(|d, device| {
        if ifindex != 0 && device.ifindex() != ifindex {
            return Ok(());
        }
        let messages = build_qdisc_messages(d.net_ns_id, &d.link(device), d.seq, 0)
            .into_iter()
            .filter(|message| handle == 0 || read_u32(message, TCM_HANDLE) == handle);
        d.push_rest(messages, 0)?;
        d.place.index = 0;
        Ok(())
    })
}

/// `tc_dump_tclass` (net/sched/sch_api.c): the classes of the device
/// `tcm_ifindex`, and with a `tcm_parent` those of the qdisc that its major
/// number names. The dump is empty for a short tcmsg and when there is no such
/// device; attributes are not looked at. Only an `mq` root is classful here.
fn dump_tclass(d: &mut Dump<'_>) -> Result<(), i32> {
    if d.req.len() < NLMSG_HDRLEN + TCMSG_LEN {
        return Ok(());
    }
    let ifindex = read_u32(d.req, TCM_IFINDEX);
    let parent = read_u32(d.req, TCM_PARENT);
    d.for_each_device(|d, device| {
        if device.ifindex() != ifindex {
            return Ok(());
        }
        // The major number of a class is that of its qdisc.
        let messages = build_tclass_messages(d.net_ns_id, &d.link(device), d.seq, 0)
            .into_iter()
            .filter(|message| parent == 0 || read_u32(message, TCM_HANDLE) >> 16 == parent >> 16);
        d.push_rest(messages, 0)?;
        d.place.index = 0;
        Ok(())
    })
}

const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NDA_NH_ID: u16 = 13;
const NTF_SELF: u8 = 0x02;
const NTF_MASTER: u8 = 0x04;
const NUD_PERMANENT: u16 = 0x80;
const RTM_NEWNEIGH: u16 = 28;

/// Where the frames to an address behind a tunnel go.
#[derive(Clone, Copy, Debug)]
pub(crate) enum FdbDst {
    Ip(Gateway),
    /// NDA_NH_ID, and the state that the entry was given.
    Object {
        id: u32,
        state: u16,
    },
}

fn fdb_state(is_static: bool) -> u16 {
    if is_static {
        NUD_PERMANENT
    } else {
        NUD_REACHABLE
    }
}

/// One `RTM_NEWNEIGH` of the bridge family (`br_fdb_fill_info`).
fn fdb_message(
    seq: u32,
    ifindex: u32,
    master: Option<u32>,
    mac: [u8; 6],
    dst: Option<FdbDst>,
    state: u16,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(AF_BRIDGE);
    body.push(0);
    body.extend_from_slice(&0u16.to_ne_bytes());
    body.extend_from_slice(&(ifindex as i32).to_ne_bytes());
    body.extend_from_slice(&state.to_ne_bytes());
    body.push(if master.is_some() {
        NTF_MASTER
    } else {
        NTF_SELF
    });
    body.push(0);
    match dst {
        Some(FdbDst::Ip(Gateway::V4(ip))) => push_rtattr(&mut body, NDA_DST, &ip.0),
        Some(FdbDst::Ip(Gateway::V6(ip))) => push_rtattr(&mut body, NDA_DST, &ip),
        _ => {}
    }
    push_rtattr(&mut body, NDA_LLADDR, &mac);
    if let Some(FdbDst::Object { id, .. }) = dst {
        push_rtattr(&mut body, NDA_NH_ID, &id.to_ne_bytes());
    }
    if let Some(master) = master {
        push_rtattr(&mut body, NDA_MASTER as u16, &master.to_ne_bytes());
    }
    frame_message(RTM_NEWNEIGH, NLM_F_MULTI, seq, 0, &body)
}

/// What becomes of an address in the forwarding table of a bridge or a VXLAN device.
#[derive(Clone, Copy, Debug)]
pub(crate) enum FdbChange {
    /// It is new, or behind another port.
    Learned,
    /// Somebody has entered it, or changed its entry.
    Set { is_static: bool },
    /// It was not seen for the ageing time and is gone (`has_expired`).
    Aged,
    /// It is gone.
    Gone { is_static: bool },
}

impl FdbChange {
    fn is_static(self) -> bool {
        match self {
            Self::Learned | Self::Aged => false,
            Self::Set { is_static } | Self::Gone { is_static } => is_static,
        }
    }
}

/// `fdb_notify`: listeners hear what became of `mac` behind `port`, a port of the bridge
/// `master`. Call without the lock on the table. A port that is gone has no number to name it
/// by, and nobody is told.
#[inline(never)]
pub(crate) fn fdb_notify(
    master: &str,
    mac: [u8; 6],
    port: crate::iface::DevUid,
    change: FdbChange,
) {
    let Some(port) = crate::iface::lookup_uid(port) else {
        return;
    };
    let Some(master) = super::ifindex_for_name_in(port.net_ns_id, master) else {
        return;
    };
    let state = fdb_state(change.is_static());
    let message = fdb_message(0, port.ifindex, Some(master), mac, None, state);
    fdb_tell(port.net_ns_id, message, change);
}

/// `vxlan_fdb_notify`: listeners hear what became of `mac`, whose frames go to `dst`, in the
/// table of the VXLAN device `name`. Call without the lock on the table.
#[inline(never)]
pub(crate) fn vxlan_fdb_notify(name: &str, mac: [u8; 6], dst: FdbDst, change: FdbChange) {
    let Some(dev) = crate::iface::lookup(name) else {
        return;
    };
    let state = match dst {
        FdbDst::Ip(_) => fdb_state(change.is_static()),
        FdbDst::Object { state, .. } => state,
    };
    let message = fdb_message(0, dev.ifindex, None, mac, Some(dst), state);
    fdb_tell(dev.net_ns_id, message, change);
}

/// Tell the listeners in namespace `net_ns_id` of `change` with `message`, which is one of a
/// dump.
fn fdb_tell(net_ns_id: u64, mut message: Vec<u8>, change: FdbChange) {
    super::clear_multipart(&mut message);
    if matches!(change, FdbChange::Aged | FdbChange::Gone { .. }) {
        message[4..6].copy_from_slice(&super::RTM_DELNEIGH.to_ne_bytes());
    }
    if matches!(change, FdbChange::Aged) {
        // `ndm_state`.
        message[NLMSG_HDRLEN + 8..][..2].copy_from_slice(&NUD_STALE.to_ne_bytes());
    }
    // `RTNLGRP_NEIGH`.
    super::multicast(net_ns_id, 1 << (3 - 1), &message);
}

/// `rtnl_fdb_dump`: the forwarding tables of the namespace's bridges
/// and vxlan devices, a device at a time.
fn dump_fdb(d: &mut Dump<'_>) -> Result<(), i32> {
    if has_payload(d.req, NDMSG_LEN) {
        nlmsg_parse(
            d.req,
            NDMSG_LEN,
            &NDA_POLICY,
            NL_VALIDATE_LIBERAL,
            &mut d.cb.extack,
        )?;
    }
    d.for_each_device(|d, device| {
        let link = d.link(device);
        let mut messages = Vec::new();
        for (mac, port, is_static) in crate::bridge::fdb_dump(&link.name) {
            let Some(port) = crate::iface::lookup_uid(port) else {
                continue;
            };
            if port.net_ns_id != d.net() {
                continue;
            }
            messages.push(fdb_message(
                d.seq,
                port.ifindex,
                Some(link.ifindex),
                mac,
                None,
                fdb_state(is_static),
            ));
        }
        for (mac, dst, is_static) in crate::vxlan::vxlan_fdb_dump(&link.name) {
            messages.push(fdb_message(
                d.seq,
                link.ifindex,
                None,
                mac,
                Some(FdbDst::Ip(dst)),
                fdb_state(is_static),
            ));
        }
        for (mac, id, state) in crate::vxlan::object::entries(&link.name) {
            let dst = Some(FdbDst::Object { id, state });
            messages.push(fdb_message(d.seq, link.ifindex, None, mac, dst, state));
        }
        d.push_rest(messages.into_iter(), 0)?;
        d.place.index = 0;
        Ok(())
    })
}

/// `tc_dump_tfilter` (net/sched/cls_api.c): a short tcmsg is an empty dump;
/// otherwise the liberal parse runs. No NARF qdisc carries a filter block.
fn dump_tfilter(d: &mut Dump<'_>) -> Result<(), i32> {
    if !has_payload(d.req, TCMSG_LEN) {
        return Ok(());
    }
    nlmsg_parse(
        d.req,
        TCMSG_LEN,
        &TCF_TFILTER_DUMP_POLICY,
        NL_VALIDATE_LIBERAL,
        &mut d.cb.extack,
    )?;
    Ok(())
}

/// `tc_dump_action` (net/sched/act_api.c). NARF registers no action kinds,
/// so `tc_lookup_action` never matches and a parsed request is empty.
fn dump_action(d: &mut Dump<'_>) -> Result<(), i32> {
    nlmsg_parse(
        d.req,
        TCAMSG_LEN,
        &TCAA_POLICY,
        NL_VALIDATE_LIBERAL,
        &mut d.cb.extack,
    )?;
    Ok(())
}

// ── RTM_GETADDRLABEL / RTM_GETMDB / RTM_GETNEXTHOP{,BUCKET} ─────────────

const IFADDRLBLMSG_LEN: usize = 12;
pub(super) const BR_PORT_MSG_LEN: usize = 8;

/// `ip6addrlbl_dump` / `ip6addrlbl_valid_dump_req` (net/ipv6/addrlabel.c).
fn dump_addrlabel(d: &mut Dump<'_>) -> Result<(), i32> {
    if d.strict {
        if !has_payload(d.req, IFADDRLBLMSG_LEN) {
            d.cb.extack
                .set("ipv6: Invalid header for address label dump request");
            return Err(EINVAL);
        }
        // __ifal_reserved, ifal_prefixlen, ifal_flags, ifal_index, ifal_seq.
        if d.req[NLMSG_HDRLEN + 1..NLMSG_HDRLEN + 4]
            .iter()
            .any(|&b| b != 0)
            || read_u32(d.req, NLMSG_HDRLEN + 4) != 0
            || read_u32(d.req, NLMSG_HDRLEN + 8) != 0
        {
            d.cb.extack
                .set("ipv6: Invalid values in header for address label dump request");
            return Err(EINVAL);
        }
        if has_attrs(d.req, IFADDRLBLMSG_LEN) {
            d.cb.extack
                .set("ipv6: Invalid data after header for address label dump request");
            return Err(EINVAL);
        }
    }
    let (net_ns_id, seq) = (d.net(), d.seq);
    loop {
        let entries = addrlabel::dumped(net_ns_id, d.place.label, seq, NLM_F_MULTI);
        if entries.is_empty() {
            return Ok(());
        }
        for (place, message) in entries {
            d.push(message, 0)?;
            d.place.label = Some(place);
        }
        d.reader.cond_resched();
    }
}

/// `rtnl_mdb_dump` / `rtnl_mdb_valid_dump_req` (net/core/rtnetlink.c):
/// each bridge with its groups, in as many messages as they take (`br_mdb_dump`).
fn dump_mdb(d: &mut Dump<'_>) -> Result<(), i32> {
    if d.strict {
        if !has_payload(d.req, BR_PORT_MSG_LEN) {
            d.cb.extack.set("Invalid header for mdb dump request");
            return Err(EINVAL);
        }
        if read_u32(d.req, NLMSG_HDRLEN + 4) != 0 {
            d.cb.extack
                .set("Filtering by device index is not supported for mdb dump request");
            return Err(EINVAL);
        }
        if has_attrs(d.req, BR_PORT_MSG_LEN) {
            d.cb.extack
                .set("Invalid data after header in mdb dump request");
            return Err(EINVAL);
        }
    }
    d.for_each_device(|d, device| {
        let link = d.link(device);
        let Some(groups) = crate::bridge::mdb_of(&link.name) else {
            return Ok(());
        };
        loop {
            let (body, next) = mdb::dumped(link.ifindex, &groups, d.place.mdb);
            let message = frame_message(RTM_GETMDB, NLM_F_MULTI, d.seq, 0, &body);
            d.push(message, 0)?;
            d.place.mdb = next.unwrap_or_default();
            if next.is_none() {
                return Ok(());
            }
            d.reader.cond_resched();
        }
    })
}

/// `rtm_dump_nexthop` / `nh_valid_dump_req` (net/ipv4/nexthop.c). The
/// nexthop dump validates with `nlmsg_parse` (NL_VALIDATE_STRICT) whether or
/// not the socket asked for strict checking.
fn dump_nexthop(d: &mut Dump<'_>) -> Result<(), i32> {
    use super::nexthop::{self, NHA_GROUPS, NHA_MASTER, NHA_OIF, NHA_OP_FLAGS};
    let tb = nlmsg_parse(
        d.req,
        nexthop::HDR_LEN,
        &RTM_NH_POLICY_DUMP,
        NL_VALIDATE_STRICT,
        &mut d.cb.extack,
    )?;
    let word = |kind: u16| tb[usize::from(kind)].map_or(0, |attr| attr_u32(d.req, attr));
    let filter = nexthop::Filter {
        groups: tb[usize::from(NHA_GROUPS)].is_some(),
        family: byte(d.req, NLMSG_HDRLEN),
        dev: word(NHA_OIF),
        master: word(NHA_MASTER),
    };
    let op_flags = word(NHA_OP_FLAGS);
    let mut msg = None;
    let checked = filter.check(d.req, &mut msg);
    if let Some(text) = msg {
        d.cb.extack.set(text);
    }
    checked?;
    // `rtm_dump_walk_nexthops`: the place is the number to go on with.
    loop {
        let (objects, generation) = crate::nexthop::list_from(d.net_ns_id, d.place.index);
        d.cb.seq = generation;
        if objects.is_empty() {
            return Ok(());
        }
        for shown in objects {
            if filter.passes(&shown) {
                let message = nexthop::build(&shown, RTM_NEWNEXTHOP, NLM_F_MULTI, d.seq, op_flags);
                d.push_checked(message?, 0)?;
            }
            d.place.index = shown.id as usize + 1;
        }
        d.reader.cond_resched();
    }
}

/// `rtm_dump_nexthop_bucket` (net/ipv4/nexthop.c), which is as strict. The place is
/// the number of the group, and in the lower 16 bits that of the bucket.
fn dump_nexthop_bucket(d: &mut Dump<'_>) -> Result<(), i32> {
    let mut msg = None;
    let result = dump_buckets(d, &mut msg);
    if let (Err(_), Some(text)) = (&result, msg) {
        d.cb.extack.set(text);
    }
    result
}

fn dump_buckets(d: &mut Dump<'_>, msg: &mut Option<&'static str>) -> Result<(), i32> {
    let which = super::nexthop::BucketFilter::of(d.req, msg)?;
    loop {
        let id = d.place.index >> 16;
        d.cb.seq = crate::nexthop::generation(d.net_ns_id);
        let Some(group) = which.group_from(d.net_ns_id, id, msg)? else {
            return Ok(());
        };
        let own = group.0.id as usize;
        let begun = if own == id { d.place.index as u16 } else { 0 };
        for at in begun..group.2.count() {
            d.place.index = (own << 16) | usize::from(at);
            if let Some(message) = which.message(&group, at, d.seq) {
                d.push_checked(message, 0)?;
            }
        }
        d.place.index = (own + 1) << 16;
        d.reader.cond_resched();
    }
}

/// The attributes of a request after a header of `header` bytes:
/// (kind, payload) pairs.
fn request_attrs(request: &[u8], header: usize) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut at = NLMSG_HDRLEN + header;
    while at + 4 <= request.len() {
        let len = usize::from(u16::from_ne_bytes([request[at], request[at + 1]]));
        let kind = u16::from_ne_bytes([request[at + 2], request[at + 3]]) & 0x3fff;
        if len < 4 || at + len > request.len() {
            break;
        }
        out.push((kind, &request[at + 4..at + len]));
        at += len.next_multiple_of(4);
    }
    out
}

/// `rtnl_fdb_add` / `rtnl_fdb_del` (`bridge fdb add/del`): a bridge
/// entry by its port and master, or a vxlan entry by its device and
/// destination, which is a remote or a group of next hop objects.
pub fn fdb_apply(
    net_ns_id: u64,
    request: &[u8],
    add: bool,
    msg: &mut Option<&'static str>,
) -> Result<(), i32> {
    if !has_payload(request, NDMSG_LEN) {
        return Err(EINVAL);
    }
    let ifindex = read_u32(request, NLMSG_HDRLEN + 4);
    let state = u16::from_ne_bytes([request[NLMSG_HDRLEN + 8], request[NLMSG_HDRLEN + 9]]);
    let mut mac = None;
    let mut master = None;
    let mut dst = None;
    let mut nh_id = None;
    let mut has_dst = false;
    for (kind, payload) in request_attrs(request, NDMSG_LEN) {
        // NDA_DST, NDA_PORT, NDA_VNI, NDA_IFINDEX.
        has_dst |= matches!(kind, NDA_DST | 6..=8);
        match kind {
            NDA_NH_ID if payload.len() == 4 => {
                nh_id = payload.first_chunk::<4>().map(|b| u32::from_ne_bytes(*b))
            }
            NDA_NH_ID => return Err(EINVAL),
            NDA_LLADDR if payload.len() == 6 => mac = <[u8; 6]>::try_from(payload).ok(),
            9 if payload.len() == 4 => {
                // NDA_MASTER
                master = payload.first_chunk::<4>().map(|b| u32::from_ne_bytes(*b))
            }
            // `vxlan_nla_get_addr`.
            NDA_DST => {
                let v6 = payload.first_chunk::<16>().map(|ip| Gateway::V6(*ip));
                dst = v6.or(payload.first_chunk::<4>().map(|ip| Gateway::from(*ip)));
            }
            _ => {}
        }
    }
    let mac = mac.ok_or(EINVAL)?;
    let dev = crate::iface::by_index_in(net_ns_id, ifindex).ok_or(ENODEV)?;
    let nlflags = read_u16(request, 6);
    if nh_id.is_some() && has_dst {
        // `vxlan_fdb_parse`.
        *msg = Some("DST, VNI, ifindex and port are mutually exclusive with NH_ID");
        return Err(EINVAL);
    }
    let is_vxlan = crate::vxlan::is_vxlan(&dev.name);
    if let Some(id) = nh_id.filter(|id| is_vxlan && add && *id != 0) {
        if state & (NUD_PERMANENT | NUD_REACHABLE) == 0 {
            return Err(EINVAL);
        }
        return crate::vxlan::object::add(&dev.name, mac, id, state, nlflags, msg);
    }
    // Deleted without what it leads to.
    if is_vxlan && !add && dst.is_none() && master.is_none() {
        return crate::vxlan::vxlan_fdb_del(&dev.name, mac);
    }
    if let Some(dst) = dst {
        if add {
            if let Some(done) = crate::vxlan::object::instead_of(&dev.name, &mac, nlflags) {
                return done;
            }
        }
        return if add {
            crate::vxlan::vxlan_fdb_add(&dev.name, mac, dst)
        } else {
            crate::vxlan::vxlan_fdb_del(&dev.name, mac)
        };
    }
    let master = master.ok_or(EINVAL)?;
    let bridge = crate::iface::by_index_in(net_ns_id, master).ok_or(ENODEV)?;
    if add {
        crate::bridge::fdb_add(&bridge.name, mac, dev.uid, state == NUD_PERMANENT)
    } else {
        crate::bridge::fdb_del(&bridge.name, mac)
    }
}
