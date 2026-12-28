// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The `macsec` generic-netlink family (Linux `macsec_genl_ops`,
//! `macsec_fam`: `ip macsec add/set/del/offload/show`) and the
//! `IFLA_MACSEC_*` codec of the `macsec` rtnl link kind
//! (`macsec_rtnl_policy`, `macsec_fill_info`).
//!
//! Attributes are parsed the way `nla_parse_nested_deprecated` does:
//! unknown types are skipped, the last copy of a type wins, a fixed-size
//! type shorter than its size or a value outside its policy range is
//! -ERANGE, a wrong-length `NLA_UINT` -EINVAL. `parse_sa_config` /
//! `parse_rxsc_config` turn any such failure into -EINVAL.
//!
//! The family id is fixed at [`MACSEC_GENL_ID`]; userspace resolves it by
//! name (`CTRL_CMD_GETFAMILY "macsec"`), as Linux assigns it dynamically.
use super::dev::{self, LinkData, MacsecDev, PnAttr, SaRequest};
use super::*;
use crate::iface::walk::{devices_from, Place};
use crate::netlink_generic::{
    GenlFamily, GenlOperation, GenlReply, RequestContext, GENL_ADMIN_PERM,
};
use narf_lib::tcb_arena::TcbArc;

/// The family id NARF registers `macsec` under.
pub const MACSEC_GENL_ID: u16 = 0x1E;
/// `MACSEC_GENL_NAME` / `MACSEC_GENL_VERSION`.
pub const MACSEC_GENL_NAME: &str = "macsec";
pub const MACSEC_GENL_VERSION: u8 = 1;

/// `enum macsec_nl_commands`.
pub const MACSEC_CMD_GET_TXSC: u8 = 0;
pub const MACSEC_CMD_ADD_RXSC: u8 = 1;
pub const MACSEC_CMD_DEL_RXSC: u8 = 2;
pub const MACSEC_CMD_UPD_RXSC: u8 = 3;
pub const MACSEC_CMD_ADD_TXSA: u8 = 4;
pub const MACSEC_CMD_DEL_TXSA: u8 = 5;
pub const MACSEC_CMD_UPD_TXSA: u8 = 6;
pub const MACSEC_CMD_ADD_RXSA: u8 = 7;
pub const MACSEC_CMD_DEL_RXSA: u8 = 8;
pub const MACSEC_CMD_UPD_RXSA: u8 = 9;
pub const MACSEC_CMD_UPD_OFFLOAD: u8 = 10;

/// `enum macsec_attrs`.
pub const MACSEC_ATTR_IFINDEX: u16 = 1;
pub const MACSEC_ATTR_RXSC_CONFIG: u16 = 2;
pub const MACSEC_ATTR_SA_CONFIG: u16 = 3;
pub const MACSEC_ATTR_SECY: u16 = 4;
pub const MACSEC_ATTR_TXSA_LIST: u16 = 5;
pub const MACSEC_ATTR_RXSC_LIST: u16 = 6;
pub const MACSEC_ATTR_TXSC_STATS: u16 = 7;
pub const MACSEC_ATTR_SECY_STATS: u16 = 8;
pub const MACSEC_ATTR_OFFLOAD: u16 = 9;
const MACSEC_ATTR_MAX: usize = 9;
/// `enum macsec_secy_attrs`.
pub const MACSEC_SECY_ATTR_SCI: u16 = 1;
pub const MACSEC_SECY_ATTR_ENCODING_SA: u16 = 2;
pub const MACSEC_SECY_ATTR_WINDOW: u16 = 3;
pub const MACSEC_SECY_ATTR_CIPHER_SUITE: u16 = 4;
pub const MACSEC_SECY_ATTR_ICV_LEN: u16 = 5;
pub const MACSEC_SECY_ATTR_PROTECT: u16 = 6;
pub const MACSEC_SECY_ATTR_REPLAY: u16 = 7;
pub const MACSEC_SECY_ATTR_OPER: u16 = 8;
pub const MACSEC_SECY_ATTR_VALIDATE: u16 = 9;
pub const MACSEC_SECY_ATTR_ENCRYPT: u16 = 10;
pub const MACSEC_SECY_ATTR_INC_SCI: u16 = 11;
pub const MACSEC_SECY_ATTR_ES: u16 = 12;
pub const MACSEC_SECY_ATTR_SCB: u16 = 13;
/// `enum macsec_rxsc_attrs`.
pub const MACSEC_RXSC_ATTR_SCI: u16 = 1;
pub const MACSEC_RXSC_ATTR_ACTIVE: u16 = 2;
pub const MACSEC_RXSC_ATTR_SA_LIST: u16 = 3;
pub const MACSEC_RXSC_ATTR_STATS: u16 = 4;
const MACSEC_RXSC_ATTR_MAX: usize = 5;
/// `enum macsec_sa_attrs`.
pub const MACSEC_SA_ATTR_AN: u16 = 1;
pub const MACSEC_SA_ATTR_ACTIVE: u16 = 2;
pub const MACSEC_SA_ATTR_PN: u16 = 3;
pub const MACSEC_SA_ATTR_KEY: u16 = 4;
pub const MACSEC_SA_ATTR_KEYID: u16 = 5;
pub const MACSEC_SA_ATTR_STATS: u16 = 6;
pub const MACSEC_SA_ATTR_SSCI: u16 = 8;
pub const MACSEC_SA_ATTR_SALT: u16 = 9;
const MACSEC_SA_ATTR_MAX: usize = 9;
/// `enum macsec_offload_attrs`.
pub const MACSEC_OFFLOAD_ATTR_TYPE: u16 = 1;
const MACSEC_OFFLOAD_ATTR_MAX: usize = 2;
/// `enum macsec_rxsc_stats_attr`.
pub const MACSEC_RXSC_STATS_ATTR_IN_OCTETS_VALIDATED: u16 = 1;
/// `enum macsec_sa_stats_attr`.
pub const MACSEC_SA_STATS_ATTR_IN_PKTS_OK: u16 = 1;
pub const MACSEC_SA_STATS_ATTR_OUT_PKTS_PROTECTED: u16 = 6;
/// `enum macsec_txsc_stats_attr`.
pub const MACSEC_TXSC_STATS_ATTR_OUT_PKTS_PROTECTED: u16 = 1;
/// `enum macsec_secy_stats_attr`.
pub const MACSEC_SECY_STATS_ATTR_OUT_PKTS_UNTAGGED: u16 = 1;

/// `IFLA_MACSEC_*` (`if_link.h`).
pub const IFLA_MACSEC_SCI: u16 = 1;
pub const IFLA_MACSEC_PORT: u16 = 2;
pub const IFLA_MACSEC_ICV_LEN: u16 = 3;
pub const IFLA_MACSEC_CIPHER_SUITE: u16 = 4;
pub const IFLA_MACSEC_WINDOW: u16 = 5;
pub const IFLA_MACSEC_ENCODING_SA: u16 = 6;
pub const IFLA_MACSEC_ENCRYPT: u16 = 7;
pub const IFLA_MACSEC_PROTECT: u16 = 8;
pub const IFLA_MACSEC_INC_SCI: u16 = 9;
pub const IFLA_MACSEC_ES: u16 = 10;
pub const IFLA_MACSEC_SCB: u16 = 11;
pub const IFLA_MACSEC_REPLAY_PROTECT: u16 = 12;
pub const IFLA_MACSEC_VALIDATION: u16 = 13;
pub const IFLA_MACSEC_OFFLOAD: u16 = 15;
/// `IFLA_MACSEC_MAX`.
pub const IFLA_MACSEC_MAX: usize = 15;

const EINVAL: i32 = 22;
const ERANGE: i32 = 34;
const ENODEV: i32 = 19;
const EPERM: i32 = 1;
const EMSGSIZE: i32 = 90;
const NLA_TYPE_MASK: u16 = !(3 << 14);
/// `GENL_CMD_CAP_DO` / `GENL_CMD_CAP_DUMP`.
const CAP_DO: u32 = 1 << 1;
const CAP_DUMP: u32 = 1 << 2;

// ── attribute policy parsing ────────────────────────────────────────

/// One `struct nla_policy` entry.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Pol {
    /// No policy (`NLA_UNSPEC` with no length).
    None,
    /// `NLA_U8` with `NLA_POLICY_RANGE(min, max)`.
    U8(u8, u8),
    /// `NLA_U16` / `NLA_BE16`.
    U16,
    /// `NLA_U32`.
    U32,
    /// `NLA_U64`.
    U64,
    /// `NLA_U64` with a validation function (`validate_cipher_suite`).
    U64Fn(fn(u64) -> bool),
    /// `NLA_UINT` with `NLA_POLICY_MIN(min)`.
    Uint(u64),
    /// `NLA_NESTED` without a nested policy.
    Nested,
    /// `NLA_POLICY_MAX_LEN(len)` (binary).
    MaxLen(usize),
    /// `NLA_POLICY_EXACT_LEN(len)`: shorter is -ERANGE, longer accepted.
    ExactLen(usize),
}

/// `nla_parse_nested_deprecated(tb, N - 1, raw, policy)`.
pub(crate) fn parse<'a, const N: usize>(
    raw: &'a [u8],
    policy: &[Pol; N],
) -> core::result::Result<[Option<&'a [u8]>; N], i32> {
    let mut tb = [None; N];
    let mut off = 0;
    while off + 4 <= raw.len() {
        let len = usize::from(u16::from_ne_bytes([raw[off], raw[off + 1]]));
        if len < 4 || off + len > raw.len() {
            break;
        }
        let ty = usize::from(u16::from_ne_bytes([raw[off + 2], raw[off + 3]]) & NLA_TYPE_MASK);
        let data = &raw[off + 4..off + len];
        off += (len + 3) & !3;
        if ty == 0 || ty >= N {
            continue;
        }
        validate(data, policy[ty])?;
        tb[ty] = Some(data);
    }
    Ok(tb)
}

fn validate(data: &[u8], pol: Pol) -> core::result::Result<(), i32> {
    let n = data.len();
    match pol {
        Pol::None => {}
        Pol::U8(min, max) => {
            let v = *data.first().ok_or(ERANGE)?;
            if v < min || v > max {
                return Err(ERANGE);
            }
        }
        Pol::U16 if n < 2 => return Err(ERANGE),
        Pol::U32 if n < 4 => return Err(ERANGE),
        Pol::U64 if n < 8 => return Err(ERANGE),
        Pol::U64Fn(f) => {
            if n < 8 {
                return Err(ERANGE);
            }
            if !f(get_u64(data)) {
                return Err(EINVAL);
            }
        }
        Pol::Uint(min) => {
            let v = match n {
                4 => u64::from(get_u32(data)),
                8 => get_u64(data),
                _ => return Err(EINVAL),
            };
            if v < min {
                return Err(ERANGE);
            }
        }
        Pol::Nested if n != 0 && n < 4 => return Err(ERANGE),
        Pol::MaxLen(max) if n > max => return Err(ERANGE),
        Pol::ExactLen(len) if n < len => return Err(ERANGE),
        _ => {}
    }
    Ok(())
}

pub(crate) fn get_u8(d: &[u8]) -> u8 {
    d[0]
}
pub(crate) fn get_u32(d: &[u8]) -> u32 {
    u32::from_ne_bytes([d[0], d[1], d[2], d[3]])
}
pub(crate) fn get_u64(d: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[..8]);
    u64::from_ne_bytes(b)
}
/// `nla_get_uint`.
fn get_uint(d: &[u8]) -> u64 {
    if d.len() == 4 {
        u64::from(get_u32(d))
    } else {
        get_u64(d)
    }
}
/// `nla_get_sci`: the eight SCI bytes.
pub(crate) fn get_sci(d: &[u8]) -> Sci {
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[..8]);
    u64::from_be_bytes(b)
}

// ── attribute building ──────────────────────────────────────────────

/// An attribute stream under construction.
#[derive(Default)]
pub(crate) struct Attrs(pub Vec<u8>);
impl Attrs {
    pub fn put(&mut self, ty: u16, data: &[u8]) {
        let len = (4 + data.len()) as u16;
        self.0.extend_from_slice(&len.to_ne_bytes());
        self.0.extend_from_slice(&ty.to_ne_bytes());
        self.0.extend_from_slice(data);
        let aligned = (self.0.len() + 3) & !3;
        self.0.resize(aligned, 0);
    }
    pub fn u8(&mut self, ty: u16, v: u8) {
        self.put(ty, &[v]);
    }
    pub fn u32(&mut self, ty: u16, v: u32) {
        self.put(ty, &v.to_ne_bytes());
    }
    /// `nla_put_u64_64bit`: no pad attribute on NARF's targets (both
    /// have efficient unaligned access).
    pub fn u64(&mut self, ty: u16, v: u64) {
        self.put(ty, &v.to_ne_bytes());
    }
    /// `nla_put_sci`.
    pub fn sci(&mut self, ty: u16, sci: Sci) {
        self.put(ty, &sci.to_be_bytes());
    }
    /// `nla_nest_start_noflag`.
    pub fn nest(&mut self, ty: u16, inner: Attrs) {
        self.put(ty, &inner.0);
    }
}

// ── generic netlink ─────────────────────────────────────────────────

const ADMIN_DO: u32 = GENL_ADMIN_PERM | CAP_DO;
/// `macsec_genl_ops`.
static OPS: &[GenlOperation] = &[
    GenlOperation {
        command: MACSEC_CMD_GET_TXSC,
        flags: CAP_DUMP,
    },
    GenlOperation {
        command: MACSEC_CMD_ADD_RXSC,
        flags: ADMIN_DO,
    },
    GenlOperation {
        command: MACSEC_CMD_DEL_RXSC,
        flags: ADMIN_DO,
    },
    GenlOperation {
        command: MACSEC_CMD_UPD_RXSC,
        flags: ADMIN_DO,
    },
    GenlOperation {
        command: MACSEC_CMD_ADD_TXSA,
        flags: ADMIN_DO,
    },
    GenlOperation {
        command: MACSEC_CMD_DEL_TXSA,
        flags: ADMIN_DO,
    },
    GenlOperation {
        command: MACSEC_CMD_UPD_TXSA,
        flags: ADMIN_DO,
    },
    GenlOperation {
        command: MACSEC_CMD_ADD_RXSA,
        flags: ADMIN_DO,
    },
    GenlOperation {
        command: MACSEC_CMD_DEL_RXSA,
        flags: ADMIN_DO,
    },
    GenlOperation {
        command: MACSEC_CMD_UPD_RXSA,
        flags: ADMIN_DO,
    },
    GenlOperation {
        command: MACSEC_CMD_UPD_OFFLOAD,
        flags: ADMIN_DO,
    },
];

fn no_context_handler(_: u8, _: &[u8], _: bool) -> core::result::Result<Vec<GenlReply>, i32> {
    Err(95)
}

/// `genl_register_family(&macsec_fam)` (from `macsec_init`); idempotent.
pub fn ensure_registered() {
    if crate::netlink_generic::register_family(GenlFamily {
        id: MACSEC_GENL_ID,
        name: MACSEC_GENL_NAME,
        version: MACSEC_GENL_VERSION,
        max_attr: MACSEC_ATTR_MAX as u32,
        operations: OPS,
        groups: &[],
        handler: no_context_handler,
    }) {
        let _ = crate::netlink_generic::register_context_handler(MACSEC_GENL_ID, handle);
        let _ = crate::netlink_generic::register_dump_handler(
            MACSEC_GENL_ID,
            MACSEC_CMD_GET_TXSC,
            macsec_dump_txsc,
        );
    }
}

/// `macsec_genl_policy`.
const GENL_POLICY: [Pol; MACSEC_ATTR_MAX + 1] = [
    Pol::None,
    Pol::U32,
    Pol::Nested,
    Pol::Nested,
    Pol::None,
    Pol::None,
    Pol::None,
    Pol::None,
    Pol::None,
    Pol::Nested,
];
/// `macsec_genl_rxsc_policy`.
const RXSC_POLICY: [Pol; MACSEC_RXSC_ATTR_MAX + 1] = [
    Pol::None,
    Pol::U64,
    Pol::U8(0, 1),
    Pol::None,
    Pol::None,
    Pol::None,
];
/// `macsec_genl_sa_policy`.
const SA_POLICY: [Pol; MACSEC_SA_ATTR_MAX + 1] = [
    Pol::None,
    Pol::U8(0, (MACSEC_NUM_AN - 1) as u8),
    Pol::U8(0, 1),
    Pol::Uint(1),
    Pol::MaxLen(MACSEC_MAX_KEY_LEN),
    Pol::ExactLen(MACSEC_KEYID_LEN),
    Pol::None,
    Pol::None,
    Pol::U32,
    Pol::ExactLen(MACSEC_SALT_LEN),
];
/// `macsec_genl_offload_policy`.
const OFFLOAD_POLICY: [Pol; MACSEC_OFFLOAD_ATTR_MAX + 1] =
    [Pol::None, Pol::U8(0, OffloadKind::Mac as u8), Pol::None];

type Tb<'a> = [Option<&'a [u8]>; MACSEC_ATTR_MAX + 1];

/// `parse_sa_config`.
fn parse_sa_config<'a>(
    attrs: &Tb<'a>,
) -> core::result::Result<[Option<&'a [u8]>; MACSEC_SA_ATTR_MAX + 1], i32> {
    let raw = attrs[usize::from(MACSEC_ATTR_SA_CONFIG)].ok_or(EINVAL)?;
    parse(raw, &SA_POLICY).map_err(|_| EINVAL)
}
/// `parse_rxsc_config`.
fn parse_rxsc_config<'a>(
    attrs: &Tb<'a>,
) -> core::result::Result<[Option<&'a [u8]>; MACSEC_RXSC_ATTR_MAX + 1], i32> {
    let raw = attrs[usize::from(MACSEC_ATTR_RXSC_CONFIG)].ok_or(EINVAL)?;
    parse(raw, &RXSC_POLICY).map_err(|_| EINVAL)
}

/// `get_dev_from_nl`: -ENODEV for an ifindex that is no MACsec device of
/// the sender's namespace.
/// A sender authorised only by a delegated interface handle reaches the
/// device that handle names.
fn get_dev_from_nl(
    attrs: &Tb<'_>,
    ctx: &RequestContext<'_>,
) -> core::result::Result<TcbArc<MacsecDev>, i32> {
    let ifindex = get_u32(attrs[usize::from(MACSEC_ATTR_IFINDEX)].ok_or(EINVAL)?);
    // `__dev_get_by_index(genl_info_net(info), ifindex)`.
    let netdev = crate::iface::by_index_in(ctx.net_ns_id, ifindex).ok_or(ENODEV)?;
    let dev = dev::by_uid(netdev.uid).ok_or(ENODEV)?;
    if !ctx.capable
        && ctx
            .admin
            .is_none_or(|a| a.iface_name() != dev.name.as_str())
    {
        return Err(EPERM);
    }
    Ok(dev)
}

/// The `MACSEC_SA_ATTR_*` of a request.
fn sa_request<'a>(tb_sa: &[Option<&'a [u8]>; MACSEC_SA_ATTR_MAX + 1]) -> SaRequest<'a> {
    let at = |t: u16| tb_sa[usize::from(t)];
    SaRequest {
        pn: at(MACSEC_SA_ATTR_PN).map(|d| PnAttr {
            pn: get_uint(d),
            len: d.len(),
        }),
        active: at(MACSEC_SA_ATTR_ACTIVE).map(|d| get_u8(d) != 0),
        key: at(MACSEC_SA_ATTR_KEY),
        key_id: at(MACSEC_SA_ATTR_KEYID).map(|d| {
            let mut id = [0u8; MACSEC_KEYID_LEN];
            id.copy_from_slice(&d[..MACSEC_KEYID_LEN]);
            id
        }),
        ssci: at(MACSEC_SA_ATTR_SSCI).map(|d| u32::from_be_bytes([d[0], d[1], d[2], d[3]])),
        salt: at(MACSEC_SA_ATTR_SALT).map(|d| {
            let mut s = [0u8; MACSEC_SALT_LEN];
            s.copy_from_slice(&d[..MACSEC_SALT_LEN]);
            s
        }),
    }
}

/// The family's handler: the `macsec_*` doit of `command` (the
/// `GET_TXSC` dump is [`macsec_dump_txsc`], a dump handler).
fn handle(
    command: u8,
    raw: &[u8],
    _dump: bool,
    ctx: RequestContext<'_>,
) -> core::result::Result<Vec<GenlReply>, i32> {
    // genl_family_rcv_msg_attrs_parse (GENL_DONT_VALIDATE_STRICT).
    let attrs = parse(raw, &GENL_POLICY)?;
    let ifindex = attrs[usize::from(MACSEC_ATTR_IFINDEX)];
    let none = || Ok(Vec::new());
    match command {
        MACSEC_CMD_ADD_RXSC => {
            ifindex.ok_or(EINVAL)?;
            let rx = parse_rxsc_config(&attrs)?;
            let sci = rx[usize::from(MACSEC_RXSC_ATTR_SCI)].ok_or(EINVAL)?;
            let dev = get_dev_from_nl(&attrs, &ctx)?;
            let active = rx[usize::from(MACSEC_RXSC_ATTR_ACTIVE)].map(|d| get_u8(d) != 0);
            dev::macsec_add_rxsc(&dev, get_sci(sci), active)?;
            none()
        }
        MACSEC_CMD_DEL_RXSC => {
            ifindex.ok_or(EINVAL)?;
            let rx = parse_rxsc_config(&attrs)?;
            let sci = rx[usize::from(MACSEC_RXSC_ATTR_SCI)].ok_or(EINVAL)?;
            let dev = get_dev_from_nl(&attrs, &ctx)?;
            dev::macsec_del_rxsc(&dev, get_sci(sci))?;
            none()
        }
        MACSEC_CMD_UPD_RXSC => {
            ifindex.ok_or(EINVAL)?;
            let rx = parse_rxsc_config(&attrs)?;
            let sci = rx[usize::from(MACSEC_RXSC_ATTR_SCI)].ok_or(EINVAL)?;
            let dev = get_dev_from_nl(&attrs, &ctx)?;
            let active = rx[usize::from(MACSEC_RXSC_ATTR_ACTIVE)].map(|d| get_u8(d) != 0);
            dev::macsec_upd_rxsc(&dev, get_sci(sci), active)?;
            none()
        }
        MACSEC_CMD_ADD_RXSA | MACSEC_CMD_DEL_RXSA | MACSEC_CMD_UPD_RXSA => {
            ifindex.ok_or(EINVAL)?;
            let sa = parse_sa_config(&attrs)?;
            let rx = parse_rxsc_config(&attrs)?;
            let req = sa_request(&sa);
            let an = sa[usize::from(MACSEC_SA_ATTR_AN)];
            match command {
                // validate_add_rxsa.
                MACSEC_CMD_ADD_RXSA
                    if an.is_none() || req.key.is_none() || req.key_id.is_none() =>
                {
                    return Err(EINVAL)
                }
                // validate_upd_sa.
                MACSEC_CMD_UPD_RXSA
                    if an.is_none()
                        || req.key.is_some()
                        || req.key_id.is_some()
                        || req.ssci.is_some()
                        || req.salt.is_some() =>
                {
                    return Err(EINVAL)
                }
                _ => {}
            }
            // get_rxsc_from_nl / get_rxsa_from_nl: the AN first (-EINVAL),
            // then the device and the SCI.
            let an = get_u8(an.ok_or(EINVAL)?);
            let dev = get_dev_from_nl(&attrs, &ctx)?;
            let sci = get_sci(rx[usize::from(MACSEC_RXSC_ATTR_SCI)].ok_or(EINVAL)?);
            match command {
                MACSEC_CMD_ADD_RXSA => dev::macsec_add_rxsa(&dev, sci, an, req)?,
                MACSEC_CMD_DEL_RXSA => dev::macsec_del_rxsa(&dev, sci, an)?,
                _ => dev::macsec_upd_rxsa(&dev, sci, an, req)?,
            }
            none()
        }
        MACSEC_CMD_ADD_TXSA | MACSEC_CMD_DEL_TXSA | MACSEC_CMD_UPD_TXSA => {
            ifindex.ok_or(EINVAL)?;
            let sa = parse_sa_config(&attrs)?;
            let req = sa_request(&sa);
            let an = sa[usize::from(MACSEC_SA_ATTR_AN)];
            match command {
                // validate_add_txsa.
                MACSEC_CMD_ADD_TXSA
                    if an.is_none()
                        || req.pn.is_none()
                        || req.key.is_none()
                        || req.key_id.is_none() =>
                {
                    return Err(EINVAL)
                }
                MACSEC_CMD_UPD_TXSA
                    if an.is_none()
                        || req.key.is_some()
                        || req.key_id.is_some()
                        || req.ssci.is_some()
                        || req.salt.is_some() =>
                {
                    return Err(EINVAL)
                }
                _ => {}
            }
            let an = get_u8(an.ok_or(EINVAL)?);
            let dev = get_dev_from_nl(&attrs, &ctx)?;
            match command {
                MACSEC_CMD_ADD_TXSA => dev::macsec_add_txsa(&dev, an, req)?,
                MACSEC_CMD_DEL_TXSA => dev::macsec_del_txsa(&dev, an)?,
                _ => dev::macsec_upd_txsa(&dev, an, req)?,
            }
            none()
        }
        MACSEC_CMD_UPD_OFFLOAD => {
            ifindex.ok_or(EINVAL)?;
            let raw = attrs[usize::from(MACSEC_ATTR_OFFLOAD)].ok_or(EINVAL)?;
            let tb = parse(raw, &OFFLOAD_POLICY).map_err(|_| EINVAL)?;
            let dev = get_dev_from_nl(&attrs, &ctx)?;
            let ty = tb[usize::from(MACSEC_OFFLOAD_ATTR_TYPE)].ok_or(EINVAL)?;
            dev::macsec_upd_offload(&dev, get_u8(ty))?;
            none()
        }
        _ => Err(95),
    }
}

// ── dump (`ip macsec show`) ─────────────────────────────────────────

/// `nla_put_secy`.
fn nla_put_secy(secy: &SecY) -> core::result::Result<Attrs, i32> {
    let mut a = Attrs::default();
    let csid = secy.cipher_suite().ok_or(EMSGSIZE)?;
    let tx = &secy.tx_sc;
    a.sci(MACSEC_SECY_ATTR_SCI, secy.sci);
    a.u64(MACSEC_SECY_ATTR_CIPHER_SUITE, csid);
    a.u8(MACSEC_SECY_ATTR_ICV_LEN, secy.icv_len as u8);
    a.u8(MACSEC_SECY_ATTR_OPER, u8::from(secy.operational()));
    a.u8(MACSEC_SECY_ATTR_PROTECT, u8::from(secy.protect_frames));
    a.u8(MACSEC_SECY_ATTR_REPLAY, u8::from(secy.replay_protect));
    a.u8(MACSEC_SECY_ATTR_VALIDATE, secy.validate_frames as u8);
    a.u8(MACSEC_SECY_ATTR_ENCRYPT, u8::from(tx.encrypt));
    a.u8(MACSEC_SECY_ATTR_INC_SCI, u8::from(tx.send_sci));
    a.u8(MACSEC_SECY_ATTR_ES, u8::from(tx.end_station));
    a.u8(MACSEC_SECY_ATTR_SCB, u8::from(tx.scb));
    a.u8(MACSEC_SECY_ATTR_ENCODING_SA, tx.encoding_sa);
    if secy.replay_protect {
        a.u32(MACSEC_SECY_ATTR_WINDOW, secy.replay_window);
    }
    Ok(a)
}

fn put_u64s(values: &[u64]) -> Attrs {
    let mut a = Attrs::default();
    for (i, v) in values.iter().enumerate() {
        a.u64(i as u16 + 1, *v);
    }
    a
}

/// `copy_tx_sa_stats`.
fn copy_tx_sa_stats(s: &TxSaStats) -> Attrs {
    let mut a = Attrs::default();
    a.u32(
        MACSEC_SA_STATS_ATTR_OUT_PKTS_PROTECTED,
        s.out_pkts_protected,
    );
    a.u32(
        MACSEC_SA_STATS_ATTR_OUT_PKTS_PROTECTED + 1,
        s.out_pkts_encrypted,
    );
    a
}
/// `copy_rx_sa_stats`.
fn copy_rx_sa_stats(s: &RxSaStats) -> Attrs {
    let mut a = Attrs::default();
    for (i, v) in [
        s.in_pkts_ok,
        s.in_pkts_invalid,
        s.in_pkts_not_valid,
        s.in_pkts_not_using_sa,
        s.in_pkts_unused_sa,
    ]
    .iter()
    .enumerate()
    {
        a.u32(MACSEC_SA_STATS_ATTR_IN_PKTS_OK + i as u16, *v);
    }
    a
}

/// The `MACSEC_SA_ATTR_PN` bytes: `nla_put(skb, ..., pn_len, &pn)` of a
/// `u64`, so the first `pn_len` bytes of its memory image.
fn pn_bytes(secy: &SecY, pn: u64) -> Vec<u8> {
    let len = if secy.xpn {
        MACSEC_XPN_PN_LEN
    } else {
        MACSEC_DEFAULT_PN_LEN
    };
    let pn = if secy.xpn { pn } else { u64::from(pn as u32) };
    pn.to_ne_bytes()[..len].to_vec()
}

/// `dump_secy`: one `MACSEC_CMD_GET_TXSC` message.
fn dump_secy(dev: &TcbArc<MacsecDev>) -> core::result::Result<GenlReply, i32> {
    let secy = dev.secy.lock().clone();
    let offload = dev.offload();
    let mut msg = Attrs::default();
    msg.u32(MACSEC_ATTR_IFINDEX, dev.ifindex());
    let mut off = Attrs::default();
    off.u8(MACSEC_OFFLOAD_ATTR_TYPE, offload as u8);
    msg.nest(MACSEC_ATTR_OFFLOAD, off);
    msg.nest(MACSEC_ATTR_SECY, nla_put_secy(&secy)?);
    let t = dev::get_tx_sc_stats(dev);
    msg.nest(
        MACSEC_ATTR_TXSC_STATS,
        put_u64s(&[
            t.out_pkts_protected,
            t.out_pkts_encrypted,
            t.out_octets_protected,
            t.out_octets_encrypted,
        ]),
    );
    let d = dev::get_secy_stats(dev);
    msg.nest(
        MACSEC_ATTR_SECY_STATS,
        put_u64s(&[
            d.out_pkts_untagged,
            d.in_pkts_untagged,
            d.out_pkts_too_long,
            d.in_pkts_no_tag,
            d.in_pkts_bad_tag,
            d.in_pkts_unknown_sci,
            d.in_pkts_no_sci,
            d.in_pkts_overrun,
        ]),
    );
    let mut txsa_list = Attrs::default();
    let mut j = 1;
    for (i, sa) in secy.tx_sc.sa.iter().enumerate() {
        let Some(sa) = sa else { continue };
        let mut n = Attrs::default();
        let stats = dev::get_tx_sa_stats(dev, &secy, i as u8, sa);
        n.nest(MACSEC_SA_ATTR_STATS, copy_tx_sa_stats(&stats));
        n.u8(MACSEC_SA_ATTR_AN, i as u8);
        n.put(MACSEC_SA_ATTR_PN, &pn_bytes(&secy, sa.next_pn()));
        n.put(MACSEC_SA_ATTR_KEYID, &sa.key.id);
        if secy.xpn {
            n.put(MACSEC_SA_ATTR_SSCI, &sa.ssci.to_be_bytes());
        }
        n.u8(MACSEC_SA_ATTR_ACTIVE, u8::from(sa.active()));
        txsa_list.nest(j, n);
        j += 1;
    }
    msg.nest(MACSEC_ATTR_TXSA_LIST, txsa_list);
    let mut rxsc_list = Attrs::default();
    for (j, sc) in secy.rx_sc.iter().enumerate() {
        let mut n = Attrs::default();
        n.u8(MACSEC_RXSC_ATTR_ACTIVE, u8::from(sc.active));
        n.sci(MACSEC_RXSC_ATTR_SCI, sc.sci);
        let s = dev::get_rx_sc_stats(dev, &secy, sc);
        n.nest(
            MACSEC_RXSC_ATTR_STATS,
            put_u64s(&[
                s.in_octets_validated,
                s.in_octets_decrypted,
                s.in_pkts_unchecked,
                s.in_pkts_delayed,
                s.in_pkts_ok,
                s.in_pkts_invalid,
                s.in_pkts_late,
                s.in_pkts_not_valid,
                s.in_pkts_not_using_sa,
                s.in_pkts_unused_sa,
            ]),
        );
        let mut rxsa_list = Attrs::default();
        let mut k = 1;
        for (i, sa) in sc.sa.iter().enumerate() {
            let Some(sa) = sa else { continue };
            let mut m = Attrs::default();
            let st = dev::get_rx_sa_stats(dev, &secy, sc, i as u8, sa);
            m.nest(MACSEC_SA_ATTR_STATS, copy_rx_sa_stats(&st));
            m.u8(MACSEC_SA_ATTR_AN, i as u8);
            m.put(MACSEC_SA_ATTR_PN, &pn_bytes(&secy, sa.next_pn()));
            m.put(MACSEC_SA_ATTR_KEYID, &sa.key.id);
            if secy.xpn {
                m.put(MACSEC_SA_ATTR_SSCI, &sa.ssci.to_be_bytes());
            }
            m.u8(MACSEC_SA_ATTR_ACTIVE, u8::from(sa.active()));
            rxsa_list.nest(k, m);
            k += 1;
        }
        n.nest(MACSEC_RXSC_ATTR_SA_LIST, rxsa_list);
        rxsc_list.nest(j as u16 + 1, n);
    }
    msg.nest(MACSEC_ATTR_RXSC_LIST, rxsc_list);
    Ok(GenlReply {
        command: MACSEC_CMD_GET_TXSC,
        attrs: msg.0,
    })
}

/// `macsec_dump_txsc`: from the place in `cb->args` on (among the
/// namespace's devices, `for_each_netdev`), one `dump_secy` message per
/// MACsec device while they fit this skb; `cb->seq` is `macsec_generation`,
/// so a device added or removed between two passes marks the next message
/// `NLM_F_DUMP_INTR` (`genl_dump_check_consistent`).
fn macsec_dump_txsc(
    _: u8,
    _: &[u8],
    skb: &mut crate::netlink_generic::DumpSkb<'_>,
    cb: &mut crate::netlink_generic::NetlinkCallback,
    ctx: RequestContext<'_>,
) -> core::result::Result<(), i32> {
    let _rtnl = dev::rtnl_lock();
    cb.seq = dev::generation();
    let mut place = Some(Place::kept(cb.args[0]));
    while let Some(from) = place {
        let (devices, next) = devices_from(ctx.net_ns_id, from);
        for (at, netdev) in devices {
            if let Some(m) = dev::by_uid(netdev.uid) {
                // `dump_secy(...) < 0` → `goto done`: this device starts
                // the next pass.
                let Ok(msg) = dump_secy(&m) else {
                    return Ok(());
                };
                if !skb.put(cb, &msg, true) {
                    return Ok(());
                }
            }
            cb.args[0] = at.keep();
        }
        place = next;
    }
    Ok(())
}

// ── rtnl link kind codec ────────────────────────────────────────────

/// `validate_cipher_suite`.
fn validate_cipher_suite(v: u64) -> bool {
    matches!(
        v,
        MACSEC_CIPHER_ID_GCM_AES_128
            | MACSEC_CIPHER_ID_GCM_AES_256
            | MACSEC_CIPHER_ID_GCM_AES_XPN_128
            | MACSEC_CIPHER_ID_GCM_AES_XPN_256
            | MACSEC_DEFAULT_CIPHER_ID
    )
}

/// `macsec_rtnl_policy`.
const RTNL_POLICY: [Pol; IFLA_MACSEC_MAX + 1] = [
    Pol::None,
    Pol::U64,
    Pol::U16,
    Pol::U8(MACSEC_MIN_ICV_LEN as u8, MACSEC_STD_ICV_LEN as u8),
    Pol::U64Fn(validate_cipher_suite),
    Pol::U32,
    Pol::U8(0, (MACSEC_NUM_AN - 1) as u8),
    Pol::U8(0, 1),
    Pol::U8(0, 1),
    Pol::U8(0, 1),
    Pol::U8(0, 1),
    Pol::U8(0, 1),
    Pol::U8(0, 1),
    Pol::U8(0, ValidationType::Strict as u8),
    Pol::None,
    Pol::U8(0, OffloadKind::Mac as u8),
];

/// The `IFLA_INFO_DATA` of a `macsec` request
/// (`nla_parse_nested_deprecated(..., macsec_rtnl_policy)`).
pub(crate) fn parse_link_data(raw: &[u8]) -> core::result::Result<LinkData, i32> {
    let tb = parse(raw, &RTNL_POLICY)?;
    let at = |t: u16| tb[usize::from(t)];
    let flag = |t: u16| at(t).map(|d| get_u8(d) != 0);
    Ok(LinkData {
        sci: at(IFLA_MACSEC_SCI).map(get_sci),
        port: at(IFLA_MACSEC_PORT).map(|d| u16::from_be_bytes([d[0], d[1]])),
        icv_len: at(IFLA_MACSEC_ICV_LEN).map(get_u8),
        cipher_suite: at(IFLA_MACSEC_CIPHER_SUITE).map(get_u64),
        window: at(IFLA_MACSEC_WINDOW).map(get_u32),
        encoding_sa: at(IFLA_MACSEC_ENCODING_SA).map(get_u8),
        encrypt: flag(IFLA_MACSEC_ENCRYPT),
        protect: flag(IFLA_MACSEC_PROTECT),
        inc_sci: flag(IFLA_MACSEC_INC_SCI),
        es: flag(IFLA_MACSEC_ES),
        scb: flag(IFLA_MACSEC_SCB),
        replay_protect: flag(IFLA_MACSEC_REPLAY_PROTECT),
        validation: at(IFLA_MACSEC_VALIDATION).map(get_u8),
        offload: at(IFLA_MACSEC_OFFLOAD).map(get_u8),
    })
}

/// `macsec_fill_info`: the `IFLA_INFO_DATA` attributes of a device.
pub(crate) fn macsec_fill_info(dev: &MacsecDev) -> Option<Vec<u8>> {
    let offload = dev.offload();
    let secy = dev.secy.lock();
    let csid = secy.cipher_suite()?;
    let tx = &secy.tx_sc;
    let mut a = Attrs::default();
    a.sci(IFLA_MACSEC_SCI, secy.sci);
    a.u8(IFLA_MACSEC_ICV_LEN, secy.icv_len as u8);
    a.u64(IFLA_MACSEC_CIPHER_SUITE, csid);
    a.u8(IFLA_MACSEC_ENCODING_SA, tx.encoding_sa);
    a.u8(IFLA_MACSEC_ENCRYPT, u8::from(tx.encrypt));
    a.u8(IFLA_MACSEC_PROTECT, u8::from(secy.protect_frames));
    a.u8(IFLA_MACSEC_INC_SCI, u8::from(tx.send_sci));
    a.u8(IFLA_MACSEC_ES, u8::from(tx.end_station));
    a.u8(IFLA_MACSEC_SCB, u8::from(tx.scb));
    a.u8(IFLA_MACSEC_REPLAY_PROTECT, u8::from(secy.replay_protect));
    a.u8(IFLA_MACSEC_VALIDATION, secy.validate_frames as u8);
    a.u8(IFLA_MACSEC_OFFLOAD, offload as u8);
    if secy.replay_protect {
        a.u32(IFLA_MACSEC_WINDOW, secy.replay_window);
    }
    Some(a.0)
}
