//! `rtnl_link_ops`: the link kinds `RTM_NEWLINK` can create, named by
//! `IFLA_LINKINFO` / `IFLA_INFO_KIND` (Linux `rtnl_link_register`,
//! net/core/rtnetlink.c).
//!
//! `netlink_route` parses the request into a [`LinkRequest`] and follows
//! `rtnl_newlink` / `__rtnl_newlink` / `rtnl_changelink` /
//! `rtnl_dellink`: the kind's `validate` runs before any device lookup; an
//! existing device takes `IFLA_INFO_DATA` only through its own kind's
//! `changelink` (`-EOPNOTSUPP` otherwise); a missing device is created with
//! `NLM_F_CREATE` by `newlink` (`-EOPNOTSUPP` "Unknown device type" without
//! a kind), then configured (`rtnl_configure_link`), and removed again
//! with `dellink` when that fails; `RTM_DELLINK` reaches only a kind's
//! `dellink`. `fill_info` supplies `IFLA_LINK` and the `IFLA_INFO_DATA`
//! nest of `rtnl_link_fill` for dumps.
//!
//! Registered kinds: `vlan` ([`crate::vlan`]).

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

/// `IFLA_INFO_*` (include/uapi/linux/if_link.h).
pub const IFLA_INFO_KIND: u16 = 1;
pub const IFLA_INFO_DATA: u16 = 2;

/// The `RTM_NEWLINK` attributes a link kind sees (`tb[]` and `data[]`).
#[derive(Clone, Copy, Debug, Default)]
pub struct LinkRequest<'a> {
    /// The sender's network namespace (`sock_net`, also `link_net`).
    pub net_ns_id: u64,
    /// `ifinfomsg::ifi_flags` / `ifi_change`.
    pub ifi_flags: u32,
    pub ifi_change: u32,
    /// `IFLA_IFNAME`.
    pub ifname: Option<&'a str>,
    /// `IFLA_LINK`.
    pub link: Option<u32>,
    /// `IFLA_MTU`.
    pub mtu: Option<u32>,
    /// `IFLA_ADDRESS`, as given.
    pub address: Option<&'a [u8]>,
    /// `IFLA_INFO_DATA`'s payload.
    pub data: Option<&'a [u8]>,
}

/// `struct rtnl_link_ops`. Errnos are positive; `msg` receives the
/// extended-ACK text Linux sets with `NL_SET_ERR_MSG`.
#[derive(Debug)]
pub struct RtnlLinkOps {
    pub kind: &'static str,
    /// `ops->policy` + `ops->validate`.
    pub validate: fn(&LinkRequest<'_>, &mut Option<&'static str>) -> Result<(), i32>,
    /// `rtnl_create_link` + `ops->newlink`: the registered device's name.
    pub newlink: fn(&LinkRequest<'_>, &mut Option<&'static str>) -> Result<String, i32>,
    /// `ops->changelink` for the device named.
    pub changelink: fn(&str, &LinkRequest<'_>, &mut Option<&'static str>) -> Result<(), i32>,
    /// `ops->dellink` + `unregister_netdevice`.
    pub dellink: fn(&str) -> Result<(), i32>,
    /// `dev->rtnl_link_ops == ops`.
    pub owns: fn(&str) -> bool,
    /// `IFLA_LINK` (`dev_get_iflink`, when it differs from the device) and
    /// the `IFLA_INFO_DATA` payload (`ops->fill_info`).
    pub fill_info: fn(&str) -> Option<(Option<u32>, Vec<u8>)>,
}

/// `link_ops`: every registered kind.
static KINDS: &[&RtnlLinkOps] = &[&crate::vlan::VLAN_LINK_OPS];

/// `rtnl_link_ops_get(kind)`.
pub fn ops_get(kind: &str) -> Option<&'static RtnlLinkOps> {
    KINDS.iter().copied().find(|ops| ops.kind == kind)
}

/// `dev->rtnl_link_ops` for the device named.
pub fn ops_of(dev: &str) -> Option<&'static RtnlLinkOps> {
    KINDS.iter().copied().find(|ops| (ops.owns)(dev))
}

/// Append one netlink attribute (`nla_put`): header, payload, padding to
/// four bytes.
pub fn put_attr(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len() + ((len + 3) & !3) - len, 0);
}

/// `rtnl_link_fill`'s `IFLA_LINKINFO` payload for `dev`: `IFLA_INFO_KIND`
/// (NUL-terminated) and `IFLA_INFO_DATA`, plus `IFLA_LINK`. `None` for a
/// device without link ops.
pub fn fill_link(dev: &str) -> Option<(Option<u32>, Vec<u8>)> {
    let ops = ops_of(dev)?;
    let (link, data) = (ops.fill_info)(dev)?;
    let mut info = Vec::new();
    let mut kind = Vec::from(ops.kind.as_bytes());
    kind.push(0);
    put_attr(&mut info, IFLA_INFO_KIND, &kind);
    put_attr(&mut info, IFLA_INFO_DATA, &data);
    Some((link, info))
}

/// `IFLA_INFO_KIND` and `IFLA_INFO_DATA` out of an `IFLA_LINKINFO`
/// payload (`nla_parse_nested_deprecated(..., ifla_info_policy)`).
pub fn parse_linkinfo(raw: &[u8]) -> (Option<&str>, Option<&[u8]>) {
    let mut kind = None;
    let mut data = None;
    let mut off = 0usize;
    while off + 4 <= raw.len() {
        let len = u16::from_ne_bytes([raw[off], raw[off + 1]]) as usize;
        let ty = u16::from_ne_bytes([raw[off + 2], raw[off + 3]]) & 0x3fff;
        if len < 4 || off + len > raw.len() {
            break;
        }
        let value = &raw[off + 4..off + len];
        match ty {
            IFLA_INFO_KIND => {
                // `nla_strscpy`: up to the first NUL.
                let end = value.iter().position(|b| *b == 0).unwrap_or(value.len());
                kind = core::str::from_utf8(&value[..end]).ok();
            }
            IFLA_INFO_DATA => data = Some(value),
            _ => {}
        }
        off += (len + 3) & !3;
    }
    (kind, data)
}
