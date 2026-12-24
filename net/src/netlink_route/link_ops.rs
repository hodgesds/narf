// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `struct rtnl_link_ops` (Linux `rtnl_link_register`): the link kinds
//! `RTM_NEWLINK` can create (`IFLA_LINKINFO` → `IFLA_INFO_KIND`), change
//! (`IFLA_INFO_DATA` → `changelink`) and `RTM_DELLINK` can delete, and the
//! `IFLA_LINKINFO` / `IFLA_LINK` a dump reports for their devices
//! (`rtnl_link_fill`, `rtnl_fill_link_ifindex`).
use alloc::{string::String, vec::Vec};
use narf_lib::sync::IrqSafeSpinLock;

/// `IFLA_LINK`.
pub const IFLA_LINK: u16 = 5;
/// `IFLA_LINKINFO` and its `IFLA_INFO_*`.
pub const IFLA_LINKINFO: u16 = 18;
pub const IFLA_INFO_KIND: u16 = 1;
pub const IFLA_INFO_DATA: u16 = 2;

/// The `rtnl_create_link` attributes a kind's `newlink` sees.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinkReq<'a> {
    /// `IFLA_IFNAME` (`None`: `"<kind>%d"`).
    pub ifname: Option<&'a str>,
    /// `IFLA_LINK`.
    pub link: Option<u32>,
    /// `IFLA_ADDRESS`.
    pub address: Option<[u8; 6]>,
    /// The sender's network namespace.
    pub net_ns_id: u64,
    /// `IFLA_ADDRESS` as given, whatever its length (a kind's `validate`
    /// checks it).
    pub address_raw: Option<&'a [u8]>,
    /// `IFLA_MTU` (`rtnl_create_link` sets `dev->mtu` from it).
    pub mtu: Option<u32>,
    /// The header's `ifi_index` (`rtnl_newlink_create`: `dev->ifindex =
    /// ifm->ifi_index`): the index the new device must get, 0 for any.
    pub ifindex: u32,
}

/// The extended-ACK text a kind's op set with `NL_SET_ERR_MSG_MOD` while
/// failing; the rtnetlink caller takes it with [`take_extack`].
static EXTACK: IrqSafeSpinLock<Option<&'static str>> = IrqSafeSpinLock::new(None);

/// `NL_SET_ERR_MSG(extack, msg)` from inside a kind's op.
pub fn set_extack(msg: &'static str) {
    *EXTACK.lock() = Some(msg);
}

/// The message the last failing op set, cleared.
pub fn take_extack() -> Option<&'static str> {
    EXTACK.lock().take()
}

/// `ops->validate` with the kind's `IFLA_INFO_DATA` policy parse.
pub type LinkValidateFn = fn(&LinkReq<'_>, Option<&[u8]>) -> Result<(), i32>;
/// `ops->newlink`: returns the new device's name.
pub type LinkNewFn = fn(&LinkReq<'_>, Option<&[u8]>) -> Result<String, i32>;
/// `ops->changelink(dev, tb, data)`.
pub type LinkChangeFn = fn(&str, Option<&[u8]>) -> Result<(), i32>;
/// `ops->dellink(dev, head)`.
pub type LinkDelFn = fn(&str) -> Result<(), i32>;

/// One link kind.
#[derive(Debug)]
pub struct RtnlLinkOps {
    pub kind: &'static str,
    /// The `IFLA_INFO_DATA` policy parse and `ops->validate(tb, data)`.
    pub validate: LinkValidateFn,
    /// `rtnl_newlink_create` → `ops->newlink`: the new device's name.
    pub newlink: LinkNewFn,
    /// `ops->changelink(dev, tb, data)`.
    pub changelink: Option<LinkChangeFn>,
    /// `ops->dellink(dev)` + `unregister_netdevice`.
    pub dellink: Option<LinkDelFn>,
    /// `dev->rtnl_link_ops == ops`.
    pub owns: fn(&str) -> bool,
    /// `ops->fill_info`: the `IFLA_INFO_DATA` attributes.
    pub fill_info: fn(&str) -> Option<Vec<u8>>,
    /// `dev_get_iflink`.
    pub get_iflink: fn(&str) -> Option<u32>,
}

static KINDS: IrqSafeSpinLock<Vec<&'static RtnlLinkOps>> = IrqSafeSpinLock::new(Vec::new());

/// `rtnl_link_register`: -EEXIST for a kind already registered.
pub fn rtnl_link_register(ops: &'static RtnlLinkOps) -> Result<(), i32> {
    let mut kinds = KINDS.lock();
    if kinds.iter().any(|k| k.kind == ops.kind) {
        return Err(17);
    }
    kinds.push(ops);
    Ok(())
}

/// The built-in kinds (Linux: their modules' `rtnl_link_register`).
fn ensure_builtin() {
    let _ = rtnl_link_register(&crate::bonding::BOND_LINK_OPS);
    let _ = rtnl_link_register(&crate::bridge::BRIDGE_LINK_OPS);
    let _ = rtnl_link_register(&crate::vxlan::VXLAN_LINK_OPS);
    let _ = rtnl_link_register(&crate::dummy::DUMMY_LINK_OPS);
    let _ = rtnl_link_register(&crate::macsec::dev::MACSEC_LINK_OPS);
    let _ = rtnl_link_register(&crate::macvlan::MACVLAN_LINK_OPS);
    let _ = rtnl_link_register(&crate::veth::VETH_LINK_OPS);
    let _ = rtnl_link_register(&crate::vlan::VLAN_LINK_OPS);
    let _ = rtnl_link_register(&crate::wireguard::device::WG_LINK_OPS);
    let _ = rtnl_link_register(&crate::xfrm::dev::XFRMI_LINK_OPS);
}

/// `rtnl_link_ops_get(kind)`.
pub fn rtnl_link_ops_get(kind: &str) -> Option<&'static RtnlLinkOps> {
    ensure_builtin();
    KINDS.lock().iter().find(|k| k.kind == kind).copied()
}

/// `dev->rtnl_link_ops`.
pub fn ops_of(dev: &str) -> Option<&'static RtnlLinkOps> {
    ensure_builtin();
    let kinds: Vec<&'static RtnlLinkOps> = KINDS.lock().clone();
    kinds.into_iter().find(|k| (k.owns)(dev))
}

fn push(body: &mut Vec<u8>, ty: u16, data: &[u8]) {
    body.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
    body.extend_from_slice(&ty.to_ne_bytes());
    body.extend_from_slice(data);
    body.resize((body.len() + 3) & !3, 0);
}

/// `rtnl_fill_link_ifindex` + `rtnl_link_fill` for device `name`
/// (`ifindex`): `IFLA_LINK` when the device has another link, then
/// `IFLA_LINKINFO { IFLA_INFO_KIND, IFLA_INFO_DATA }`. Empty for a device
/// of no registered kind.
pub fn fill_link(name: &str, ifindex: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let Some(ops) = ops_of(name) else {
        return out;
    };
    if let Some(iflink) = (ops.get_iflink)(name).filter(|l| *l != ifindex) {
        push(&mut out, IFLA_LINK, &iflink.to_ne_bytes());
    }
    let mut info = Vec::new();
    let mut kind = Vec::from(ops.kind.as_bytes());
    kind.push(0);
    push(&mut info, IFLA_INFO_KIND, &kind);
    if let Some(data) = (ops.fill_info)(name) {
        push(&mut info, IFLA_INFO_DATA, &data);
    }
    push(&mut out, IFLA_LINKINFO, &info);
    out
}

/// `nla_parse_nested_deprecated(linkinfo, IFLA_INFO_MAX, tb[IFLA_LINKINFO],
/// ifla_info_policy)`: the kind (`NLA_STRING`) and data of a request.
pub fn parse_linkinfo(raw: &[u8]) -> Result<(Option<&str>, Option<&[u8]>), i32> {
    let mut kind = None;
    let mut data = None;
    let mut off = 0;
    while off + 4 <= raw.len() {
        let len = usize::from(u16::from_ne_bytes([raw[off], raw[off + 1]]));
        if len < 4 || off + len > raw.len() {
            break;
        }
        let ty = u16::from_ne_bytes([raw[off + 2], raw[off + 3]]) & !(3 << 14);
        let payload = &raw[off + 4..off + len];
        match ty {
            IFLA_INFO_KIND => {
                if payload.is_empty() {
                    return Err(34);
                }
                let end = payload
                    .iter()
                    .position(|b| *b == 0)
                    .unwrap_or(payload.len());
                kind = Some(core::str::from_utf8(&payload[..end]).map_err(|_| 22)?);
            }
            IFLA_INFO_DATA => {
                if !payload.is_empty() && payload.len() < 4 {
                    return Err(34);
                }
                data = Some(payload);
            }
            _ => {}
        }
        off += (len + 3) & !3;
    }
    Ok((kind, data))
}
