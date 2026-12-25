// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `struct rtnl_link_ops` (Linux `rtnl_link_register`): the link kinds
//! `RTM_NEWLINK` can create (`IFLA_LINKINFO` → `IFLA_INFO_KIND`), change
//! (`IFLA_INFO_DATA` → `changelink`) and `RTM_DELLINK` can delete, and the
//! `IFLA_LINKINFO` / `IFLA_LINK` a dump reports for their devices
//! (`rtnl_link_fill`, `rtnl_fill_link_ifindex`).
use alloc::{string::String, sync::Arc, vec::Vec};
use core::any::Any;
use narf_lib::sync::IrqSafeSpinLock;

const EPERM: i32 = 1;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;

/// `IFLA_LINK`.
pub const IFLA_LINK: u16 = 5;
/// `IFLA_LINKINFO` and its `IFLA_INFO_*`.
pub const IFLA_LINKINFO: u16 = 18;
pub const IFLA_INFO_KIND: u16 = 1;
pub const IFLA_INFO_DATA: u16 = 2;
pub const IFLA_INFO_SLAVE_KIND: u16 = 4;
pub const IFLA_INFO_SLAVE_DATA: u16 = 5;
/// The attributes that name a network namespace.
const IFLA_NET_NS_PID: u16 = 19;
const IFLA_NET_NS_FD: u16 = 28;
const IFLA_LINK_NETNSID: u16 = 37;
const IFLA_TARGET_NETNSID: u16 = 46;

/// How a request names a network namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetNsRef {
    /// `IFLA_NET_NS_PID`: that of a process of the sender's PID namespace.
    Pid(u32),
    /// `IFLA_NET_NS_FD`: that of an open namespace file of the sender.
    Fd(u32),
}

/// A network namespace a request named.
#[derive(Clone, Debug)]
pub struct LinkNet {
    pub net_ns_id: u64,
    /// `netlink_ns_capable(skb, net->user_ns, CAP_NET_ADMIN)`.
    pub net_admin: bool,
    /// Keeps the namespace alive for as long as the request uses it.
    pub hold: Arc<dyn Any + Send + Sync>,
}

/// The sender of a request, which its layer resolves namespaces for.
pub trait LinkNets: core::fmt::Debug {
    /// `get_net_ns_by_pid` (`ESRCH`) and `get_net_ns_by_fd` (`EBADF`, `EINVAL`
    /// for a file that is no network namespace).
    fn link_net(&self, which: NetNsRef) -> Result<LinkNet, i32>;

    /// `make_kuid(current_user_ns(), uid)` for a rule by user: `None` for one that
    /// the sender's namespace has not, `EPERM` when the network namespace belongs
    /// to another user namespace than the sender's.
    fn uid_from_user(&self, uid: u32) -> Result<Option<u32>, i32> {
        Ok((uid != u32::MAX).then_some(uid))
    }

    /// `current_uid()` of the sender, as the kernel numbers it.
    fn sender_uid(&self) -> u32 {
        0
    }

    /// `from_kuid_munged(current_user_ns(), uid)`.
    fn uid_to_user(&self, uid: u32) -> u32 {
        uid
    }
}

/// The `rtnl_create_link` attributes a kind's `newlink` sees.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinkReq<'a> {
    /// `IFLA_IFNAME` (`None`: `"<kind>%d"`).
    pub ifname: Option<&'a str>,
    /// `IFLA_LINK`.
    pub link: Option<u32>,
    /// `IFLA_ADDRESS`.
    pub address: Option<[u8; 6]>,
    /// The sender's network namespace: `IFLA_LINK` names a device of it.
    pub net_ns_id: u64,
    /// Resolves the namespaces that the kind's own attributes name.
    pub nets: Option<&'a dyn LinkNets>,
    /// The other namespace that the request names for the device.
    pub target_ns: Option<u64>,
    /// `IFLA_ADDRESS` as given, whatever its length (a kind's `validate`
    /// checks it).
    pub address_raw: Option<&'a [u8]>,
    /// `IFLA_MTU` (`rtnl_create_link` sets `dev->mtu` from it).
    pub mtu: Option<u32>,
    /// The header's `ifi_index` (`rtnl_newlink_create`: `dev->ifindex =
    /// ifm->ifi_index`): the index the new device must get, 0 for any.
    pub ifindex: u32,
}

impl LinkReq<'_> {
    /// `dev_net(dev)` for the new device: the namespace that the request names
    /// for it, else the sender's.
    pub fn dev_net(&self) -> u64 {
        self.target_ns.unwrap_or(self.net_ns_id)
    }
}

/// `rtnl_ensure_unique_netns` and `rtnl_link_get_net_capable`: the namespace
/// the link attributes in `attrs` name, `None` for the sender's own. NARF
/// assigns no namespace ids, so an `IFLA_TARGET_NETNSID` names nothing.
pub fn requested_net(nets: Option<&dyn LinkNets>, attrs: &[u8]) -> Result<Option<LinkNet>, i32> {
    let pid = find_u32(attrs, IFLA_NET_NS_PID).map(NetNsRef::Pid);
    let fd = find_u32(attrs, IFLA_NET_NS_FD).map(NetNsRef::Fd);
    let target = find_u32(attrs, IFLA_TARGET_NETNSID);
    if usize::from(pid.is_some()) + usize::from(fd.is_some()) + usize::from(target.is_some()) > 1 {
        set_extack("multiple netns identifying attributes specified");
        return Err(EINVAL);
    }
    if target.is_some() {
        return Err(EINVAL);
    }
    let Some(which) = pid.or(fd) else {
        return Ok(None);
    };
    let net = nets.ok_or(EINVAL)?.link_net(which)?;
    if !net.net_admin {
        return Err(EPERM);
    }
    Ok(Some(net))
}

/// `rtnl_newlink`: an `IFLA_LINK_NETNSID` names no namespace either.
pub(super) fn check_link_netnsid(attrs: &[u8]) -> Result<(), i32> {
    if find(attrs, IFLA_LINK_NETNSID).is_some() {
        set_extack("Unknown network namespace id");
        return Err(EINVAL);
    }
    Ok(())
}

/// `rtnl_ensure_unique_netns` and `rtnl_get_net_ns_capable` for a request that
/// names a namespace by its id only; there are no ids.
pub(super) fn refuse_net_attrs(attrs: &[u8]) -> Result<(), i32> {
    if find(attrs, IFLA_NET_NS_PID).is_some() || find(attrs, IFLA_NET_NS_FD).is_some() {
        set_extack("specified netns attribute not supported");
        return Err(EOPNOTSUPP);
    }
    if find(attrs, IFLA_TARGET_NETNSID).is_some() {
        return Err(EINVAL);
    }
    Ok(())
}

/// Attribute `kind` of `attrs`, a `u32`; the last one counts (`nla_parse`).
pub(crate) fn find_u32(attrs: &[u8], kind: u16) -> Option<u32> {
    find(attrs, kind)
        .and_then(|raw| <[u8; 4]>::try_from(raw.get(..4)?).ok())
        .map(u32::from_ne_bytes)
}

/// The payload of attribute `kind` of `attrs`, link attributes without the
/// message headers before them.
pub(crate) fn find(attrs: &[u8], kind: u16) -> Option<&[u8]> {
    let mut found = None;
    let mut off = 0;
    while off + 4 <= attrs.len() {
        let len = usize::from(u16::from_ne_bytes([attrs[off], attrs[off + 1]]));
        if len < 4 || off + len > attrs.len() {
            break;
        }
        // `nla_type`.
        if u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]) & 0x3fff == kind {
            found = Some(&attrs[off + 4..off + len]);
        }
        off += (len + 3) & !3;
    }
    found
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

/// `ops->slave_changelink(dev, slave_dev, tb, data)` with the kind's
/// `slave_policy` parse: the master, the slave and `IFLA_INFO_SLAVE_DATA`.
pub type SlaveChangeFn = fn(&str, &str, &[u8]) -> Result<(), i32>;

/// The `slave_*` operations of a kind whose devices are masters.
#[derive(Debug)]
pub struct RtnlSlaveOps {
    pub kind: &'static str,
    pub slave_changelink: SlaveChangeFn,
    /// `ops->fill_slave_info(skb, dev, slave_dev)`: the
    /// `IFLA_INFO_SLAVE_DATA` attributes.
    pub fill_slave_info: fn(&str, &str) -> Option<Vec<u8>>,
    /// The attributes `ops->fill_info` leaves out for a reader without
    /// `capable(CAP_NET_ADMIN)`.
    pub admin_info: &'static [u16],
    /// `ops->fill_linkxstats(skb, dev, prividx, attr)`: the statistics of a
    /// device of this kind, or with `true` of a slave of one.
    pub fill_linkxstats: fn(&str, bool) -> Option<Vec<u8>>,
}

/// The kinds that have them.
static SLAVE_KINDS: &[&RtnlSlaveOps] = &[
    &crate::bonding::BOND_SLAVE_OPS,
    &crate::bridge::BRIDGE_SLAVE_OPS,
];

fn slave_ops_of(kind: &str) -> Option<&'static RtnlSlaveOps> {
    SLAVE_KINDS.iter().find(|ops| ops.kind == kind).copied()
}

/// `netdev_master_upper_dev_get(dev)` and its `rtnl_link_ops`.
fn master_of(ifindex: u32) -> Option<(String, &'static RtnlLinkOps)> {
    let master = crate::netdev_adj::netdev_master_upper_dev_get(ifindex)?;
    let master = crate::iface::lookup_ifindex(master)?.name;
    let ops = ops_of(&master)?;
    Some((master, ops))
}

/// `IFLA_STATS_LINK_XSTATS` of device `name`; `None` for a kind without.
pub fn linkxstats(name: &str) -> Option<Vec<u8>> {
    let ops = slave_ops_of(ops_of(name)?.kind)?;
    (ops.fill_linkxstats)(name, false)
}

/// `IFLA_STATS_LINK_XSTATS_SLAVE` of device `name`: from its master's kind.
pub fn linkxstats_slave(name: &str, ifindex: u32) -> Option<Vec<u8>> {
    let ops = slave_ops_of(master_of(ifindex)?.1.kind)?;
    (ops.fill_linkxstats)(name, true)
}

/// `rtnl_changelink` with `IFLA_INFO_SLAVE_DATA`: it goes to the kind of
/// `name`'s master, -EOPNOTSUPP without a master or for a kind whose slaves
/// have no options.
pub fn slave_changelink(name: &str, data: &[u8]) -> Result<(), i32> {
    let _rtnl = crate::rtnl::rtnl_lock();
    let ifindex = crate::iface::ifindex_of(name).ok_or(19)?;
    let (master, ops) = master_of(ifindex).ok_or(95)?;
    let ops = slave_ops_of(ops.kind).ok_or(95)?;
    (ops.slave_changelink)(&master, name, data)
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

/// The end of network namespace `net_ns_id` for its devices. Every device of a
/// link kind goes with it, through its kind's `dellink`
/// (`default_device_exit_batch`); the others return to the initial namespace,
/// closed and without their configuration (`default_device_exit_net`).
#[inline(never)] // Keeps `release_network_namespace`'s frame small.
pub(crate) fn remove_namespace(net_ns_id: u64) {
    let _rtnl = crate::rtnl::rtnl_lock();
    crate::vxlan::netns_exit(net_ns_id);
    for dev in crate::iface::snapshot_all_in(net_ns_id) {
        // One stacked on an earlier device went with it.
        if crate::iface::lookup_in(net_ns_id, &dev.name).is_none() {
            continue;
        }
        if let Some(dellink) = ops_of(&dev.name).and_then(|ops| ops.dellink) {
            let _ = dellink(&dev.name);
        }
    }
    // The namespace's own `lo` is not among these.
    for dev in crate::iface::snapshot_all_in(net_ns_id) {
        if super::change_net_namespace(&dev.name, 0).is_ok() {
            super::rtmsg_ifinfo(0, &dev.name, super::RTM_NEWLINK);
        }
    }
}

fn push(body: &mut Vec<u8>, ty: u16, data: &[u8]) {
    body.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
    body.extend_from_slice(&ty.to_ne_bytes());
    body.extend_from_slice(data);
    body.resize((body.len() + 3) & !3, 0);
}

/// The attributes of `raw` except those of `types`.
fn without_attrs(raw: &[u8], types: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut rest = raw;
    while rest.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([rest[0], rest[1]])).max(4);
        let ty = u16::from_ne_bytes([rest[2], rest[3]]);
        let (attr, tail) = rest.split_at(((len + 3) & !3).min(rest.len()));
        if !types.contains(&ty) {
            out.extend_from_slice(attr);
        }
        rest = tail;
    }
    out
}

/// `rtnl_fill_link_ifindex` + `rtnl_link_fill` for device `name`
/// (`ifindex`): `IFLA_LINK` when the device has another link, then
/// `IFLA_LINKINFO { IFLA_INFO_KIND, IFLA_INFO_DATA }`, with
/// `IFLA_INFO_SLAVE_KIND` and `IFLA_INFO_SLAVE_DATA` for a device with a
/// master (`rtnl_link_slave_info_fill`). Empty for a device of no registered
/// kind without a master of one.
/// A reader without `net_admin` does not get [`RtnlSlaveOps::admin_info`].
pub fn fill_link(name: &str, ifindex: u32, net_admin: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut info = Vec::new();
    let push_kind = |info: &mut Vec<u8>, ty: u16, kind: &str| {
        let mut kind = Vec::from(kind.as_bytes());
        kind.push(0);
        push(info, ty, &kind);
    };
    if let Some(ops) = ops_of(name) {
        if let Some(iflink) = (ops.get_iflink)(name).filter(|l| *l != ifindex) {
            push(&mut out, IFLA_LINK, &iflink.to_ne_bytes());
        }
        push_kind(&mut info, IFLA_INFO_KIND, ops.kind);
        if let Some(mut data) = (ops.fill_info)(name) {
            if let Some(ops) = slave_ops_of(ops.kind).filter(|_| !net_admin) {
                data = without_attrs(&data, ops.admin_info);
            }
            push(&mut info, IFLA_INFO_DATA, &data);
        }
    }
    if let Some((master, ops)) = master_of(ifindex) {
        push_kind(&mut info, IFLA_INFO_SLAVE_KIND, ops.kind);
        let data = slave_ops_of(ops.kind).and_then(|ops| (ops.fill_slave_info)(&master, name));
        if let Some(data) = data {
            push(&mut info, IFLA_INFO_SLAVE_DATA, &data);
        }
    }
    if !info.is_empty() {
        push(&mut out, IFLA_LINKINFO, &info);
    }
    out
}

/// What a request's `IFLA_LINKINFO` holds.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinkInfoReq<'a> {
    pub kind: Option<&'a str>,
    pub data: Option<&'a [u8]>,
    pub slave_data: Option<&'a [u8]>,
}

/// `nla_parse_nested_deprecated(linkinfo, IFLA_INFO_MAX, tb[IFLA_LINKINFO],
/// ifla_info_policy)`: the kind (`NLA_STRING`), data and slave data of a
/// request. Linux takes `IFLA_INFO_SLAVE_KIND` and does not look at it.
pub fn parse_linkinfo(raw: &[u8]) -> Result<LinkInfoReq<'_>, i32> {
    let mut info = LinkInfoReq::default();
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
                info.kind = Some(core::str::from_utf8(&payload[..end]).map_err(|_| 22)?);
            }
            IFLA_INFO_DATA | IFLA_INFO_SLAVE_DATA => {
                if !payload.is_empty() && payload.len() < 4 {
                    return Err(34);
                }
                if ty == IFLA_INFO_DATA {
                    info.data = Some(payload);
                } else {
                    info.slave_data = Some(payload);
                }
            }
            _ => {}
        }
        off += (len + 3) & !3;
    }
    Ok(info)
}
