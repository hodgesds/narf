// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Userspace stack-daemon attach protocol — Stage-4 structural
//! shape.
//!
//! Spec: `net/specification/spec.md` (Stage-4: userspace stack-
//! daemon attach protocol, admin cap flow). In the NARF model the
//! TCP/IP stack itself lives in a user-mode daemon; the kernel
//! only moves frames through cap-gated rings and publishes
//! per-interface admin handles.
//!
//! Protocol shapes pinned here:
//! - `StackAttach` — the slow-path bootstrap request the user
//!   daemon submits to claim an interface. Carries
//!   `Cap<NetIface, Write>` + the daemon's own identity.
//! - `StackAttachReply` — kernel response with an `AdminCap` +
//!   the pair of rings (RX consumer + TX producer) already
//!   installed.
//! - `AdminCap` marker type — `Cap<AdminCap, Invoke>` is the
//!   authority to set link state / MTU / MAC on the attached
//!   interface.
//!
//! The public attach path resolves the presented interface cap against the
//! driver registry before binding the daemon. A future userspace ABI opcode
//! still needs per-task cap-table resolution before it can expose this path.

use crate::tcb_map::TcbMap;
use alloc::string::String;
use alloc::sync::Arc;

use narf_capabilities::{Cap, CapKind, CapType, Invoke, Write};

use crate::bypass::xdp::XdpSocket;
use crate::{Interface, NetIface};

const ENOBUFS: i32 = 105;
#[path = "stack_child.rs"]
mod child;
pub use child::retirement::ControlRetirement;
#[cfg(feature = "kernel-test")]
#[path = "stack_identity_tests.rs"]
mod identity_tests;
#[path = "stack_metadata.rs"]
pub(crate) mod metadata;
#[path = "stack_native.rs"]
mod native;
pub use native::AdminEmissionAuthority;

/// Cap-type marker for per-interface admin authority.
/// `Cap<AdminCap, Invoke>` gates `set_link_up` / `set_mtu` /
/// `set_mac` on the attached interface. Distinct from
/// `Cap<NetIface, Write>` (which is the frame-ring handle) so an
/// audit can tell "may drive this NIC" apart from "may reconfigure
/// this NIC".
#[derive(Copy, Clone, Debug)]
pub struct AdminCap;

impl CapType for AdminCap {
    const KIND: CapKind = CapKind::NetIface;
}

/// Attach request from a userspace stack daemon. The daemon presents
/// prior `Cap<NetIface, Write>` plus the daemon's own
/// `Cap<StackDaemon, Invoke>` identity (the latter is minted at
/// daemon spawn time against `StackInstall`).
#[derive(Copy, Clone, Debug)]
pub struct StackAttach {
    pub iface: Cap<NetIface, Write>,
    pub daemon: Cap<StackDaemon, Invoke>,
}

/// Marker for the stack-daemon identity cap.
#[derive(Copy, Clone, Debug)]
pub struct StackDaemon;

impl CapType for StackDaemon {
    const KIND: CapKind = CapKind::StackInstall;
}

/// Reply the kernel sends back to a successful `StackAttach`.
/// Carries the admin authority the daemon holds for the rest of
/// the interface's lifetime.
#[derive(Clone, Debug)]
pub struct StackAttachReply {
    pub admin: AdminHandle,
}

/// Per-interface administrative authority. The interface name is inseparable
/// from the revocable cap, preventing a valid cap for one NIC from being
/// replayed against another NIC's control plane.
#[derive(Clone, Debug)]
pub struct AdminHandle {
    cap: Cap<AdminCap, Invoke>,
    iface_name: String,
    source: Option<AdminSource>,
}
#[derive(Clone, Debug)]
struct AdminSource {
    attach: StackAttach,
    registration: Option<u64>,
    parent: Option<child::ControlParent>,
}

/// Mint the kernel-held administrative handle for the initial namespace's
/// synthetic loopback device.
///
/// This is intentionally narrower than a stack-daemon attachment: callers
/// can operate only on `lo`, which has ifindex 1 and is always up. The Linux
/// syscall ABI never accepts a serialized admin handle.
pub fn initial_loopback_admin() -> AdminHandle {
    AdminHandle::new(
        Cap::<AdminCap, Invoke>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)"),
        String::from("lo"),
    )
}

/// Kernel-held administrative handles, one per interface name, minted on
/// first use and cached (minting allocates a capability slot, so it must not
/// happen per request). These carry the authority a Linux caller holding
/// CAP_NET_ADMIN over the interface's network namespace exercises through
/// rtnetlink; the netlink layer decides who may use them.
static KERNEL_ADMIN: narf_lib::sync::IrqSafeSpinLock<TcbMap<String, AdminHandle>> =
    narf_lib::sync::IrqSafeSpinLock::new(TcbMap::new());

/// The kernel-held handle for `iface`, or `None` if no such interface exists.
pub fn kernel_admin(iface: &str) -> Option<AdminHandle> {
    if iface != "lo"
        && crate::iface::lookup(iface).is_none()
        && !crate::registry()
            .with_interface(iface, |iface| iface.control_namespace().is_some())
            .unwrap_or(false)
    {
        return None;
    }
    if let Some(handle) = KERNEL_ADMIN.lock().get(iface) {
        return Some(handle.clone());
    }
    let minted = if iface == "lo" {
        initial_loopback_admin()
    } else {
        AdminHandle::new(
            Cap::<AdminCap, Invoke>::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)"),
            String::from(iface),
        )
    };
    Some(
        KERNEL_ADMIN
            .lock()
            .entry(String::from(iface))
            .or_insert(minted)
            .clone(),
    )
}

/// Give up the kernel-held handle of a device that is gone. A later device of
/// its name gets a handle of its own.
pub(crate) fn forget_kernel_admin(iface: &str) {
    let gone = KERNEL_ADMIN.lock().remove(iface);
    if let Some(handle) = gone {
        let _ = narf_capabilities::object_table::release(handle.cap.slot().index);
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AdminIpv4Route {
    pub dst: [u8; 4],
    pub prefix_len: u8,
    pub gateway: Option<crate::route::Gateway>,
    pub preferred_src: Option<[u8; 4]>,
    pub metric: u32,
    pub scope: crate::route::Scope,
    pub table: u32,
    /// `rtm_type`: `RTN_UNICAST`, `RTN_LOCAL`, or one that refuses its packets.
    pub kind: u8,
    /// `rtm_protocol` of the request.
    pub protocol: u8,
    /// `rtm_tos`: the type of service the route is for, 0 for any.
    pub tos: u8,
    /// RTNH_F_ONLINK: the gateway is on the link whatever the routes say.
    pub onlink: bool,
    /// RTA_METRICS.
    pub metrics: crate::route::metrics::Metrics,
}

impl AdminIpv4Route {
    /// The route as it is held, out of `iface`, or of none.
    pub(crate) fn out_of(&self, net_ns_id: u64, iface: String) -> crate::route::FibAlias {
        let route = crate::route::Route {
            net_ns_id,
            dst: crate::route::Ipv4Net {
                addr: crate::ipv4::Ipv4Addr(self.dst),
                prefix_len: self.prefix_len,
            },
            gateway: self.gateway,
            iface,
            src_hint: self.preferred_src.map(crate::ipv4::Ipv4Addr),
            metric: self.metric,
            scope: self.scope,
            table: self.table,
            protocol: self.protocol,
        };
        crate::route::FibAlias {
            tos: self.tos,
            kind: self.kind,
            onlink: self.onlink,
            metrics: self.metrics.into(),
            ..route.into()
        }
    }
}

/// The attributes an RTM_DELROUTE names an IPv4 route of an interface by
/// (`fib_table_delete`). `None`, type 0 and protocol 0 match any.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AdminIpv4RouteKey {
    pub dst: [u8; 4],
    pub prefix_len: u8,
    pub table: u32,
    pub kind: u8,
    pub tos: u8,
    pub metric: Option<u32>,
    pub gateway: Option<crate::route::Gateway>,
    pub protocol: u8,
    pub scope: Option<u8>,
    pub preferred_src: Option<[u8; 4]>,
}

impl AdminIpv4RouteKey {
    pub(crate) fn prefix(&self) -> crate::route::Ipv4Net {
        crate::route::Ipv4Net {
            addr: crate::ipv4::Ipv4Addr(self.dst),
            prefix_len: self.prefix_len,
        }
    }

    /// What it asks of the routes to [`Self::prefix`] out of `iface`, or of any
    /// device.
    pub(crate) fn of_device<'a>(&self, iface: Option<&'a str>) -> crate::route::RouteMatch<'a> {
        crate::route::RouteMatch {
            iface,
            metric: self.metric,
            gateway: self.gateway,
            protocol: self.protocol,
            kind: self.kind,
            tos: self.tos,
            scope: self.scope,
            preferred_src: self.preferred_src.map(crate::ipv4::Ipv4Addr),
            ..Default::default()
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AdminIpv6Route {
    /// `rtm_table` or RTA_TABLE.
    pub table: u32,
    /// `rtm_type`.
    pub kind: u8,
    pub dst: [u8; 16],
    pub prefix_len: u8,
    pub gateway: Option<[u8; 16]>,
    pub metric: u32,
    /// `rtm_protocol` as requested.
    pub protocol: u8,
    /// RTA_PREF, already reduced to a valid preference.
    pub pref: u8,
    /// RTA_METRICS.
    pub metrics: crate::route::metrics::Metrics,
    /// RTA_PREFSRC.
    pub preferred_src: Option<[u8; 16]>,
}

impl AdminIpv6Route {
    /// What the route has besides its next hop, which has the share `weight` of its packets.
    pub(crate) fn share(&self, weight: u16) -> crate::ipv6::route::Share {
        crate::ipv6::route::Share {
            kind: self.kind,
            weight,
            metrics: self.metrics,
            prefsrc: self.preferred_src,
        }
    }

    /// `ip6_route_info_create`: the route as it is held, out of `iface`. No
    /// RTA_PRIORITY is IP6_RT_PRIO_USER, and RTPROT_UNSPEC is RTPROT_BOOT.
    pub(crate) fn out_of(&self, iface: String) -> crate::ipv6::route::Route {
        crate::ipv6::route::Route {
            prefix: self.dst,
            prefix_len: self.prefix_len,
            gateway: self.gateway,
            iface,
            metric: if self.metric == 0 { 1024 } else { self.metric },
            valid_deadline_ns: 0,
            protocol: if self.protocol == 0 {
                crate::ipv6::route::RTPROT_BOOT
            } else {
                self.protocol
            },
            pref: self.pref,
        }
    }
}

/// The attributes an RTM_DELROUTE names an IPv6 route of an interface by
/// (`ip6_route_del`). No gateway, metric 0 and protocol 0 are any.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct AdminIpv6RouteKey {
    pub table: u32,
    pub dst: [u8; 16],
    pub prefix_len: u8,
    pub gateway: Option<[u8; 16]>,
    pub metric: u32,
    pub protocol: u8,
}

impl AdminHandle {
    pub(crate) fn new(cap: Cap<AdminCap, Invoke>, iface_name: String) -> Self {
        Self {
            cap,
            iface_name,
            source: None,
        }
    }

    pub fn iface_name(&self) -> &str {
        &self.iface_name
    }

    pub fn is_live(&self) -> bool {
        self.check_live().is_ok()
    }

    pub fn net_ns_id(&self) -> Result<u64, AdminError> {
        self.check_live()?;
        self.observed_namespace().ok_or(AdminError::NoIface)
    }
    fn observed_namespace(&self) -> Option<u64> {
        if self.iface_name == "lo" {
            return Some(0);
        }
        if let Some(iface) = crate::iface::lookup(&self.iface_name) {
            return Some(iface.net_ns_id);
        }
        crate::registry().with_interface(&self.iface_name, |iface| {
            iface.control_namespace().unwrap_or(0)
        })
    }

    pub fn check_live(&self) -> Result<(), AdminError> {
        self.cap
            .invoke(AdminLiveness(self))
            .map_err(|_| AdminError::AuthorityRevoked)?
            .then_some(())
            .ok_or(AdminError::NoIface)
    }

    /// Invoke the interface/namespace authorization operation at the
    /// control-plane boundary. A stored handle alone is not authority
    /// after revocation or transfer to another network namespace.
    pub fn authorize_interface(&self, name: &str, net_ns_id: u64) -> Result<(), AdminError> {
        let permitted = self
            .cap
            .invoke(AdminContext {
                handle: self,
                name,
                net_ns_id,
                ownership_epoch: None,
            })
            .map_err(|_| AdminError::AuthorityRevoked)?;
        if permitted {
            Ok(())
        } else {
            Err(AdminError::NoIface)
        }
    }

    pub fn set_link(&self, up: bool) -> Result<(), AdminError> {
        if let Some(notice) = self.switch_link(up)? {
            notice.tell();
        }
        Ok(())
    }

    /// `__dev_open` or `__dev_close`: [`Self::set_link`] without the link message and
    /// the notifiers behind it, which are the caller's then.
    pub(crate) fn switch_link(
        &self,
        up: bool,
    ) -> Result<Option<crate::iface::admin::LinkNotice>, AdminError> {
        self.check_live()?;
        // A `lo` that is not registered yet is up like one that is, and
        // systemd's RTM_SETLINK(IFF_UP) has nothing to do.
        if up && self.iface_name == "lo" && crate::iface::lookup("lo").is_none_or(|lo| lo.link_up) {
            return Ok(None);
        }
        if up {
            // `__dev_open` for this handle, after its authority over the
            // device is checked: `netif_device_present` (-ENODEV), then
            // NETDEV_PRE_UP and the driver's fallible `ndo_open`; their
            // errno is the request's and IFF_UP stays clear.
            self.authorize_interface(&self.iface_name, self.net_ns_id()?)?;
            if crate::nic::with_control(&self.iface_name, |d| Ok(d.device_present())) == Ok(false) {
                return Err(AdminError::DeviceError(19));
            }
            crate::iface::admin::dev_pre_open(&self.iface_name).map_err(AdminError::DeviceError)?;
        }
        let r = crate::iface::admin::apply(self, crate::iface::admin::Change::Link(up));
        if up && r.is_err() {
            crate::iface::admin::dev_pre_open_undo(&self.iface_name);
        }
        r
    }

    /// Transfer this interface to a network namespace. The interface-bound
    /// capability is checked immediately before changing ownership.
    pub fn move_to_net_ns(&self, net_ns_id: u64) -> Result<(), AdminError> {
        self.check_live()?;
        crate::iface::dev_change_net_namespace(&self.iface_name, net_ns_id).map_err(|e| match e {
            19 => AdminError::NoIface,
            e => AdminError::DeviceError(e),
        })
    }

    pub fn set_mtu(&self, mtu: u32) -> Result<(), AdminError> {
        self.check_live()?;
        if !(68..=65_535).contains(&mtu) {
            return Err(AdminError::InvalidMtu);
        }
        // `netif_set_mtu_ext` for this handle, after its authority is
        // checked: nothing for an unchanged MTU, else
        // `netif_device_present` (-ENODEV) and NETDEV_PRECHANGEMTU.
        if let Some(dev) = crate::iface::lookup(&self.iface_name).filter(|d| d.mtu != mtu) {
            self.authorize_interface(&self.iface_name, self.net_ns_id()?)?;
            crate::iface::netif_pre_changemtu(&dev).map_err(|e| match e {
                19 => AdminError::NoIface,
                e => AdminError::DeviceError(e),
            })?;
        }
        crate::iface::admin::apply(self, crate::iface::admin::Change::Mtu(mtu)).map(|_| ())
    }

    pub fn set_mac(&self, mac: [u8; 6]) -> Result<(), AdminError> {
        self.check_live()?;
        let dev_type = crate::iface::lookup(&self.iface_name).map(|dev| dev.dev_type);
        if dev_type.is_some_and(|dev_type| !dev_type.has_header) {
            // No `ndo_set_mac_address`: -EOPNOTSUPP.
            return Err(AdminError::DeviceError(95));
        }
        if mac[0] & 1 != 0 || mac == [0; 6] {
            return Err(AdminError::InvalidMac);
        }
        // `netif_set_mac_address` for this handle, after its authority is
        // checked: `netif_device_present` (-ENODEV), NETDEV_PRE_CHANGEADDR.
        if let Some(dev) = crate::iface::lookup(&self.iface_name) {
            self.authorize_interface(&self.iface_name, self.net_ns_id()?)?;
            crate::iface::netif_pre_changeaddr(&dev, mac).map_err(|e| match e {
                19 => AdminError::NoIface,
                e => AdminError::DeviceError(e),
            })?;
        }
        crate::iface::admin::apply(self, crate::iface::admin::Change::Mac(mac)).map(|_| ())
    }

    pub fn add_ipv4(&self, addr: [u8; 4], prefix_len: u8) -> Result<(), AdminError> {
        self.add_ipv4_flags(addr, addr, prefix_len, 0)
    }

    /// [`Self::add_ipv4`] with the request's IFA_F_* flags and `peer`, the other
    /// end of the link (IFA_ADDRESS; `addr` itself where there is none).
    /// IFA_F_NOPREFIXROUTE (0x200) adds the address without the kernel's prefix
    /// route (`fib_add_ifaddr`).
    pub fn add_ipv4_flags(
        &self,
        addr: [u8; 4],
        peer: [u8; 4],
        prefix_len: u8,
        ifa_flags: u32,
    ) -> Result<(), AdminError> {
        self.check_live()?;
        if prefix_len > 32 {
            return Err(AdminError::InvalidPrefix);
        }
        self.validate_ipv4(addr, |known| known.prefix_len == prefix_len)?;
        let memory = crate::ifaddr::addr_memory().map_err(AdminError::DeviceError)?;
        crate::iface::add_peer_addr(&self.iface_name, addr, peer, prefix_len, ifa_flags, memory);
        crate::route::address_added(&self.iface_name);
        Ok(())
    }

    /// `inetaddr_validator_chain` for a new address: not one that another ipvlan
    /// device of the same lower device has. The device keeps one that is `known`.
    fn validate_ipv4(
        &self,
        addr: [u8; 4],
        known: impl Fn(&crate::ifaddr::IfaceAddr) -> bool,
    ) -> Result<(), AdminError> {
        const EADDRINUSE: i32 = 98;
        let own = crate::ifaddr::iface_addrs(&self.iface_name);
        if own.iter().any(|a| a.addr.0 == addr && known(a))
            || !crate::ipvlan::addr4_busy(&self.iface_name, addr)
        {
            return Ok(());
        }
        Err(AdminError::DeviceError(EADDRINUSE))
    }

    /// Set the primary IPv4 binding and its connected route under RTNL.
    pub fn set_primary_ipv4(&self, addr: [u8; 4], prefix_len: u8) -> Result<(), AdminError> {
        let _rtnl = crate::rtnl::rtnl_lock();
        self.check_live()?;
        if prefix_len > 32 {
            return Err(AdminError::InvalidPrefix);
        }
        self.validate_ipv4(addr, |_| true)?;
        let dev = crate::iface::lookup(&self.iface_name).ok_or(AdminError::NoIface)?;
        let memory = crate::ifaddr::addr_memory().map_err(AdminError::DeviceError)?;
        let before = crate::netlink_route::addr4::Snapshot::of(&dev);
        crate::iface::set_primary_ipv4(&dev, addr, prefix_len, memory);
        crate::route::address_added(&self.iface_name);
        crate::netlink_route::addr4::replaced(&dev, &before);
        Ok(())
    }

    /// `devinet_ioctl`, SIOCSIFADDR of 0.0.0.0: the first address of the device goes.
    pub fn clear_primary_ipv4(&self, prefix_len: u8) -> Result<(), AdminError> {
        let _rtnl = crate::rtnl::rtnl_lock();
        let dev = crate::iface::lookup(&self.iface_name).ok_or(AdminError::NoIface)?;
        let before = crate::netlink_route::addr4::Snapshot::of(&dev);
        self.del_ipv4(dev.ipv4, prefix_len)?;
        crate::netlink_route::addr4::replaced(&dev, &before);
        Ok(())
    }

    pub fn del_ipv4(&self, addr: [u8; 4], prefix_len: u8) -> Result<(), AdminError> {
        self.check_live()?;
        if prefix_len > 32 {
            return Err(AdminError::InvalidPrefix);
        }
        crate::iface::del_addr(&self.iface_name, addr, prefix_len);
        Ok(())
    }

    /// Configure an address, which is tentative until duplicate address
    /// detection ends, and the on-link route to its prefix, as `config` asks.
    pub fn add_ipv6(
        &self,
        addr: [u8; 16],
        prefix_len: u8,
        config: crate::ipv6::addrs::Ifa6Config,
    ) -> Result<(), AdminError> {
        self.check_live()?;
        if prefix_len > 128 {
            return Err(AdminError::InvalidPrefix);
        }
        let Some(iface) = crate::iface::lookup(&self.iface_name) else {
            return Err(AdminError::NoIface);
        };
        let (net_ns_id, name) = (iface.net_ns_id, self.iface_name.as_str());
        // `ipv6_find_idev`: the groups are reported anew.
        crate::ipv6::conf::may_have_addresses(net_ns_id, name).map_err(AdminError::DeviceError)?;
        if iface.link_up {
            crate::ipv6::mcast::up(net_ns_id, name);
        }
        let known = crate::ipv6::addrs::find_in(net_ns_id, &addr, Some(name)).is_some();
        let add = || {
            // `inet6addr_validator_chain`, for a new address: EADDRINUSE.
            if !known && crate::ipvlan::addr6_busy(name, addr) {
                return Err(98);
            }
            crate::ipv6::addrs::configure_in(net_ns_id, name, addr, prefix_len, config)
        };
        let added = if known {
            add()
        } else {
            crate::ipv6::mcast::add_address(net_ns_id, name, &addr, config.flags, add)
        };
        added.map_err(AdminError::DeviceError)
    }

    pub fn del_ipv6(&self, addr: [u8; 16], prefix_len: u8) -> Result<(), AdminError> {
        self.check_live()?;
        if prefix_len > 128 {
            return Err(AdminError::InvalidPrefix);
        }
        crate::ipv6::addrs::remove(&self.iface_name, &addr);
        if let Some(iface) = crate::iface::lookup(&self.iface_name) {
            crate::ipv6::mcast::end_address(iface.net_ns_id, &self.iface_name, &addr);
        }
        Ok(())
    }

    /// Add a route as an RTM_NEWROUTE with the flags `nlflags` (NLM_F_CREATE,
    /// NLM_F_EXCL, NLM_F_REPLACE, NLM_F_APPEND) does. What the table refuses is
    /// [`AdminError::DeviceError`] with its errno (`fib_table_insert`). Only
    /// with `any_iface`, which is for CAP_NET_ADMIN over the namespace, does
    /// NLM_F_REPLACE take away a route out of another interface.
    ///
    /// Returns the message for the listeners (`rtmsg_fib`), which is the caller's to
    /// send. There is none if the very same route is there already.
    pub fn add_ipv4_route(
        &self,
        route: AdminIpv4Route,
        nlflags: u16,
        any_iface: bool,
    ) -> Result<Option<crate::netlink_route::RouteEvent>, AdminError> {
        self.check_live()?;
        if route.prefix_len > 32 {
            return Err(AdminError::InvalidPrefix);
        }
        let iface = crate::iface::lookup(&self.iface_name).ok_or(AdminError::NoIface)?;
        let alias = crate::route::FibAlias {
            // `fib_check_nh`.
            linkdown: iface.no_carrier(),
            ..route.out_of(iface.net_ns_id, self.iface_name.clone())
        };
        let event = crate::netlink_route::insert_ipv4_route(alias, nlflags, any_iface)
            .map_err(AdminError::DeviceError)?;
        crate::route::recheck_device(&iface);
        Ok(event)
    }

    /// `fib_table_delete` on this interface: remove the first route that `key`
    /// names. Returns the message for the listeners, which is the caller's to send, or
    /// `None` when there was no such route.
    pub fn del_ipv4_route(
        &self,
        key: AdminIpv4RouteKey,
    ) -> Result<Option<crate::netlink_route::RouteEvent>, AdminError> {
        self.check_live()?;
        if key.prefix_len > 32 {
            return Err(AdminError::InvalidPrefix);
        }
        let iface = crate::iface::lookup(&self.iface_name).ok_or(AdminError::NoIface)?;
        let gone = crate::route::take_matching_in(
            iface.net_ns_id,
            key.prefix(),
            key.table,
            crate::route::RouteMatch {
                // Others lead out of other interfaces too.
                single: true,
                ..key.of_device(Some(&self.iface_name))
            },
        );
        Ok(gone.map(|gone| crate::netlink_route::ipv4_route_deleted(&gone)))
    }

    /// Add a route as an RTM_NEWROUTE with the flags `nlflags` does
    /// (`fib6_add_rt2node`). Errors and `any_iface` are as for
    /// [`Self::add_ipv4_route`]. Returns the message for the listeners
    /// (`inet6_rt_notify`), which is the caller's to send.
    pub fn add_ipv6_route(
        &self,
        route: AdminIpv6Route,
        nlflags: u16,
        any_iface: bool,
    ) -> Result<crate::netlink_route::RouteEvent, AdminError> {
        self.check_live()?;
        if route.prefix_len > 128 {
            return Err(AdminError::InvalidPrefix);
        }
        let iface = crate::iface::lookup(&self.iface_name).ok_or(AdminError::NoIface)?;
        let new = route.out_of(self.iface_name.clone());
        let share = route.share(1);
        let (net_ns_id, table) = (iface.net_ns_id, route.table);
        let added =
            crate::ipv6::route::insert_share_in(net_ns_id, table, share, new, nlflags, any_iface)
                .map_err(AdminError::DeviceError)?;
        Ok(crate::netlink_route::ipv6_route_added(net_ns_id, &added))
    }

    /// `ip6_route_del` on this interface: remove the first route that `key`
    /// names, and those that share its packets if `key` names no gateway, out
    /// of other interfaces too with `any_iface`. Returns the message for the listeners,
    /// which is the caller's to send, or `None` when there was no such route.
    pub fn del_ipv6_route(
        &self,
        key: AdminIpv6RouteKey,
        any_iface: bool,
    ) -> Result<Option<crate::netlink_route::RouteEvent>, AdminError> {
        self.check_live()?;
        if key.prefix_len > 128 {
            return Err(AdminError::InvalidPrefix);
        }
        let iface = crate::iface::lookup(&self.iface_name).ok_or(AdminError::NoIface)?;
        let which = crate::ipv6::route::RouteKey {
            table: key.table,
            prefix: key.dst,
            prefix_len: key.prefix_len,
            iface: Some(&self.iface_name),
            gateway: key.gateway,
            metric: key.metric,
            protocol: key.protocol,
        };
        let net_ns_id = iface.net_ns_id;
        let gone = crate::ipv6::route::take_in(net_ns_id, &which, any_iface);
        Ok(gone.map(|gone| crate::netlink_route::ipv6_route_deleted(net_ns_id, &gone)))
    }

    /// `neigh_add` for IPv4: the neighbour `ip`, one that `lasts` until it is taken away.
    pub fn set_ipv4_neighbor(
        &self,
        ip: [u8; 4],
        mac: [u8; 6],
        lasts: bool,
    ) -> Result<(), AdminError> {
        self.check_live()?;
        if mac == [0; 6] || mac[0] & 1 != 0 {
            return Err(AdminError::InvalidMac);
        }
        // `neigh_add` updates the device's entry in `arp_tbl`, the table the
        // stack resolves with, and releases what was queued on it.
        let net_ns_id = self.net_ns_id()?;
        if lasts {
            crate::arp_cache::insert_permanent(&self.iface_name, ip, mac);
        } else {
            let old = crate::arp_cache::get_entry(&self.iface_name, ip);
            if old.is_some_and(|old| old.is_permanent()) {
                crate::arp_cache::remove(&self.iface_name, ip);
            }
            if !crate::arp_cache::enter(&self.iface_name, ip, mac) {
                return Err(AdminError::DeviceError(ENOBUFS));
            }
        }
        crate::tcp_stack::neigh_resolved(net_ns_id, &self.iface_name, ip, mac);
        Ok(())
    }

    pub fn del_ipv4_neighbor(&self, ip: [u8; 4]) -> Result<(), AdminError> {
        self.check_live()?;
        crate::arp_cache::remove(&self.iface_name, ip);
        Ok(())
    }

    /// `neigh_add` for IPv6: the neighbour `ip`, one that `lasts` until it is taken away.
    pub fn set_ipv6_neighbor(
        &self,
        ip: [u8; 16],
        mac: Option<[u8; 6]>,
        state: crate::ipv6::ndp::NeighState,
        is_router: bool,
        lasts: bool,
    ) -> Result<(), AdminError> {
        self.check_live()?;
        if mac.is_some_and(|mac| mac == [0; 6] || mac[0] & 1 != 0) {
            return Err(AdminError::InvalidMac);
        }
        let entry = crate::ipv6::ndp::Neigh {
            iface: self.iface_name.clone(),
            ip,
            mac,
            state,
            is_router,
            deadline_ns: 0,
        };
        if !crate::ipv6::ndp::enter_in(self.net_ns_id()?, entry, lasts) {
            return Err(AdminError::DeviceError(ENOBUFS));
        }
        Ok(())
    }

    pub fn del_ipv6_neighbor(&self, ip: [u8; 16]) -> Result<(), AdminError> {
        self.check_live()?;
        crate::ipv6::ndp::neigh_remove(&self.iface_name, &ip);
        Ok(())
    }
}

struct AdminContext<'a> {
    handle: &'a AdminHandle,
    name: &'a str,
    net_ns_id: u64,
    ownership_epoch: Option<u64>,
}
impl narf_capabilities::CapOp<AdminCap, Invoke> for AdminContext<'_> {
    type Output = bool;
    fn execute(self, _: &Cap<AdminCap, Invoke>) -> Result<bool, narf_capabilities::CapError> {
        if self.handle.iface_name() != self.name {
            return Ok(false);
        }
        if let Some(source) = self.handle.source.as_ref() {
            source.attach.daemon.invoke(DelegatedAdminIdentity {
                source,
                name: self.name,
                namespace: Some(self.net_ns_id),
                ownership_epoch: self.ownership_epoch,
            })
        } else {
            // Kernel namespace/name handles retain their existing scope.
            Ok(self.handle.observed_namespace() == Some(self.net_ns_id))
        }
    }
}
struct AdminLiveness<'a>(&'a AdminHandle);
impl narf_capabilities::CapOp<AdminCap, Invoke> for AdminLiveness<'_> {
    type Output = bool;
    fn execute(self, _: &Cap<AdminCap, Invoke>) -> Result<bool, narf_capabilities::CapError> {
        match self.0.source.as_ref() {
            Some(source) => source.attach.daemon.invoke(DelegatedAdminIdentity {
                source,
                name: self.0.iface_name(),
                namespace: None,
                ownership_epoch: None,
            }),
            None => Ok(true),
        }
    }
}
#[derive(Clone, Copy)]
struct DelegatedAdminIdentity<'a> {
    source: &'a AdminSource,
    name: &'a str,
    namespace: Option<u64>,
    ownership_epoch: Option<u64>,
}
impl narf_capabilities::CapOp<StackDaemon, Invoke> for DelegatedAdminIdentity<'_> {
    type Output = bool;
    fn execute(self, _: &Cap<StackDaemon, Invoke>) -> Result<bool, narf_capabilities::CapError> {
        if self
            .source
            .parent
            .as_ref()
            .is_some_and(|parent| !parent.current())
        {
            return Ok(false);
        }
        self.source.attach.iface.invoke(self)
    }
}
impl narf_capabilities::CapOp<NetIface, Write> for DelegatedAdminIdentity<'_> {
    type Output = bool;
    fn execute(self, cap: &Cap<NetIface, Write>) -> Result<bool, narf_capabilities::CapError> {
        Ok(crate::registry()
            .with_interface_for_handle(cap, |iface| {
                if iface.name() != self.name {
                    return false;
                }
                if let Some(namespace) = iface.control_namespace() {
                    self.source.registration.is_none()
                        && crate::iface::registration_matches(self.name, None, None)
                        && self.namespace.is_none_or(|expected| expected == namespace)
                } else {
                    crate::iface::registration_owner_matches(
                        self.name,
                        self.source.registration,
                        self.namespace,
                        self.ownership_epoch,
                    )
                }
            })
            .unwrap_or(false))
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AdminError {
    /// Positive Linux errno from the device's hardware control callback, or
    /// from the routing table.
    DeviceError(i32),
    AuthorityRevoked,
    NoIface,
    InvalidMtu,
    InvalidMac,
    InvalidPrefix,
}

/// Errors that can surface during attach.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AttachError {
    DaemonCapRevoked,
    IfaceCapRevoked,
    /// The interface cap is live but was not minted for a registered entry.
    IfaceMismatch,
    InterfaceBusy,
}

/// Attach a stack daemon to `iface`. Verifies both caps, registers
/// the daemon's pre-created XDP socket as the whole-NIC owner of
/// the iface in the bypass classifier, and returns a fresh
/// AdminCap.
///
/// `socket` is the XdpSocket the daemon built earlier via
/// `XdpSocket::create(umem)` (so the daemon already holds the
/// user-side halves of the four rings). After this call returns,
/// every inbound frame from `iface_object` is routed to the daemon's
/// RX ring via the classifier and the kernel TCP/IP stack sees
/// nothing from that iface.
pub fn attach(
    req: &StackAttach,
    iface_object: &dyn Interface,
    socket: Arc<XdpSocket>,
) -> Result<StackAttachReply, AttachError> {
    crate::bypass::daemon_attach::attach(req, iface_object, socket)
}

/// Attach using the canonical driver registry. The presented interface cap
/// must be the exact handle retained beside the selected interface object.
pub fn attach_registered(
    req: &StackAttach,
    socket: Arc<XdpSocket>,
) -> Result<StackAttachReply, AttachError> {
    req.iface
        .check_live()
        .map_err(|_| AttachError::IfaceCapRevoked)?;
    crate::registry()
        .with_interface_for_handle(&req.iface, |iface| attach(req, iface, socket))
        .ok_or(AttachError::IfaceMismatch)?
}

/// Delegate control of a registered interface without attaching its frame
/// path to an XDP stack. Wireless supplicants need administration while the
/// existing IP stack continues to receive traffic. Both presented grants
/// must remain live for the resulting handle's lifetime.
pub fn control_registered(req: &StackAttach) -> Result<StackAttachReply, AttachError> {
    req.daemon
        .invoke(ControlGrant(*req))
        .map_err(|_| AttachError::DaemonCapRevoked)?
}
struct ControlGrant(StackAttach);
impl narf_capabilities::CapOp<StackDaemon, Invoke> for ControlGrant {
    type Output = Result<StackAttachReply, AttachError>;
    fn execute(
        self,
        _: &Cap<StackDaemon, Invoke>,
    ) -> Result<Self::Output, narf_capabilities::CapError> {
        Ok(match self.0.iface.invoke(InterfaceControl(self.0)) {
            Ok(Some(reply)) => Ok(reply),
            Ok(None) => Err(AttachError::IfaceMismatch),
            Err(_) => Err(AttachError::IfaceCapRevoked),
        })
    }
}
struct InterfaceControl(StackAttach);
impl narf_capabilities::CapOp<NetIface, Write> for InterfaceControl {
    type Output = Option<StackAttachReply>;
    fn execute(
        self,
        cap: &Cap<NetIface, Write>,
    ) -> Result<Self::Output, narf_capabilities::CapError> {
        Ok(crate::registry()
            .with_interface_for_handle(cap, |iface| {
                let registration = crate::iface::registration_identity(iface.name());
                if registration == Some(0) {
                    return None;
                }
                Some(StackAttachReply {
                    admin: AdminHandle {
                        cap: Cap::<AdminCap, Invoke>::bootstrap_with(&crate::creator::creator())
                            .expect("creator-gated mint (#1538)"),
                        iface_name: String::from(iface.name()),
                        source: Some(AdminSource {
                            attach: self.0,
                            registration,
                            parent: None,
                        }),
                    },
                })
            })
            .flatten())
    }
}
