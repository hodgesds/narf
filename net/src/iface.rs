// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Lightweight per-interface registry used by the kernel-side TCP
//! stack. NIC drivers register a `(mac, send_fn)` pair at probe
//! time; the stack uses the registered iface to push outbound
//! Ethernet frames and to learn the local MAC for ARP.
//!
//! Stage-1: single global iface keyed by name. Multi-NIC routing
//! lands when a real consumer needs it.

use crate::tcb_map::TcbMap;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use narf_lib::tcb_arena::{TcbArc, TcbBox, TcbString, TcbVec, TcbWeak};
use narf_lib::tcb_map::TcbChunks;

use narf_io::pool::DmaPool;
use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock, Roomy};

use crate::obj_memory::ObjMemory;
use crate::route::metrics::PacketMetrics;

pub use crate::txq::TxSkbInfo;

#[path = "iface_admin.rs"]
pub(crate) mod admin;
#[path = "iface_attrs.rs"]
pub mod attrs;
#[path = "iface_boot_names.rs"]
mod boot_names;
#[path = "iface_type.rs"]
mod dev_type;
#[path = "iface_driver_setup.rs"]
mod driver_setup;
#[path = "iface_flags.rs"]
pub mod flags;
#[path = "iface_index.rs"]
mod index;
#[path = "iface_link_settings.rs"]
mod link_settings;
#[path = "iface_linkwatch.rs"]
mod linkwatch;
#[path = "iface_monitor.rs"]
mod monitor;
#[path = "iface_names.rs"]
mod names;
#[path = "iface_rename.rs"]
mod rename;
#[path = "iface_walk.rs"]
pub(crate) mod walk;
pub use admin::{set_open_stop_target, OpenStopEvent, OpenStopTarget};
pub use dev_type::{
    change_dev_type, dev_change_carrier, set_change_carrier, set_dev_type, set_mac_address,
    ChangeCarrierFn, DevType, ARPHRD_NONE,
};
pub use driver_setup::DriverSetup;
pub use index::{lookup_port, lookup_uid, port_of, redirect_port, stable_ifindex, uid_of, DevUid};
pub use link_settings::{link_settings, LinkSettings};
pub use linkwatch::{linkwatch_run_queue, linkwatch_sync_dev};
pub use monitor::{
    begin_monitor_rx, enable_monitor_tx, end_monitor_rx, monitor_rx_current, on_monitor_frame_from,
    set_link_layer, LinkLayer, MonitorRxToken, MonitorTxFn,
};
pub(crate) use names::{check_move, check_room, exit_pattern, meta_of};
pub use names::{
    dev_get_by_name, dev_valid_name, ifname_attr, ifname_in, ifname_of, keep_name, key_by_name,
    KeptName, IFNAMSIZ,
};
pub use rename::dev_change_name;
pub(crate) use rename::NET_NAME_USER;

/// Function pointer the driver supplies to send a single Ethernet frame.
/// `meta` carries the per-frame transmit offloads the stack is requesting
/// (L4 checksum, TSO, VLAN); a driver that advertises no offloads in
/// [`crate::Interface::offloads`] receives [`crate::TxMeta::plain`] and
/// ignores the argument. Returns Ok on enqueue, Err on driver failure.
pub type SendFn = fn(&[u8], crate::TxMeta) -> Result<(), ()>;

/// Send hook with an opaque kernel-owned context value. Loadable drivers use
/// this form because one permanent in-tree trampoline must dispatch to many
/// independently unloadable module/device instances.
pub type SendCtxFn = fn(u64, &[u8], crate::TxMeta) -> Result<(), ()>;

/// Send hook that also receives the skb fields the stack carries with the
/// frame (`skb->priority`, the recorded RX queue): what an upper device
/// whose `ndo_start_xmit` reads them needs (the VLAN egress priority map,
/// MACsec passing them to the real device). Installed with
/// [`set_send_info`].
pub type SendInfoCtxFn = fn(u64, &[u8], crate::TxMeta, TxSkbInfo) -> Result<(), ()>;

#[derive(Copy, Clone, Debug)]
enum SendDispatch {
    Plain(SendFn),
    Context { cookie: u64, send: SendCtxFn },
    ContextInfo { cookie: u64, send: SendInfoCtxFn },
}

impl SendDispatch {
    fn call(self, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
        self.call_info(frame, meta, TxSkbInfo::default())
    }
    /// `ndo_start_xmit` with the skb's fields; the plain hooks ignore them.
    /// The hooks with a context value are also those of the devices that
    /// transmit on another device, whose nesting is limited
    /// (`dev_xmit_recursion`): past the limit the frame is refused.
    fn call_info(self, frame: &[u8], meta: crate::TxMeta, info: TxSkbInfo) -> Result<(), ()> {
        let _nested = match self {
            Self::Plain(_) => None,
            Self::Context { .. } | Self::ContextInfo { .. } => {
                Some(crate::softnet::XmitRecursion::enter().ok_or(())?)
            }
        };
        match self {
            Self::Plain(send) => send(frame, meta),
            Self::Context { cookie, send } => send(cookie, frame, meta),
            Self::ContextInfo { cookie, send } => send(cookie, frame, meta, info),
        }
    }
}

/// `ndo_open` / `ndo_stop`: called with the interface name and its new
/// administrative state on every `IFF_UP` transition [`set_link_state`]
/// makes (`dev_open` / `dev_close`), with the registry lock released and
/// before the NETDEV_UP / NETDEV_DOWN notification. It runs in the caller's
/// context (an `RTM_NEWLINK` / `SIOCSIFFLAGS` syscall, an initcall) and must
/// not block: a driver whose open is asynchronous records the request,
/// completes it from its own task, and brings the interface back down with
/// [`set_link_state`] when the open fails.
pub type OpenStopFn = fn(&str, bool);

/// A fallible `ndo_open` / `ndo_stop` ([`set_ndo_open_stop`]): called with
/// the interface name and `true` before `IFF_UP` is committed (Linux
/// `__dev_open`: after `NETDEV_PRE_UP`, with the registry locks released);
/// an `Err` (positive errno) leaves the device down and is what
/// `ip link set up` / `SIOCSIFFLAGS` return. Called with `false` after
/// `NETDEV_GOING_DOWN` of a close (`__dev_close_many`), its result ignored
/// as Linux ignores `ndo_stop`'s. Like [`OpenStopFn`] it runs in the
/// caller's context and must not `block_on`; unlike it, the open must have
/// finished (or failed) when it returns.
pub type NdoOpenStopFn = fn(&str, bool) -> Result<(), i32>;

/// Hardware configuration applied before registry metadata is committed.
/// Calls run without the registry lock. Drivers must reject unsupported
/// changes before touching hardware; an error leaves metadata unchanged.
#[derive(Clone, Debug)]
pub struct DeviceConfig {
    pub mac: [u8; 6],
    pub mtu: u32,
    pub promiscuous: bool,
    pub all_multicast: bool,
    /// Every multicast group that the stack listens to is among them, those of IPv4 and
    /// IPv6 that sockets join as well.
    pub addresses: Vec<HwAddr>,
}

pub trait DeviceControl: core::fmt::Debug + Send + Sync {
    fn configure(&self, config: &DeviceConfig) -> Result<(), i32>;
    /// Whether [`Self::configure`] changes other devices, which needs
    /// `rtnl_lock`. The MTU and address setters then take it before the
    /// transaction starts. A receive mode is configured without it, from the
    /// receive path or with a lock held, so `configure` must not wait for it
    /// (see [`crate::rx_mode`]). One that changes while the device is being
    /// configured is kept and passed on later.
    fn configures_under_rtnl(&self) -> bool {
        false
    }
    /// `IFF_UNICAST_FLT`: [`Self::configure`] lets the unicast addresses of
    /// [`DeviceConfig::addresses`] through too. A device that cannot is asked to
    /// be promiscuous while it has any (`__dev_set_rx_mode`'s `uc_promisc`).
    fn unicast_filter(&self) -> bool {
        false
    }
    /// The address the device has after a successful [`Self::configure`]:
    /// the requested one, except where `ndo_set_mac_address` reports success
    /// and leaves `dev_addr` alone (`bond_set_mac_address` with
    /// `fail_over_mac`).
    fn committed_mac(&self, requested: [u8; 6]) -> [u8; 6] {
        requested
    }
    fn nic(&self) -> Option<&dyn crate::nic::NicControl> {
        None
    }
}

#[derive(Debug)]
struct Control {
    ops: TcbArc<dyn DeviceControl>,
    busy: core::sync::atomic::AtomicBool,
}

struct ControlGuard(TcbArc<Control>);
impl Drop for ControlGuard {
    fn drop(&mut self) {
        self.0
            .busy
            .store(false, core::sync::atomic::Ordering::Release);
    }
}

/// Zero-copy transmit hook (P-F). A driver that opts in via
/// [`enable_zero_copy_tx`] supplies this: it takes ownership of a
/// [`crate::Frame`] the stack built directly into a DMA buffer drawn from the
/// interface's TX pool, DMAs that buffer with no copy, and recycles it back to
/// the pool (via [`tx_release`]) on completion. Returns Ok on enqueue, Err on
/// driver failure (the buffer is still the driver's to recycle on Err).
pub type SendFrameFn = fn(crate::Frame, crate::TxMeta) -> Result<(), ()>;
pub type SendFrameCtxFn = fn(u64, crate::Frame, crate::TxMeta) -> Result<(), ()>;

/// Queue-local DMA pools behind a zero-copy interface. Selection happens once
/// at frame construction; the selected queue is carried in [`crate::Frame`]
/// through the driver's completion path. This keeps the data path off a
/// shared recycler lock when an interface exposes multiple TX queues.
#[derive(Debug)]
struct TxPoolSet {
    pools: TcbVec<TcbArc<DmaPool>>,
    next: AtomicUsize,
    /// True when the driver has dedicated forwarder cores and wants TCP flows
    /// pinned to one queue. Shared-core drivers keep the cheaper RR policy.
    flow_affine: bool,
}

impl TxPoolSet {
    fn new(pools: Vec<TcbArc<DmaPool>>, flow_affine: bool) -> Option<Self> {
        (!pools.is_empty() && pools.len() <= u16::MAX as usize + 1).then_some(Self {
            pools: pools.into_iter().collect(),
            next: AtomicUsize::new(0),
            flow_affine,
        })
    }

    fn acquire_pool(&self) -> Option<(u16, &TcbArc<DmaPool>)> {
        let len = self.pools.len();
        let queue = self.next.fetch_add(1, Ordering::Relaxed) % len;
        self.acquire_pool_on(queue)
    }

    fn acquire_ipv4_flow(
        &self,
        src: [u8; 4],
        dst: [u8; 4],
        src_port: u16,
        dst_port: u16,
    ) -> Option<(u16, &TcbArc<DmaPool>)> {
        if !self.flow_affine {
            return self.acquire_pool();
        }
        let queue = crate::ipv4_flow_queue(src, dst, src_port, dst_port, self.pools.len());
        self.acquire_pool_on(queue)
    }

    fn acquire_pool_on(&self, queue: usize) -> Option<(u16, &TcbArc<DmaPool>)> {
        Some((queue as u16, self.pools.get(queue)?))
    }

    fn pool(&self, queue: u16) -> Option<TcbArc<DmaPool>> {
        self.pools.get(queue as usize).cloned()
    }
}

/// Duplex state reported by a physical driver. `None` in snapshots means the
/// driver has no authoritative link-mode sample.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LinkDuplex {
    Half,
    Full,
}

#[derive(Clone, Debug)]
pub struct NetIfaceEntry {
    /// What the kernel calls the device: unique in the machine, and the same for
    /// as long as the device is registered. It is the key of everything that is
    /// kept for a device. A program never sees it: see [`Self::ifname`].
    pub name: String,
    /// `dev->name`: what programs call the device in its network namespace.
    pub ifname: Arc<str>,
    pub mac: [u8; 6],
    pub link_layer: LinkLayer,
    /// Binding generation for devices whose link representation can change.
    pub packet_generation: u64,
    /// Nonzero identity epoch for retained interface operations; zero means exhausted.
    pub ownership_epoch: u64,
    // Immutable for this registration, distinct from administrative/RX epochs.
    registration_epoch: u64,
    native_lifetime: crate::native_emission::ProviderLifetime,
    monitor_epoch: u64,
    /// Radiotap injection hook of one capture generation.
    monitor_tx: Option<monitor::MonitorTx>,
    pub send: SendFn,
    send_context: Option<(u64, SendCtxFn)>,
    /// [`SendInfoCtxFn`] hook, preferred over the others when set.
    send_info: Option<(u64, SendInfoCtxFn)>,
    /// The interface's primary IPv4 address (the stack's source address),
    /// `0.0.0.0` while it has none. [`add_addr`] / [`del_addr`] keep it on
    /// the first address configured, as Linux's primary `ifa_list` entry.
    pub ipv4: [u8; 4],
    /// Default gateway recorded by the in-kernel DHCP client / static config.
    pub gateway: [u8; 4],
    pub mtu: u32,
    /// Administratively up (IFF_UP). Physical carrier is tracked separately.
    pub link_up: bool,
    /// The driver's `ndo_open` / `ndo_stop` ([`set_open_stop`]); `None` for
    /// a device that is always running.
    pub open_stop: Option<OpenStopFn>,
    /// The driver's fallible `ndo_open` / `ndo_stop` ([`set_ndo_open_stop`]).
    pub(crate) ndo_open_stop: Option<NdoOpenStopFn>,
    control: Option<TcbArc<Control>>,
    open_stop_target: Option<Arc<dyn OpenStopTarget>>,
    /// Owning network namespace. Zero is the initial namespace.
    pub net_ns_id: u64,
    /// `dev->ifindex`: the number of the device in its network namespace
    /// (`dev_index_reserve`), where `lo` is 1 and the rest take the next unused
    /// one. Another namespace has another device of the same number, so the kernel
    /// keeps [`Self::uid`] of a device, not this. It changes only when the device
    /// moves to a namespace that has a device of its number.
    pub ifindex: u32,
    /// The kernel's own number of the device: unique in the machine and the same
    /// for as long as the device is registered.
    pub uid: DevUid,
    /// What `ETHTOOL_GDRVINFO` reports: the driver's Linux name (`e1000`,
    /// `virtio_net`), its version string if it sets one (else the kernel
    /// release is reported), and the parent device's name (the PCI address).
    /// Empty `driver` = no driver info (Linux answers -EOPNOTSUPP).
    pub driver: &'static str,
    pub driver_version: Option<&'static str>,
    /// Linux `ETHTOOL_GDRVINFO` firmware version (`"%x:%x"` of NVM image +
    /// PHY firmware for igc). `None` leaves the field blank.
    pub fw_version: Option<String>,
    pub bus_info: String,
    /// What kind of link it is ([`set_dev_type`]).
    pub(crate) dev_type: DevType,
    /// `ndo_change_carrier` ([`set_change_carrier`]).
    change_carrier: Option<(u64, ChangeCarrierFn)>,
    /// `dev->promiscuity`: references taken by `dev_set_promiscuity`.
    pub promiscuity: u32,
    /// `dev->allmulti`: references taken by `dev_set_allmulti`.
    pub allmulti: u32,
    pub(crate) dev_flags: flags::DevFlags,
    /// `dev->mc` / `dev->uc`: hardware addresses added by `dev_mc_add` /
    /// `dev_uc_add`, each with its reference count.
    pub hw_addrs: TcbChunks<HwAddr>,
    /// Linux net-device metadata owned by the control plane rather than by
    /// sysfs.  Values are initialized with `register_netdevice` semantics and
    /// snapshots render this state verbatim.
    pub name_assign_type: u8,
    pub addr_assign_type: u8,
    pub dev_id: u32,
    pub dev_port: u32,
    pub link_mode: u8,
    pub netdev_group: u32,
    pub dormant: bool,
    pub testing: bool,
    /// `dev->ifalias`: any bytes but NUL.
    pub ifalias: Vec<u8>,
    pub tx_queue_len: u32,
    pub gro_flush_timeout_ns: u64,
    pub napi_defer_hard_irqs: u32,
    pub proto_down: bool,
    pub threaded: bool,
    /// Physical carrier/link-mode state, distinct from administrative
    /// `link_up` (IFF_UP). Drivers update it from hardware observations.
    pub carrier: bool,
    /// The driver has reported carrier at least once. Until then the
    /// device counts as having carrier for the link watch (Linux's
    /// `__LINK_STATE_NOCARRIER` starts clear).
    pub carrier_known: bool,
    /// Whether others are still to be told of its carrier.
    pub(crate) link_watch: linkwatch::LinkWatch,
    pub carrier_changes: u32,
    pub carrier_up_count: u32,
    pub carrier_down_count: u32,
    pub speed_mbps: Option<u32>,
    pub duplex: Option<LinkDuplex>,
    /// Transceiver/module presence, when the driver reports it
    /// (issue #791 / #867): `Some(true)` = a module is seated, even
    /// when the link is down; `Some(false)` = an empty cage;
    /// `None` = the family reports no media state. Unlike
    /// speed/duplex it is NOT cleared on carrier-down — a seated
    /// SFP+ with no link is still seated, which is exactly the
    /// distinction the carrier-down sample must preserve.
    pub media_available: Option<bool>,
    /// Raw firmware PHY-type code, when the driver reports one
    /// (issue #791 / #867). The code is family-defined — for i40e
    /// it is the AQ `get_link_status` phy_type byte
    /// (`I40E_PHY_TYPE_*`); the decoded name rides in
    /// [`Self::phy_type_name`].
    pub phy_type: Option<u8>,
    /// Decoded PHY-type name, when the driver reports one (issue
    /// #867). Family-defined, always a `&'static str` from that
    /// family's sourced table — for i40e the `I40E_PHY_TYPE_*`
    /// suffix (`"SFI"`, `"10GBASE_SR"`). Other families publish
    /// their own table's names as they gain decodes, `None` until
    /// then. Like `phy_type` it survives carrier-down and clears
    /// with an empty cage, so no name is ever reported for a
    /// module that is no longer seated. Rtnetlink/sysfs surfacing
    /// of the media fields is still open (see #867): the fields
    /// exist so a consumer can read them, no sysfs/rtnetlink file
    /// renders them yet.
    pub phy_type_name: Option<&'static str>,
    /// Authoritative software-path counters shared by sysfs, procfs, and
    /// rtnetlink. Driver-specific error paths can add to these through the
    /// accounting helpers below as they gain detailed hardware reporting.
    pub stats: IfaceCounterSnapshot,
    /// Frames, bytes and multicast frames received through [`RxBatch`],
    /// counted per CPU (Linux `dev->tstats`); readers add them to `stats`.
    rx_counters: Arc<RxCounters>,
    /// Transmit/receive offloads the driver's send path honors. Default is
    /// none; a driver that implements offloads calls [`set_offloads`] after
    /// [`register`]. The stack consults this to decide whether to request a
    /// checksum/TSO offload via [`crate::TxMeta`] instead of doing the work
    /// in software.
    pub offloads: crate::OffloadCapabilities,
    pub(crate) offload_hardware: crate::OffloadCapabilities,
    pub(crate) feature_wanted: Option<u64>,
    pub(crate) gro_supported: bool,
    /// Driver-owned toggleable feature bits (Linux `hw_features` beyond
    /// the frame-contract offloads; `NETIF_F_*_BIT` numbering), published
    /// with [`set_hw_features`].
    pub(crate) driver_hw_features: u64,
    /// The active subset of `driver_hw_features` (Linux `dev->features`).
    pub(crate) driver_features: u64,
    /// Linux `dev->ethtool->rss_indir_user_size`: the user-set entries of
    /// the default RSS indirection table, 0 while it is the driver's
    /// default (`netif_is_rxfh_configured`), see `ethtool`.
    pub(crate) rss_indir_user_size: u32,
    /// Registered VLAN ids (Linux `vlan_info` vid list): `(proto, vid,
    /// refcount)`, see [`vlan_vid_add`].
    pub(crate) vlan_vids: TcbChunks<(u16, u16, u32)>,
    /// The offloaded root `mqprio` qdisc and its handle (Linux
    /// `mqprio_sched`), see [`mqprio`].
    pub(crate) mqprio: Option<TcbBox<(crate::nic::Mqprio, u32)>>,
    /// Whether this interface opts into the kernel stack's software GRO stage.
    /// This is deliberately per-interface: one GRO-capable driver must not
    /// change receive semantics for another driver's poll loop.
    pub software_gro: bool,
    /// Zero-copy TX hook (P-F): `Some` once the driver opts in via
    /// [`enable_zero_copy_tx`]. When set, the stack builds egress frames
    /// directly into a buffer from `tx_pools` and hands ownership here instead
    /// of copying a slice through [`send`]. `None` ⇒ the classic copy path.
    pub send_frame: Option<SendFrameFn>,
    /// The driver's transmit-queue contract ([`crate::txq::TxBackpressure`]).
    /// `None` ⇒ every transmit uses the plain hooks and a full ring drops.
    pub tx_backpressure: Option<TcbArc<dyn crate::txq::TxBackpressure>>,
    send_frame_context: Option<(u64, SendFrameCtxFn)>,
    /// Queue-local recycling pools backing zero-copy TX (`Some` iff
    /// `send_frame` is). The stack chooses a pool once in [`tx_acquire`] and
    /// records that queue in the returned frame; the driver returns the buffer
    /// to the same queue at completion. `Arc` lets a snapshot hold the set
    /// without re-looking-up the registry.
    tx_pools: Option<TcbArc<TxPoolSet>>,
    /// Bytes of head-room the stack leaves before the Ethernet frame in a
    /// zero-copy TX buffer, for a device header the driver writes in front
    /// (virtio-net's 12-byte header). 0 for a device that DMAs from offset 0
    /// (e1000). [`tx_acquire`] returns a `Frame` whose payload starts after it.
    pub tx_headroom: usize,
    /// The device counts its own packets and bytes (Linux
    /// `NETDEV_PCPU_STAT_TSTATS`: `dev_sw_netstats_{rx,tx}_add`), so the
    /// core's per-frame accounting skips it ([`set_sw_netstats`]).
    pub(crate) sw_netstats: bool,
    /// User space asked for the device and gave its name ([`Claim::User`]).
    requested: bool,
    /// `alloc_netdev_mqs` allocates with GFP_KERNEL_ACCOUNT. `None` for the
    /// device of a driver.
    _memory: Option<TcbBox<ObjMemory>>,
}

/// What a device takes, its counters for each CPU included.
const DEVICE_MEMORY: usize = size_of::<NetIfaceEntry>()
    + size_of::<RxCounters>()
    + narf_lib::sysctl::ipv4_conf::DEVICE_MEMORY
    + crate::igmp::DEVICE_MEMORY
    + crate::ipv6::conf::DEVICE_MEMORY;

/// What the network keeps for a namespace from its start: its `lo`, and what IPv4 and IPv6
/// have.
pub(crate) const NAMESPACE_MEMORY: usize = size_of::<NamespaceLoopbackEntry>()
    + size_of::<RxCounters>()
    + narf_lib::sysctl::ipv4_conf::NAMESPACE_MEMORY
    + crate::igmp::DEVICE_MEMORY
    + crate::ipv6::conf::NAMESPACE_MEMORY;

/// Have `register` make the device of a [`Claim::User`], which is charged to the
/// cgroup of the task that asked for it (`ENOMEM`). Not part of
/// [`register_inner`], which is on the kernel's deepest call path.
#[inline(never)]
fn register_charged(
    register: impl FnOnce() -> Result<String, (String, i32)>,
) -> Result<String, i32> {
    let memory = ObjMemory::take(DEVICE_MEMORY, narf_lib::errno::ENOMEM as i32)?;
    let memory = TcbBox::new(memory);
    let name = register().map_err(|(_, errno)| errno)?;
    if let Some(entry) = IFACES
        .lock()
        .as_mut()
        .and_then(|ifaces| ifaces.iter_mut().find(|entry| entry.name == name))
    {
        entry._memory = Some(memory);
    }
    Ok(name)
}

impl NetIfaceEntry {
    /// `strscpy(dev->name, name, IFNAMSIZ)`.
    fn set_ifname(&mut self, ifname: &str) {
        if *self.ifname != *ifname {
            self.ifname = Arc::from(ifname);
            self.stats.name = String::from(ifname);
        }
    }

    /// Permanently close old native emission identities before publishing
    /// a metadata change. Notify only after every provider lock is gone.
    fn retire_native(&mut self) -> crate::native_emission::Retirement {
        let old = core::mem::take(&mut self.native_lifetime);
        old.retire()
    }
}

/// One `netdev_hw_addr` on a device's multicast or unicast list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HwAddr {
    pub addr: [u8; 6],
    pub unicast: bool,
    pub refcount: u32,
}

/// Record `ETHTOOL_GDRVINFO` data for interface `name` (see
/// [`NetIfaceEntry::driver`]). Drivers call this right after [`register`],
/// or pass driver metadata atomically to [`register_with_driver`].
pub fn set_driver_info(
    name: &str,
    driver: &'static str,
    driver_version: Option<&'static str>,
    bus_info: String,
) {
    let changed = {
        let mut g = IFACES.lock();
        if let Some(entry) = g
            .as_mut()
            .and_then(|ifaces| ifaces.iter_mut().find(|entry| entry.name == name))
        {
            let changed = entry.driver != driver
                || entry.driver_version != driver_version
                || entry.bus_info != bus_info;
            entry.driver = driver;
            entry.driver_version = driver_version;
            entry.bus_info = String::from(bus_info.as_str());
            changed
        } else {
            false
        }
    };
    if changed {
        net_sysfs_notify(NetSysfsEvent::Updated(name));
    }
}

/// Record the firmware version `ETHTOOL_GDRVINFO` reports for `name`.
/// A driver calls this after [`set_driver_info`] when it can read a
/// firmware version; unset means the field is left blank.
pub fn set_driver_fw_version(name: &str, fw_version: String) {
    if let Some(entry) = IFACES
        .lock()
        .as_mut()
        .and_then(|ifaces| ifaces.iter_mut().find(|entry| entry.name == name))
    {
        entry.fw_version = Some(String::from(fw_version.as_str()));
    }
}

/// Firmware version recorded by [`set_driver_fw_version`], if any.
pub fn driver_fw_version(name: &str) -> Option<String> {
    let g = IFACES.lock();
    g.as_ref()?
        .iter()
        .find(|entry| entry.name == name)?
        .fw_version
        .clone()
}

/// Record the transmit/receive offloads interface `name`'s send path honors.
/// A driver calls this right after [`register`] when it implements checksum /
/// TSO / VLAN offload; the stack then requests them via [`crate::TxMeta`]
/// instead of doing the work in software.
pub fn set_offloads(name: &str, offloads: crate::OffloadCapabilities) {
    let _stack = crate::crossing::into_stack();
    let changed = IFACES
        .lock()
        .as_mut()
        .and_then(|ifaces| ifaces.iter_mut().find(|entry| entry.name == name))
        .and_then(|entry| {
            let before = crate::ethtool::features::active_bits(entry);
            entry.offload_hardware = offloads;
            crate::ethtool::features::apply(entry);
            (crate::ethtool::features::active_bits(entry) != before).then(|| snapshot(entry))
        });
    // `netdev_update_features` → `netdev_features_change`.
    if let Some(dev) = changed {
        crate::netdev_notifier::call_netdevice_notifiers(
            crate::netdev_notifier::NETDEV_FEAT_CHANGE,
            &dev,
        );
    }
}

/// Install interface `name`'s `ndo_open` / `ndo_stop` ([`OpenStopFn`]).
/// A driver calls this right after [`register`]; registration starts with
/// none. Returns `false` when `name` is not registered.
pub fn set_open_stop(name: &str, hook: OpenStopFn) -> bool {
    let mut g = IFACES.lock();
    let Some(entry) = g
        .as_mut()
        .and_then(|ifaces| ifaces.iter_mut().find(|entry| entry.name == name))
    else {
        return false;
    };
    entry.open_stop = Some(hook);
    entry.ndo_open_stop = None;
    entry.open_stop_target = None;
    true
}

/// Install interface `name`'s fallible `ndo_open` / `ndo_stop`
/// ([`NdoOpenStopFn`]) in place of any other open/stop hook. A driver calls
/// this right after [`register`]. Returns `false` when `name` is not
/// registered.
pub fn set_ndo_open_stop(name: &str, hook: NdoOpenStopFn) -> bool {
    let mut g = IFACES.lock();
    let Some(entry) = g
        .as_mut()
        .and_then(|ifaces| ifaces.iter_mut().find(|entry| entry.name == name))
    else {
        return false;
    };
    entry.ndo_open_stop = Some(hook);
    entry.open_stop = None;
    entry.open_stop_target = None;
    true
}

/// Enable or disable software GRO for one registered interface.
///
/// Drivers opt in only when their RX path flushes GRO at poll completion.
/// Returns `false` when `name` is not registered.
pub fn set_software_gro(name: &str, enabled: bool) -> bool {
    let mut g = IFACES.lock();
    let Some(entry) = g
        .as_mut()
        .and_then(|ifaces| ifaces.iter_mut().find(|entry| entry.name == name))
    else {
        return false;
    };
    entry.gro_supported |= enabled;
    entry.software_gro = enabled;
    if let Some(wanted) = &mut entry.feature_wanted {
        if enabled {
            *wanted |= 1 << 14;
        } else {
            *wanted &= !(1 << 14);
        }
    }
    true
}

/// Publish a driver's toggleable feature bits (Linux probe-time
/// `ndev->hw_features`) and the initially active subset (`ndev->features`),
/// in `NETIF_F_*_BIT` numbering (the ethtool feature-string index). The
/// frame-contract offloads (checksum, VLAN insert, TSO, GRO) keep coming
/// from [`set_offloads`] / [`set_software_gro`]; bits here add the
/// driver-only features (LRO, RXHASH, NTUPLE, HW_VLAN_CTAG_FILTER/RX,
/// HW_TC, MACSEC, ...). Changes then reach the driver through
/// `NicControl::fix_features` / `set_features`. Returns `false` when `name`
/// is not registered.
pub fn set_hw_features(name: &str, hw_features: u64, features: u64) -> bool {
    let mut g = IFACES.lock();
    let Some(entry) = g
        .as_mut()
        .and_then(|ifaces| ifaces.iter_mut().find(|entry| entry.name == name))
    else {
        return false;
    };
    let before = crate::ethtool::features::active_bits(entry);
    entry.driver_hw_features = hw_features;
    entry.driver_features = features & hw_features;
    crate::ethtool::features::apply(entry);
    let changed = (crate::ethtool::features::active_bits(entry) != before).then(|| snapshot(entry));
    drop(g);
    // `netdev_update_features` → `netdev_features_change`.
    if let Some(dev) = changed {
        crate::netdev_notifier::call_netdevice_notifiers(
            crate::netdev_notifier::NETDEV_FEAT_CHANGE,
            &dev,
        );
    }
    true
}

/// The active feature bitmap (Linux `dev->features`, first 64 bits).
pub fn active_features(name: &str) -> Option<u64> {
    crate::ethtool::features::snapshot(name)
        .ok()
        .map(|(_, _, a)| a)
}

/// The offloaded root `mqprio` qdisc on `name` (the configuration the
/// driver accepted in `NicControl::setup_tc_mqprio`) and its handle.
pub fn mqprio(name: &str) -> Option<(crate::nic::Mqprio, u32)> {
    IFACES
        .lock()
        .as_ref()
        .and_then(|v| v.iter().find(|e| e.name == name))
        .and_then(|e| e.mqprio.as_deref().copied())
}
pub(crate) fn set_mqprio(name: &str, value: Option<(crate::nic::Mqprio, u32)>) -> bool {
    let mut g = IFACES.lock();
    let Some(entry) = g
        .as_mut()
        .and_then(|v| v.iter_mut().find(|e| e.name == name))
    else {
        return false;
    };
    entry.mqprio = value.map(TcbBox::new);
    true
}

/// Linux `ETH_P_8021Q` / `ETH_P_8021AD` VLAN protocols.
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_8021AD: u16 = 0x88a8;

/// Linux `vlan_hw_filter_capable`: the device filters `proto` in hardware
/// now (`NETIF_F_HW_VLAN_CTAG_FILTER` bit 9 / `STAG_FILTER` bit 47 active).
pub(crate) fn vlan_filter_active(active: u64, proto: u16) -> bool {
    match proto {
        ETH_P_8021Q => active & (1 << 9) != 0,
        ETH_P_8021AD => active & (1 << 47) != 0,
        _ => false,
    }
}

/// Linux `vlan_add_rx_filter_info`: nothing to do while the device does
/// not filter `proto` in hardware (`vlan_hw_filter_capable`, here
/// `filter`); -ENODEV while it is not present (`netif_device_present`,
/// [`crate::nic::NicControl::device_present`]); else
/// `ndo_vlan_rx_add_vid`.
fn vlan_add_rx_filter_info(name: &str, filter: bool, proto: u16, vid: u16) -> Result<(), i32> {
    if !filter {
        return Ok(());
    }
    crate::nic::with_control(name, |d| {
        if !d.device_present() {
            return Err(19);
        }
        d.vlan_rx_add_vid(proto, vid)
    })
}

/// Linux `vlan_kill_rx_filter_info`: as [`vlan_add_rx_filter_info`] for
/// `ndo_vlan_rx_kill_vid`.
fn vlan_kill_rx_filter_info(name: &str, filter: bool, proto: u16, vid: u16) -> Result<(), i32> {
    if !filter {
        return Ok(());
    }
    crate::nic::with_control(name, |d| {
        if !d.device_present() {
            return Err(19);
        }
        d.vlan_rx_kill_vid(proto, vid)
    })
}

/// Linux `vlan_vid_add(dev, proto, vid)`: register VLAN membership. The
/// first reference to a `(proto, vid)` runs `vlan_add_rx_filter_info`
/// (the driver's `NicControl::vlan_rx_add_vid` when the matching filter
/// feature is active, -ENODEV while the device is not present); its error
/// is returned and nothing is recorded. Later references only count.
/// NARF has no 802.1Q sub-interfaces yet, so the in-tree callers are the
/// admin up/down path (VID 0, as the 8021q module does on NETDEV_UP /
/// NETDEV_DOWN) and in-kernel users; a future VLAN device calls this on
/// creation. -EINVAL for `vid >= 4096`, -ENODEV for an unknown interface.
pub fn vlan_vid_add(name: &str, proto: u16, vid: u16) -> Result<(), i32> {
    if vid >= 4096 {
        return Err(22);
    }
    let filter = {
        let mut g = IFACES.lock();
        let entry = g
            .as_mut()
            .and_then(|v| v.iter_mut().find(|e| e.name == name))
            .ok_or(19)?;
        if let Some(slot) = entry
            .vlan_vids
            .iter_mut()
            .find(|(p, v, _)| *p == proto && *v == vid)
        {
            slot.2 += 1;
            return Ok(());
        }
        vlan_filter_active(crate::ethtool::features::active_bits(entry), proto)
    };
    vlan_add_rx_filter_info(name, filter, proto, vid)?;
    let mut g = IFACES.lock();
    let entry = g
        .as_mut()
        .and_then(|v| v.iter_mut().find(|e| e.name == name))
        .ok_or(19)?;
    match entry
        .vlan_vids
        .iter_mut()
        .find(|(p, v, _)| *p == proto && *v == vid)
    {
        Some(slot) => slot.2 += 1,
        None => entry.vlan_vids.push((proto, vid, 1)),
    }
    Ok(())
}

/// Linux `vlan_vid_del`: drop one reference; the last one runs
/// `vlan_kill_rx_filter_info` (the driver's `NicControl::vlan_rx_kill_vid`
/// while the filter feature is active and the device present; its error
/// is not propagated, as in `__vlan_vid_del`) and forgets the VID.
/// -ENOENT when the `(proto, vid)` is not registered (Linux returns
/// silently).
pub fn vlan_vid_del(name: &str, proto: u16, vid: u16) -> Result<(), i32> {
    let filter = {
        let mut g = IFACES.lock();
        let entry = g
            .as_mut()
            .and_then(|v| v.iter_mut().find(|e| e.name == name))
            .ok_or(19)?;
        let i = entry
            .vlan_vids
            .iter()
            .position(|(p, v, _)| *p == proto && *v == vid)
            .ok_or(2)?;
        entry.vlan_vids[i].2 -= 1;
        if entry.vlan_vids[i].2 != 0 {
            return Ok(());
        }
        entry.vlan_vids.remove(i);
        vlan_filter_active(crate::ethtool::features::active_bits(entry), proto)
    };
    let _ = vlan_kill_rx_filter_info(name, filter, proto, vid);
    Ok(())
}

/// The registered `(proto, vid)` pairs, in registration order (Linux's
/// `vlan_info->vid_list` is the reverse: `__vlan_vid_add` puts each new
/// VID at its head with `list_add`).
pub fn vlan_vids(name: &str) -> Vec<(u16, u16)> {
    listed_of(
        |e| e.name == name,
        |e| &e.vlan_vids,
        |(proto, vid, _)| (*proto, *vid),
    )
}

/// Linux `vlan_get_rx_{c,s}tag_filter_info` / `vlan_drop_rx_*_filter_info`
/// (`vlan_filter_push_vids` / `vlan_filter_drop_vids`), walking `vid_list`
/// from its head, newest VID first. After the filter feature for `proto`
/// turned on, each VID goes through `vlan_add_rx_filter_info`; the first
/// error kills the VIDs already pushed, most recent first
/// (`list_for_each_entry_continue_reverse`), and is returned. After it
/// turned off, each goes through `vlan_kill_rx_filter_info`, errors
/// ignored. Membership itself is unchanged.
pub(crate) fn vlan_filter_sync(name: &str, proto: u16, on: bool) -> Result<(), i32> {
    let vids: Vec<u16> = vlan_vids(name)
        .into_iter()
        .rev()
        .filter(|(p, _)| *p == proto)
        .map(|(_, v)| v)
        .collect();
    if !on {
        for vid in vids {
            let _ = vlan_kill_rx_filter_info(name, true, proto, vid);
        }
        return Ok(());
    }
    for (i, vid) in vids.iter().enumerate() {
        if let Err(e) = vlan_add_rx_filter_info(name, true, proto, *vid) {
            for pushed in vids[..i].iter().rev() {
                let _ = vlan_kill_rx_filter_info(name, true, proto, *pushed);
            }
            return Err(e);
        }
    }
    Ok(())
}

/// 8021q `vlan_device_event` NETDEV_UP / NETDEV_DOWN: VID 0 joins a
/// CTAG-filtering device's table when it comes up and leaves on down.
pub(crate) fn vlan_link_event(name: &str, up: bool) {
    if up {
        if active_features(name).is_some_and(|a| vlan_filter_active(a, ETH_P_8021Q)) {
            let _ = vlan_vid_add(name, ETH_P_8021Q, 0);
        }
    } else if vlan_vids(name).contains(&(ETH_P_8021Q, 0)) {
        let _ = vlan_vid_del(name, ETH_P_8021Q, 0);
    }
}

pub(crate) fn with_features<T>(
    name: &str,
    f: impl FnOnce(&mut NetIfaceEntry) -> T,
) -> Result<T, i32> {
    let mut g = IFACES.lock();
    let entry = g
        .as_mut()
        .and_then(|entries| entries.iter_mut().find(|e| e.name == name))
        .ok_or(19)?;
    Ok(f(entry))
}

/// Opt an interface into zero-copy TX (P-F) with an iface-owned recycling pool
/// of `cap` buffers of `buf_len` bytes and no head-room — the shape for a
/// driver (e1000) whose TX is synchronous and recycles via [`tx_release`]. The
/// driver supplies a [`SendFrameFn`] that DMAs a handed-in [`crate::Frame`]
/// directly. Called at probe, after [`register`].
///
/// This generic pool has no requester, so in `IommuMode::PerDomain` it
/// cannot allocate and this is a no-op (the regular send path stays in
/// charge); a translated driver must build its own
/// `DmaPool::new_for(device, ..)` and use [`enable_zero_copy_tx_pool`].
pub fn enable_zero_copy_tx(name: &str, send_frame: SendFrameFn, buf_len: usize, cap: usize) {
    use narf_lib::id::DomainId;
    if narf_io::iommu::mode() == narf_io::iommu::IommuMode::PerDomain {
        return;
    }
    let pool = TcbArc::new(DmaPool::new(buf_len, DomainId::DRIVER_0, cap));
    // Queue setup is the only place this generic pool may allocate. The
    // packet path below uses `try_acquire`, so an empty pool falls back to the
    // driver's regular send path instead of allocating in a hot poll.
    let _ = pool.prefill(cap);
    enable_zero_copy_tx_pool(name, send_frame, pool, 0);
}

/// Opt an interface into zero-copy TX sharing a driver-provided `pool` and
/// reserving `headroom` bytes before the frame — the shape for a driver
/// (virtio-net) whose TX is async and which recycles completed buffers into
/// its *own* pool. Sharing that pool means the stack's [`tx_acquire`] draws
/// from, and the driver's reaper returns to, one free-list; `headroom` leaves
/// room for the device header the driver writes in front of the frame. After
/// this the stack builds egress frames into pool buffers and hands ownership
/// to `send_frame` instead of copying a slice through [`send`].
pub fn enable_zero_copy_tx_pool(
    name: &str,
    send_frame: SendFrameFn,
    pool: TcbArc<DmaPool>,
    headroom: usize,
) {
    enable_zero_copy_tx_pools(name, send_frame, alloc::vec![pool], headroom);
}

/// Opt an interface into zero-copy TX with one recycler per hardware TX queue.
/// The stack round-robins its build-buffer selection once, records the chosen
/// queue in [`crate::Frame`], and the driver submits/recycles on that same
/// queue. Each pool must already be prepared and prefilled during driver
/// bring-up; this function never allocates packet buffers.
pub fn enable_zero_copy_tx_pools(
    name: &str,
    send_frame: SendFrameFn,
    pools: Vec<TcbArc<DmaPool>>,
    headroom: usize,
) {
    enable_zero_copy_tx_pools_with_affinity(name, send_frame, pools, headroom, false);
}

/// As [`enable_zero_copy_tx_pools`], with explicit TCP flow-affinity policy.
/// Enable affinity only when each queue's forwarder owns a core; otherwise
/// round-robin avoids needless hashing on a shared worker core.
pub fn enable_zero_copy_tx_pools_with_affinity(
    name: &str,
    send_frame: SendFrameFn,
    pools: Vec<TcbArc<DmaPool>>,
    headroom: usize,
    flow_affine: bool,
) {
    let _stack = crate::crossing::into_stack();
    let Some(pools) = TxPoolSet::new(pools, flow_affine).map(TcbArc::new) else {
        return;
    };
    if let Some(entry) = IFACES
        .lock()
        .as_mut()
        .and_then(|ifaces| ifaces.iter_mut().find(|entry| entry.name == name))
    {
        entry.send_frame = Some(send_frame);
        entry.send_frame_context = None;
        entry.tx_pools = Some(pools);
        entry.tx_headroom = headroom;
    }
}

/// Owned-frame dispatch retaining a device cookie for multi-controller drivers.
pub fn enable_zero_copy_tx_context(
    name: &str,
    cookie: u64,
    send: SendFrameCtxFn,
    pools: Vec<TcbArc<DmaPool>>,
    headroom: usize,
    flow_affine: bool,
) {
    fn placeholder(_: crate::Frame, _: crate::TxMeta) -> Result<(), ()> {
        Err(())
    }
    enable_zero_copy_tx_pools_with_affinity(name, placeholder, pools, headroom, flow_affine);
    if let Some(e) = IFACES
        .lock()
        .as_mut()
        .and_then(|v| v.iter_mut().find(|e| e.name == name))
    {
        e.send_frame_context = Some((cookie, send));
    }
}

/// Acquire a TX build buffer from `name`'s zero-copy pool, wrapped as a
/// [`crate::Frame`] of exactly `len` payload bytes starting after the iface's
/// head-room, for the stack to build into. Returns `None` — so the caller
/// falls back to the classic copy path — when the iface has not opted into
/// zero-copy TX, when `headroom + len` exceeds the pool's buffer size (e.g. a
/// TSO super-frame larger than the pool buffer), or when no prefilled buffer
/// is available. The packet path deliberately does not allocate a replacement;
/// queue setup/refill owns that slow path.
pub fn tx_acquire(name: &str, len: usize) -> Option<crate::Frame> {
    lookup(name)?.tx_acquire(len)
}

/// Return a completed TX buffer to `name`'s zero-copy pool for reuse. The
/// driver calls this from its [`SendFrameFn`] once the device is done with the
/// buffer (synchronous drivers: immediately; async: on TX completion). A
/// buffer for an iface that is no longer zero-copy simply drops (frees).
pub fn tx_release(name: &str, buf: narf_io::DmaBuffer) {
    tx_release_on(name, 0, buf);
}

/// Return a completed TX buffer to the queue-local zero-copy pool from which
/// it was acquired. A stale or invalid queue deliberately drops the buffer
/// rather than placing it on an unrelated queue's recycler.
pub fn tx_release_on(name: &str, queue: u16, buf: narf_io::DmaBuffer) {
    let pool = {
        let g = IFACES.lock();
        g.as_ref()
            .and_then(|v| v.iter().find(|entry| entry.name == name))
            .and_then(|entry| entry.tx_pools.as_ref())
            .and_then(|pools| pools.pool(queue))
    };
    if let Some(pool) = pool {
        pool.release(buf);
    }
}

/// `ETHTOOL_GDRVINFO` data for `name`: `(driver, version, bus_info)`, or
/// `None` when the device has none (`lo`).
pub fn driver_info(name: &str) -> Option<(&'static str, Option<&'static str>, String)> {
    let g = IFACES.lock();
    let entry = g.as_ref()?.iter().find(|entry| entry.name == name)?;
    (!entry.driver.is_empty()).then(|| (entry.driver, entry.driver_version, entry.bus_info.clone()))
}

/// A name that is kept for the registration of a driver, or a name and a number for
/// a device that is about to move there.
#[derive(Debug)]
struct Reserved {
    /// [`NetIfaceEntry::name`] of the device.
    key: TcbString,
    /// The network namespace that the device is or will be in.
    net_ns_id: u64,
    /// [`NetIfaceEntry::ifname`] of the device there.
    name: TcbString,
    /// User space gave the name to a device it asked the driver for
    /// ([`keep_name`]).
    requested: bool,
    /// [`NetIfaceEntry::ifindex`] of a device that is about to move there.
    ifindex: Option<u32>,
}

/// Names handed out by [`reserve_name`] and [`keep_name`] that are not
/// registered yet. They count as taken (`netdev_name_in_use`).
static RESERVED: IrqSafeSpinLock<TcbVec<Reserved>> = IrqSafeSpinLock::new(TcbVec::new());

/// Allocate a device name before registration. The name stays reserved until registered.
pub fn reserve_name(pattern: &str) -> &'static str {
    reserve_device_name(pattern, None)
}

/// Reserve the name of a frame-ring Ethernet port using its probe-time MAC.
pub fn reserve_ethernet_name(mac: [u8; 6]) -> &'static str {
    reserve_device_name("eth%d", Some(mac))
}

fn reserve_device_name(pattern: &str, mac: Option<[u8; 6]>) -> &'static str {
    let g = IFACES.lock();
    let entries = g.as_deref().unwrap_or(&[]);
    let mut reserved = RESERVED.lock();
    let (key, name) = names::reserve(entries, &reserved, pattern, mac);
    reserved.push(Reserved {
        key: TcbString::copy_from_str(&key),
        net_ns_id: 0,
        name: TcbString::copy_from_str(&name),
        requested: false,
        ifindex: None,
    });
    alloc::boxed::Box::leak(key.into_boxed_str())
}

/// Give back a name of [`reserve_name`] / [`reserve_ethernet_name`] whose
/// device never registered (its probe failed): the number is free again. A
/// name that is registered, not reserved, or kept for user space ([`keep_name`])
/// is left alone.
pub fn release_reserved_name(name: &str) {
    RESERVED
        .lock()
        .retain(|held| held.key != name || held.requested);
}

/// Interfaces retired by [`retire_for_rebind`]: their exact names stay
/// reserved and their entries (ifindex, userspace configuration, counters)
/// are restored when the same name registers again.
static RETIRED: IrqSafeSpinLock<TcbVec<NetIfaceEntry>> = IrqSafeSpinLock::new(TcbVec::new());

/// Retire a registered interface so a later driver generation can rebind
/// the same netdev (a firmware/driver recovery that Linux performs without
/// unregistering the `net_device`, e.g. mac80211 `ieee80211_restart_hw`).
/// Atomically with the removal, the exact name is reserved (no `wlan%d`
/// allocation can take it) and the entry is kept; the next [`register`] /
/// [`register_with_context`] of that name restores its ifindex, admin
/// state, addresses, MTU, namespace and counters, exactly as an in-place
/// re-registration does; IPv4 bindings, UDP sockets and ARP work are kept.
/// The old generation's send hook and cookie are dropped with the entry.
/// Returns false when `name` is not registered.
pub fn retire_for_rebind(name: &str) -> bool {
    let _capture = monitor::PUBLISH.lock();
    let mut g = IFACES.lock();
    let Some(entries) = g.as_mut() else {
        return false;
    };
    let Some(at) = entries.iter().position(|entry| entry.name == name) else {
        return false;
    };
    let native = entries[at].retire_native();
    let mut entry = entries.remove(at);
    let retired_snapshot = snapshot(&entry);
    entry.monitor_epoch = 0;
    if entry.link_layer == LinkLayer::Ieee80211Radiotap {
        monitor::carrier(&mut entry, false);
    }
    {
        let mut reserved = RESERVED.lock();
        if !reserved.iter().any(|held| held.key == name) {
            reserved.push(Reserved {
                key: TcbString::copy_from_str(name),
                net_ns_id: entry.net_ns_id,
                name: TcbString::copy_from_str(&entry.ifname),
                requested: false,
                ifindex: None,
            });
        }
    }
    let mut retired = RETIRED.lock();
    retired.retain(|old| old.name != name);
    retired.push(entry);
    drop(retired);
    drop(g);
    monitor::invalidate(&retired_snapshot);
    drop(_capture);
    native.notify();
    // The netdev persists across the rebind, so its IPv4 binding, UDP
    // sockets and ARP work are kept (unlike `unregister`).
    true
}

/// Claim the name of an interface retired by [`retire_for_rebind`] for a new
/// driver generation: returns it (still reserved until registered) when it
/// is retired and not registered, else `None` (the caller then allocates a
/// fresh name, e.g. `reserve_name("wlan%d")`).
pub fn rebind_name(name: &str) -> Option<&'static str> {
    let g = IFACES.lock();
    let registered = g
        .as_deref()
        .is_some_and(|entries| entries.iter().any(|entry| entry.name == name));
    let retired = RETIRED.lock().iter().any(|entry| entry.name == name);
    let reserved = RESERVED.lock().iter().any(|held| held.key == name);
    drop(g);
    (!registered && retired && reserved)
        .then(|| &*alloc::boxed::Box::leak(String::from(name).into_boxed_str()))
}

/// [`register`] for a driver that keeps its device name for the kernel's
/// lifetime: returns it as a `&'static str`.
pub fn register_static(pattern: &str, mac: [u8; 6], send: SendFn) -> &'static str {
    alloc::boxed::Box::leak(register(pattern, mac, send).into_boxed_str())
}

/// Hook into procfs for publishing an interface's `net.ipv4.conf.<dev>.*`
/// keys. Installed by `frame::cross_crate_init`, because `narf-net` cannot
/// see `narf-filesystem` — the same seam the `/proc/net/*` renderers use,
/// pointing the other way: here the net stack notifies procfs rather than
/// procfs pulling a snapshot.
///
/// Zero means nothing is installed, which is the normal state in unit tests
/// and before procfs is up. Registration is then simply skipped; the
/// per-interface values still live in `narf_lib::sysctl` and the datapath
/// still honours them, so only the /proc files are missing.
/// Re-registering a name refreshes its keys rather than duplicating them, and
/// they go with the device (`devinet_sysctl_unregister`).
static DEV_CONF_HOOK: AtomicUsize = AtomicUsize::new(0);

/// `fn(iface_name, v6, present)` — publish the conf keys that an interface has for IPv4, or
/// for IPv6, or remove them.
pub type DevConfFn = fn(&str, bool, bool);

/// Install the procfs registration hook. Idempotent.
pub fn install_dev_conf_hook(hook: DevConfFn) {
    DEV_CONF_HOOK.store(hook as usize, Ordering::Release);
}

/// `fn(name)`: whether device `name` belongs to a registered wiphy.
pub type WirelessDevFn = fn(&str) -> bool;
static WIRELESS_DEV_HOOK: IrqSafeSpinLock<Option<WirelessDevFn>> = IrqSafeSpinLock::new(None);

/// Install the wireless layer's answer to [`is_wireless`]. Idempotent.
pub fn install_wireless_dev_hook(hook: WirelessDevFn) {
    *WIRELESS_DEV_HOOK.lock() = Some(hook);
}

/// `dev->ieee80211_ptr`: a wiphy owns device `name`.
pub(crate) fn is_wireless(name: &str) -> bool {
    let hook = *WIRELESS_DEV_HOOK.lock();
    hook.is_some_and(|owns| owns(name))
        || lookup(name).is_some_and(|dev| dev.link_layer == LinkLayer::Ieee80211Radiotap)
}

/// Sysfs publication event for post-boot interface lifecycle transitions, with the
/// [`sysfs_key`] of the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetSysfsEvent<'a> {
    Added(&'a str),
    Updated(&'a str),
    Removed(&'a str),
}

/// `fn(event)` — synchronize `/sys/class/net/<dev>` after `IFACES` changes.
pub type NetSysfsFn = fn(NetSysfsEvent<'_>);

static NET_SYSFS_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Install the sysfs interface synchronization hook. Idempotent.
pub fn install_net_sysfs_hook(hook: NetSysfsFn) {
    NET_SYSFS_HOOK.store(hook as usize, Ordering::Release);
}

#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn swap_net_sysfs_hook(hook: usize) -> usize {
    NET_SYSFS_HOOK.swap(hook, Ordering::AcqRel)
}

pub(crate) fn net_sysfs_notify(event: NetSysfsEvent<'_>) {
    let _stack = crate::crossing::into_stack();
    match event {
        // It gets the device once the driver is through with it.
        NetSysfsEvent::Added(name) | NetSysfsEvent::Updated(name)
            if driver_setup::is_pending(name) =>
        {
            return;
        }
        NetSysfsEvent::Removed(name) => driver_setup::forget(name),
        _ => {}
    }
    let v = NET_SYSFS_HOOK.load(Ordering::Acquire);
    if v == 0 {
        return;
    }
    // SAFETY: `v` was stored by `install_net_sysfs_hook` as a `NetSysfsFn`
    // fn-pointer; the non-zero check above confirms it is valid.
    let f: NetSysfsFn = unsafe { core::mem::transmute(v) };
    f(event);
}

/// `inetdev_init` in a new namespace: the device's conf values are those that
/// `conf.default` gives, whatever they were before.
fn reset_dev_conf(iface_name: &str) {
    dev_conf_event(iface_name, false);
    dev_conf_event(iface_name, true);
}

/// Seed interface `iface_name`'s conf values and publish their keys, or forget
/// both.
fn dev_conf_event(iface_name: &str, present: bool) {
    for v6 in [false, true] {
        family_event(iface_name, v6, present);
    }
}

/// [`dev_conf_event`] for IPv4 alone, or for IPv6: a device has a family no more while its
/// MTU is too small for it.
pub(crate) fn family_event(iface_name: &str, v6: bool, present: bool) {
    let _stack = crate::crossing::into_stack();
    let v = DEV_CONF_HOOK.load(Ordering::Acquire);
    if v == 0 {
        // No procfs yet — still seed the value so the datapath has one.
        let net_ns_id = net_ns_of(iface_name).unwrap_or(0);
        match (v6, present) {
            (false, true) => narf_lib::sysctl::ipv4::init_device_conf(net_ns_id, iface_name),
            (false, false) => narf_lib::sysctl::ipv4::forget_device_conf(iface_name),
            (true, true) => {
                narf_lib::sysctl::ipv6::init_device_conf(net_ns_id, iface_name, 1500);
            }
            (true, false) => narf_lib::sysctl::ipv6::forget_device_conf(iface_name),
        }
        return;
    }
    // SAFETY: v was stored by install_dev_conf_hooks as a DevConfFn
    // fn-pointer; non-zero confirms it.
    let f: DevConfFn = unsafe { core::mem::transmute(v) };
    f(iface_name, v6, present);
}

static OWNERSHIP_EPOCH: AtomicU64 = AtomicU64::new(1);
fn next_ownership_epoch() -> u64 {
    OWNERSHIP_EPOCH
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
            old.checked_add(1)
        })
        .unwrap_or(0)
}

/// The interface registry: the entries behind one lock, and a generation a
/// writer bumps so a receive path that cached a snapshot ([`RxHandle`])
/// knows when to read the registry again.
pub(crate) struct Registry {
    // TCB-arena registry: a netdev registered from a module or
    // driver domain must not key the entry table (or entries built
    // under the lock) to that domain for syscall/DRIVER_0 readers.
    entries: IrqSafeSpinLock<Option<TcbVec<NetIfaceEntry>>>,
    generation: AtomicU64,
    /// Lock acquisitions, so a test can show a path takes none.
    locks: AtomicU64,
}

/// The registry lock; a mutable borrow marks the registry changed.
pub(crate) struct RegistryGuard<'a> {
    /// What is allocated for an entry while the registry is locked is shared:
    /// its strings, its lists, the copies handed out. Closes before the lock.
    _shared: Option<narf_lib::shared_alloc::SharedAllocScope>,
    guard: narf_lib::sync::IrqSafeSpinLockGuard<'a, Option<TcbVec<NetIfaceEntry>>>,
    generation: &'a AtomicU64,
    /// Whether a mutable borrow counts as a change of the device view.
    tracked: bool,
    changed: bool,
}

impl Registry {
    const fn new() -> Self {
        Self {
            entries: IrqSafeSpinLock::new(None),
            generation: AtomicU64::new(0),
            locks: AtomicU64::new(0),
        }
    }

    pub(crate) fn lock(&self) -> RegistryGuard<'_> {
        self.locks.fetch_add(1, Ordering::Relaxed);
        let guard = self.entries.lock();
        RegistryGuard {
            _shared: Some(narf_lib::shared_alloc::SharedAllocScope::enter()),
            guard,
            generation: &self.generation,
            tracked: true,
            changed: false,
        }
    }

    /// The lock for a counter update. Counters are not part of the device
    /// view a receive path caches ([`RxHandle`]), so a per-frame transmit
    /// or drop count does not make every handle read the registry again.
    fn lock_counters(&self) -> RegistryGuard<'_> {
        self.locks.fetch_add(1, Ordering::Relaxed);
        RegistryGuard {
            _shared: None,
            // Counter updates allocate and grow nothing, and the
            // entry table lives in the TCB arena.
            guard: self.entries.lock(),
            generation: &self.generation,
            tracked: false,
            changed: false,
        }
    }

    /// Bumped by every writer, read with Acquire by cached receive paths.
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
}

impl core::ops::Deref for RegistryGuard<'_> {
    type Target = Option<TcbVec<NetIfaceEntry>>;
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl core::ops::DerefMut for RegistryGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.changed |= self.tracked;
        &mut self.guard
    }
}

impl Drop for RegistryGuard<'_> {
    fn drop(&mut self) {
        // Before the lock is released: a reader that sees the old
        // generation after this writer's unlock cannot exist.
        if self.changed {
            self.generation.fetch_add(1, Ordering::Release);
        }
    }
}

static IFACES: Registry = Registry::new();

/// Per-CPU receive counters of one interface: frames, bytes, multicast.
pub(crate) type RxCounters = narf_lib::percpu::PerCpuCounterBank<3>;
const RX_PACKETS: usize = 0;
const RX_BYTES: usize = 1;
const RX_MULTICAST: usize = 2;

fn new_rx_counters() -> Arc<RxCounters> {
    // Built on the heap: a bank is 64 KiB at 1024 CPUs. `Arc::from` copies
    // it heap to heap.
    Arc::from(RxCounters::new_boxed())
}

/// `entry`'s counters with its per-CPU receive counters added, as
/// `dev_get_stats` folds `dev->tstats` into the device totals.
fn stats_of(entry: &NetIfaceEntry) -> IfaceCounterSnapshot {
    let mut stats = entry.stats.clone();
    let rx = entry.rx_counters.snapshot();
    stats.rx_packets = stats.rx_packets.wrapping_add(rx.get(RX_PACKETS));
    stats.rx_bytes = stats.rx_bytes.wrapping_add(rx.get(RX_BYTES));
    stats.rx_multicast = stats.rx_multicast.wrapping_add(rx.get(RX_MULTICAST));
    stats
}

/// Interface-registry lock acquisitions so far (tests).
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn registry_locks() -> u64 {
    IFACES.locks.load(Ordering::Relaxed)
}

/// Loopback transmit: a frame sent on "lo" is immediately received on
/// "lo". Linux does the same thing — `loopback_xmit` hands the skb straight
/// to `netif_rx` rather than to any hardware.
///
/// The reentrancy guard is the part that is not optional. `rx_handler` can
/// answer a frame with another frame (a TCP ACK, an ICMP reply), and that
/// answer routes back to lo and re-enters here. Linux breaks the chain by
/// queueing to a softirq; NARF delivers inline, so without a guard a
/// request/reply exchange recurses until the kernel stack is gone. One level
/// in flight is enough for the deliver-and-reply pattern; anything deeper is
/// a loop, and dropping is what Linux's backlog overflow does too. As there,
/// the sender is not told (`loopback_xmit` returns `NETDEV_TX_OK` whatever
/// `netif_rx` said): an error is a drop by the local queue to TCP, which
/// answers it with a smaller window.
///
/// The guard is PER-CPU. Recursion is a property of one call stack, so a
/// single global flag would make two CPUs transmitting on lo at the same
/// time drop each other's frames — turning an unrelated peer's traffic into
/// loss that looks like a network fault. Same shape as the per-CPU staging
/// in `bypass::classifier`.
///
/// The CPU index is read ONCE and used for both the claim and the release:
/// if this task migrates mid-delivery, the release must still clear the flag
/// it actually set, or that CPU is left permanently guarded and silently
/// drops every later loopback frame.
fn lo_send_fn(frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    loopback_guarded(|| {
        let mut buf = frame.to_vec();
        record_rx_frame("lo", &buf);
        crate::tcp_stack::rx_handler("lo", &mut buf);
    });
    Ok(())
}

/// Run one loopback delivery under the per-CPU reentrancy guard described on
/// [`lo_send_fn`]; a nested delivery on the same CPU is dropped.
pub(crate) fn loopback_guarded(deliver: impl FnOnce()) {
    use core::sync::atomic::AtomicBool;
    const MAX_CPUS: usize = narf_lib::percpu::MAX_CPUS;
    static IN_LOOPBACK: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

    let cpu = narf_lib::percpu::current_cpu().min(MAX_CPUS - 1);
    if IN_LOOPBACK[cpu].swap(true, Ordering::AcqRel) {
        return;
    }
    deliver();
    IN_LOOPBACK[cpu].store(false, Ordering::Release);
}

/// Register the loopback interface in the routing/dispatch registry.
///
/// `narf_net::register_loopback` builds the cap-gated `Loopback` device, but
/// `for_dst` / `lookup_in` — the path TCP, UDP and ICMP use to pick an egress
/// interface — read THIS registry, the one NIC drivers call into. Without an
/// entry here a route to 127.0.0.0/8 resolves to an interface that dispatch
/// cannot find, `for_dst` falls back to `primary_in()`, and a datagram
/// addressed to 127.0.0.1 goes out the physical NIC.
///
/// Idempotent: `register` replaces a same-named entry.
pub fn register_loopback_iface() {
    register("lo", [0u8; 6], lo_send_fn);
    // `loopback_setup`: `dev->mtu = 64 * 1024`. IPv4 output sizes datagrams
    // to 127.0.0.0/8 by this (clamped to IP_MAX_MTU), so a 1500-byte lo
    // would refuse an IP_PMTUDISC_DO datagram Linux delivers whole.
    set_mtu("lo", 64 * 1024);
    set_iface_ipv4("lo", [127, 0, 0, 1], [0, 0, 0, 0]);
}

/// Register a NIC driver as a network interface. Called from the
/// driver's probe path.
/// Returns the registered name: `name` itself, or for an `eth%d`-style
/// pattern the name `dev_alloc_name` chose. Drivers address their device by
/// the returned name afterwards. A driver that registers a name again takes over
/// its earlier entry; where user space has a device of that name, it gets the
/// next free `eth%d` one.
pub fn register(name: &str, mac: [u8; 6], send: SendFn) -> String {
    register_infallible(register_inner(
        name,
        mac,
        send,
        None,
        None,
        0,
        Claim::Driver,
    ))
}

/// [`register`] with Linux `register_netdevice`'s result: `ifindex` 0 takes
/// the next free index, another one that index (`dev_index_reserve`:
/// -EBUSY when a device has it, -EINVAL above `INT_MAX`); a
/// `NETDEV_REGISTER` notifier's errno unregisters the new device again
/// (`unregister_netdevice_queue`) and is returned. The name is one that a
/// device may have (-EINVAL, -ENFILE) and no device has yet (-EEXIST,
/// `dev_get_valid_name`): only a driver that uses [`register`] takes over the
/// entry of its earlier registration.
pub fn try_register(name: &str, mac: [u8; 6], send: SendFn, ifindex: u32) -> Result<String, i32> {
    names::check_new(name)?;
    let claim = Claim::User {
        net_ns_id: 0,
        kept: false,
    };
    register_charged(|| register_inner(name, mac, send, None, None, ifindex, claim))
}

/// The name a registration gave, also when a `NETDEV_REGISTER` notifier
/// refused it and unregistered the device again (the infallible
/// registrations keep returning the name; [`try_register`] reports it).
fn register_infallible(r: Result<String, (String, i32)>) -> String {
    match r {
        Ok(name) | Err((name, _)) => name,
    }
}

/// Register a NIC driver as a network interface along with its driver
/// identity and PCI bus info so sysfs publication sees the canonical bus
/// parent on the initial `ADD` event instead of starting under
/// `/devices/virtual/net`.
pub fn register_with_driver(
    name: &str,
    mac: [u8; 6],
    send: SendFn,
    driver: &'static str,
    driver_version: Option<&'static str>,
    bus_info: String,
) -> String {
    register_infallible(register_inner(
        name,
        mac,
        send,
        None,
        Some((driver, driver_version, bus_info)),
        0,
        Claim::Driver,
    ))
}

fn context_send_placeholder(_frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    Err(())
}

/// Register an interface whose send path needs an opaque dispatch cookie.
/// The cookie and function are copied out under the registry lock and invoked
/// after releasing it, with the same deadlock/re-entry guarantees as
/// [`register`]'s plain hook.
pub fn register_with_context(name: &str, mac: [u8; 6], cookie: u64, send: SendCtxFn) -> String {
    register_infallible(register_inner(
        name,
        mac,
        context_send_placeholder,
        Some((cookie, send)),
        None,
        0,
        Claim::Driver,
    ))
}

/// [`register_with_context`] for a device that user space asked the driver for
/// under the name `name` (`cfg80211_register_netdevice`). The rules and the
/// errors are those of [`try_register`], and like there the device is one of the
/// initial namespace, where all radios are. The caller keeps the name with
/// [`keep_name`] while the driver prepares the device.
#[inline(never)]
pub fn register_requested(
    name: &str,
    mac: [u8; 6],
    cookie: u64,
    send: SendCtxFn,
) -> Result<String, i32> {
    if !names::is_kept(name) {
        names::check_new(name)?;
    }
    let claim = Claim::User {
        net_ns_id: 0,
        kept: true,
    };
    let send = Some((cookie, send));
    register_charged(|| register_inner(name, mac, context_send_placeholder, send, None, 0, claim))
}

/// [`register_with_context`] with [`try_register`]'s requested ifindex and
/// result (the rtnl link kinds' `register_netdevice`). The device is one of the
/// network namespace `net_ns_id` from the start (`dev_net_set`).
pub fn try_register_with_context(
    net_ns_id: u64,
    name: &str,
    mac: [u8; 6],
    cookie: u64,
    send: SendCtxFn,
    ifindex: u32,
) -> Result<String, i32> {
    names::check_new(name)?;
    let claim = Claim::User {
        net_ns_id,
        kept: false,
    };
    let send = Some((cookie, send));
    register_charged(|| {
        register_inner(
            name,
            mac,
            context_send_placeholder,
            send,
            None,
            ifindex,
            claim,
        )
    })
}

/// Who registers a device, which decides about its name and its network
/// namespace.
#[derive(Clone, Copy, Debug)]
enum Claim {
    /// A driver, for its hardware. It takes over the entry of its earlier
    /// registration, and never one that user space asked for: where user space
    /// has the name, the device gets the next free one.
    Driver,
    /// User space asked for a new device in `net_ns_id`, and no other one has the
    /// name. With `kept`, a driver makes the device, and calls it by the key that
    /// [`keep_name`] gave; it may be in [`crate::registry`] already.
    User { net_ns_id: u64, kept: bool },
}

/// `register_netdevice`. `Err` carries the name with the errno of a
/// refused registration (name or `ifindex` taken: no device was made; a
/// `NETDEV_REGISTER` veto: the device was unregistered again).
fn register_inner(
    name: &str,
    mac: [u8; 6],
    send: SendFn,
    send_context: Option<(u64, SendCtxFn)>,
    driver_info: Option<(&'static str, Option<&'static str>, String)>,
    requested_ifindex: u32,
    claim: Claim,
) -> Result<String, (String, i32)> {
    let _stack = crate::crossing::into_stack();
    // Made before the locks: programs make any number of devices, and a bank of
    // counters is as long as there are CPUs.
    let new_counters = new_rx_counters();
    let (_capture, mut typed, mut g) = loop {
        if lock_with_spare(|| IFACES.lock(), 1).spare() == 0 {
            return Err((String::from(name), narf_lib::errno::ENOBUFS as i32));
        }
        let capture = monitor::PUBLISH.lock();
        // Control capture takes the same PUBLISH -> Registry -> IFACES order.
        // A new same-name data representation permanently retires its old
        // control-only proof before that representation becomes observable.
        let typed = crate::registry().inner.lock();
        let entries = IFACES.lock();
        if entries.spare() != 0 {
            break (capture, typed, entries);
        }
    };
    let v = g.get_or_insert_with(TcbVec::new);
    let names::Settled {
        key: name,
        ifname,
        mut enumerated,
    } = names::settle(v, &typed, name, mac, claim)?;
    // `dev_index_reserve(net, dev->ifindex)`, before anything is changed. A
    // re-registration of a name keeps its number, and `lo` has its own.
    let known = |entry: &NetIfaceEntry| entry.name == name;
    let new_ifindex = if name == "lo" || v.iter().any(known) || RETIRED.lock().iter().any(known) {
        LOOPBACK_IFINDEX
    } else {
        let net_ns_id = match claim {
            Claim::User { net_ns_id, .. } => net_ns_id,
            Claim::Driver => 0,
        };
        let number = index::dev_index_reserve(v, &RESERVED.lock(), net_ns_id, requested_ifindex);
        match number {
            Ok(number) => number,
            Err(errno) => return Err((name, errno)),
        }
    };
    // Registering a reserved name consumes the reservation. The number in one
    // that a driver reserved was chosen here, as `dev_alloc_name` in Linux
    // (NET_NAME_ENUM).
    {
        let mut reserved = RESERVED.lock();
        enumerated |= reserved
            .iter()
            .any(|held| held.key == name && !held.requested);
        reserved.retain(|held| held.key != name);
    }
    let retired_control = typed
        .iter_mut()
        .find(|entry| entry.name == name && entry.control_namespace.is_some())
        .map(|entry| core::mem::take(&mut entry.native_lifetime).retire());
    drop(typed);
    // De-dup: a same-named iface is replaced, keeping its ifindex and the
    // configuration userspace gave it (admin state, addresses). A name
    // retired for rebind restores its retired entry the same way.
    // Boxed: an entry by value is KiB of this frame, which is
    // on the frame gate's worst path.
    let old = v
        .iter()
        .find(|i| i.name == name)
        .cloned()
        .or_else(|| {
            let mut retired = RETIRED.lock();
            let at = retired.iter().position(|entry| entry.name == name)?;
            Some(retired.remove(at))
        })
        .map(Box::new);
    let retired_native = old.as_ref().map(|entry| entry.native_lifetime.retire());
    let (ifindex, uid) = match old.as_ref() {
        Some(old) => (old.ifindex, old.uid),
        None => (new_ifindex, DevUid::new(v)),
    };
    // `register_netdevice`: a new device is down (no IFF_UP) and has no
    // address; userspace (NetworkManager, `ip`) or the boot-time IP
    // autoconfiguration brings it up and configures it. NARF's `lo` is the
    // exception: its datapath is permanently up (see `AdminHandle::set_link`).
    let (ipv4, gateway, link_up) = match old.as_ref() {
        Some(old) => (old.ipv4, old.gateway, old.link_up),
        None => ([0; 4], [0; 4], name == "lo"),
    };
    let mtu = old.as_ref().map_or(1500, |old| old.mtu);
    let net_ns_id = match claim {
        Claim::User { net_ns_id, .. } => net_ns_id,
        Claim::Driver => old.as_ref().map_or(0, |old| old.net_ns_id),
    };
    let name_assign_type = old.as_ref().map_or_else(
        || {
            if name == "lo" {
                2 // NET_NAME_PREDICTABLE
            } else if enumerated {
                1 // NET_NAME_ENUM
            } else {
                0 // NET_NAME_UNKNOWN
            }
        },
        |old| old.name_assign_type,
    );
    let addr_assign_type = old.as_ref().map_or(0, |old| old.addr_assign_type);
    let dev_id = old.as_ref().map_or(0, |old| old.dev_id);
    let dev_port = old.as_ref().map_or(0, |old| old.dev_port);
    let link_mode = old.as_ref().map_or(0, |old| old.link_mode);
    let netdev_group = old.as_ref().map_or(0, |old| old.netdev_group);
    let dormant = old.as_ref().is_some_and(|old| old.dormant);
    let testing = old.as_ref().is_some_and(|old| old.testing);
    let ifalias = old
        .as_ref()
        .map_or_else(Vec::new, |old| old.ifalias.clone());
    let tx_queue_len = old.as_ref().map_or(1000, |old| old.tx_queue_len);
    let gro_flush_timeout_ns = old.as_ref().map_or(0, |old| old.gro_flush_timeout_ns);
    let napi_defer_hard_irqs = old.as_ref().map_or(0, |old| old.napi_defer_hard_irqs);
    let proto_down = old.as_ref().is_some_and(|old| old.proto_down);
    let threaded = old.as_ref().is_some_and(|old| old.threaded);
    let carrier = old
        .as_ref()
        .is_some_and(|old| old.carrier && old.link_layer == LinkLayer::Ethernet)
        || name == "lo";
    let carrier_known = old.as_ref().is_some_and(|old| old.carrier_known);
    let link_watch = old.as_ref().map(|old| old.link_watch);
    let carrier_changes = old.as_ref().map_or(0, |old| old.carrier_changes);
    let carrier_up_count = old.as_ref().map_or(0, |old| old.carrier_up_count);
    let carrier_down_count = old.as_ref().map_or(0, |old| old.carrier_down_count);
    let speed_mbps = old.as_ref().and_then(|old| old.speed_mbps);
    let duplex = old.as_ref().and_then(|old| old.duplex);
    let media_available = old.as_ref().and_then(|old| old.media_available);
    let phy_type = old.as_ref().and_then(|old| old.phy_type);
    let phy_type_name = old.as_ref().and_then(|old| old.phy_type_name);
    let stats = old.as_ref().map_or_else(
        || IfaceCounterSnapshot::empty(&ifname),
        |old| old.stats.clone(),
    );
    let promiscuity = old.as_ref().map_or(0, |old| old.promiscuity);
    let allmulti = old.as_ref().map_or(0, |old| old.allmulti);
    let dev_flags = old
        .as_ref()
        .map_or_else(|| flags::DevFlags::new(&name), |old| old.dev_flags);
    let hw_addrs = old
        .as_ref()
        .map_or_else(TcbChunks::new, |old| old.hw_addrs.clone());
    v.retain(|i| i.name != name);
    // Each namespace's devices are together, in the order they registered,
    // the initial namespace's first: a listing of one namespace, and its
    // packets, look at no other namespace's devices.
    let at = v.partition_point(|i| i.net_ns_id <= net_ns_id);
    let entry = NetIfaceEntry {
        name: name.clone(),
        ifname: Arc::from(ifname),
        mac,
        link_layer: old
            .as_ref()
            .map_or(LinkLayer::Ethernet, |old| old.link_layer),
        ownership_epoch: next_ownership_epoch(),
        registration_epoch: next_ownership_epoch(),
        native_lifetime: crate::native_emission::ProviderLifetime::new(),
        monitor_epoch: 0,
        monitor_tx: None,
        packet_generation: old.as_ref().map_or(0, |old| {
            if old.packet_generation != 0 {
                monitor::next_epoch().unwrap_or(u64::MAX)
            } else {
                0
            }
        }),
        send,
        send_context,
        send_info: None,
        ipv4,
        gateway,
        mtu,
        link_up,
        // Installed by the driver after every (re-)registration.
        open_stop: None,
        ndo_open_stop: None,
        control: None,
        open_stop_target: None,
        net_ns_id,
        ifindex,
        uid,
        driver: driver_info.as_ref().map_or("", |(driver, _, _)| *driver),
        driver_version: driver_info.as_ref().and_then(|(_, version, _)| *version),
        fw_version: None,
        bus_info: driver_info
            .map(|(_, _, bus_info)| String::from(bus_info.as_str()))
            .unwrap_or_default(),
        dev_type: old.as_ref().map_or(DevType::ETHERNET, |old| old.dev_type),
        change_carrier: None,
        promiscuity,
        allmulti,
        dev_flags,
        hw_addrs,
        name_assign_type,
        addr_assign_type,
        dev_id,
        dev_port,
        link_mode,
        netdev_group,
        dormant,
        testing,
        ifalias,
        tx_queue_len,
        gro_flush_timeout_ns,
        napi_defer_hard_irqs,
        proto_down,
        threaded,
        carrier,
        carrier_known,
        link_watch: link_watch.unwrap_or_else(|| linkwatch::LinkWatch::new(carrier)),
        carrier_changes,
        carrier_up_count,
        carrier_down_count,
        speed_mbps,
        duplex,
        media_available,
        phy_type,
        phy_type_name,
        stats,
        rx_counters: old
            .as_ref()
            .map_or(new_counters, |old| old.rx_counters.clone()),
        offloads: old
            .as_ref()
            .map_or_else(Default::default, |old| old.offloads),
        offload_hardware: old
            .as_ref()
            .map_or_else(Default::default, |old| old.offload_hardware),
        feature_wanted: old.as_ref().and_then(|old| old.feature_wanted),
        gro_supported: old.as_ref().is_some_and(|old| old.gro_supported),
        driver_hw_features: old.as_ref().map_or(0, |old| old.driver_hw_features),
        driver_features: old.as_ref().map_or(0, |old| old.driver_features),
        rss_indir_user_size: old.as_ref().map_or(0, |old| old.rss_indir_user_size),
        vlan_vids: old
            .as_ref()
            .map_or_else(TcbChunks::new, |old| old.vlan_vids.clone()),
        mqprio: None,
        software_gro: old.as_ref().is_some_and(|old| old.software_gro),
        // A re-probe preserves any zero-copy TX opt-in (hook + pool + headroom)
        // so the stack keeps the same recycling pool across a driver reset.
        send_frame: old.as_ref().and_then(|old| old.send_frame),
        send_frame_context: old.as_ref().and_then(|old| old.send_frame_context),
        tx_pools: old.as_ref().and_then(|old| old.tx_pools.clone()),
        // The contract object belongs to one driver instance; a re-probe
        // installs its own.
        tx_backpressure: None,
        tx_headroom: old.as_ref().map_or(0, |old| old.tx_headroom),
        sw_netstats: false,
        requested: matches!(claim, Claim::User { .. }),
        _memory: None,
    };
    v.insert(at, entry);
    walk::changed(net_ns_id, walk::Counted::Devices);
    // `register_netdevice` → NETDEV_REGISTER for a new device (a re-probe
    // or rebind of a known one keeps its registration).
    let registered = if old.is_none() {
        v.get(at).map(snapshot)
    } else {
        None
    };
    drop(g);
    if let Some(old) = old.as_ref() {
        monitor::invalidate(&snapshot(old));
    }
    drop(_capture);
    if let Some(retired) = retired_native {
        retired.notify();
    }
    if let Some(retired) = retired_control {
        retired.notify();
    }
    // Publish this interface's `net.ipv4.conf.<dev>.*` keys and seed its
    // forwarding value from `conf.default`. Done with IFACES released: the
    // hook reaches into the procfs registry, which must not be entered under
    // this lock.
    dev_conf_event(&name, true);
    driver_setup::holds_back(&name, registered.is_some());
    net_sysfs_notify(NetSysfsEvent::Added(&name));
    if let Some(dev) = registered {
        use crate::netdev_notifier as nn;
        let err = nn::notifier_to_errno(nn::call_netdevice_notifiers(nn::NETDEV_REGISTER, &dev));
        if err != 0 {
            // "Expect explicit free_netdev() on failure":
            // `unregister_netdevice_queue`, then the error.
            unregister(&name);
            return Err((name, -err));
        }
        // "Prevent userspace races by waiting until the network device is fully
        // setup before sending notifications."
        if !flags::is_quiet(&name) {
            crate::netlink_route::rtmsg_ifinfo(net_ns_id, &name, crate::netlink_route::RTM_NEWLINK);
        }
    }
    Ok(name)
}

/// What was configured on the device `name`, which is gone or leaves its
/// namespace: its place in a bridge (`br_device_event` NETDEV_UNREGISTER), and
/// its addresses, routes and neighbours (`inetdev_destroy`,
/// `addrconf_ifdown`). Not part of [`unregister`], which is on the kernel's
/// deepest call path.
#[inline(never)]
pub(crate) fn forget_configuration(name: &str) {
    if let Some(bridge) = crate::bridge::bridge_of_port(name) {
        let _ = crate::bridge::remove_port(&bridge, name);
    }
    crate::ipv4::remove_interface_binding(name);
    crate::ifaddr::remove_interface(name);
    crate::route::remove_interface(name);
    crate::ipv6::addrs::remove_interface(name);
    crate::ipv6::route::remove_interface(name);
    crate::ipv6::ndp::remove_interface(name);
    crate::ipv6_stack::remove_interface(name);
    // `inetdev_destroy`: the `conf` values go with the device.
    narf_lib::sysctl::ipv4::forget_device_conf(name);
}

/// What is kept under the name of a device that is gone for good: its conf keys
/// and values, and the kernel's administrative handle. Not part of
/// [`unregister`], as [`forget_configuration`].
#[inline(never)]
fn forget_device(name: &str) {
    dev_conf_event(name, false);
    crate::stack::forget_kernel_admin(name);
}

/// Take the device `name` off the interface list (`unlist_netdevice`) and end
/// its native packet paths. Returns the device as it was, on the heap. Like the
/// other parts of [`unregister`], it is out of line for the depth of that
/// function's stack.
#[inline(never)]
fn unlist(name: &str) -> Option<Box<NetIfaceSnapshot>> {
    let _capture = monitor::PUBLISH.lock();
    let mut g = IFACES.lock();
    let entries = g.as_mut()?;
    let native: Vec<_> = entries
        .iter_mut()
        .filter(|entry| entry.name == name)
        .map(NetIfaceEntry::retire_native)
        .collect();
    let old = entries
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| Box::new(snapshot(entry)));
    entries.retain(|entry| entry.name != name);
    if let Some(old) = old.as_deref() {
        walk::changed(old.net_ns_id, walk::Counted::Devices);
    }
    drop(g);
    if let Some(old) = old.as_deref() {
        monitor::invalidate(old);
    }
    drop(_capture);
    for retirement in native {
        retirement.notify();
    }
    old
}

/// The RPS and XPS state of a gone device's queues.
#[inline(never)]
fn forget_queues(dev: DevUid) {
    crate::rps::remove_device(dev);
    crate::xps::netdev_xps_release(dev);
}

/// `unregister_netdevice_many_notify`: an up device is closed first
/// (`dev_close_many`: NETDEV_GOING_DOWN, the link message of `link`, NETDEV_DOWN), then
/// NETDEV_UNREGISTER.
#[inline(never)]
fn notify_unregister(dev: &NetIfaceSnapshot, link: Option<&crate::netlink_route::GoneLink>) {
    use crate::netdev_notifier as nn;
    if dev.link_up {
        nn::call_netdevice_notifiers(nn::NETDEV_GOING_DOWN, dev);
        if let Some(link) = link {
            link.tell_closed();
        }
        nn::call_netdevice_notifiers(nn::NETDEV_DOWN, dev);
    }
    nn::call_netdevice_notifiers(nn::NETDEV_UNREGISTER, dev);
    // The notifiers unlinked the device's upper / lower devices
    // (Linux WARNs on any left); drop whatever remains.
    crate::netdev_adj::netdev_unregistered(dev.uid);
}

/// Remove a registered interface by name. Any snapshots copied before this
/// call retain only the permanent in-tree dispatch trampoline; their cookie
/// resolves fail-closed once the owning device context is removed.
///
/// On the kernel's deepest call path: the work is in functions of its own,
/// whose stack is given back before the next one runs.
#[inline(never)]
pub fn unregister(name: &str) -> bool {
    let _stack = crate::crossing::into_stack();
    // While the device is still there: `del_nbp` tells about the port.
    crate::bridge::port_unregister(name);
    let link = crate::netlink_route::GoneLink::of(name);
    let Some(old) = unlist(name) else {
        return false;
    };
    // 8021q's VLAN devices follow the chain's NETDEV_UNREGISTER; RPS
    // state of the device's RX queues goes with it.
    forget_queues(old.uid);
    crate::macsec::netdev_unregister(&old);
    forget_configuration(name);
    forget_device(name);
    crate::arp_cache::remove_interface(name);
    crate::tcp_stack::neigh_del_timers_on(name);
    net_sysfs_notify(NetSysfsEvent::Removed(name));
    notify_unregister(&old, link.as_ref());
    if let Some(link) = &link {
        link.tell_gone();
    }
    true
}

/// Number of registered interfaces.
pub fn count() -> usize {
    IFACES.lock().as_ref().map(|v| v.len()).unwrap_or(0)
}

/// Per-interface counter snapshot shared by `/proc/net/dev`, net sysfs, and
/// rtnetlink. The common ingress/egress paths update packet and byte totals;
/// detailed driver error counters remain zero until an actual error is
/// reported, rather than being synthesized by a compatibility renderer.
#[derive(Clone, Debug)]
pub struct IfaceCounterSnapshot {
    /// [`NetIfaceEntry::ifname`].
    pub name: String,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errs: u64,
    pub rx_drop: u64,
    pub rx_fifo: u64,
    pub rx_frame: u64,
    pub rx_compressed: u64,
    pub rx_multicast: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errs: u64,
    pub tx_drop: u64,
    pub tx_fifo: u64,
    pub tx_colls: u64,
    pub tx_carrier: u64,
    pub tx_compressed: u64,
    pub rx_length_errors: u64,
    pub rx_over_errors: u64,
    pub rx_crc_errors: u64,
    pub rx_missed_errors: u64,
    pub tx_aborted_errors: u64,
    pub tx_heartbeat_errors: u64,
    pub tx_window_errors: u64,
    pub rx_nohandler: u64,
    pub rx_otherhost_dropped: u64,
}

impl IfaceCounterSnapshot {
    fn empty(name: &str) -> Self {
        Self {
            name: String::from(name),
            rx_bytes: 0,
            rx_packets: 0,
            rx_errs: 0,
            rx_drop: 0,
            rx_fifo: 0,
            rx_frame: 0,
            rx_compressed: 0,
            rx_multicast: 0,
            tx_bytes: 0,
            tx_packets: 0,
            tx_errs: 0,
            tx_drop: 0,
            tx_fifo: 0,
            tx_colls: 0,
            tx_carrier: 0,
            tx_compressed: 0,
            rx_length_errors: 0,
            rx_over_errors: 0,
            rx_crc_errors: 0,
            rx_missed_errors: 0,
            tx_aborted_errors: 0,
            tx_heartbeat_errors: 0,
            tx_window_errors: 0,
            rx_nohandler: 0,
            rx_otherhost_dropped: 0,
        }
    }
}

/// Snapshot every registered interface's name + counters.
pub fn snapshot_counters() -> Vec<IfaceCounterSnapshot> {
    snapshot_counters_in(0)
}

pub fn snapshot_counters_in(net_ns_id: u64) -> Vec<IfaceCounterSnapshot> {
    let counters = counters_for_namespace(IFACES.lock().as_deref().unwrap_or_default(), net_ns_id);
    counters.into_iter().collect()
}

/// In pieces: the devices are locked, and there are as many as programs make.
fn counters_for_namespace(
    entries: &[NetIfaceEntry],
    net_ns_id: u64,
) -> TcbChunks<IfaceCounterSnapshot> {
    entries
        .iter()
        .filter(|e| e.net_ns_id == net_ns_id)
        .map(stats_of)
        .collect()
}

/// Inventory for /proc/net/dev, including the synthetic loopback and driver-only devices.
pub fn proc_dev_counters_in(net_ns_id: u64) -> Vec<IfaceCounterSnapshot> {
    // Driver-only devices belong to the initial namespace. Take their snapshot
    // before the iface lock; registry methods can call back into the driver.
    let drivers = if net_ns_id == 0 {
        crate::registry().snapshots()
    } else {
        Vec::new()
    };
    let g = IFACES.lock();
    let entries = g.as_deref().unwrap_or_default();
    let mut counters = counters_for_namespace(entries, net_ns_id);
    // As in RTM_GETLINK, each namespace owns a loopback even before it has
    // registered an L3 device. Prefer measured counters whenever present.
    if let Some(lo) = NAMESPACE_LOOPBACKS.lock().get(&net_ns_id) {
        counters.insert(0, stats_of(&lo.entry));
    } else if !entries
        .iter()
        .any(|e| e.net_ns_id == net_ns_id && e.name == "lo")
    {
        counters.insert(0, IfaceCounterSnapshot::empty("lo"));
    }
    for driver in drivers {
        if !driver.is_loopback && !entries.iter().any(|e| e.name == driver.name) {
            counters.push(IfaceCounterSnapshot::empty(&driver.name));
        }
    }
    drop(g);
    counters.into_iter().collect()
}

/// Snapshot every registered interface of the initial network namespace, by
/// value, in registration order.
pub fn snapshot_all() -> Vec<NetIfaceSnapshot> {
    snapshot_all_in(0)
}

/// Test-only: whether every domain can read what the registry keeps of `name`.
#[cfg(feature = "kernel-test")]
pub(crate) fn __entry_is_shared(name: &str) -> bool {
    use narf_memory::is_shared;
    let g = IFACES.lock();
    g.as_ref()
        .and_then(|v| v.iter().find(|e| e.name == name))
        .is_some_and(|e| {
            is_shared(e.name.as_str())
                && is_shared(&*e.ifname)
                && is_shared(e.bus_info.as_str())
                && e.fw_version.as_deref().is_none_or(is_shared::<str>)
        })
}

/// Every interface of every network namespace, those of the initial one first
/// (`for_each_net` + `for_each_netdev`, for the netdev notifier replay).
pub fn snapshot_every_namespace() -> Vec<NetIfaceSnapshot> {
    snapshot_where(|_| true)
}

/// The devices for which `wanted` holds, in the order they registered. Room for
/// them is allocated before the lock over the devices is taken.
fn snapshot_where(wanted: impl Fn(&NetIfaceEntry) -> bool) -> Vec<NetIfaceSnapshot> {
    narf_lib::sync::snapshot_pre_reserved(
        || IFACES.lock(),
        |devs| devs.iter().flatten().filter(|dev| wanted(dev)).count(),
        |devs, listed| {
            let devs = devs.iter().flatten();
            listed.extend(devs.filter(|dev| wanted(dev)).map(snapshot));
        },
    )
}

/// The network namespace of device `name`; not of a namespace's own `lo`.
pub fn net_ns_of(name: &str) -> Option<u64> {
    let g = IFACES.lock();
    let entries = g.as_deref().unwrap_or(&[]);
    let dev = entries.iter().find(|entry| entry.name == name)?;
    Some(dev.net_ns_id)
}

/// `dev->group` of the device `name`. It is only read while the lock of the
/// routes is held, so nothing here takes that one under the lock of the devices.
pub(crate) fn group_of(name: &str) -> Option<u32> {
    let g = IFACES.lock();
    let entries = g.as_deref().unwrap_or(&[]);
    let dev = entries.iter().find(|entry| entry.name == name)?;
    Some(dev.netdev_group)
}

/// The names of the devices of namespace `net_ns_id`, without its own `lo`.
pub(crate) fn names_in(net_ns_id: u64) -> Vec<String> {
    narf_lib::sync::snapshot_pre_reserved(
        || IFACES.lock(),
        |devs| devs.as_ref().map_or(0, |devs| devs.len()),
        |devs, names| {
            let devs = devs.iter().flatten();
            let here = devs.filter(|entry| entry.net_ns_id == net_ns_id);
            names.extend(here.map(|entry| entry.name.clone()));
        },
    )
}

/// How many IPv4 addresses namespace `net_ns_id`'s own `lo` has.
pub(crate) fn loopback_addrs_in(net_ns_id: u64) -> usize {
    NAMESPACE_LOOPBACKS
        .lock()
        .get(&net_ns_id)
        .map_or(0, |lo| lo.ipv4.len())
}

pub fn snapshot_all_in(net_ns_id: u64) -> Vec<NetIfaceSnapshot> {
    snapshot_where(|dev| dev.net_ns_id == net_ns_id)
}

/// Find the first registered interface (Stage-1: there's at most
/// one; multi-iface routing wants the destination IP to pick).
pub fn primary() -> Option<NetIfaceSnapshot> {
    let g = IFACES.lock();
    let v = g.as_ref()?;
    let e = v
        .iter()
        .find(|entry| entry.link_layer == LinkLayer::Ethernet)?;
    Some(snapshot(e))
}

/// Look up a registered interface by the kernel's own name for it
/// ([`NetIfaceEntry::name`]). Returns `None` if the registry is empty or no
/// entry matches. The name that a program gives goes to [`dev_get_by_name`].
pub fn lookup(name: &str) -> Option<NetIfaceSnapshot> {
    let g = IFACES.lock();
    let v = g.as_ref()?;
    let e = v.iter().find(|e| e.name == name)?;
    Some(snapshot(e))
}

/// Find the registered interface that OWNS the given IPv4 address (its
/// primary `ipv4`). Used by the ARP responder so a request for a NIC's
/// address is answered by THAT NIC's MAC — not always `primary()`,
/// which is merely the first-registered iface and may carry no / a
/// different address (e.g. when a second NIC registered ahead of the
/// configured one).
pub fn for_local_addr(ip: [u8; 4]) -> Option<NetIfaceSnapshot> {
    for_local_addr_in(0, ip)
}

/// Find an interface in `net_ns_id` that owns `ip`.
pub fn for_local_addr_in(net_ns_id: u64, ip: [u8; 4]) -> Option<NetIfaceSnapshot> {
    let g = IFACES.lock();
    let v = g.as_ref()?;
    let e = v
        .iter()
        .find(|e| e.net_ns_id == net_ns_id && e.ipv4 == ip)?;
    Some(snapshot(e))
}

/// Send a complete Ethernet frame through the primary iface.
/// Returns Err if no iface is registered or the driver failed.
pub fn send(frame: &[u8]) -> Result<(), ()> {
    primary().ok_or(())?.xmit(frame)
}

fn with_stats_mut(name: &str, update: impl FnOnce(&mut IfaceCounterSnapshot)) {
    let mut guard = IFACES.lock_counters();
    if let Some(entry) = guard
        .as_mut()
        .and_then(|entries| entries.iter_mut().find(|entry| entry.name == name))
    {
        update(&mut entry.stats);
    }
}

/// The core's per-frame accounting: skipped for a device that counts its
/// own packets ([`set_sw_netstats`]).
fn with_core_stats_mut(name: &str, update: impl FnOnce(&mut IfaceCounterSnapshot)) {
    let mut guard = IFACES.lock_counters();
    if let Some(entry) = guard
        .as_mut()
        .and_then(|entries| entries.iter_mut().find(|entry| entry.name == name))
    {
        if !entry.sw_netstats {
            update(&mut entry.stats);
        }
    }
}

/// Mark `name` as counting its own RX/TX packets and bytes (Linux
/// `dev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS`, a stacked device such
/// as MACsec): the transmit result and receive entry no longer count
/// them, [`dev_sw_netstats_rx_add`] / [`dev_sw_netstats_tx_add`] do.
pub fn set_sw_netstats(name: &str, on: bool) -> bool {
    let mut guard = IFACES.lock();
    let Some(entry) = guard
        .as_mut()
        .and_then(|entries| entries.iter_mut().find(|entry| entry.name == name))
    else {
        return false;
    };
    entry.sw_netstats = on;
    true
}

/// Linux `dev_sw_netstats_rx_add(dev, len)`.
pub fn dev_sw_netstats_rx_add(name: &str, len: usize) {
    with_stats_mut(name, |stats| {
        stats.rx_packets = stats.rx_packets.saturating_add(1);
        stats.rx_bytes = stats.rx_bytes.saturating_add(len as u64);
    });
}

/// Linux `dev_sw_netstats_tx_add(dev, packets, len)`.
pub fn dev_sw_netstats_tx_add(name: &str, packets: u64, len: usize) {
    with_stats_mut(name, |stats| {
        stats.tx_packets = stats.tx_packets.saturating_add(packets);
        stats.tx_bytes = stats.tx_bytes.saturating_add(len as u64);
    });
}

/// `DEV_STATS_ADD(dev, tx_errors, n)`.
pub fn note_tx_errors(name: &str, n: u64) {
    with_stats_mut(name, |stats| {
        stats.tx_errs = stats.tx_errs.saturating_add(n);
    });
}

/// `DEV_STATS_ADD(dev, tx_dropped, n)`.
pub fn note_tx_dropped(name: &str, n: u64) {
    with_stats_mut(name, |stats| {
        stats.tx_drop = stats.tx_drop.saturating_add(n);
    });
}

/// `DEV_STATS_ADD(dev, rx_errors, n)`.
pub fn note_rx_errors(name: &str, n: u64) {
    with_stats_mut(name, |stats| {
        stats.rx_errs = stats.rx_errs.saturating_add(n);
    });
}

/// `DEV_STATS_ADD(dev, rx_frame_errors, n)`.
pub fn note_rx_frame_errors(name: &str, n: u64) {
    with_stats_mut(name, |stats| {
        stats.rx_frame = stats.rx_frame.saturating_add(n);
    });
}

/// `DEV_STATS_ADD(dev, tx_carrier_errors, n)`.
pub fn note_tx_carrier_errors(name: &str, n: u64) {
    with_stats_mut(name, |stats| {
        stats.tx_carrier = stats.tx_carrier.saturating_add(n);
    });
}

/// `DEV_STATS_ADD(dev, collisions, n)`.
pub fn note_collisions(name: &str, n: u64) {
    with_stats_mut(name, |stats| {
        stats.tx_colls = stats.tx_colls.saturating_add(n);
    });
}

/// `DEV_STATS_ADD(dev, tx_aborted_errors, n)`.
pub fn note_tx_aborted_errors(name: &str, n: u64) {
    with_stats_mut(name, |stats| {
        stats.tx_aborted_errors = stats.tx_aborted_errors.saturating_add(n);
    });
}

fn record_tx_result(name: &str, bytes: usize, success: bool) {
    with_core_stats_mut(name, |stats| apply_tx_result(stats, bytes, success));
}

fn apply_tx_result(stats: &mut IfaceCounterSnapshot, bytes: usize, success: bool) {
    if success {
        stats.tx_packets = stats.tx_packets.saturating_add(1);
        stats.tx_bytes = stats.tx_bytes.saturating_add(bytes as u64);
    } else {
        stats.tx_errs = stats.tx_errs.saturating_add(1);
        stats.tx_drop = stats.tx_drop.saturating_add(1);
    }
}

/// [`record_tx_result`] for the device `dev` is a snapshot of: a non-initial
/// namespace's `lo` keeps its own counters rather than the initial `lo`'s.
fn record_tx_result_dev(dev: &NetIfaceSnapshot, bytes: usize, success: bool) {
    if dev.net_ns_id != 0 && dev.ifindex == LOOPBACK_IFINDEX {
        if let Some(lo) = NAMESPACE_LOOPBACKS.lock().get_mut(&dev.net_ns_id) {
            apply_tx_result(&mut lo.entry.stats, bytes, success);
            return;
        }
    }
    record_tx_result(&dev.name, bytes, success);
}

fn record_rx_frame(name: &str, frame: &[u8]) {
    with_core_stats_mut(name, |stats| {
        stats.rx_packets = stats.rx_packets.saturating_add(1);
        stats.rx_bytes = stats.rx_bytes.saturating_add(frame.len() as u64);
        // Linux's multicast counter excludes the all-ones broadcast address.
        if frame.len() >= 6 && frame[0] & 1 != 0 && frame[..6] != [0xff; 6] {
            stats.rx_multicast = stats.rx_multicast.saturating_add(1);
        }
    });
}

pub(crate) fn record_rx_nohandler(name: &str) {
    with_stats_mut(name, |stats| {
        stats.rx_nohandler = stats.rx_nohandler.saturating_add(1);
    });
}

/// Record `n` inbound frames dropped in software — the driver received them but
/// could not hand them to the stack (the driver→stack ring was full, or a
/// replacement RX buffer could not be allocated). Mirrors Linux `rx_dropped`.
/// Called by NIC drivers at their silent-drop sites so loss is observable.
pub fn note_rx_drop(name: &str, n: u64) {
    with_stats_mut(name, |stats| {
        stats.rx_drop = stats.rx_drop.saturating_add(n);
    });
}

/// Count one received frame of `bytes` bytes (multicast when `multicast`)
/// on `name` outside a driver's batch: a VLAN device's `vlan_do_receive`
/// counts `skb->len` past the MAC header.
pub(crate) fn note_rx_frame(name: &str, bytes: u64, multicast: bool) {
    with_stats_mut(name, |stats| {
        stats.rx_packets = stats.rx_packets.saturating_add(1);
        stats.rx_bytes = stats.rx_bytes.saturating_add(bytes);
        if multicast {
            stats.rx_multicast = stats.rx_multicast.saturating_add(1);
        }
    });
}

/// Record `n` frames the protocol handlers dropped as `PACKET_OTHERHOST`
/// (`dev_core_stats_rx_otherhost_dropped_inc`, from `ip_rcv_core` and
/// `ip6_rcv_core`): Linux's `rx_otherhost_dropped`.
pub fn note_rx_otherhost_dropped(name: &str, n: u64) {
    with_stats_mut(name, |stats| {
        stats.rx_otherhost_dropped = stats.rx_otherhost_dropped.saturating_add(n);
    });
}

/// Record `n` frames lost to a hardware receive-FIFO overrun — the device ran
/// out of posted descriptors and dropped frames before the driver could
/// service them. Mirrors Linux `rx_over_errors` + `rx_fifo_errors` (and counts
/// toward `rx_errors`). Drivers report this from their overrun ISR cause or the
/// device's missed-packets statistics register.
pub fn note_rx_overrun(name: &str, n: u64) {
    with_stats_mut(name, |stats| {
        stats.rx_over_errors = stats.rx_over_errors.saturating_add(n);
        stats.rx_fifo = stats.rx_fifo.saturating_add(n);
        stats.rx_errs = stats.rx_errs.saturating_add(n);
    });
}

/// Record `n` receive FIFO errors, Linux `rx_fifo_errors` alone: frames a
/// queue dropped because its ring had no free descriptor (igc RQDPC with
/// SRRCTL.DROP_EN) or the packet FIFO overflowed (igc also adds MPC here,
/// `igc_update_stats`). Neither is an error of the frame itself.
pub fn note_rx_fifo_errors(name: &str, n: u64) {
    with_stats_mut(name, |stats| {
        stats.rx_fifo = stats.rx_fifo.saturating_add(n);
    });
}

/// Record `n` frames the device missed for lack of receive buffer space in
/// its packet FIFO (MPC): Linux `rx_missed_errors`.
pub fn note_rx_missed(name: &str, n: u64) {
    with_stats_mut(name, |stats| {
        stats.rx_missed_errors = stats.rx_missed_errors.saturating_add(n);
    });
}

/// Hardware CRC failures, reported separately from software packet counters.
pub fn note_rx_crc_error(name: &str, n: u64) {
    with_stats_mut(name, |stats| {
        stats.rx_crc_errors = stats.rx_crc_errors.saturating_add(n);
        stats.rx_errs = stats.rx_errs.saturating_add(n);
    });
}

fn send_dispatch(entry: &NetIfaceEntry) -> SendDispatch {
    if let Some((cookie, send)) = entry.send_info {
        return SendDispatch::ContextInfo { cookie, send };
    }
    match entry.send_context {
        Some((cookie, send)) => SendDispatch::Context { cookie, send },
        None => SendDispatch::Plain(entry.send),
    }
}

/// Install an owned-frame send hook with a device cookie, without
/// zero-copy pools: the hook receives the owned [`crate::Frame`]
/// (and with it `tx_timing()`'s hardware-timestamp cookie), which
/// the slice hooks cannot carry. Drivers whose TX path copies from
/// the frame payload use this so timed frames are not refused at
/// `xmit_owned`. Re-registration clears it.
pub fn set_owned_send_context(name: &str, cookie: u64, send: SendFrameCtxFn) -> bool {
    let mut g = IFACES.lock();
    let Some(e) = g
        .as_mut()
        .and_then(|v| v.iter_mut().find(|e| e.name == name))
    else {
        return false;
    };
    e.send_frame_context = Some((cookie, send));
    true
}

/// Install a send hook that receives the skb fields ([`SendInfoCtxFn`])
/// on the registered interface `name`; from then on every lent frame
/// reaches it with the sender's `skb->priority` and recorded RX queue.
/// Re-registration clears it, as it does the context hook.
pub fn set_send_info(name: &str, cookie: u64, send: SendInfoCtxFn) -> bool {
    let mut g = IFACES.lock();
    let Some(e) = g
        .as_mut()
        .and_then(|v| v.iter_mut().find(|e| e.name == name))
    else {
        return false;
    };
    e.send_info = Some((cookie, send));
    true
}

/// Send a complete Ethernet frame out the interface named `iface_name`.
/// Returns `Err` if no such iface is registered or the driver failed.
///
/// The retransmit primitive behind XDP `XDP_TX` (reflect out the ingress
/// iface) and `XDP_REDIRECT` (send out a target iface). We look the send fn up
/// under the lock and release it before calling — the driver's send path may
/// re-enter the registry, and holding the `IrqSafeSpinLock` across it would
/// deadlock. The classifier is the sole XDP caller and invokes this only after
/// its own `XDP_PROGS` lock is released, so no BPF-side lock is held here.
pub fn send_on(iface_name: &str, frame: &[u8]) -> Result<(), ()> {
    let _stack = crate::crossing::into_stack();
    let (send, name) = {
        let g = IFACES.lock();
        let v = g.as_ref().ok_or(())?;
        let e = v.iter().find(|e| e.name == iface_name).ok_or(())?;
        if e.link_layer != LinkLayer::Ethernet {
            return Err(());
        }
        (send_dispatch(e), e.name.clone())
    };
    let result = send.call(frame, crate::TxMeta::plain());
    record_tx_result(&name, frame.len(), result.is_ok());
    result
}

/// [`send_on`] for the device named `iface_name` in `net_ns_id`; `Err` when
/// that namespace has no such device.
pub fn send_on_in(net_ns_id: u64, iface_name: &str, frame: &[u8]) -> Result<(), ()> {
    let _stack = crate::crossing::into_stack();
    if net_ns_id != 0 && iface_name == "lo" {
        let lo = namespace_loopback_snapshot(net_ns_id).ok_or(())?;
        return if lo.link_up {
            lo.xmit_direct(frame)
        } else {
            Err(())
        };
    }
    let send = {
        let g = IFACES.lock();
        let v = g.as_ref().ok_or(())?;
        let e = v
            .iter()
            .find(|e| e.net_ns_id == net_ns_id && e.name == iface_name)
            .ok_or(())?;
        if e.link_layer != LinkLayer::Ethernet {
            return Err(());
        }
        send_dispatch(e)
    };
    let result = send.call(frame, crate::TxMeta::plain());
    record_tx_result(iface_name, frame.len(), result.is_ok());
    result
}

/// The ifindex, in its own namespace, of the device that the kernel calls
/// `iface_name`. `None` if no device has that key.
#[must_use]
pub fn ifindex_of(iface_name: &str) -> Option<u32> {
    if iface_name == "lo" {
        return Some(1);
    }
    let g = IFACES.lock();
    g.as_ref()?
        .iter()
        .find(|e| e.name == iface_name)
        .map(|e| e.ifindex)
}

/// [`ifindex_of`] the device of this name in namespace `net_ns_id`.
pub fn ifindex_of_in(net_ns_id: u64, iface_name: &str) -> Option<u32> {
    if iface_name == "lo" {
        return Some(1);
    }
    let g = IFACES.lock();
    g.as_ref()?
        .iter()
        .find(|e| e.net_ns_id == net_ns_id && e.name == iface_name)
        .map(|e| e.ifindex)
}

/// The name of device `ifindex` of namespace `net_ns_id`, empty when there is
/// none.
pub(crate) fn name_of_in(net_ns_id: u64, ifindex: u32) -> alloc::string::String {
    if ifindex == LOOPBACK_IFINDEX {
        return "lo".into();
    }
    by_index_in(net_ns_id, ifindex)
        .map(|entry| entry.name)
        .unwrap_or_default()
}

/// First interface visible in `net_ns_id`.
pub fn primary_in(net_ns_id: u64) -> Option<NetIfaceSnapshot> {
    let g = IFACES.lock();
    let entry = g
        .as_ref()?
        .iter()
        .find(|entry| entry.net_ns_id == net_ns_id && entry.link_layer == LinkLayer::Ethernet)?;
    Some(snapshot(entry))
}

/// Look up an interface by the kernel's own name for it, only when it belongs to
/// `net_ns_id`. The name that a program gives goes to [`dev_get_by_name`].
pub fn lookup_in(net_ns_id: u64, name: &str) -> Option<NetIfaceSnapshot> {
    if net_ns_id != 0 && name == "lo" {
        if let Some(lo) = namespace_loopback_snapshot(net_ns_id) {
            return Some(lo);
        }
    }
    let g = IFACES.lock();
    let entry = g
        .as_ref()?
        .iter()
        .find(|entry| entry.net_ns_id == net_ns_id && entry.name == name)?;
    Some(snapshot(entry))
}

/// How often the MTU of a device has changed ([`mtu_changes`]).
static MTU_CHANGES: AtomicU32 = AtomicU32::new(0);

/// A number that is another one once a device has a new MTU, for who keeps what it made
/// of one and looks here without a lock.
pub(crate) fn mtu_changes() -> u32 {
    MTU_CHANGES.load(Ordering::Acquire)
}

/// A device, or IPv6 on it, has a new MTU.
pub(crate) fn mtu_changed() {
    MTU_CHANGES.fetch_add(1, Ordering::AcqRel);
}

/// The MAC of the interface [`lookup_in`] would find, without building
/// its whole snapshot: callers that only need the link address (ND
/// solicitations) otherwise carry the ~600-byte snapshot by value on
/// the stack, on paths the frame budget counts.
pub fn mac_in(net_ns_id: u64, name: &str) -> Option<[u8; 6]> {
    if net_ns_id != 0 && name == "lo" {
        if let Some(mac) = NAMESPACE_LOOPBACKS
            .lock()
            .get(&net_ns_id)
            .map(|lo| lo.entry.mac)
        {
            return Some(mac);
        }
    }
    let g = IFACES.lock();
    let entry = g
        .as_ref()?
        .iter()
        .find(|entry| entry.net_ns_id == net_ns_id && entry.name == name)?;
    Some(entry.mac)
}

/// Move an interface between network namespaces: the tests' form of
/// [`dev_change_net_namespace`].
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn set_net_ns(name: &str, net_ns_id: u64) -> bool {
    dev_change_net_namespace(name, net_ns_id).is_ok()
}

/// [`dev_change_net_namespace_as`] for a device that keeps its name.
pub(crate) fn dev_change_net_namespace(name: &str, net_ns_id: u64) -> Result<(), i32> {
    dev_change_net_namespace_as(name, net_ns_id, None, None)
}

/// Linux `__dev_change_net_namespace(dev, net, pat, new_ifindex)`: -EINVAL for a
/// namespace-local device (`netns_immutable`: `lo`), nothing for the same
/// namespace. The device keeps its name (`dev->name`) unless one of `net_ns_id`
/// has it; then it takes `pat`, a name or a `%d` template that is free there, and
/// without one the move is -EEXIST. It gets the number `new_ifindex` (-EBUSY if a
/// device of `net_ns_id` has it); without one it keeps its own if that is free
/// there, and takes a new one if it is not. The rest is the "mini version of
/// register_netdevice / unregister_netdevice": a running device is closed
/// (`netif_close`: NETDEV_GOING_DOWN, `ndo_stop`, NETDEV_DOWN),
/// NETDEV_UNREGISTER is raised in the old namespace, the unicast and multicast
/// lists are flushed (`dev_uc_flush` / `dev_mc_flush`), the device moves, and
/// NETDEV_REGISTER is raised in the new one. `Err(19)` when `name`, the kernel's
/// own name of the device, is not registered.
pub(crate) fn dev_change_net_namespace_as(
    name: &str,
    net_ns_id: u64,
    pat: Option<&str>,
    new_ifindex: Option<u32>,
) -> Result<(), i32> {
    let _stack = crate::crossing::into_stack();
    use crate::netdev_notifier as nn;
    const EINVAL: i32 = 22;
    let dev = lookup(name).ok_or(19)?;
    if dev.name == "lo" {
        return Err(EINVAL);
    }
    if dev.net_ns_id == net_ns_id {
        return Ok(());
    }
    // "The interface netns is immutable".
    if crate::bonding::netns_immutable(name) {
        return Err(EINVAL);
    }
    check_room(net_ns_id)?;
    // Nobody else there gets the name or the number while the device is on its way.
    let there = names::keep_in(net_ns_id, &dev, pat, new_ifindex)?;
    // "If device is running close it first."
    if dev.link_up {
        let _ = try_set_link_state(name, false);
    }
    // "Notify protocols, that we are about to destroy this device."
    if let Some(closed) = lookup(name) {
        nn::call_netdevice_notifiers(nn::NETDEV_UNREGISTER, &closed);
    }
    flush_hw_addrs(name);
    if !move_net_ns(name, net_ns_id, &there) {
        return Err(19);
    }
    // KOBJ_REMOVE in the old namespace and KOBJ_ADD in the new one.
    net_sysfs_notify(NetSysfsEvent::Updated(name));
    // `inetdev_destroy`, then `inetdev_init` in the new namespace.
    reset_dev_conf(name);
    // "Notify protocols, that a new device appeared."
    if let Some(moved) = lookup(name) {
        nn::call_netdevice_notifiers(nn::NETDEV_REGISTER, &moved);
        crate::netdev_adj::sysfs_resync(&moved);
    }
    Ok(())
}

/// `fib_disable_ip`, `rt6_disable_ip`: the routes out of the device `name`, which
/// leaves its namespace, are the namespace's and do not go with it, and neither do
/// the IPv6 neighbours it knew there.
#[inline(never)]
fn forget_routes(name: &str) {
    crate::route::remove_interface(name);
    crate::ipv6::route::remove_interface(name);
    crate::ipv6::ndp::remove_interface(name);
    crate::ipv6_stack::remove_interface(name);
}

/// Each namespace's devices together, as [`register_inner`] keeps them,
/// after a device changed its namespace. The sort is stable, so a
/// namespace's devices keep the order they registered in.
fn by_namespace(ifaces: &mut [NetIfaceEntry]) {
    ifaces.sort_by_key(|entry| entry.net_ns_id);
}

/// The namespace switch of [`dev_change_net_namespace`]: ownership, the name and the
/// number that programs there see, identities, routes and the per-device state the
/// old namespace held.
fn move_net_ns(name: &str, net_ns_id: u64, there: &names::KeptPlace) -> bool {
    let _capture = monitor::PUBLISH.lock();
    let mut g = IFACES.lock();
    let Some(entry) = g
        .as_mut()
        .and_then(|ifaces| ifaces.iter_mut().find(|entry| entry.name == name))
    else {
        return false;
    };
    let old_ns = entry.net_ns_id;
    let old_ifindex = entry.ifindex;
    let native = (old_ns != net_ns_id).then(|| entry.retire_native());
    entry.net_ns_id = net_ns_id;
    entry.set_ifname(&there.ifname);
    entry.ifindex = there.ifindex;
    if old_ns != net_ns_id {
        entry.ownership_epoch = next_ownership_epoch();
        entry.monitor_epoch = 0;
        if entry.packet_generation != 0 {
            entry.packet_generation = monitor::next_epoch().unwrap_or(u64::MAX);
        }
        if entry.link_layer == LinkLayer::Ieee80211Radiotap {
            monitor::carrier(entry, false);
        }
    }
    let moved = snapshot(entry);
    if let Some(ifaces) = g.as_mut() {
        by_namespace(ifaces);
    }
    walk::changed(old_ns, walk::Counted::Devices);
    walk::changed(net_ns_id, walk::Counted::Devices);
    drop(g);
    // `dev_change_net_namespace` unregisters the device from its old
    // namespace (NETDEV_UNREGISTER there).
    if old_ns != net_ns_id {
        forget_routes(name);
        // A frame built in the old namespace must never cross the ownership
        // boundary after ARP completes in the new one. It also cannot be
        // resolved there because pending entries include the old namespace,
        // so retaining it would leak queue capacity until teardown.
        crate::arp_cache::remove_interface(name);
        crate::tcp_stack::neigh_del_timers_on(name);
        crate::raw_sock::netdev_unregister_moved(old_ns, old_ifindex, &moved);
    }
    drop(_capture);
    if let Some(retirement) = native {
        retirement.notify();
    }
    true
}

/// The devices of namespace `net_ns_id`, which ends, go to the initial one. Out of line:
/// its locals are not on the stack while the rest of the namespace goes, which may send
/// and receive.
#[inline(never)]
pub(crate) fn release_namespace(net_ns_id: u64) {
    // `default_device_exit_batch` unregisters the namespace's own `lo` last;
    // nothing in the namespace can reach it once its final reference is gone.
    let loopback = NAMESPACE_LOOPBACKS.lock().remove(&net_ns_id);
    if let Some(mut lo) = loopback {
        lo.entry.retire_native().notify();
        crate::rps::remove_device(lo.entry.uid);
        net_sysfs_notify(NetSysfsEvent::Removed(&sysfs_key(net_ns_id, "lo")));
    }
    let mut retired = Vec::new();
    // Room for all its devices, made with the locks free.
    let mut moved: Vec<(NetIfaceSnapshot, u32, crate::native_emission::Retirement)> = Vec::new();
    let (_capture, mut interfaces) = loop {
        let capture = monitor::PUBLISH.lock();
        let interfaces = IFACES.lock();
        let devs = interfaces.iter().flatten();
        let held = devs.filter(|dev| dev.net_ns_id == net_ns_id).count();
        if held <= moved.capacity() {
            break (capture, interfaces);
        }
        drop(interfaces);
        drop(capture);
        moved.reserve(held);
    };
    {
        index::forget_namespace(net_ns_id);
        walk::forget_namespace(net_ns_id);
        walk::changed(0, walk::Counted::Devices);
        let Some(entries) = interfaces.as_mut() else {
            return;
        };
        for at in 0..entries.len() {
            if entries[at].net_ns_id != net_ns_id {
                continue;
            }
            let ifname = names::on_exit(entries, &entries[at]);
            let old_ifindex = entries[at].ifindex;
            let ifindex = index::reserve_for_move(entries, &RESERVED.lock(), 0, old_ifindex, None);
            let entry = &mut entries[at];
            let native = entry.retire_native();
            entry.net_ns_id = 0;
            entry.set_ifname(&ifname);
            entry.ifindex = ifindex.unwrap_or(old_ifindex);
            entry.ownership_epoch = next_ownership_epoch();
            entry.monitor_epoch = 0;
            if entry.link_layer == LinkLayer::Ieee80211Radiotap {
                monitor::carrier(entry, false);
            }
            if entry.packet_generation != 0 {
                entry.packet_generation = monitor::next_epoch().unwrap_or(u64::MAX);
            }
            moved.push((snapshot(entry), old_ifindex, native));
        }
        by_namespace(entries);
        retired.extend(retired_go_home(entries, net_ns_id));
    }
    drop(interfaces);
    for (entry, old_ifindex, _) in &moved {
        crate::arp_cache::remove_interface(&entry.name);
        crate::tcp_stack::neigh_del_timers_on(&entry.name);
        crate::raw_sock::netdev_unregister_moved(net_ns_id, *old_ifindex, entry);
        forget_routes(&entry.name);
    }
    drop(_capture);
    for key in &retired {
        forget_configuration(key);
        reset_dev_conf(key);
        crate::arp_cache::remove_interface(key);
        crate::tcp_stack::neigh_del_timers_on(key);
    }
    for (mut entry, _, retirement) in moved {
        retirement.notify();
        net_sysfs_notify(NetSysfsEvent::Updated(&entry.name));
        // `inetdev_destroy`, then `inetdev_init` and `ipv6_add_dev` in the initial
        // namespace, where it makes itself no address before it is set up.
        reset_dev_conf(&entry.name);
        entry.link_up = false;
        crate::igmp::is_there(0, &entry.name);
        crate::ipv6::conf::device_added(&entry);
    }
}

/// The devices of namespace `net_ns_id`, which ends and is not the initial one, that
/// a driver took back for a rebind ([`retire_for_rebind`]): like those that are
/// registered they go to the initial namespace, closed and without addresses. The
/// caller holds the lock over `entries`. Returns their keys.
#[inline(never)]
fn retired_go_home(entries: &[NetIfaceEntry], net_ns_id: u64) -> Vec<String> {
    let mut keys = Vec::new();
    loop {
        let taken = {
            let mut retired = RETIRED.lock();
            let at = retired
                .iter()
                .position(|entry| entry.net_ns_id == net_ns_id);
            at.map(|at| retired.remove(at))
        };
        let Some(mut entry) = taken else {
            return keys;
        };
        let ifname = names::on_exit(entries, &entry);
        let ifindex = index::reserve_for_move(entries, &RESERVED.lock(), 0, entry.ifindex, None);
        entry.net_ns_id = 0;
        entry.set_ifname(&ifname);
        entry.ifindex = ifindex.unwrap_or(entry.ifindex);
        entry.link_up = false;
        entry.ipv4 = [0; 4];
        entry.gateway = [0; 4];
        entry.hw_addrs.clear();
        // Its name is kept for the driver there.
        for held in RESERVED
            .lock()
            .iter_mut()
            .filter(|held| held.key == entry.name)
        {
            held.net_ns_id = 0;
            held.name = narf_lib::tcb_arena::TcbString::copy_from_str(&ifname);
        }
        keys.push(entry.name.clone());
        RETIRED.lock().push(entry);
    }
}

// ── Per-namespace loopback (`loopback_net_init`) ────────────────────────
//
// `setup_net` runs every pernet init for a new namespace, and
// `loopback_net_init` (drivers/net/loopback.c) registers that namespace's own
// `lo` at LOOPBACK_IFINDEX. `gen_lo_setup` gives it `IFF_LOOPBACK` and the
// 64 KiB MTU; `register_netdevice` leaves it down and without an address.
//
// The initial namespace's `lo` is the IFACES entry `register_loopback_iface`
// installs. Every `lo` has the same key, which IFACES has once only, so each other
// namespace's `lo` lives here, keyed by its namespace, and the namespace-scoped
// lookups ([`lookup_in`], [`by_index_in`], [`dev_get_by_name`]) answer from it.

/// `LOOPBACK_IFINDEX`: every namespace's `lo` is ifindex 1.
pub const LOOPBACK_IFINDEX: u32 = 1;

/// One non-initial namespace's `lo`.
#[derive(Debug)]
struct NamespaceLoopbackEntry {
    entry: NetIfaceEntry,
    /// `in_dev->ifa_list` in insertion order; `entry.ipv4` is its head.
    ipv4: Vec<LoopbackAddr>,
}

/// An address and prefix length of a [`NamespaceLoopbackEntry`].
#[derive(Debug)]
struct LoopbackAddr {
    addr: ([u8; 4], u8),
    /// `IFA_F_SECONDARY`. The primary ones come first.
    secondary: bool,
    /// The others of its flags ([`crate::ifaddr::kept_flags`]).
    flags: u32,
    /// As for the addresses of other devices ([`crate::ifaddr`]).
    _memory: ObjMemory,
}

static NAMESPACE_LOOPBACKS: IrqSafeSpinLock<TcbMap<u64, NamespaceLoopbackEntry>> =
    IrqSafeSpinLock::new(TcbMap::new());

/// A non-initial namespace's `lo` as its control plane reports it.
#[derive(Clone, Debug)]
pub struct NamespaceLoopback {
    /// The name that programs see.
    pub ifname: Arc<str>,
    /// `IFF_UP`.
    pub up: bool,
    /// The IPv4 addresses, `(address, prefix length)`, in list order.
    pub ipv4: Vec<([u8; 4], u8)>,
    /// Of each of them whether it is a secondary one, and its other flags.
    pub(crate) flags: Vec<(bool, u32)>,
    pub mtu: u32,
    pub stats: IfaceCounterSnapshot,
}

/// `loopback_net_init` for `net_ns_id`: register its own `lo`, down and
/// without an address. Idempotent; the initial namespace's `lo` is
/// [`register_loopback_iface`]'s.
pub(crate) fn create_namespace_loopback(net_ns_id: u64) {
    if net_ns_id == 0 {
        return;
    }
    let uid = DevUid::new(IFACES.lock().as_deref().unwrap_or(&[]));
    NAMESPACE_LOOPBACKS
        .lock()
        .entry(net_ns_id)
        .or_insert_with(|| NamespaceLoopbackEntry {
            entry: namespace_loopback_entry(net_ns_id, uid),
            ipv4: Vec::new(),
        });
    net_sysfs_notify(NetSysfsEvent::Added(&sysfs_key(net_ns_id, "lo")));
}

/// What sysfs calls the device `key` of namespace `net_ns_id`
/// ([`NetSysfsEvent`]): every namespace has a device of the key `lo`, and there is
/// one sysfs.
pub fn sysfs_key(net_ns_id: u64, key: &str) -> alloc::borrow::Cow<'_, str> {
    if net_ns_id != 0 && key == "lo" {
        // No key has two colons in a row ([`names`]).
        alloc::format!("lo::{net_ns_id}").into()
    } else {
        key.into()
    }
}

/// The device that sysfs calls `key` ([`sysfs_key`]).
pub fn snapshot_by_sysfs_key(key: &str) -> Option<NetIfaceSnapshot> {
    match key.strip_prefix("lo::").and_then(|id| id.parse().ok()) {
        Some(net_ns_id) => namespace_loopback_snapshot(net_ns_id),
        None => lookup(key),
    }
}

/// The devices of every namespace that sysfs shows, the loopback devices of the
/// others among them.
pub fn snapshot_for_sysfs() -> Vec<NetIfaceSnapshot> {
    let mut devices = snapshot_every_namespace();
    let mut loopbacks = narf_lib::sync::snapshot_pre_reserved(
        || NAMESPACE_LOOPBACKS.lock(),
        |loopbacks| loopbacks.len(),
        |loopbacks, listed| listed.extend(loopbacks.values().map(|lo| snapshot(&lo.entry))),
    );
    devices.append(&mut loopbacks);
    devices
}

/// `net_ns_id`'s own `lo`, or `None` for the initial namespace (whose `lo`
/// is an ordinary registered device) and for an id no namespace was created
/// with.
pub fn namespace_loopback(net_ns_id: u64) -> Option<NamespaceLoopback> {
    let g = NAMESPACE_LOOPBACKS.lock();
    let lo = g.get(&net_ns_id)?;
    Some(NamespaceLoopback {
        ifname: lo.entry.ifname.clone(),
        up: lo.entry.link_up,
        ipv4: lo.ipv4.iter().map(|a| a.addr).collect(),
        flags: lo.ipv4.iter().map(|a| (a.secondary, a.flags)).collect(),
        mtu: lo.entry.mtu,
        stats: stats_of(&lo.entry),
    })
}

/// One change to a non-initial namespace's `lo`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoopbackChange {
    /// `dev_change_flags`: set or clear IFF_UP.
    Link(bool),
    /// `__inet_insert_ifa` of `(address, prefix length)` with `ifa_flags`.
    AddIpv4([u8; 4], u8, u32),
    /// `devinet_ioctl`: put this one in the place of the first.
    SetPrimaryIpv4([u8; 4], u8),
    /// `inet_del_ifa` of `(address, prefix length)`.
    DelIpv4([u8; 4], u8),
    /// `dev_set_mtu`.
    Mtu(u32),
}

/// Apply `change` to `net_ns_id`'s own `lo`. `ENODEV` when the namespace has
/// none (the initial namespace's `lo` changes through its `AdminHandle`),
/// `ENOBUFS` when the memory cgroup of the task has no room for an address;
/// `Ok(false)` when nothing changed, e.g. an address already present.
pub fn change_namespace_loopback(net_ns_id: u64, change: LoopbackChange) -> Result<bool, i32> {
    let changed = change_loopback_entry(net_ns_id, change)?;
    if let LoopbackChange::Link(up) = change {
        if changed {
            use crate::netlink_route::{rtmsg_ifinfo_change, IFF_RUNNING, IFF_UP};
            rtmsg_ifinfo_change(net_ns_id, "lo", IFF_UP | IFF_RUNNING);
        }
        loopback_link_event(net_ns_id, up, changed);
    }
    Ok(changed)
}

/// [`change_namespace_loopback`], but for what follows when `lo` is up or down: the link
/// message and [`loopback_link_event`].
fn change_loopback_entry(net_ns_id: u64, change: LoopbackChange) -> Result<bool, i32> {
    let memory = match change {
        LoopbackChange::AddIpv4(..) | LoopbackChange::SetPrimaryIpv4(..) => {
            crate::ifaddr::addr_memory()?
        }
        _ => ObjMemory::default(),
    };
    let promote = {
        use narf_lib::sysctl::ipv4_conf::{all, device_in, Key};
        let key = Key::PromoteSecondaries;
        all(net_ns_id, key) != 0 || device_in(net_ns_id, "lo", key) != 0
    };
    let changed = {
        let mut g = NAMESPACE_LOOPBACKS.lock();
        let lo = g
            .get_mut(&net_ns_id)
            .ok_or(narf_lib::errno::ENODEV as i32)?;
        match change {
            LoopbackChange::Link(up) => {
                let changed = lo.entry.link_up != up;
                lo.entry.link_up = up;
                if up {
                    // `inetdev_event(NETDEV_UP)`: a loopback device gets
                    // 127.0.0.1/8; `inet_insert_ifa` drops it when the same
                    // address is already configured.
                    lo.insert_ipv4(([127, 0, 0, 1], 8), 0, memory);
                }
                changed
            }
            LoopbackChange::AddIpv4(addr, prefix_len, flags) => {
                lo.insert_ipv4((addr, prefix_len), flags, memory)
            }
            LoopbackChange::SetPrimaryIpv4(addr, prefix_len) => {
                let new = (addr, prefix_len);
                if lo.ipv4.first().is_some_and(|a| a.addr == new) {
                    return Ok(false);
                }
                let flags = lo.ipv4.first().map_or(0, |a| a.flags);
                if !lo.ipv4.is_empty() {
                    lo.delete_ipv4(0, promote);
                }
                // It may be there as one of the others.
                let _ = lo.insert_ipv4(new, flags, memory);
                lo.entry.ipv4 = lo.ipv4.first().map_or(addr, |a| a.addr.0);
                true
            }
            LoopbackChange::DelIpv4(addr, prefix_len) => {
                let at = lo.ipv4.iter().position(|a| a.addr == (addr, prefix_len));
                if let Some(at) = at {
                    lo.delete_ipv4(at, promote);
                    lo.entry.ipv4 = lo.ipv4.first().map_or([0; 4], |a| a.addr.0);
                }
                at.is_some()
            }
            LoopbackChange::Mtu(mtu) => {
                let changed = lo.entry.mtu != mtu;
                lo.entry.mtu = mtu;
                mtu_changed();
                changed
            }
        }
    };
    if changed && matches!(change, LoopbackChange::Mtu(_)) {
        // `rtnetlink_event` of the NETDEV_CHANGEMTU.
        crate::netlink_route::rtmsg_ifinfo_change(net_ns_id, "lo", 0);
    } else if changed {
        walk::changed(net_ns_id, walk::Counted::Ipv4);
        walk::changed(net_ns_id, walk::Counted::Ipv6);
    }
    Ok(changed)
}

/// NETDEV_UP or NETDEV_DOWN of a namespace's own `lo`, which was not so before if
/// `changed`.
fn loopback_link_event(net_ns_id: u64, up: bool, changed: bool) {
    if !up {
        crate::igmp::down(net_ns_id, "lo");
        crate::ipv6::addrs::device_down(net_ns_id, "lo");
        if changed {
            crate::route::device_down(net_ns_id, "lo");
            crate::nexthop::device_down(net_ns_id, "lo");
        }
    } else if changed {
        crate::igmp::up(net_ns_id, "lo");
        crate::ipv6::addrs::device_up(net_ns_id, "lo");
    }
    if changed && !crate::ipv6::conf::is_disabled(net_ns_id, "lo") {
        crate::ipv6::addrs::loopback_came_or_went(net_ns_id, up);
    }
}

/// Whether two addresses with the lengths of their prefixes are in one.
fn same_prefix(a: ([u8; 4], u8), b: ([u8; 4], u8)) -> bool {
    let mask = crate::ifaddr::prefix_to_mask(a.1);
    a.1 == b.1 && (u32::from_be_bytes(a.0) ^ u32::from_be_bytes(b.0)) & mask == 0
}

impl NamespaceLoopbackEntry {
    /// Where a primary address goes: behind the last primary one.
    fn behind_primary(&self) -> usize {
        let last = self.ipv4.iter().rposition(|a| !a.secondary);
        last.map_or(0, |at| at + 1)
    }

    /// A secondary address goes to the end.
    fn place_ipv4(&mut self, addr: ([u8; 4], u8), flags: u32, memory: ObjMemory) {
        let secondary = self.ipv4.iter().any(|a| same_prefix(a.addr, addr));
        let at = if secondary {
            self.ipv4.len()
        } else {
            self.behind_primary()
        };
        let own = LoopbackAddr {
            addr,
            secondary,
            flags: crate::ifaddr::kept_flags(flags),
            _memory: memory,
        };
        self.ipv4.insert(at, own);
    }

    /// `__inet_del_ifa`: the address at `at` goes. With a primary one go the secondary ones of
    /// its prefix, or with `promote` the first of these takes its place.
    fn delete_ipv4(&mut self, at: usize, promote: bool) {
        let gone = self.ipv4.remove(at);
        if gone.secondary {
            return;
        }
        if !promote {
            self.ipv4.retain(|a| !same_prefix(a.addr, gone.addr));
            return;
        }
        let mut others = self.ipv4.iter();
        let next = others.position(|a| same_prefix(a.addr, gone.addr));
        if let Some(at) = next {
            let mut next = self.ipv4.remove(at);
            next.secondary = false;
            let to = self.behind_primary();
            self.ipv4.insert(to, next);
        }
    }

    /// `__inet_insert_ifa`, unless the same address and prefix is already there.
    fn insert_ipv4(&mut self, addr: ([u8; 4], u8), flags: u32, memory: ObjMemory) -> bool {
        if self.ipv4.iter().any(|a| a.addr == addr) {
            return false;
        }
        self.place_ipv4(addr, flags, memory);
        if self.entry.ipv4 == [0; 4] {
            self.entry.ipv4 = addr.0;
        }
        true
    }
}

pub(crate) fn namespace_loopback_snapshot(net_ns_id: u64) -> Option<NetIfaceSnapshot> {
    NAMESPACE_LOOPBACKS
        .lock()
        .get(&net_ns_id)
        .map(|lo| snapshot(&lo.entry))
}

/// The registry entry of `net_ns_id`'s `lo` as `register_netdevice` leaves
/// a freshly set-up loopback device.
fn namespace_loopback_entry(net_ns_id: u64, uid: DevUid) -> NetIfaceEntry {
    NetIfaceEntry {
        name: String::from("lo"),
        ifname: Arc::from("lo"),
        mac: [0; 6],
        link_layer: LinkLayer::Ethernet,
        packet_generation: 0,
        ownership_epoch: next_ownership_epoch(),
        registration_epoch: next_ownership_epoch(),
        native_lifetime: crate::native_emission::ProviderLifetime::new(),
        monitor_epoch: 0,
        monitor_tx: None,
        send: context_send_placeholder,
        send_context: Some((net_ns_id, namespace_loopback_send)),
        send_info: None,
        ipv4: [0; 4],
        gateway: [0; 4],
        // `gen_lo_setup(dev, (64 * 1024), ...)`.
        mtu: 64 * 1024,
        link_up: false,
        open_stop: None,
        ndo_open_stop: None,
        control: None,
        open_stop_target: None,
        net_ns_id,
        ifindex: LOOPBACK_IFINDEX,
        uid,
        driver: "",
        driver_version: None,
        fw_version: None,
        bus_info: String::new(),
        dev_type: DevType::ETHERNET,
        change_carrier: None,
        promiscuity: 0,
        allmulti: 0,
        dev_flags: flags::DevFlags::new("lo"),
        hw_addrs: TcbChunks::new(),
        name_assign_type: 2, // NET_NAME_PREDICTABLE
        addr_assign_type: 0,
        dev_id: 0,
        dev_port: 0,
        link_mode: 0,
        netdev_group: 0,
        dormant: false,
        testing: false,
        ifalias: Vec::new(),
        tx_queue_len: 1000,
        gro_flush_timeout_ns: 0,
        napi_defer_hard_irqs: 0,
        proto_down: false,
        threaded: false,
        carrier: true,
        carrier_known: true,
        link_watch: linkwatch::LinkWatch::new(true),
        carrier_changes: 0,
        carrier_up_count: 0,
        carrier_down_count: 0,
        speed_mbps: None,
        duplex: None,
        media_available: None,
        phy_type: None,
        phy_type_name: None,
        stats: IfaceCounterSnapshot::empty("lo"),
        rx_counters: new_rx_counters(),
        offloads: Default::default(),
        offload_hardware: Default::default(),
        feature_wanted: None,
        gro_supported: false,
        driver_hw_features: 0,
        driver_features: 0,
        rss_indir_user_size: 0,
        vlan_vids: TcbChunks::new(),
        mqprio: None,
        software_gro: false,
        send_frame: None,
        tx_backpressure: None,
        send_frame_context: None,
        tx_pools: None,
        tx_headroom: 0,
        sw_netstats: false,
        requested: false,
        _memory: None,
    }
}

/// `loopback_xmit` for a non-initial namespace's `lo`: the frame is received
/// on that same device, so it is dispatched in that namespace only.
fn namespace_loopback_send(net_ns_id: u64, frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
    let dev = namespace_loopback_snapshot(net_ns_id).ok_or(())?;
    // The IPv6 receive path (`ipv6_stack::rx_frame`) still resolves its
    // namespace from the device name, which would hand this frame to the
    // initial namespace's `lo`. Drop it rather than cross the namespace
    // boundary; the socket layer delivers `::1` traffic in-process.
    if frame.get(12..14) == Some(&[0x86, 0xDD][..]) {
        return Err(());
    }
    loopback_guarded(|| {
        let mut buf = frame.to_vec();
        if let Some(lo) = NAMESPACE_LOOPBACKS.lock().get_mut(&net_ns_id) {
            lo.entry.stats.rx_packets = lo.entry.stats.rx_packets.saturating_add(1);
            lo.entry.stats.rx_bytes = lo.entry.stats.rx_bytes.saturating_add(buf.len() as u64);
        }
        crate::tcp_stack::rx_handler_native_resolved(&dev, &mut buf, None);
    });
    Ok(())
}

/// Pick the egress iface for a destination IPv4 address by consulting
/// the FIB and falling back to `primary()`. The returned snapshot is
/// what TCP / UDP / ICMP send paths use to stamp the source MAC and
/// dispatch the frame so each flow exits on the correct NIC instead
/// of always the first-registered one.
pub fn for_dst(dst: [u8; 4]) -> Option<NetIfaceSnapshot> {
    for_dst_in(0, dst)
}

pub fn for_dst_in(net_ns_id: u64, dst: [u8; 4]) -> Option<NetIfaceSnapshot> {
    ethernet_route_in(net_ns_id, dst, 0).map(|route| route.dev)
}

/// IPv4 output parameters selected by a single route lookup.
pub(crate) struct Ipv4Egress {
    pub dev: NetIfaceSnapshot,
    pub nexthop: crate::route::Gateway,
    pub src: [u8; 4],
    /// What the route says of the MTU and the TTL.
    pub metrics: PacketMetrics,
}

impl Ipv4Egress {
    pub(crate) fn from_route(dev: NetIfaceSnapshot, route: crate::route::RouteResult) -> Self {
        let src = if route.src == crate::ipv4::Ipv4Addr::UNSPECIFIED {
            dev.ipv4
        } else {
            route.src.0
        };
        Self {
            dev,
            nexthop: route.nexthop,
            src,
            metrics: route.metrics,
        }
    }
}

/// Keep the output device and next hop from one FIB lookup. If no Ethernet
/// route exists, preserve the direct-send fallback through the primary NIC.
pub(crate) fn ethernet_route_in(net_ns_id: u64, dst: [u8; 4], oif: u32) -> Option<Ipv4Egress> {
    let flow = crate::route::Flow4::to(net_ns_id, crate::ipv4::Ipv4Addr(dst));
    ethernet_route_for(flow, oif).ok()
}

/// [`ethernet_route_in`] for the packets of `flow`, or the errno for their
/// sender. A rule or a route that refuses them is no lack of a route.
pub(crate) fn ethernet_route_for(
    flow: crate::route::Flow4<'_>,
    oif: u32,
) -> Result<Ipv4Egress, i32> {
    use crate::route::{no_route_errno, route_output, Flow4};
    let (net_ns_id, dst) = (flow.net_ns_id, flow.dst.0);
    if oif != 0 {
        let dev = by_index_in(net_ns_id, oif).ok_or(narf_lib::errno::ENODEV as i32)?;
        let route = route_output(&Flow4 {
            oif: Some(&dev.name),
            ..flow
        })
        .map_err(no_route_errno)?;
        return Ok(Ipv4Egress::from_route(dev, route));
    }
    match route_output(&flow) {
        Ok(route) => {
            if let Some(dev) = lookup_in(net_ns_id, &route.iface) {
                if dev.link_layer == LinkLayer::Ethernet {
                    return Ok(Ipv4Egress::from_route(dev, route));
                }
            }
        }
        Err(Some(errno)) => return Err(errno),
        Err(None) => {}
    }
    let dev = primary_in(net_ns_id).ok_or(no_route_errno(None))?;
    Ok(Ipv4Egress {
        src: dev.ipv4,
        dev,
        nexthop: dst.into(),
        metrics: Default::default(),
    })
}

/// Where a socket's datagrams go (`struct rtable`).
#[derive(Copy, Clone, Debug)]
pub struct OutputRoute {
    /// The source that they take where the socket has none.
    pub src: [u8; 4],
    pub ifindex: u32,
    /// That of the device.
    pub mtu: u32,
    /// What the route says of the MTU and the TTL.
    pub metrics: PacketMetrics,
}

/// `ip_route_output_flow` for the datagrams `sent` to `dst`, out of the device
/// `oif` if that is not 0.
pub fn output_route_in(
    net_ns_id: u64,
    dst: [u8; 4],
    oif: u32,
    sent: &crate::route::SocketFlow,
) -> Result<OutputRoute, i32> {
    let flow = crate::route::Flow4::sent(net_ns_id, dst, sent);
    ethernet_route_for(flow, oif).map(|egress| OutputRoute {
        src: egress.src,
        ifindex: egress.dev.ifindex,
        mtu: egress.dev.mtu,
        metrics: egress.metrics,
    })
}

/// Send a complete Ethernet frame through the iface chosen by
/// `for_dst(dst_ip)`. Returns Err if no iface is registered or the
/// driver failed.
pub fn send_for_dst(dst: [u8; 4], frame: &[u8]) -> Result<(), ()> {
    for_dst(dst).ok_or(())?.xmit(frame)
}

/// Owned-by-value snapshot of a NetIfaceEntry. Used to avoid
/// holding the IFACES lock while rendering / sending.
#[derive(Clone, Debug)]
pub struct NetIfaceSnapshot {
    /// The kernel's own name of the device ([`NetIfaceEntry::name`]), for
    /// [`lookup`] and everything else that is kept for a device.
    pub name: String,
    /// The name that programs see and give ([`NetIfaceEntry::ifname`]).
    pub ifname: Arc<str>,
    pub mac: [u8; 6],
    pub link_layer: LinkLayer,
    /// Binding generation for devices whose link representation can change.
    pub packet_generation: u64,
    /// Nonzero identity epoch for retained interface operations; zero means exhausted.
    pub ownership_epoch: u64,
    registration_epoch: u64,
    /// The driver's transmit hook. Private: every kernel transmit goes
    /// through [`NetIfaceSnapshot::xmit`] so packet taps see it.
    driver_send: SendDispatch,
    pub ipv4: [u8; 4],
    pub gateway: [u8; 4],
    pub mtu: u32,
    pub link_up: bool,
    pub net_ns_id: u64,
    /// The number that programs of the device's namespace see and give
    /// ([`NetIfaceEntry::ifindex`]).
    pub ifindex: u32,
    /// The kernel's own number of the device ([`NetIfaceEntry::uid`]), for
    /// [`lookup_uid`] and everything else that is kept for a device.
    pub uid: DevUid,
    /// `dev->promiscuity != 0` (`IFF_PROMISC` in `dev->flags`).
    pub promisc: bool,
    /// `dev->allmulti != 0` (`IFF_ALLMULTI` in `dev->flags`).
    pub allmulti: bool,
    dev_flags: flags::DevFlags,
    /// What kind of link it is ([`set_dev_type`]).
    pub dev_type: DevType,
    pub name_assign_type: u8,
    pub addr_assign_type: u8,
    pub dev_id: u32,
    pub dev_port: u32,
    pub link_mode: u8,
    pub netdev_group: u32,
    pub dormant: bool,
    pub testing: bool,
    /// `dev->ifalias`: any bytes but NUL.
    pub ifalias: Vec<u8>,
    pub tx_queue_len: u32,
    pub gro_flush_timeout_ns: u64,
    pub napi_defer_hard_irqs: u32,
    pub proto_down: bool,
    pub threaded: bool,
    pub carrier: bool,
    /// See `NetIfaceEntry::carrier_known`.
    pub carrier_known: bool,
    pub carrier_changes: u32,
    pub carrier_up_count: u32,
    pub carrier_down_count: u32,
    pub speed_mbps: Option<u32>,
    pub duplex: Option<LinkDuplex>,
    /// Transceiver/module presence, mirrored from the entry
    /// (issue #791 / #867). Survives carrier-down: a seated module
    /// with no link still reads `Some(true)`.
    pub media_available: Option<bool>,
    /// Raw firmware PHY-type code, mirrored from the entry
    /// (issue #791 / #867). Family-defined; see the entry field.
    pub phy_type: Option<u8>,
    /// Decoded PHY-type name, mirrored from the entry (issue
    /// #867). Family-defined; see the entry field.
    pub phy_type_name: Option<&'static str>,
    pub stats: IfaceCounterSnapshot,
    rx_counters: Arc<RxCounters>,
    /// Offloads this interface's send path honors; the stack requests them
    /// via [`crate::TxMeta`] rather than computing in software.
    pub offloads: crate::OffloadCapabilities,
    /// The driver's toggleable and active feature bits (Linux
    /// `dev->hw_features` / `dev->features`), mirrored from the entry, so a
    /// NETDEV_UNREGISTER listener reads them from the device being
    /// unregistered after it left the registry (`unlist_netdevice` runs
    /// before the notifier in `unregister_netdevice_many_notify`).
    pub(crate) driver_hw_features: u64,
    pub(crate) driver_features: u64,
    /// Whether ingress on this interface uses software GRO.
    pub software_gro: bool,
    /// Zero-copy TX hook, mirrored from the entry. `Some` ⇒ the stack may hand
    /// an owned [`crate::Frame`] to [`Self::xmit_frame`]; private so every
    /// transmit still passes through the snapshot's tap-aware methods.
    send_frame: Option<SendFrameFn>,
    send_frame_context: Option<(u64, SendFrameCtxFn)>,
    /// Queue-local TX recyclers retained by value with this route snapshot.
    /// Keeping the `Arc` here lets the TCP fast path acquire a build buffer
    /// without re-entering the global interface registry lock per packet.
    tx_pools: Option<TcbArc<TxPoolSet>>,
    tx_headroom: usize,
    tx_backpressure: Option<TcbArc<dyn crate::txq::TxBackpressure>>,
}

/// The IPv4 5-tuple a zero-copy transmit picks its queue's pool by
/// ([`NetIfaceSnapshot::tx_acquire_ipv4_proto`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ipv4Flow {
    pub proto: u8,
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
}

impl NetIfaceSnapshot {
    /// `!netif_carrier_ok`: the driver has said that there is no carrier.
    pub(crate) fn no_carrier(&self) -> bool {
        self.carrier_known && !self.carrier
    }

    /// The driver's transmit-queue contract, if it implements one.
    pub fn tx_backpressure(&self) -> Option<&TcbArc<dyn crate::txq::TxBackpressure>> {
        self.tx_backpressure.as_ref()
    }

    /// Queue `q` when its grafted qdisc is `fq` pacing and active:
    /// data segments must be enqueued there for EDT to be honoured,
    /// instead of the direct driver offer the other qdiscs allow
    /// under TSQ.
    fn fq_pacing_queue(
        &self,
        driver: &dyn crate::txq::TxBackpressure,
        q: u16,
    ) -> Option<TcbArc<crate::txq::TxQueue>> {
        let txq = driver.tx_queue(q)?;
        (txq.is_active() && txq.qdisc_kind() == crate::txq::QdiscKind::Fq).then_some(txq)
    }

    /// `qdisc_bstats_update` on queue `q`'s qdisc for a segment TCP offered
    /// to the driver itself: Linux sends it through `__dev_xmit_skb`, whose
    /// bypass counts it. `noqueue` and `noop` count nothing.
    fn qdisc_count_direct(
        driver: &dyn crate::txq::TxBackpressure,
        q: u16,
        (pkt_len, pkt_segs): (u32, u32),
    ) {
        use crate::txq::QdiscKind::{Noop, Noqueue};
        if let Some(txq) = driver.tx_queue(q) {
            if txq.is_active() && !matches!(txq.qdisc_kind(), Noop | Noqueue) {
                txq.bstats_update(pkt_len, pkt_segs);
            }
        }
    }

    /// Offer an owned frame to queue `q` of a backpressure-aware driver.
    /// Taps see it first, as in `dev_hard_start_xmit`; a frame refused as
    /// busy is offered again later and is tapped again, as Linux's requeue
    /// is. Only an accepted or dropped frame is counted.
    pub(crate) fn try_xmit_frame(
        &self,
        driver: &dyn crate::txq::TxBackpressure,
        q: u16,
        frame: crate::Frame,
        meta: crate::TxMeta,
        info: TxSkbInfo,
    ) -> Result<(), crate::txq::TxRefusal> {
        // IPsec-offload frames go through `xmit_lent`'s validation only.
        if self.link_layer != LinkLayer::Ethernet || meta.xfrm.is_some() {
            return Err(crate::txq::TxRefusal::Dropped);
        }
        // With `fq` grafted, a data segment goes through the qdisc
        // like every other frame in Linux (`__dev_queue_xmit`): its
        // EDT is honoured there, and the TSQ charge in the frame is
        // returned only when it completes, so TSQ bounds what pacing
        // may hold. Enqueued is taken, even while held for its EDT.
        if let Some(txq) = self.fq_pacing_queue(driver, q) {
            crate::sock_tstamp::tstamp_sched(&frame);
            let len = frame.len() as usize;
            let (pkt_len, pkt_segs) = crate::txq::qdisc_pkt_len_segs(frame.payload(), &meta);
            let skb = crate::txq::QdiscSkb {
                protocol: crate::raw_sock::tx_protocol(frame.payload()),
                frame,
                meta,
                pkt_len,
                pkt_segs,
                priority: info.priority,
                edt_ns: info.edt_ns,
                origin: None,
            };
            return match txq.qdisc_enqueue(self, q, skb, self.tx_queue_len) {
                Ok(()) => {
                    txq.qdisc_run_on(self);
                    Ok(())
                }
                Err(skb) => {
                    self.tx_return(skb.frame);
                    record_tx_result_dev(self, len, false);
                    Err(crate::txq::TxRefusal::Dropped)
                }
            };
        }
        let len = frame.len() as usize;
        crate::raw_sock::dev_queue_xmit_nit(
            self,
            frame.payload(),
            crate::raw_sock::tx_protocol(frame.payload()),
            None,
        );
        crate::sock_tstamp::tstamp_sched(&frame);
        let tstamp = frame.tx_tstamp().cloned();
        let counts = crate::txq::qdisc_pkt_len_segs(frame.payload(), &meta);
        let result = driver.try_xmit(q, frame, meta);
        if result != Err(crate::txq::TxRefusal::Busy) {
            Self::qdisc_count_direct(driver, q, counts);
            record_tx_result_dev(self, len, result.is_ok());
        }
        if let (Ok(()), Some(tstamp)) = (result, tstamp) {
            tstamp.tx_handed_off();
        }
        result
    }

    /// As [`Self::try_xmit_frame`] for a frame the driver copies.
    pub(crate) fn try_xmit_copy(
        &self,
        driver: &dyn crate::txq::TxBackpressure,
        q: u16,
        frame: &[u8],
        meta: crate::TxMeta,
        charge: Option<crate::txq::TxCharge>,
        info: TxSkbInfo,
    ) -> Result<(), crate::txq::TxRefusal> {
        // IPsec-offload frames go through `xmit_lent`'s validation only.
        if self.link_layer != LinkLayer::Ethernet || meta.xfrm.is_some() {
            return Err(crate::txq::TxRefusal::Dropped);
        }
        if let Some(txq) = self.fq_pacing_queue(driver, q) {
            // `fq` holds frames, so the lent bytes are copied into an
            // owned frame (the skb Linux allocated), charge attached.
            let Some(mut owned) = self.qdisc_frame(TxSkb::Lent(frame), q) else {
                record_tx_result_dev(self, frame.len(), false);
                return Err(crate::txq::TxRefusal::Dropped);
            };
            if let Some(charge) = charge {
                owned.set_tx_charge(charge);
            }
            crate::sock_tstamp::tstamp_sched(&owned);
            let (pkt_len, pkt_segs) = crate::txq::qdisc_pkt_len_segs(frame, &meta);
            let skb = crate::txq::QdiscSkb {
                protocol: crate::raw_sock::tx_protocol(owned.payload()),
                frame: owned,
                meta,
                pkt_len,
                pkt_segs,
                priority: info.priority,
                edt_ns: info.edt_ns,
                origin: None,
            };
            return match txq.qdisc_enqueue(self, q, skb, self.tx_queue_len) {
                Ok(()) => {
                    txq.qdisc_run_on(self);
                    Ok(())
                }
                Err(skb) => {
                    self.tx_return(skb.frame);
                    record_tx_result_dev(self, frame.len(), false);
                    Err(crate::txq::TxRefusal::Dropped)
                }
            };
        }
        crate::raw_sock::dev_queue_xmit_nit(self, frame, crate::raw_sock::tx_protocol(frame), None);
        let result = driver.try_xmit_copy(q, frame, meta, charge);
        if result != Err(crate::txq::TxRefusal::Busy) {
            let counts = crate::txq::qdisc_pkt_len_segs(frame, &meta);
            Self::qdisc_count_direct(driver, q, counts);
            record_tx_result_dev(self, frame.len(), result.is_ok());
        }
        result
    }

    /// Whether this interface accepts zero-copy (owned-`Frame`) transmits. When
    /// false the stack builds into a `Vec` and uses [`Self::xmit_meta`].
    pub fn zero_copy_tx(&self) -> bool {
        self.send_frame.is_some() && self.tx_pools.is_some()
    }

    /// Acquire a zero-copy TX frame through this already-resolved interface
    /// snapshot. The route/TCP fast path holds this snapshot for the flow, so
    /// no global registry lock is taken per packet.
    pub(crate) fn tx_acquire(&self, len: usize) -> Option<crate::Frame> {
        let pools = self.tx_pools.as_ref()?;
        self.tx_acquire_from_pool(len, pools.acquire_pool()?)
    }

    /// Acquire a TCP/IPv4 zero-copy frame for a flow not yet bound to a
    /// transmit queue. A driver with a transmit-queue contract posts the
    /// flow on the queue its [`crate::txq::TxBackpressure::tx_select_queue`]
    /// picks and recycles the completed buffer into that ring's pool, so the
    /// frame is built in that queue's pool: built anywhere else, each frame
    /// moved a buffer from the pool it came from to the posting ring's, and
    /// the pools the stack's own hash named ran dry. Without a contract,
    /// affinity-enabled drivers use the same symmetric 4-tuple mapping as
    /// their regular TX path and all others the round-robin selection.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn tx_acquire_ipv4_flow(
        &self,
        len: usize,
        src: [u8; 4],
        dst: [u8; 4],
        src_port: u16,
        dst_port: u16,
        info: TxSkbInfo,
    ) -> Option<crate::Frame> {
        let flow = Ipv4Flow {
            proto: crate::pkt::IP_PROTO_TCP,
            src,
            dst,
            src_port,
            dst_port,
        };
        self.tx_acquire_ipv4_proto(len, flow, info)
    }

    /// [`Self::tx_acquire_ipv4_flow`] for an IPv4 `flow` of any protocol
    /// (UDP builds its datagrams here): the pool of the queue the driver
    /// picks for the flow and `info` (`netdev_core_pick_tx`).
    pub(crate) fn tx_acquire_ipv4_proto(
        &self,
        len: usize,
        flow: Ipv4Flow,
        info: TxSkbInfo,
    ) -> Option<crate::Frame> {
        let Ipv4Flow {
            proto,
            src,
            dst,
            src_port,
            dst_port,
        } = flow;
        let pools = self.tx_pools.as_ref()?;
        let selected = match self.tx_backpressure.as_ref() {
            Some(driver) => {
                let probe = crate::rss::flow_probe_ipv4(src, dst, proto, src_port, dst_port);
                pools.acquire_pool_on(usize::from(crate::xps::netdev_pick_tx(
                    self.uid,
                    driver.as_ref(),
                    &probe,
                    info,
                )))?
            }
            None => pools.acquire_ipv4_flow(src, dst, src_port, dst_port)?,
        };
        self.tx_acquire_from_pool(len, selected)
    }

    /// As [`Self::tx_acquire_ipv4_flow`] for a TCP/IPv6 flow. Without a
    /// transmit-queue contract the selection stays round-robin.
    pub(crate) fn tx_acquire_ipv6_flow(
        &self,
        len: usize,
        src: [u8; 16],
        dst: [u8; 16],
        src_port: u16,
        dst_port: u16,
        info: TxSkbInfo,
    ) -> Option<crate::Frame> {
        let pools = self.tx_pools.as_ref()?;
        let selected = match self.tx_backpressure.as_ref() {
            Some(driver) => {
                let probe = crate::rss::flow_probe_ipv6(
                    src,
                    dst,
                    crate::pkt::IP_PROTO_TCP,
                    src_port,
                    dst_port,
                );
                pools.acquire_pool_on(usize::from(crate::xps::netdev_pick_tx(
                    self.uid,
                    driver.as_ref(),
                    &probe,
                    info,
                )))?
            }
            None => pools.acquire_pool()?,
        };
        self.tx_acquire_from_pool(len, selected)
    }

    /// Acquire from transmit queue `queue`'s own pool and no other, for a
    /// connection already bound to that queue: its frame is then posted and
    /// recycled on the ring whose pool it came from, so that pool covers
    /// exactly what its ring holds in flight. `None` when the queue has no
    /// pool, the frame does not fit, or the pool is empty (backpressure).
    pub(crate) fn tx_acquire_on_queue(&self, len: usize, queue: u16) -> Option<crate::Frame> {
        let pools = self.tx_pools.as_ref()?;
        self.tx_acquire_from_pool(len, pools.acquire_pool_on(usize::from(queue))?)
    }

    /// Give back a frame acquired from this interface's zero-copy pools that
    /// will not be transmitted (a netfilter drop, a copy queued on an
    /// unresolved neighbour): its buffer returns to the queue-local pool it
    /// was drawn from, through the pools this snapshot holds — no registry
    /// lock. Dropping the frame instead freed the buffer and shrank that
    /// pool for good.
    pub(crate) fn tx_return(&self, frame: crate::Frame) {
        let (buf, _offset, _len, queue) = frame.into_parts_with_offset_and_queue();
        if let Some(pool) = self.tx_pools.as_ref().and_then(|pools| pools.pool(queue)) {
            pool.release(buf);
        }
    }

    /// Number of per-queue zero-copy pools; 0 when zero-copy TX is off.
    pub(crate) fn tx_pool_queues(&self) -> usize {
        self.tx_pools.as_ref().map_or(0, |pools| pools.pools.len())
    }

    fn tx_acquire_from_pool(
        &self,
        len: usize,
        (queue, pool): (u16, &TcbArc<DmaPool>),
    ) -> Option<crate::Frame> {
        if self.tx_headroom + len > pool.buf_len() {
            return None;
        }
        let Some(buf) = pool.try_acquire() else {
            // The pool ran dry: it grows from task context
            // (`txq::tx_pool_grow`); this frame is built in memory.
            crate::txq::tx_pool_grow(pool);
            return None;
        };
        Some(crate::Frame::with_offset_on_queue(
            buf,
            self.tx_headroom as u32,
            len as u32,
            queue,
        ))
    }

    /// Transmit a frame the stack built directly into a DMA buffer drawn from
    /// this iface's TX pool ([`tx_acquire`]) — no copy. Runs the AF_PACKET
    /// outgoing tap (like [`Self::xmit_meta`]) then hands ownership to the
    /// driver's zero-copy hook, which DMAs the buffer and recycles it. Falls
    /// back to a slice copy through the classic send fn if the iface somehow
    /// lost its hook between acquire and xmit. A device with a transmit-queue
    /// contract takes it through its queue's qdisc ([`Self::dev_queue_xmit`]).
    pub fn xmit_frame(&self, frame: crate::Frame, meta: crate::TxMeta) -> Result<(), ()> {
        self.xmit_owned(frame, meta, TxSkbInfo::default(), TxOrigin::None, false)
    }
    /// [`Self::xmit_frame`] with the skb fields queue selection and the
    /// qdisc read (`skb->priority`, the recorded RX queue).
    pub fn xmit_frame_info(
        &self,
        frame: crate::Frame,
        meta: crate::TxMeta,
        info: TxSkbInfo,
    ) -> Result<(), ()> {
        self.xmit_owned(frame, meta, info, TxOrigin::None, false)
    }
    pub fn xmit_frame_from(
        &self,
        frame: crate::Frame,
        meta: crate::TxMeta,
        origin: Option<&crate::raw_sock::PacketSock>,
        bypass: bool,
    ) -> Result<(), ()> {
        let origin = origin.map_or(TxOrigin::None, TxOrigin::Ref);
        self.xmit_owned(frame, meta, TxSkbInfo::default(), origin, bypass)
    }
    /// A packet socket's owned frame (`packet_snd` → `dev_queue_xmit`, or
    /// `packet_direct_xmit` with `bypass`), with `skb->priority`.
    pub(crate) fn xmit_frame_sock(
        &self,
        frame: crate::Frame,
        info: TxSkbInfo,
        origin: &TcbArc<crate::raw_sock::PacketSock>,
        bypass: bool,
    ) -> Result<(), ()> {
        self.xmit_owned(
            frame,
            crate::TxMeta::plain(),
            info,
            TxOrigin::Sock(origin),
            bypass,
        )
    }
    fn xmit_owned(
        &self,
        frame: crate::Frame,
        meta: crate::TxMeta,
        info: TxSkbInfo,
        origin: TxOrigin<'_>,
        bypass: bool,
    ) -> Result<(), ()> {
        let _stack = crate::crossing::into_stack();
        if meta.xfrm.is_some() {
            // `validate_xmit_xfrm` before the frame is handed over.
            let protocol = crate::raw_sock::tx_protocol(frame.payload());
            return self.xmit_lent(frame.payload(), meta, info, protocol, origin);
        }
        if self.link_layer == LinkLayer::Ieee80211Radiotap
            && frame.tx_timing() == crate::TxTiming::default()
        {
            let protocol = crate::raw_sock::tx_protocol(frame.payload());
            return monitor::xmit(self, frame.payload(), protocol, origin.get(), !bypass);
        }
        if self.link_layer != LinkLayer::Ethernet {
            return Err(());
        }
        if frame.tx_timing() != crate::TxTiming::default() && self.send_frame_context.is_none() {
            return Err(());
        }
        if !bypass {
            // `__dev_queue_xmit`: `SCM_TSTAMP_SCHED` before the qdisc.
            crate::sock_tstamp::tstamp_sched(&frame);
        }
        if let Some(driver) = self.tx_backpressure.clone() {
            let protocol = crate::raw_sock::tx_protocol(frame.payload());
            return if bypass {
                self.dev_direct_xmit(&driver, TxSkb::Owned(TcbBox::new(frame)), meta, info)
            } else {
                self.dev_queue_xmit(
                    &driver,
                    TxSkb::Owned(TcbBox::new(frame)),
                    meta,
                    info,
                    protocol,
                    origin,
                )
            };
        }
        let len = frame.len() as usize;
        if !bypass {
            crate::raw_sock::dev_queue_xmit_nit(
                self,
                frame.payload(),
                crate::raw_sock::tx_protocol(frame.payload()),
                origin.get(),
            );
        }
        let result = self.owned_hook(frame, meta);
        record_tx_result_dev(self, len, result.is_ok());
        result
    }
    /// The owned-frame send hook, or the copy hook when the interface has
    /// none.
    fn owned_hook(&self, frame: crate::Frame, meta: crate::TxMeta) -> Result<(), ()> {
        let tstamp = frame.tx_tstamp().cloned();
        let result = if let Some((cookie, send)) = self.send_frame_context {
            send(cookie, frame, meta)
        } else {
            match self.send_frame {
                Some(send_frame) => send_frame(frame, meta),
                None => self.driver_send.call(frame.payload(), meta),
            }
        };
        // The driver's `skb_tx_timestamp`, for a hook that did not make it.
        if let (Ok(()), Some(tstamp)) = (result, tstamp) {
            tstamp.tx_handed_off();
        }
        result
    }
    /// Whether the owned-frame hook takes [`crate::TxTiming`] (a hardware
    /// timestamp cookie, a launch time): [`Self::xmit_frame`] refuses a timed
    /// frame otherwise.
    #[must_use]
    pub fn takes_tx_timing(&self) -> bool {
        self.send_frame_context.is_some()
    }
    /// The cookie of a context send hook ([`register_with_context`],
    /// [`set_send_info`]) and the hook's address, which tells its owner its
    /// own devices (`dev->netdev_ops`).
    pub(crate) fn send_context(&self) -> Option<(u64, usize)> {
        match self.driver_send {
            SendDispatch::Context { cookie, send } => Some((cookie, send as usize)),
            SendDispatch::ContextInfo { cookie, send } => Some((cookie, send as usize)),
            SendDispatch::Plain(_) => None,
        }
    }

    /// `dev->type`: `ARPHRD_LOOPBACK` for `lo`, `ARPHRD_CAN` for a
    /// CAN netdev, radiotap for a monitor interface, else that of
    /// [`Self::dev_type`].
    #[must_use]
    pub fn hatype(&self) -> u16 {
        if self.ifindex == 1 || self.name == "lo" {
            crate::raw_sock::ARPHRD_LOOPBACK
        } else if self.link_layer == LinkLayer::Ieee80211Radiotap {
            crate::raw_sock::ARPHRD_IEEE80211_RADIOTAP
        } else if self.link_layer == LinkLayer::Can {
            crate::raw_sock::ARPHRD_CAN
        } else {
            self.dev_type.arphrd
        }
    }

    /// `dev_queue_xmit`: transmit a complete Ethernet frame the kernel
    /// stack built. `ETH_P_ALL` packet sockets see it first
    /// (`dev_queue_xmit_nit`, `PACKET_OUTGOING`), then the driver sends it.
    pub fn xmit(&self, frame: &[u8]) -> Result<(), ()> {
        self.xmit_meta(frame, crate::TxMeta::plain())
    }

    /// As [`Self::xmit`], but carries the per-frame transmit offloads the
    /// stack is requesting (L4 checksum / TSO / VLAN). The stack sets these
    /// only when [`Self::offloads`] advertises support; otherwise it hands a
    /// fully-formed frame and [`crate::TxMeta::plain`].
    pub fn xmit_meta(&self, frame: &[u8], meta: crate::TxMeta) -> Result<(), ()> {
        self.xmit_meta_info(frame, meta, TxSkbInfo::default())
    }

    /// As [`Self::xmit_meta`] with the skb fields queue selection and the
    /// qdisc read (`skb->priority`, the recorded RX queue of a forwarded
    /// frame).
    pub fn xmit_meta_info(
        &self,
        frame: &[u8],
        meta: crate::TxMeta,
        info: TxSkbInfo,
    ) -> Result<(), ()> {
        self.xmit_lent(
            frame,
            meta,
            info,
            crate::raw_sock::tx_protocol(frame),
            TxOrigin::None,
        )
    }

    /// `dev_queue_xmit` for a frame a packet socket built: `protocol` is
    /// the `skb->protocol` it set and `origin` the sender, which its own
    /// tap skips (`skb_loop_sk`). A driver refusal models `NET_XMIT_DROP`;
    /// packet_snd translates it to ENOBUFS.
    pub fn xmit_from(
        &self,
        frame: &[u8],
        protocol: u16,
        origin: Option<&crate::raw_sock::PacketSock>,
    ) -> Result<(), ()> {
        let origin = origin.map_or(TxOrigin::None, TxOrigin::Ref);
        self.xmit_lent(
            frame,
            crate::TxMeta::plain(),
            TxSkbInfo::default(),
            protocol,
            origin,
        )
    }

    /// [`Self::xmit_from`] for a packet socket's frame with its
    /// `skb->priority`.
    pub(crate) fn xmit_from_sock(
        &self,
        frame: &[u8],
        protocol: u16,
        info: TxSkbInfo,
        origin: &TcbArc<crate::raw_sock::PacketSock>,
    ) -> Result<(), ()> {
        self.xmit_lent(
            frame,
            crate::TxMeta::plain(),
            info,
            protocol,
            TxOrigin::Sock(origin),
        )
    }

    fn xmit_lent(
        &self,
        frame: &[u8],
        meta: crate::TxMeta,
        info: TxSkbInfo,
        protocol: u16,
        origin: TxOrigin<'_>,
    ) -> Result<(), ()> {
        let _stack = crate::crossing::into_stack();
        // `validate_xmit_xfrm`: an IPsec-offload frame goes to the device
        // its SA is bound to as it is (taps there see the clear payload,
        // as on Linux); anywhere else it is encrypted in software or
        // dropped here, before a tap or the driver sees it.
        let encrypted;
        let (frame, meta) = match &meta.xfrm {
            None => (frame, meta),
            Some(xo) => match crate::xfrm::device::validate_xmit(self, frame, xo) {
                crate::xfrm::device::Validated::Hw => (frame, meta),
                crate::xfrm::device::Validated::Sw(f) => {
                    encrypted = f;
                    let meta = crate::TxMeta { xfrm: None, ..meta };
                    (&encrypted[..], meta)
                }
                crate::xfrm::device::Validated::Drop => {
                    note_tx_dropped(&self.name, 1);
                    return Err(());
                }
            },
        };
        if self.link_layer == LinkLayer::Ieee80211Radiotap {
            return monitor::xmit(self, frame, protocol, origin.get(), true);
        }
        if self.link_layer != LinkLayer::Ethernet {
            return Err(());
        }
        // `dev->header_ops->create` of a device whose stack-built frames
        // need another link header than Ethernet's (`vlan_dev_hard_header`).
        // A packet socket's frame arrives with its header built.
        let rebuilt;
        let (frame, protocol) = match origin.get() {
            None => match crate::vlan::dev_hard_header(self, frame, info.priority) {
                Some(f) => {
                    rebuilt = f;
                    (&rebuilt[..], crate::raw_sock::tx_protocol(&rebuilt))
                }
                None => (frame, protocol),
            },
            Some(_) => (frame, protocol),
        };
        if let Some(driver) = self.tx_backpressure.clone() {
            return self.dev_queue_xmit(&driver, TxSkb::Lent(frame), meta, info, protocol, origin);
        }
        crate::raw_sock::dev_queue_xmit_nit(self, frame, protocol, origin.get());
        let result = self.driver_send.call_info(frame, meta, info);
        record_tx_result_dev(self, frame.len(), result.is_ok());
        result
    }

    /// `dev_direct_xmit`: hand the frame straight to the driver, with no
    /// packet taps (`PACKET_QDISC_BYPASS`).
    pub fn xmit_direct(&self, frame: &[u8]) -> Result<(), ()> {
        self.xmit_direct_info(frame, TxSkbInfo::default())
    }

    /// [`Self::xmit_direct`] with `skb->priority`.
    pub(crate) fn xmit_direct_info(&self, frame: &[u8], info: TxSkbInfo) -> Result<(), ()> {
        let _stack = crate::crossing::into_stack();
        if self.link_layer == LinkLayer::Ieee80211Radiotap {
            return monitor::xmit(self, frame, 0, None, false);
        }
        if self.link_layer != LinkLayer::Ethernet {
            return Err(());
        }
        if let Some(driver) = self.tx_backpressure.clone() {
            return self.dev_direct_xmit(&driver, TxSkb::Lent(frame), crate::TxMeta::plain(), info);
        }
        let result = self
            .driver_send
            .call_info(frame, crate::TxMeta::plain(), info);
        record_tx_result_dev(self, frame.len(), result.is_ok());
        result
    }

    // ── the qdisc layer (devices with a transmit-queue contract) ──────

    /// The frame the qdisc keeps: an owned frame as it is; a lent one
    /// copied into a buffer of queue `queue`'s zero-copy pool when it has
    /// one free, else into a coherent buffer (the skb Linux allocated).
    fn qdisc_frame(&self, skb: TxSkb<'_>, queue: u16) -> Option<crate::Frame> {
        match skb {
            TxSkb::Owned(frame) => Some(frame.into_inner()),
            TxSkb::Lent(bytes) => {
                if let Some(mut frame) = self.tx_acquire_on_queue(bytes.len(), queue) {
                    frame.payload_mut().copy_from_slice(bytes);
                    return Some(frame);
                }
                let mut buf =
                    narf_io::alloc_staging(bytes.len().max(1), narf_lib::id::DomainId::DRIVER_0)
                        .ok()?;
                buf.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
                Some(crate::Frame::new(buf, bytes.len() as u32))
            }
        }
    }

    /// `__dev_queue_xmit` for a device with a transmit-queue contract:
    /// `netdev_core_pick_tx` ([`crate::txq::TxBackpressure::tx_select_queue_skb`]),
    /// then `__dev_xmit_skb` on that queue's `TCQ_F_NOLOCK` qdisc. An empty
    /// qdisc (`nolock_qdisc_is_empty`) whose run this sender takes
    /// (`qdisc_run_begin`) sends the frame at once (`TCQ_F_CAN_BYPASS` →
    /// `sch_direct_xmit`): a stopped queue or a busy refusal requeues it
    /// (`dev_requeue_skb`) and the run owed is scheduled (`qdisc_run_end` →
    /// `__netif_schedule`). Otherwise the frame is enqueued
    /// (`pfifo_fast_enqueue`, `tx_queue_len` per band; a full band drops it,
    /// `NET_XMIT_DROP`, `Err`) and the qdisc run. Taps see a frame each time
    /// the driver is offered it (`dev_hard_start_xmit` →
    /// `dev_queue_xmit_nit`).
    fn dev_queue_xmit(
        &self,
        driver: &TcbArc<dyn crate::txq::TxBackpressure>,
        skb: TxSkb<'_>,
        meta: crate::TxMeta,
        info: TxSkbInfo,
        protocol: u16,
        origin: TxOrigin<'_>,
    ) -> Result<(), ()> {
        let q = crate::xps::netdev_pick_tx(self.uid, driver.as_ref(), skb.bytes(), info);
        let picked = info.picks_queue() && driver.tx_queue_count() > 1;
        let Some(txq) = driver.tx_queue(q) else {
            // No such queue: the hooks pick their own.
            return self.hook_xmit(skb, meta, protocol, origin.get());
        };
        let len = skb.bytes().len();
        let kind = txq.qdisc_kind();
        if !txq.is_active() || kind == crate::txq::QdiscKind::Noop {
            // `noop_enqueue`: dropped, `tx_dropped`, `NET_XMIT_CN` (which
            // senders count as sent).
            if let TxSkb::Owned(frame) = skb {
                self.tx_return(frame.into_inner());
            }
            with_stats_mut(&self.name, |stats| {
                stats.tx_drop = stats.tx_drop.saturating_add(1);
            });
            return Ok(());
        }
        if kind == crate::txq::QdiscKind::Noqueue {
            return self.noqueue_xmit(driver, &txq, q, skb, meta, protocol, origin, picked);
        }
        // `qdisc_pkt_len_segs_init`.
        let (pkt_len, pkt_segs) = crate::txq::qdisc_pkt_len_segs(skb.bytes(), &meta);
        let qdisc_skb = |frame: crate::Frame| crate::txq::QdiscSkb {
            frame,
            meta,
            pkt_len,
            pkt_segs,
            priority: info.priority,
            edt_ns: info.edt_ns,
            protocol,
            origin: origin.weak(),
        };
        // `__dev_xmit_skb`: an empty qdisc this sender can run takes the
        // frame straight to the driver (`TCQ_F_CAN_BYPASS` →
        // `sch_direct_xmit`), inside the run. `pfifo_fast` is
        // `TCQ_F_NOLOCK` (`nolock_qdisc_is_empty`); the `sch_fifo` kinds
        // bypass on an empty queue when their limit admits one frame
        // (`__fifo_init`).
        let can_bypass = match kind {
            crate::txq::QdiscKind::Pfifo
            | crate::txq::QdiscKind::PfifoHeadDrop
            | crate::txq::QdiscKind::Bfifo => txq.fifo_can_bypass() && txq.qdisc_len() == 0,
            // `fq_codel` has no `TCQ_F_CAN_BYPASS`: every frame is
            // classified into a flow and timestamped at enqueue.
            // `fq` likewise: a bypassed frame would escape its EDT.
            crate::txq::QdiscKind::FqCodel | crate::txq::QdiscKind::Fq => false,
            _ => txq.nolock_qdisc_is_empty(),
        };
        if can_bypass && txq.qdisc_run_begin() {
            // "Retest nolock_qdisc_is_empty() within the protection of
            // q->seqlock to protect from racing with requeuing."
            if !txq.nolock_qdisc_is_empty() {
                let rc = self.qdisc_enqueue(&txq, q, skb, len, qdisc_skb);
                txq.qdisc_run_locked(Some(self));
                txq.qdisc_run_end();
                return rc;
            }
            // `qdisc_bstats_cpu_update`, then `sch_direct_xmit`: a stopped
            // queue takes nothing and the frame is requeued
            // (`qdisc_maybe_clear_missed`, `dev_requeue_skb`).
            txq.bstats_update(pkt_len, pkt_segs);
            if txq.xmit_stopped() {
                txq.qdisc_maybe_clear_missed();
                let rc = match self.qdisc_frame(skb, q) {
                    Some(frame) => {
                        txq.qdisc_requeue(self, q, qdisc_skb(frame));
                        Ok(())
                    }
                    None => {
                        record_tx_result_dev(self, len, false);
                        Err(())
                    }
                };
                txq.qdisc_run_end();
                return rc;
            }
            crate::raw_sock::dev_queue_xmit_nit(self, skb.bytes(), protocol, origin.get());
            let (sent, requeue) = self.hard_start_xmit(driver, &txq, q, skb, meta, picked);
            let rc = if let Some(frame) = requeue {
                txq.qdisc_requeue(self, q, qdisc_skb(frame));
                Ok(())
            } else {
                record_tx_result_dev(self, len, sent);
                // `sch_direct_xmit` returned true: send what queued behind.
                if sent && !txq.nolock_qdisc_is_empty() {
                    txq.qdisc_run_locked(Some(self));
                }
                if sent {
                    Ok(())
                } else {
                    Err(())
                }
            };
            txq.qdisc_run_end();
            return rc;
        }
        let rc = self.qdisc_enqueue(&txq, q, skb, len, qdisc_skb);
        txq.qdisc_run_on(self);
        rc
    }

    /// `dev_hard_start_xmit` for one frame that did not wait in the qdisc:
    /// whether the driver took it, and the frame to requeue when it
    /// answered `NETDEV_TX_BUSY`. `picked` is a frame whose queue the
    /// driver cannot tell from it ([`TxSkbInfo::picks_queue`]).
    fn hard_start_xmit(
        &self,
        driver: &TcbArc<dyn crate::txq::TxBackpressure>,
        txq: &crate::txq::TxQueue,
        q: u16,
        skb: TxSkb<'_>,
        meta: crate::TxMeta,
        picked: bool,
    ) -> (bool, Option<crate::Frame>) {
        if picked || driver.tx_uses_picked_queue() {
            match skb {
                TxSkb::Lent(bytes) => match driver.try_xmit_copy(q, bytes, meta, None) {
                    Ok(()) => (true, None),
                    Err(crate::txq::TxRefusal::Busy) => {
                        (false, self.qdisc_frame(TxSkb::Lent(bytes), q))
                    }
                    Err(crate::txq::TxRefusal::Dropped) => (false, None),
                },
                TxSkb::Owned(frame) => {
                    // The driver's `skb_tx_timestamp`, for one that did not
                    // make it.
                    let tstamp = frame.tx_tstamp().cloned();
                    let sent = driver
                        .try_xmit_requeue(q, frame.into_inner(), meta)
                        .inspect(|()| tstamp.iter().for_each(|t| t.tx_handed_off()));
                    match sent {
                        Ok(()) => (true, None),
                        Err((crate::txq::TxRefusal::Busy, Some(frame))) => (false, Some(frame)),
                        Err((_, frame)) => {
                            if let Some(frame) = frame {
                                self.tx_return(frame);
                            }
                            (false, None)
                        }
                    }
                }
            }
        } else {
            match skb {
                TxSkb::Lent(bytes) => match self.driver_send.call(bytes, meta) {
                    Ok(()) => (true, None),
                    // A driver that stopped its queue refusing the
                    // frame answered `NETDEV_TX_BUSY`.
                    Err(()) if txq.is_stopped() => (false, self.qdisc_frame(TxSkb::Lent(bytes), q)),
                    Err(()) => (false, None),
                },
                TxSkb::Owned(frame) => (self.owned_hook(frame.into_inner(), meta).is_ok(), None),
            }
        }
    }

    /// `__dev_queue_xmit` for a qdisc without `enqueue` (`noqueue`): an up
    /// device whose queue runs hands the frame to the driver; a frame the
    /// device is down for, that finds the queue stopped or that the driver
    /// refuses is dropped and counted (`dev_core_stats_tx_dropped_inc`),
    /// `-ENETDOWN` ("Virtual device %s asks to queue packet!").
    #[allow(clippy::too_many_arguments)]
    fn noqueue_xmit(
        &self,
        driver: &TcbArc<dyn crate::txq::TxBackpressure>,
        txq: &crate::txq::TxQueue,
        q: u16,
        skb: TxSkb<'_>,
        meta: crate::TxMeta,
        protocol: u16,
        origin: TxOrigin<'_>,
        picked: bool,
    ) -> Result<(), ()> {
        let len = skb.bytes().len();
        if self.link_up && !txq.xmit_stopped() {
            crate::raw_sock::dev_queue_xmit_nit(self, skb.bytes(), protocol, origin.get());
            let (sent, refused) = self.hard_start_xmit(driver, txq, q, skb, meta, picked);
            if let Some(frame) = refused {
                self.tx_return(frame);
            }
            if sent {
                record_tx_result_dev(self, len, true);
                return Ok(());
            }
        } else if let TxSkb::Owned(frame) = skb {
            self.tx_return(frame.into_inner());
        }
        with_stats_mut(&self.name, |stats| {
            stats.tx_drop = stats.tx_drop.saturating_add(1);
        });
        Err(())
    }

    /// `dev_qdisc_enqueue` → `pfifo_fast_enqueue` for a frame the qdisc keeps
    /// ([`Self::qdisc_frame`]); a full band drops it (`NET_XMIT_DROP`).
    fn qdisc_enqueue(
        &self,
        txq: &crate::txq::TxQueue,
        q: u16,
        skb: TxSkb<'_>,
        len: usize,
        wrap: impl FnOnce(crate::Frame) -> crate::txq::QdiscSkb,
    ) -> Result<(), ()> {
        let Some(frame) = self.qdisc_frame(skb, q) else {
            record_tx_result_dev(self, len, false);
            return Err(());
        };
        match txq.qdisc_enqueue(self, q, wrap(frame), self.tx_queue_len) {
            Ok(()) => Ok(()),
            Err(skb) => {
                self.tx_return(skb.frame);
                Err(())
            }
        }
    }

    /// `__dev_direct_xmit` (`PACKET_QDISC_BYPASS`): no qdisc and no taps; a
    /// stopped queue takes nothing (`netif_xmit_frozen_or_drv_stopped`) and
    /// a refused frame is freed (`NET_XMIT_DROP`, `Err`).
    fn dev_direct_xmit(
        &self,
        driver: &TcbArc<dyn crate::txq::TxBackpressure>,
        skb: TxSkb<'_>,
        meta: crate::TxMeta,
        info: TxSkbInfo,
    ) -> Result<(), ()> {
        let len = skb.bytes().len();
        let q = crate::xps::netdev_pick_tx(self.uid, driver.as_ref(), skb.bytes(), info);
        let result = match driver.tx_queue(q) {
            Some(txq) if txq.is_stopped() => {
                if let TxSkb::Owned(frame) = skb {
                    self.tx_return(frame.into_inner());
                }
                Err(())
            }
            Some(_) if driver.tx_uses_picked_queue() => match skb {
                TxSkb::Lent(bytes) => driver.try_xmit_copy(q, bytes, meta, None).map_err(drop),
                TxSkb::Owned(frame) => {
                    let tstamp = frame.tx_tstamp().cloned();
                    driver
                        .try_xmit_requeue(q, frame.into_inner(), meta)
                        .map(|()| tstamp.iter().for_each(|t| t.tx_handed_off()))
                        .map_err(|(_, f)| {
                            if let Some(f) = f {
                                self.tx_return(f);
                            }
                        })
                }
            },
            _ => match skb {
                TxSkb::Lent(bytes) => self.driver_send.call(bytes, meta),
                TxSkb::Owned(frame) => self.owned_hook(frame.into_inner(), meta),
            },
        };
        record_tx_result_dev(self, len, result.is_ok());
        result
    }

    /// The interface's own hooks, for a device whose contract has no queue
    /// for the frame.
    fn hook_xmit(
        &self,
        skb: TxSkb<'_>,
        meta: crate::TxMeta,
        protocol: u16,
        origin: Option<&crate::raw_sock::PacketSock>,
    ) -> Result<(), ()> {
        crate::raw_sock::dev_queue_xmit_nit(self, skb.bytes(), protocol, origin);
        let len = skb.bytes().len();
        let result = match skb {
            TxSkb::Lent(bytes) => self.driver_send.call(bytes, meta),
            TxSkb::Owned(frame) => self.owned_hook(frame.into_inner(), meta),
        };
        record_tx_result_dev(self, len, result.is_ok());
        result
    }

    /// `dev_hard_start_xmit` for a frame the qdisc dequeued: the taps see
    /// it, then the driver is offered it on `queue`.
    pub(crate) fn qdisc_xmit(
        &self,
        driver: &dyn crate::txq::TxBackpressure,
        queue: u16,
        skb: crate::txq::QdiscSkb,
    ) -> crate::txq::QdiscXmit {
        let crate::txq::QdiscSkb {
            frame,
            meta,
            pkt_len,
            pkt_segs,
            priority,
            edt_ns,
            protocol,
            origin,
        } = skb;
        let sender = origin.as_ref().and_then(TcbWeak::upgrade);
        crate::raw_sock::dev_queue_xmit_nit(self, frame.payload(), protocol, sender.as_deref());
        let len = frame.len() as usize;
        let tstamp = frame.tx_tstamp().cloned();
        match driver.try_xmit_requeue(queue, frame, meta) {
            Ok(()) => {
                if let Some(tstamp) = tstamp {
                    tstamp.tx_handed_off();
                }
                record_tx_result_dev(self, len, true);
                crate::txq::QdiscXmit::Sent
            }
            Err((crate::txq::TxRefusal::Busy, Some(frame))) => {
                crate::txq::QdiscXmit::Busy(Some(crate::txq::QdiscSkb {
                    frame,
                    meta,
                    pkt_len,
                    pkt_segs,
                    priority,
                    edt_ns,
                    protocol,
                    origin,
                }))
            }
            Err((crate::txq::TxRefusal::Busy, None)) => {
                record_tx_result_dev(self, len, false);
                crate::txq::QdiscXmit::Busy(None)
            }
            Err((crate::txq::TxRefusal::Dropped, frame)) => {
                if let Some(frame) = frame {
                    self.tx_return(frame);
                }
                record_tx_result_dev(self, len, false);
                crate::txq::QdiscXmit::Dropped
            }
        }
    }
}

/// A frame the stack builds for one interface: straight in a buffer of the
/// zero-copy pool of the queue the driver picks for it, which the driver
/// maps where it lies, or in memory the driver copies. Linux builds every
/// skb in memory the driver maps (`dma_map_single`); a pool buffer is
/// NARF's form of it.
// The frame is held by value: boxing it would add an allocation to every
// packet that is built in a pool buffer.
#[allow(clippy::large_enum_variant)]
pub(crate) enum TxBuf {
    Pool(crate::Frame),
    Mem(Vec<u8>),
}

impl core::ops::Deref for TxBuf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            TxBuf::Pool(f) => f.payload(),
            TxBuf::Mem(v) => v,
        }
    }
}

impl core::ops::DerefMut for TxBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        match self {
            TxBuf::Pool(f) => f.payload_mut(),
            TxBuf::Mem(v) => v,
        }
    }
}

impl TxBuf {
    /// A zeroed in-memory buffer.
    pub(crate) fn mem(len: usize) -> Self {
        TxBuf::Mem(alloc::vec![0u8; len])
    }
    /// Keep the first `len` bytes.
    pub(crate) fn truncate(&mut self, len: usize) {
        match self {
            TxBuf::Pool(f) => f.truncate(len as u32),
            TxBuf::Mem(v) => v.truncate(len),
        }
    }
    /// `dev_queue_xmit`: a pool frame owned ([`NetIfaceSnapshot::xmit_frame_info`]),
    /// a memory one lent ([`NetIfaceSnapshot::xmit_meta_info`]).
    pub(crate) fn xmit(
        self,
        dev: &NetIfaceSnapshot,
        meta: crate::TxMeta,
        info: TxSkbInfo,
    ) -> Result<(), ()> {
        match self {
            TxBuf::Pool(f) => dev.xmit_frame_info(f, meta, info),
            TxBuf::Mem(v) => dev.xmit_meta_info(&v, meta, info),
        }
    }
    /// Not sent (a netfilter drop): a pool buffer goes back to its pool.
    pub(crate) fn discard(self, dev: &NetIfaceSnapshot) {
        if let TxBuf::Pool(f) = self {
            dev.tx_return(f);
        }
    }
    /// The bytes in memory, for a frame that must wait (a neighbour) or be
    /// fragmented; a pool buffer goes back to its pool.
    pub(crate) fn into_vec(self, dev: &NetIfaceSnapshot) -> Vec<u8> {
        match self {
            TxBuf::Pool(f) => {
                let v = f.payload().to_vec();
                dev.tx_return(f);
                v
            }
            TxBuf::Mem(v) => v,
        }
    }
}

impl NetIfaceSnapshot {
    /// A zeroed buffer for a `len`-byte frame: from the zero-copy pool of
    /// the queue the driver picks (`netdev_core_pick_tx` on `probe`, a
    /// prefix of the frame such as `rss::flow_probe_ipv4`, with `info`)
    /// when the interface has pools and one has a buffer, else memory.
    pub(crate) fn tx_buf(&self, len: usize, probe: &[u8], info: TxSkbInfo) -> TxBuf {
        if self.zero_copy_tx() {
            if let Some(pools) = self.tx_pools.as_ref() {
                let selected =
                    match self.tx_backpressure.as_ref() {
                        Some(driver) => pools.acquire_pool_on(usize::from(
                            crate::xps::netdev_pick_tx(self.uid, driver.as_ref(), probe, info),
                        )),
                        None => pools.acquire_pool(),
                    };
                if let Some(mut f) = selected.and_then(|sel| self.tx_acquire_from_pool(len, sel)) {
                    f.payload_mut().fill(0);
                    return TxBuf::Pool(f);
                }
            }
        }
        TxBuf::mem(len)
    }
}

/// The skb `__dev_queue_xmit` takes: lent by a sender that built it in
/// memory, or owned (a pool or DMA buffer).
enum TxSkb<'a> {
    Lent(&'a [u8]),
    Owned(TcbBox<crate::Frame>),
}

impl TxSkb<'_> {
    fn bytes(&self) -> &[u8] {
        match self {
            TxSkb::Lent(bytes) => bytes,
            TxSkb::Owned(frame) => frame.payload(),
        }
    }
}

/// The packet socket that sent a frame (`skb->sk` for `skb_loop_sk`).
#[derive(Clone, Copy)]
enum TxOrigin<'a> {
    None,
    Ref(&'a crate::raw_sock::PacketSock),
    Sock(&'a TcbArc<crate::raw_sock::PacketSock>),
}

impl<'a> TxOrigin<'a> {
    fn get(self) -> Option<&'a crate::raw_sock::PacketSock> {
        match self {
            TxOrigin::None => None,
            TxOrigin::Ref(sock) => Some(sock),
            TxOrigin::Sock(sock) => Some(sock),
        }
    }
    /// What a frame waiting in the qdisc keeps of its sender. Only an
    /// owning reference can be kept; a borrowed sender's own tap may then
    /// see its frame when the qdisc sends it.
    fn weak(self) -> Option<TcbWeak<crate::raw_sock::PacketSock>> {
        match self {
            TxOrigin::Sock(sock) => Some(TcbArc::downgrade(sock)),
            _ => None,
        }
    }
}

fn snapshot(entry: &NetIfaceEntry) -> NetIfaceSnapshot {
    NetIfaceSnapshot {
        name: entry.name.clone(),
        ifname: entry.ifname.clone(),
        mac: entry.mac,
        link_layer: entry.link_layer,
        packet_generation: entry.packet_generation,
        ownership_epoch: entry.ownership_epoch,
        registration_epoch: entry.registration_epoch,
        driver_send: send_dispatch(entry),
        ipv4: entry.ipv4,
        gateway: entry.gateway,
        mtu: entry.mtu,
        link_up: entry.link_up,
        net_ns_id: entry.net_ns_id,
        ifindex: entry.ifindex,
        uid: entry.uid,
        promisc: entry.promiscuity != 0,
        allmulti: entry.allmulti != 0,
        dev_flags: entry.dev_flags,
        dev_type: entry.dev_type,
        name_assign_type: entry.name_assign_type,
        addr_assign_type: entry.addr_assign_type,
        dev_id: entry.dev_id,
        dev_port: entry.dev_port,
        link_mode: entry.link_mode,
        netdev_group: entry.netdev_group,
        dormant: entry.dormant,
        testing: entry.testing,
        ifalias: entry.ifalias.clone(),
        tx_queue_len: entry.tx_queue_len,
        gro_flush_timeout_ns: entry.gro_flush_timeout_ns,
        napi_defer_hard_irqs: entry.napi_defer_hard_irqs,
        proto_down: entry.proto_down,
        threaded: entry.threaded,
        carrier: entry.carrier,
        carrier_known: entry.carrier_known,
        carrier_changes: entry.carrier_changes,
        carrier_up_count: entry.carrier_up_count,
        carrier_down_count: entry.carrier_down_count,
        speed_mbps: entry.speed_mbps,
        duplex: entry.duplex,
        media_available: entry.media_available,
        phy_type: entry.phy_type,
        phy_type_name: entry.phy_type_name,
        stats: stats_of(entry),
        rx_counters: entry.rx_counters.clone(),
        offloads: entry.offloads,
        driver_hw_features: entry.driver_hw_features,
        driver_features: entry.driver_features,
        software_gro: entry.software_gro,
        send_frame: entry.send_frame,
        send_frame_context: entry.send_frame_context,
        tx_pools: entry.tx_pools.clone(),
        tx_headroom: entry.tx_headroom,
        tx_backpressure: entry.tx_backpressure.clone(),
    }
}

/// The interface with `ifindex` in `net_ns_id` (`dev_get_by_index`).
#[must_use]
pub fn by_index_in(net_ns_id: u64, ifindex: u32) -> Option<NetIfaceSnapshot> {
    if net_ns_id != 0 && ifindex == LOOPBACK_IFINDEX {
        if let Some(lo) = namespace_loopback_snapshot(net_ns_id) {
            return Some(lo);
        }
    }
    let g = IFACES.lock();
    let entry = g
        .as_ref()?
        .iter()
        .find(|entry| entry.net_ns_id == net_ns_id && entry.ifindex == ifindex)?;
    Some(snapshot(entry))
}

fn with_dev<R>(net_ns_id: u64, ifindex: u32, f: impl FnOnce(&mut NetIfaceEntry) -> R) -> Option<R> {
    let mut g = IFACES.lock();
    let entry = g
        .as_mut()?
        .iter_mut()
        .find(|entry| entry.net_ns_id == net_ns_id && entry.ifindex == ifindex)?;
    Some(f(entry))
}

/// `row` of each row of the list that `list` picks of the device `select`. The
/// buffer is allocated with the registry unlocked.
fn listed_of<T, U>(
    select: impl Fn(&NetIfaceEntry) -> bool,
    list: impl Fn(&NetIfaceEntry) -> &TcbChunks<T>,
    row: impl Fn(&T) -> U,
) -> Vec<U> {
    narf_lib::sync::snapshot_pre_reserved(
        || IFACES.lock(),
        |entries| entry_of(entries, &select).map_or(0, |entry| list(entry).len()),
        |entries, listed| {
            if let Some(entry) = entry_of(entries, &select) {
                listed.extend(list(entry).iter().map(&row));
            }
        },
    )
}

fn entry_of(
    entries: &Option<TcbVec<NetIfaceEntry>>,
    select: impl Fn(&NetIfaceEntry) -> bool,
) -> Option<&NetIfaceEntry> {
    entries.as_ref()?.iter().find(|entry| select(entry))
}

/// Install a driver's transmit-queue contract after registration. From then
/// on TCP offers its data through [`crate::txq::TxBackpressure::try_xmit`]
/// and waits when a queue is stopped instead of losing the segment.
pub fn set_tx_backpressure(name: &str, driver: TcbArc<dyn crate::txq::TxBackpressure>) -> bool {
    let _stack = crate::crossing::into_stack();
    narf_memory::debug_assert_shared(&*driver);
    let dev = {
        let mut g = IFACES.lock();
        let Some(e) = g
            .as_mut()
            .and_then(|v| v.iter_mut().find(|e| e.name == name))
        else {
            return false;
        };
        e.tx_backpressure = Some(driver);
        snapshot(e)
    };
    // An up device's new queues get the qdisc state the link watch gave
    // the device (`dev_activate` after `netif_set_real_num_tx_queues`).
    crate::txq::linkwatch_attach(&dev);
    // `queues/tx-<n>/` follow the device's queues
    // (`netdev_queue_update_kobjects`).
    net_sysfs_notify(NetSysfsEvent::Updated(name));
    true
}

/// Install a driver's MTU, MAC and receive-filter control after registration.
/// Re-registration deliberately clears the old device's control hook.
pub fn set_device_control(name: &str, ops: TcbArc<dyn DeviceControl>) -> bool {
    narf_memory::debug_assert_shared(&*ops);
    let mut g = IFACES.lock();
    let Some(e) = g
        .as_mut()
        .and_then(|v| v.iter_mut().find(|e| e.name == name))
    else {
        return false;
    };
    e.control = Some(TcbArc::new(Control {
        ops,
        busy: core::sync::atomic::AtomicBool::new(false),
    }));
    true
}

pub fn device_control(name: &str) -> Option<TcbArc<dyn DeviceControl>> {
    let g = IFACES.lock();
    g.as_ref()?
        .iter()
        .find(|e| e.name == name)?
        .control
        .as_ref()
        .map(|c| c.ops.clone())
}

/// The lock an MTU or address change of `name` is made under
/// ([`DeviceControl::configures_under_rtnl`]).
fn setter_rtnl(name: &str) -> Option<crate::rtnl::RtnlGuard> {
    device_control(name)
        .filter(|ops| ops.configures_under_rtnl())
        .map(|_| crate::rtnl::rtnl_lock())
}

/// `__dev_set_rx_mode` of device `uid` with the mode it has:
/// [`DeviceControl::configure`] passes on what it could not before.
pub(crate) fn netif_rx_mode_sync(uid: DevUid) -> Result<(), i32> {
    configure_device(|e| e.uid == uid, |_| Ok(()))
}

/// Change a device's MTU, address or queue length through its
/// [`DeviceControl`], if it has one: `change` works on a copy of the entry,
/// the driver is given the result, and what `change` changed is committed.
/// The rest of the entry may have changed meanwhile and stays.
fn configure_device(
    select: impl Fn(&NetIfaceEntry) -> bool,
    change: impl Fn(&mut NetIfaceEntry) -> Result<(), i32>,
) -> Result<(), i32> {
    configure(select, change, false)
}

/// Change a device's receive mode (promiscuity, allmulti, address lists) as
/// [`configure_device`] does. `change` is applied to the entry again at the
/// commit, on top of what others did to the mode meanwhile. A device that is
/// configured under rtnl does not refuse the change while it is busy, which
/// may be for long (it waits for rtnl or its lower devices): the entry takes
/// it, and [`crate::rx_mode`] tells the device.
fn configure_rx_mode(
    select: impl Fn(&NetIfaceEntry) -> bool,
    change: impl Fn(&mut NetIfaceEntry) -> Result<(), i32>,
) -> Result<(), i32> {
    configure(select, change, true)
}

/// [`configure_device`], or with `rx_mode` [`configure_rx_mode`].
fn configure(
    select: impl Fn(&NetIfaceEntry) -> bool,
    change: impl Fn(&mut NetIfaceEntry) -> Result<(), i32>,
    rx_mode: bool,
) -> Result<(), i32> {
    const ENODEV: i32 = 19;
    const EBUSY: i32 = 16;
    let control = {
        let g = IFACES.lock();
        g.as_ref()
            .and_then(|v| v.iter().find(|e| select(e)))
            .ok_or(ENODEV)?
            .control
            .clone()
    };
    if control.is_none() {
        let mut g = IFACES.lock();
        let e = g
            .as_mut()
            .and_then(|v| v.iter_mut().find(|e| select(e)))
            .ok_or(ENODEV)?;
        // Drivers without a hook retain their existing atomic registry-only
        // behavior. Do not overwrite unrelated concurrent metadata changes.
        if e.control.is_some() {
            return Err(EBUSY);
        }
        return change(e);
    }
    // Serialize control transactions without disabling IRQs across the
    // callback. A reentrant or concurrent mutation returns EBUSY.
    let _busy = if let Some(c) = &control {
        if c.busy.swap(true, core::sync::atomic::Ordering::Acquire) {
            if !rx_mode || !c.ops.configures_under_rtnl() {
                return Err(EBUSY);
            }
            let uid = {
                let mut g = IFACES.lock();
                let e = g
                    .as_mut()
                    .and_then(|v| v.iter_mut().find(|e| select(e)))
                    .ok_or(ENODEV)?;
                change(e)?;
                e.uid
            };
            crate::rx_mode::defer(uid, 1);
            return Ok(());
        }
        Some(ControlGuard(c.clone()))
    } else {
        None
    };
    let mut proposed = {
        let g = IFACES.lock();
        g.as_ref()
            .and_then(|v| v.iter().find(|e| select(e)))
            .ok_or(ENODEV)?
            .clone()
    };
    if !proposed
        .control
        .as_ref()
        .zip(control.as_ref())
        .is_some_and(|(a, b)| TcbArc::ptr_eq(a, b))
    {
        return Err(ENODEV);
    }
    let (mac, mtu, tx_queue_len) = (proposed.mac, proposed.mtu, proposed.tx_queue_len);
    let addr_assign_type = proposed.addr_assign_type;
    change(&mut proposed)?;
    let new_mac = proposed.mac != mac;
    if let Some(c) = &control {
        c.ops.configure(&DeviceConfig {
            mac: proposed.mac,
            mtu: proposed.mtu,
            promiscuous: proposed.promiscuity != 0
                || (!c.ops.unicast_filter() && proposed.hw_addrs.iter().any(|a| a.unicast)),
            all_multicast: proposed.allmulti != 0,
            addresses: proposed.hw_addrs.iter().cloned().collect(),
        })?;
        proposed.mac = c.ops.committed_mac(proposed.mac);
    }
    let mut g = IFACES.lock();
    let entry = g
        .as_mut()
        .and_then(|v| v.iter_mut().find(|e| select(e)))
        .ok_or(ENODEV)?;
    let same_owner = match (&entry.control, &control) {
        (Some(a), Some(b)) => TcbArc::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    };
    if !same_owner || entry.uid != proposed.uid {
        return Err(ENODEV);
    }
    if rx_mode {
        return change(entry);
    }
    if new_mac && entry.mac != proposed.mac {
        entry.mac = proposed.mac;
        // What was admitted for the old address is over (`native_identity`).
        entry.ownership_epoch = proposed.ownership_epoch;
    }
    if proposed.mtu != mtu {
        entry.mtu = proposed.mtu;
        mtu_changed();
    }
    if proposed.addr_assign_type != addr_assign_type {
        entry.addr_assign_type = proposed.addr_assign_type;
    }
    if proposed.tx_queue_len != tx_queue_len {
        entry.tx_queue_len = proposed.tx_queue_len;
    }
    Ok(())
}

/// `dev_set_promiscuity(dev, inc)`. Errors are Linux errnos (positive).
///
/// Drivers with a DeviceControl hook apply hardware filters before the
/// reference count and IFF_PROMISC metadata change.
pub fn dev_set_promiscuity(net_ns_id: u64, ifindex: u32, inc: i32) -> Result<(), i32> {
    configure_rx_mode(
        |e| e.net_ns_id == net_ns_id && e.ifindex == ifindex,
        |e| {
            let next = e.promiscuity.wrapping_add_signed(inc);
            if next == 0 && inc > 0 {
                // "promiscuity touches roof".
                return Err(crate::raw_sock::errno::EOVERFLOW);
            }
            e.promiscuity = next;
            Ok(())
        },
    )
}

/// `dev_set_allmulti(dev, inc)`; see [`dev_set_promiscuity`] for the
/// receive-mode hardware transaction.
pub fn dev_set_allmulti(net_ns_id: u64, ifindex: u32, inc: i32) -> Result<(), i32> {
    configure_rx_mode(
        |e| e.net_ns_id == net_ns_id && e.ifindex == ifindex,
        |e| {
            let next = e.allmulti.wrapping_add_signed(inc);
            if next == 0 && inc > 0 {
                return Err(crate::raw_sock::errno::EOVERFLOW);
            }
            e.allmulti = next;
            Ok(())
        },
    )
}

/// `dev_uc_flush` and `dev_mc_flush` of the device `name`: whoever put an address there
/// loses it.
pub(crate) fn flush_hw_addrs(name: &str) {
    let _ = configure_rx_mode(
        |e| e.name == name,
        |e| {
            e.hw_addrs.clear();
            Ok(())
        },
    );
}

/// `dev_mc_add` / `dev_uc_add`: take a reference on a hardware address.
pub fn dev_hw_addr_add(
    net_ns_id: u64,
    ifindex: u32,
    addr: [u8; 6],
    unicast: bool,
) -> Result<(), i32> {
    configure_rx_mode(
        |e| e.net_ns_id == net_ns_id && e.ifindex == ifindex,
        |e| {
            match e
                .hw_addrs
                .iter_mut()
                .find(|h| h.addr == addr && h.unicast == unicast)
            {
                Some(h) => h.refcount += 1,
                None => e.hw_addrs.push(HwAddr {
                    addr,
                    unicast,
                    refcount: 1,
                }),
            }
            Ok(())
        },
    )
}

/// `dev_mc_del` / `dev_uc_del`: drop a reference; `-ENOENT` when absent.
pub fn dev_hw_addr_del(
    net_ns_id: u64,
    ifindex: u32,
    addr: [u8; 6],
    unicast: bool,
) -> Result<(), i32> {
    configure_rx_mode(
        |e| e.net_ns_id == net_ns_id && e.ifindex == ifindex,
        |e| {
            let Some(pos) = e
                .hw_addrs
                .iter()
                .position(|h| h.addr == addr && h.unicast == unicast)
            else {
                return Err(crate::raw_sock::errno::ENOENT);
            };
            e.hw_addrs[pos].refcount -= 1;
            if e.hw_addrs[pos].refcount == 0 {
                e.hw_addrs.remove(pos);
            }
            Ok(())
        },
    )
}

/// A reference on the promiscuity of a device, or with `allmulti` on that, for
/// a caller that cannot fail: `ndo_set_rx_mode` returns nothing, so in Linux
/// only a count at its limit refuses `dev_set_promiscuity`. What the driver
/// refuses, or is too busy for, is counted all the same, and the driver is
/// asked once more later ([`crate::rx_mode`]).
pub(crate) fn dev_rx_mode_ref(
    net_ns_id: u64,
    ifindex: u32,
    allmulti: bool,
    inc: i32,
) -> Result<(), i32> {
    let step = || dev_rx_mode_step(net_ns_id, ifindex, allmulti, inc);
    if crate::rx_mode::retry_busy(step).is_ok() {
        return Ok(());
    }
    dev_rx_mode_count(net_ns_id, ifindex, allmulti, inc)
}

/// [`dev_rx_mode_ref`] that does not wait for a busy driver: it is told later.
pub(crate) fn dev_rx_mode_ref_now(
    net_ns_id: u64,
    ifindex: u32,
    allmulti: bool,
    inc: i32,
) -> Result<(), i32> {
    if dev_rx_mode_step(net_ns_id, ifindex, allmulti, inc).is_ok() {
        return Ok(());
    }
    dev_rx_mode_count(net_ns_id, ifindex, allmulti, inc)
}

fn dev_rx_mode_step(net_ns_id: u64, ifindex: u32, allmulti: bool, inc: i32) -> Result<(), i32> {
    if allmulti {
        dev_set_allmulti(net_ns_id, ifindex, inc)
    } else {
        dev_set_promiscuity(net_ns_id, ifindex, inc)
    }
}

/// Count a reference that the driver did not take, and ask it later.
fn dev_rx_mode_count(net_ns_id: u64, ifindex: u32, allmulti: bool, inc: i32) -> Result<(), i32> {
    let uid = {
        let mut g = IFACES.lock();
        let e = g
            .as_mut()
            .and_then(|v| {
                v.iter_mut()
                    .find(|e| e.net_ns_id == net_ns_id && e.ifindex == ifindex)
            })
            .ok_or(19)?;
        let count = if allmulti {
            &mut e.allmulti
        } else {
            &mut e.promiscuity
        };
        let next = count.wrapping_add_signed(inc);
        if next == 0 && inc > 0 {
            return Err(crate::raw_sock::errno::EOVERFLOW);
        }
        *count = next;
        e.uid
    };
    crate::rx_mode::defer_busy(uid);
    Ok(())
}

/// The hardware addresses on a device's lists (tests and diagnostics).
#[must_use]
pub fn dev_hw_addrs(net_ns_id: u64, ifindex: u32) -> Vec<HwAddr> {
    listed_of(
        |e| e.net_ns_id == net_ns_id && e.ifindex == ifindex,
        |e| &e.hw_addrs,
        HwAddr::clone,
    )
}

/// `dev->promiscuity` / `dev->allmulti` reference counts.
#[must_use]
pub fn dev_promisc_counts(net_ns_id: u64, ifindex: u32) -> Option<(u32, u32)> {
    with_dev(net_ns_id, ifindex, |e| (e.promiscuity, e.allmulti))
}

/// Publish an administrative `IFF_UP` change (`dev_open` / `dev_close`
/// from inside the kernel). Returns `false` when `name` is not registered
/// or the open failed ([`try_set_link_state`]).
pub fn set_link_state(name: &str, up: bool) -> bool {
    try_set_link_state(name, up).is_ok()
}

/// [`set_link_state`] with Linux's result: `-ENODEV` (19) for an unknown
/// device, else a `NETDEV_PRE_UP` veto or the fallible `ndo_open`'s errno
/// (the device stays down). `netif_open` and `netif_close`: listeners hear of a
/// device that was not so already, and after them the notifiers.
pub fn try_set_link_state(name: &str, up: bool) -> Result<(), i32> {
    let _stack = crate::crossing::into_stack();
    if up {
        admin::dev_pre_open(name)?;
    }
    if admin::apply_name(name, admin::Change::Link(up)) {
        Ok(())
    } else {
        Err(19)
    }
}

/// Publish a driver's latest physical-link sample. Administrative IFF_UP is
/// deliberately independent: NetworkManager may open/close a device without
/// changing whether the PHY has carrier.
pub fn set_link_metadata(
    name: &str,
    carrier: bool,
    speed_mbps: Option<u32>,
    duplex: Option<LinkDuplex>,
) -> bool {
    let _stack = crate::crossing::into_stack();
    let _capture = monitor::PUBLISH.lock();
    let mut guard = IFACES.lock();
    let Some(entry) = guard
        .as_mut()
        .and_then(|entries| entries.iter_mut().find(|entry| entry.name == name))
    else {
        return false;
    };
    let changed = update_link_metadata(entry, carrier, speed_mbps, duplex);
    drop(guard);
    tell_routes(changed.as_ref());
    drop(_capture);
    notify_state_change(changed);
    true
}

/// The software device `name`, just registered, has carrier until its driver says otherwise
/// (`__LINK_STATE_NOCARRIER` is clear). So the first carrier that the driver tells of is no
/// change to count (`netif_carrier_on`), and none is the first loss of it
/// (`netif_carrier_off`). The driver tells of it with [`set_link_metadata`] right after.
pub(crate) fn starts_with_carrier(name: &str) {
    let _ = with_features(name, |entry| {
        entry.carrier = true;
        entry.carrier_known = false;
    });
}

/// Identity-fenced physical-link observation from a trusted device owner.
/// A copied snapshot is not an administrative/device grant; the caller
/// supplies its native receipt and current capability checks independently.
/// No callback runs while IFACES serializes this comparison/publication.
pub fn set_link_metadata_for(
    expected: &NetIfaceSnapshot,
    carrier: bool,
    speed_mbps: Option<u32>,
    duplex: Option<LinkDuplex>,
) -> bool {
    let _stack = crate::crossing::into_stack();
    let _capture = monitor::PUBLISH.lock();
    let mut guard = IFACES.lock();
    let Some(entry) = guard.as_mut().and_then(|entries| {
        entries.iter_mut().find(|entry| {
            entry.name == expected.name
                && entry.net_ns_id == expected.net_ns_id
                && entry.ifindex == expected.ifindex
                && expected.ownership_epoch != 0
                && entry.ownership_epoch == expected.ownership_epoch
        })
    }) else {
        return false;
    };
    let changed = update_link_metadata(entry, carrier, speed_mbps, duplex);
    drop(guard);
    tell_routes(changed.as_ref());
    drop(_capture);
    notify_state_change(changed);
    true
}

/// Publish a driver's latest transceiver/module observation
/// (issue #791 / #867). Independent of carrier on purpose: a
/// seated module with no link, and an empty cage on a healthy PF,
/// are the two states this exists to distinguish, so a
/// carrier-down sample must still land here. `None` leaves the
/// stored value untouched — a family that reports no media state
/// never clears another sample's.
pub fn set_link_media(
    name: &str,
    media_available: Option<bool>,
    phy_type: Option<u8>,
    phy_type_name: Option<&'static str>,
) -> bool {
    let _capture = monitor::PUBLISH.lock();
    let mut guard = IFACES.lock();
    let Some(entry) = guard
        .as_mut()
        .and_then(|entries| entries.iter_mut().find(|entry| entry.name == name))
    else {
        return false;
    };
    update_link_media(entry, media_available, phy_type, phy_type_name);
    true
}

/// Withdraw this physical registration's carrier after DOWN/namespace
/// retirement. The immutable registration identity survives those changes,
/// but a same-name/index/MAC rebind gets a fresh identity. This can only
/// close carrier; it cannot publish UP, packets or administrative authority.
pub fn withdraw_link_metadata_for(expected: &NetIfaceSnapshot) -> bool {
    let _stack = crate::crossing::into_stack();
    let _capture = monitor::PUBLISH.lock();
    let mut guard = IFACES.lock();
    let Some(entry) = guard.as_mut().and_then(|entries| {
        entries.iter_mut().find(|entry| {
            expected.registration_epoch != 0
                && entry.registration_epoch == expected.registration_epoch
        })
    }) else {
        return false;
    };
    let changed = update_link_metadata(entry, false, None, None);
    drop(guard);
    tell_routes(changed.as_ref());
    drop(_capture);
    notify_state_change(changed);
    true
}

/// Delegated control records this existing registration observation, never
/// a grant. A typed-only interface legitimately has no legacy entry yet.
pub(crate) fn registration_identity(name: &str) -> Option<u64> {
    IFACES
        .lock()
        .as_ref()
        .and_then(|entries| entries.iter().find(|entry| entry.name == name))
        .map(|entry| entry.registration_epoch)
}
/// Capture after actual administration was invoked, while this exact native
/// Ethernet registration is administratively UP. This is only an identity
/// observation and grants no operation without the original capability chain.
pub(crate) fn native_identity(
    name: &str,
    namespace: u64,
    ifindex: u32,
    ownership_epoch: u64,
    mac: [u8; 6],
) -> Option<(crate::native_emission::Lifetime, u64)> {
    let interfaces = IFACES.lock();
    let entry = interfaces.as_ref()?.iter().find(|entry| {
        entry.name == name
            && entry.net_ns_id == namespace
            && entry.ifindex == ifindex
            && ownership_epoch != 0
            && entry.ownership_epoch == ownership_epoch
            && entry.mac == mac
            && entry.link_up
            && entry.link_layer == LinkLayer::Ethernet
            && entry.registration_epoch != 0
    })?;
    Some((entry.native_lifetime.observe(), entry.registration_epoch))
}
/// Serialize fixed native control capture with representation publication.
/// The closure performs invoked-cap/cached-metadata checks only; arbitrary
/// interface and source callbacks must run before or after this scope.
pub(crate) fn native_control_capture<T>(capture: impl FnOnce() -> T) -> T {
    let _publication = monitor::PUBLISH.lock();
    capture()
}

/// Parent observation for an actual typed control child. The child has no
/// IFACES entry or UP state; its physical parent's real Ethernet identity
/// must match the original namespace/registration/ownership delegation.
/// Caller holds PUBLISH and the invoked typed-registry relation, so legacy
/// creation cannot race between this absence check and provider capture.
pub(crate) fn native_control_parent_identity(
    child: &str,
    parent: &str,
    namespace: u64,
    registration: Option<u64>,
    ownership: Option<u64>,
) -> Option<crate::native_emission::Lifetime> {
    let interfaces = IFACES.lock();
    let entries = interfaces.as_ref()?;
    if child == parent || entries.iter().any(|entry| entry.name == child) {
        return None;
    }
    let entry = entries.iter().find(|entry| {
        entry.name == parent
            && entry.net_ns_id == namespace
            && entry.ownership_epoch != 0
            && entry.registration_epoch != 0
            && entry.link_layer == LinkLayer::Ethernet
            && registration.is_none_or(|expected| expected == entry.registration_epoch)
            && ownership.is_none_or(|expected| expected == entry.ownership_epoch)
    })?;
    Some(entry.native_lifetime.observe())
}
/// Called after the actual registered NetIface capability was invoked.
/// No callback/capability operation runs under this short comparison lock.
pub(crate) fn registration_matches(
    name: &str,
    expected: Option<u64>,
    namespace: Option<u64>,
) -> bool {
    registration_owner_matches(name, expected, namespace, None)
}
/// Invoked parent/child delegation compares the original ownership epoch
/// inside the same IFACES observation as registration and namespace.
pub(crate) fn registration_owner_matches(
    name: &str,
    expected: Option<u64>,
    namespace: Option<u64>,
    ownership_epoch: Option<u64>,
) -> bool {
    let guard = IFACES.lock();
    match guard
        .as_ref()
        .and_then(|entries| entries.iter().find(|entry| entry.name == name))
    {
        Some(entry) => {
            expected == Some(entry.registration_epoch)
                && entry.registration_epoch != 0
                && namespace.is_none_or(|namespace| entry.net_ns_id == namespace)
                && ownership_epoch.is_none_or(|epoch| epoch != 0 && entry.ownership_epoch == epoch)
        }
        None => {
            expected.is_none()
                && ownership_epoch.is_none()
                && namespace.is_none_or(|namespace| namespace == 0)
        }
    }
}

/// A device whose carrier is another one than before, or known only now.
struct CarrierChange {
    dev: NetIfaceSnapshot,
    /// Whether it is one of an up device, which others hear of ([`linkwatch`]).
    notify: bool,
}

/// Store what a driver tells of the link of its device.
fn update_link_metadata(
    entry: &mut NetIfaceEntry,
    carrier: bool,
    speed_mbps: Option<u32>,
    duplex: Option<LinkDuplex>,
) -> Option<CarrierChange> {
    // `netif_carrier_on` does nothing while `proto_down` is set.
    let carrier = carrier && !entry.proto_down;
    let changed = entry.carrier != carrier;
    let told = changed || !entry.carrier_known;
    entry.carrier_known = true;
    if entry.carrier != carrier {
        entry.carrier = carrier;
        entry.carrier_changes = entry.carrier_changes.saturating_add(1);
        if carrier {
            entry.carrier_up_count = entry.carrier_up_count.saturating_add(1);
        } else {
            entry.carrier_down_count = entry.carrier_down_count.saturating_add(1);
        }
    }
    entry.speed_mbps = carrier.then_some(speed_mbps).flatten();
    entry.duplex = carrier.then_some(duplex).flatten();
    told.then(|| CarrierChange {
        dev: snapshot(entry),
        notify: changed && entry.link_up,
    })
}

/// The routes out of a device follow its carrier. Under PUBLISH, as the change
/// itself, so that they hear of changes in their order.
fn tell_routes(change: Option<&CarrierChange>) {
    if let Some(CarrierChange { dev, .. }) = change {
        crate::route::carrier_changed(dev.net_ns_id, &dev.name, !dev.no_carrier());
        crate::ipv6::route::carrier_changed(dev.net_ns_id, &dev.name, !dev.no_carrier());
    }
}

/// The link watch hears of a carrier change that [`update_link_metadata`]
/// reported on an up device.
fn notify_state_change(change: Option<CarrierChange>) {
    if let Some(CarrierChange { dev, notify: true }) = change {
        linkwatch::fire_event(&dev);
    }
}

/// `netdev_state_change`: a change that has no event of its own is NETDEV_CHANGE and
/// an `RTM_NEWLINK`, if the device `name` is up.
#[inline(never)]
pub(crate) fn netdev_state_change(name: &str) {
    if let Some(dev) = lookup(name).filter(|dev| dev.link_up) {
        crate::netdev_notifier::call_netdevice_notifiers(
            crate::netdev_notifier::NETDEV_CHANGE,
            &dev,
        );
        crate::netlink_route::rtmsg_ifinfo_change(dev.net_ns_id, &dev.name, 0);
    }
}

fn update_link_media(
    entry: &mut NetIfaceEntry,
    media_available: Option<bool>,
    phy_type: Option<u8>,
    phy_type_name: Option<&'static str>,
) {
    // Carrier-independent by design (see `set_link_media`): only
    // `Some` overwrites, so a carrier-down sample carrying the
    // module state still lands, and a media-blind sample never
    // erases a previous observation. One exception: an empty cage
    // has no PHY type, so `media_available = Some(false)` clears
    // any stale type — a reader must never see a type for a
    // module that is no longer seated. The decoded name follows
    // the raw code exactly: it clears with the cage and only
    // lands when the cage is not empty.
    if let Some(media_available) = media_available {
        entry.media_available = Some(media_available);
        if !media_available {
            entry.phy_type = None;
            entry.phy_type_name = None;
        }
    }
    if entry.media_available != Some(false) {
        if let Some(phy_type) = phy_type {
            entry.phy_type = Some(phy_type);
        }
        if let Some(phy_type_name) = phy_type_name {
            entry.phy_type_name = Some(phy_type_name);
        }
    }
}

/// `netif_change_tx_queue_len`: a new `tx_queue_len`, NETDEV_CHANGE_TX_QUEUE_LEN,
/// then `dev_qdisc_change_tx_queue_len` (`pfifo_fast` rings resized).
/// `ERANGE` for one above `S16_MAX`, and what a notifier refuses is as it was.
pub fn change_tx_queue_len(name: &str, len: u32) -> Result<(), i32> {
    use crate::netdev_notifier as nn;
    const ERANGE: i32 = 34;
    let _stack = crate::crossing::into_stack();
    if len > i16::MAX as u32 {
        return Err(ERANGE);
    }
    let old = lookup(name)
        .ok_or(crate::raw_sock::errno::ENODEV)?
        .tx_queue_len;
    if old == len {
        return Ok(());
    }
    let set = |len: u32| {
        configure_device(
            |e| e.name == name,
            |e| {
                e.tx_queue_len = len;
                Ok(())
            },
        )
    };
    set(len)?;
    if let Some(dev) = lookup(name) {
        let ret = nn::call_netdevice_notifiers(nn::NETDEV_CHANGE_TX_QUEUE_LEN, &dev);
        let errno = nn::notifier_to_errno(ret);
        if errno != 0 {
            let _ = set(old);
            return Err(-errno);
        }
        crate::txq::dev_qdisc_change_tx_queue_len(&dev);
    }
    Ok(())
}

pub fn set_mtu(name: &str, mtu: u32) -> bool {
    try_set_mtu(name, mtu).is_ok()
}

/// Hardware-aware MTU mutation, preserving the driver's Linux errno
/// (Linux `netif_set_mtu_ext`, see [`netif_set_mtu_ext`]).
pub fn try_set_mtu(name: &str, mtu: u32) -> Result<(), i32> {
    netif_set_mtu_ext(name, mtu, false)
}

/// Linux `netif_device_present`: a driver's
/// [`crate::nic::NicControl::device_present`]; a device without one is
/// present.
pub fn netif_device_present(name: &str) -> bool {
    crate::nic::with_control(name, |d| Ok(d.device_present())) != Ok(false)
}

/// `netif_set_mtu_ext`'s checks before the change: `netif_device_present`
/// (-ENODEV), then a `NETDEV_PRECHANGEMTU` notifier's veto.
pub(crate) fn netif_pre_changemtu(dev: &NetIfaceSnapshot) -> Result<(), i32> {
    use crate::netdev_notifier as nn;
    if !netif_device_present(&dev.name) {
        return Err(19);
    }
    let err = nn::notifier_to_errno(nn::call_netdevice_notifiers(nn::NETDEV_PRECHANGEMTU, dev));
    if err != 0 {
        return Err(-err);
    }
    Ok(())
}

/// Linux `netif_set_mtu_ext`: an unchanged MTU does nothing; then
/// [`netif_pre_changemtu`] (unless the caller ran it: `checked`); the change
/// (`__netif_set_mtu`: the driver's `DeviceControl`, else the registry);
/// `NETDEV_CHANGEMTU` with the old MTU, whose errno puts the old MTU back,
/// notifies again (with the refused MTU as the old one) and is returned.
pub(crate) fn netif_set_mtu_ext(name: &str, mtu: u32, checked: bool) -> Result<(), i32> {
    let _stack = crate::crossing::into_stack();
    use crate::netdev_notifier as nn;
    let _rtnl = setter_rtnl(name);
    let dev = lookup(name).ok_or(19)?;
    if dev.mtu == mtu {
        return Ok(());
    }
    if !checked {
        netif_pre_changemtu(&dev)?;
    }
    let set = |mtu: u32| {
        configure_device(
            |e| e.name == name,
            |e| {
                e.mtu = mtu;
                mtu_changed();
                Ok(())
            },
        )
    };
    set(mtu)?;
    let Some(now) = lookup(name) else {
        return Ok(());
    };
    let err = nn::notifier_to_errno(nn::call_netdevice_notifiers_mtu(
        nn::NETDEV_CHANGEMTU,
        &now,
        dev.mtu,
    ));
    if err != 0 {
        // "setting mtu back and notifying everyone again, so that they have
        // a chance to revert changes."
        let _ = set(dev.mtu);
        if let Some(back) = lookup(name) {
            nn::call_netdevice_notifiers_mtu(nn::NETDEV_CHANGEMTU, &back, mtu);
        }
        return Err(-err);
    }
    Ok(())
}

pub fn set_mac(name: &str, mac: [u8; 6]) -> bool {
    try_set_mac(name, mac).is_ok()
}

/// Hardware-aware MAC mutation, preserving the driver's Linux errno
/// (Linux `netif_set_mac_address`, see [`netif_set_mac_address`]).
pub fn try_set_mac(name: &str, mac: [u8; 6]) -> Result<(), i32> {
    netif_set_mac_address(name, mac, false)
}

/// Linux `netif_pre_changeaddr_notify` with `netif_set_mac_address`'s
/// `netif_device_present` check first: -ENODEV, else a
/// `NETDEV_PRE_CHANGEADDR` notifier's veto (the info carries `mac`).
pub(crate) fn netif_pre_changeaddr(dev: &NetIfaceSnapshot, mac: [u8; 6]) -> Result<(), i32> {
    use crate::netdev_notifier as nn;
    if !netif_device_present(&dev.name) {
        return Err(19);
    }
    let err = nn::notifier_to_errno(nn::call_netdevice_notifiers_info(
        nn::NETDEV_PRE_CHANGEADDR,
        &nn::NetdevNotifierInfo {
            new_addr: Some(mac),
            ..nn::NetdevNotifierInfo::new(dev)
        },
    ));
    if err != 0 {
        return Err(-err);
    }
    Ok(())
}

/// Linux `netif_set_mac_address`: [`netif_pre_changeaddr`] (unless the
/// caller ran it: `checked`); `ndo_set_mac_address` (the driver's
/// `DeviceControl`, else the registry) only for a different address;
/// `NET_ADDR_SET` and `NETDEV_CHANGEADDR` either way.
pub(crate) fn netif_set_mac_address(name: &str, mac: [u8; 6], checked: bool) -> Result<(), i32> {
    let _stack = crate::crossing::into_stack();
    let _rtnl = setter_rtnl(name);
    let dev = lookup(name).ok_or(19)?;
    if !checked {
        netif_pre_changeaddr(&dev, mac)?;
    }
    if dev.mac != mac {
        configure_device(
            |e| e.name == name,
            |e| {
                if e.mac != mac {
                    e.ownership_epoch = next_ownership_epoch();
                }
                e.mac = mac;
                e.addr_assign_type = 3;
                Ok(())
            },
        )?;
    } else {
        with_features(name, |e| e.addr_assign_type = 3)?;
    }
    crate::netdev_notifier::call_netdevice_notifiers_by_name(
        crate::netdev_notifier::NETDEV_CHANGEADDR,
        name,
    );
    Ok(())
}

/// Replace the IPv4 / gateway pair on the primary iface (boot-time
/// static config). No-op if no iface is registered.
pub fn set_default_ipv4(ipv4: [u8; 4], gateway: [u8; 4]) {
    let mut g = IFACES.lock();
    if let Some(v) = g.as_mut() {
        if let Some(e) = v.first_mut() {
            e.ipv4 = ipv4;
            e.gateway = gateway;
        }
    }
    // Deliberately does NOT publish a 0.0.0.0/0 route, unlike
    // `set_iface_ipv4`. This applies to whatever happens to be FIRST in the
    // registry, which is not necessarily the interface the caller means —
    // adequate for stamping a field, far too vague to hang a default route
    // on, since the wrong one silently captures all off-link traffic.
    // Callers that know the interface name (the DHCP ACK does) call
    // `set_gateway` themselves.
}

/// Stamp a named iface's IPv4 / gateway FIELDS ONLY — like
/// [`set_default_ipv4`] (no `0.0.0.0/0` route published), but targeting the
/// entry by name instead of whatever is first in the registry. `for_dst` reads
/// `ipv4` for the src-IP and `connect` reads `gateway` for the next-hop ARP, so
/// a test harness needs these correct on ITS interface — while relying on the
/// connected route from `add_addr` (and any explicit `set_gateway`) for routing,
/// so a synthetic default route does not mask "no route" behaviour.
pub fn set_iface_ipv4_fields(name: &str, ipv4: [u8; 4], gateway: [u8; 4]) {
    let mut g = IFACES.lock();
    if let Some(v) = g.as_mut() {
        if let Some(e) = v.iter_mut().find(|e| e.name == name) {
            e.ipv4 = ipv4;
            e.gateway = gateway;
        }
    }
}

/// Replace the IPv4 / gateway pair on a named iface. Wave-47: the
/// per-flow `for_dst` path stamps src-IP from `NetIfaceSnapshot::ipv4`,
/// so multi-iface tests (and any future multi-NIC bring-up) need a
/// per-iface setter rather than `set_default_ipv4`, which only touches
/// the first-registered entry.
pub fn set_iface_ipv4(name: &str, ipv4: [u8; 4], gateway: [u8; 4]) {
    {
        let mut g = IFACES.lock();
        if let Some(v) = g.as_mut() {
            if let Some(e) = v.iter_mut().find(|e| e.name == name) {
                e.ipv4 = ipv4;
                e.gateway = gateway;
            }
        }
    }
    // As in `set_default_ipv4`: the gateway becomes a FIB entry, and the
    // IFACES lock is dropped before `set_gateway` re-takes it.
    if gateway != [0u8; 4] {
        set_gateway(name, gateway);
    }
}

// ── Per-interface address management ───────────────────────────────────
//
// These functions forward to `ifaddr` and `route` to keep iface.rs as
// the single external API entry point for NIC-level configuration.

/// Add an IPv4 address (with CIDR prefix length) to the named interface.
/// Automatically installs a connected subnet route. Idempotent.
pub fn add_addr(iface_name: &str, addr: [u8; 4], prefix_len: u8) {
    add_addr_with(iface_name, addr, prefix_len, true);
}

/// [`add_addr`]; `prefix_route` false is an address added with
/// IFA_F_NOPREFIXROUTE, which gets no kernel prefix route.
pub fn add_addr_with(iface_name: &str, addr: [u8; 4], prefix_len: u8, prefix_route: bool) {
    let memory = ObjMemory::default();
    let flags = if prefix_route {
        0
    } else {
        crate::ipv6::addrs::IFA_F_NOPREFIXROUTE
    };
    add_peer_addr(iface_name, addr, addr, prefix_len, flags, memory);
}

/// [`add_addr_with`] for an address whose link leads to `peer`
/// (`ip addr add ADDR peer PEER`) and that has the `flags` (`IFA_F_*`), with the `memory` of
/// [`crate::ifaddr::addr_memory`] if a program asked for it.
pub(crate) fn add_peer_addr(
    iface_name: &str,
    addr: [u8; 4],
    peer: [u8; 4],
    prefix_len: u8,
    flags: u32,
    memory: ObjMemory,
) {
    crate::ifaddr::iface_add_peer(
        iface_name,
        crate::ipv4::Ipv4Addr(addr),
        crate::ipv4::Ipv4Addr(peer),
        prefix_len,
        flags,
        memory,
    );
    // The first address a device gets is its primary: the source address
    // the stack sends from (Linux `inet_select_addr` picks the primary).
    let mut g = IFACES.lock();
    if let Some(entry) = g
        .as_mut()
        .and_then(|ifaces| ifaces.iter_mut().find(|entry| entry.name == iface_name))
    {
        if entry.ipv4 == [0; 4] {
            entry.ipv4 = addr;
        }
    }
}

/// Keep the source used by transmit in sync with the address table. The
/// gateway belongs to route configuration and is independent of this change.
pub(crate) fn set_primary_ipv4(
    dev: &NetIfaceSnapshot,
    addr: [u8; 4],
    prefix_len: u8,
    memory: ObjMemory,
) {
    use crate::ipv4::Ipv4Addr;
    crate::ifaddr::replace_primary(
        dev.net_ns_id,
        &dev.name,
        Ipv4Addr(dev.ipv4),
        crate::ifaddr::IfaceAddr {
            addr: Ipv4Addr(addr),
            prefix_len,
        },
        memory,
    );
    let first = crate::ifaddr::iface_primary_addr(&dev.name).map_or(addr, |first| first.addr.0);
    if let Some(entry) = IFACES.lock().as_mut().and_then(|ifaces| {
        ifaces
            .iter_mut()
            .find(|e| e.name == dev.name && e.net_ns_id == dev.net_ns_id)
    }) {
        entry.ipv4 = first;
    }
}

/// Remove an IPv4 address from the named interface, and the secondary ones of its prefix
/// with it ([`crate::ifaddr::iface_del_addr`]). Removing the address
/// the stack sends from moves it to the next remaining address, or leaves
/// the device with none.
pub fn del_addr(iface_name: &str, addr: [u8; 4], prefix_len: u8) {
    let before = crate::ifaddr::iface_addrs(iface_name);
    crate::ifaddr::iface_del_addr(iface_name, crate::ipv4::Ipv4Addr(addr), prefix_len);
    let left = crate::ifaddr::iface_addrs(iface_name);
    let next = left.first().map_or([0; 4], |next| next.addr.0);
    let mut g = IFACES.lock();
    if let Some(entry) = g
        .as_mut()
        .and_then(|ifaces| ifaces.iter_mut().find(|entry| entry.name == iface_name))
    {
        if entry.ipv4 == addr || !left.iter().any(|held| held.addr.0 == entry.ipv4) {
            entry.ipv4 = next;
        }
    }
    drop(g);
    // `fib_del_ifaddr`: no packet leaves from an address that nobody has any more.
    let net_ns_id = lookup(iface_name).map_or(0, |dev| dev.net_ns_id);
    for gone in before.iter().filter(|held| !left.contains(held)) {
        if !is_local_addr_in(net_ns_id, gone.addr.0) {
            crate::route::source_gone(net_ns_id, gone.addr);
        }
    }
}

/// Return all IPv4 addresses assigned to the named interface as a
/// `Vec<(Ipv4Addr, prefix_len)>`.
pub fn get_addrs(iface_name: &str) -> alloc::vec::Vec<(crate::ipv4::Ipv4Addr, u8)> {
    crate::ifaddr::iface_addrs(iface_name)
        .into_iter()
        .map(|ia| (ia.addr, ia.prefix_len))
        .collect()
}

/// True if `ip` is one of `net_ns_id`'s own IPv4 addresses: an interface's
/// primary address, any address added with [`add_addr`], or anything in
/// 127.0.0.0/8 (Linux installs `local 127.0.0.0/8 dev lo` in the local
/// table, so the whole block is `RTN_LOCAL`).
///
/// This is the `inet_addr_type_table() == RTN_LOCAL` test that `__inet_bind`
/// (`net/ipv4/af_inet.c:494`) and the loopback-delivery decision need.
pub fn is_local_addr_in(net_ns_id: u64, ip: [u8; 4]) -> bool {
    ip[0] == 127 || is_configured_addr_in(net_ns_id, ip)
}

/// `inet_lookup_ifaddr_rcu`: `ip` is configured on an interface of
/// `net_ns_id`. Of 127.0.0.0/8 that is only what `lo` has been given.
pub(crate) fn is_configured_addr_in(net_ns_id: u64, ip: [u8; 4]) -> bool {
    // Asked of the source of every received packet: nothing is copied unless
    // the address is somebody's.
    let on_loopback = NAMESPACE_LOOPBACKS
        .lock()
        .get(&net_ns_id)
        .is_some_and(|lo| lo.ipv4.iter().any(|a| a.addr.0 == ip));
    if on_loopback {
        return true;
    }
    let holders = crate::ifaddr::holders(crate::ipv4::Ipv4Addr(ip));
    let g = IFACES.lock();
    g.as_ref().is_some_and(|ifaces| {
        ifaces
            .iter()
            .filter(|e| e.net_ns_id == net_ns_id)
            .any(|e| e.ipv4 == ip || holders.contains(&e.name))
    })
}

/// True if a datagram to `ip` would be a broadcast (`RTCF_BROADCAST`).
///
/// Two cases, both from Linux:
/// - the limited broadcast 255.255.255.255 (`ipv4_is_lbcast`,
///   `ip_route_output_key_hash_rcu`);
/// - a local subnet's directed broadcast, `prefix | ~mask`, which
///   `fib_add_ifaddr` (`net/ipv4/fib_frontend.c:1147`) installs as an
///   `RTN_BROADCAST` route only when `ifa_prefixlen < 31`.
///
/// A host address that merely ends in `.255` (e.g. 10.0.1.255 in a /16) is
/// NOT a broadcast.
pub fn is_broadcast_in(net_ns_id: u64, ip: [u8; 4]) -> bool {
    if ip == [255, 255, 255, 255] {
        return true;
    }
    let dst = u32::from_be_bytes(ip);
    snapshot_all_in(net_ns_id).iter().any(|i| {
        crate::ifaddr::iface_addrs(&i.name).iter().any(|a| {
            if a.prefix_len >= 31 {
                return false;
            }
            let mask = if a.prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - a.prefix_len)
            };
            let prefix = u32::from_be_bytes(a.addr.0) & mask;
            prefix != 0 && dst == prefix | !mask
        })
    })
}

/// Install the iface's default gateway as a route (0.0.0.0/0 via
/// gateway).
///
/// Called from `set_iface_ipv4` / `set_default_ipv4`, the two places a
/// gateway is ever configured (static boot config and the DHCP ACK). It
/// used to have no caller at all: both of those recorded the gateway as an
/// interface FIELD and nothing published it to the FIB, so no IPv4 default
/// route existed. Outbound still worked, because `ipv4::send` does its own
/// subnet comparison and falls back to `binding.gateway` — but the routing
/// table did not describe what the stack actually did, which shows up as a
/// missing default in `ip route` / `/proc/net/route`, and as `for_dst`
/// picking an egress by `primary_in()` fallback rather than by route.
pub fn set_gateway(iface_name: &str, gateway: [u8; 4]) {
    use crate::ipv4::Ipv4Addr;
    use crate::route::{Ipv4Net, Route, Scope, TABLE_MAIN};
    crate::route::route_add(Route {
        net_ns_id: lookup(iface_name).map_or(0, |iface| iface.net_ns_id),
        dst: Ipv4Net {
            addr: Ipv4Addr([0, 0, 0, 0]),
            prefix_len: 0,
        },
        gateway: Some(gateway.into()),
        iface: alloc::string::String::from(iface_name),
        src_hint: None,
        metric: 100,
        scope: Scope::Universe,
        table: TABLE_MAIN,
        protocol: crate::route::RTPROT_KERNEL,
    });
}

// ── Per-device rx_handler ───────────────────────────────────────

/// Linux `rx_handler_result_t` as a handler returns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxHandlerResult {
    /// `RX_HANDLER_CONSUMED`: the frame stops here.
    Consumed,
    /// `RX_HANDLER_ANOTHER`: the frame, with its tag and metadata, is now one
    /// of this device and goes round again, with this packet type if the
    /// handler changed it (`skb->pkt_type`).
    Another(DevUid, Option<u8>),
    /// `RX_HANDLER_PASS`: the device's own stack goes on with the frame,
    /// or with the `start..end` window of it the handler left there.
    Pass(Option<(usize, usize)>),
    /// `RX_HANDLER_EXACT`: only packet sockets bound to the device get the
    /// frame, not its stack nor the sockets of every device.
    Exact,
}

/// `rx_handler_func_t`: sees every frame the device receives, after the
/// packet taps (`__netif_receive_skb_core`), with the skb's metadata and
/// recorded RX queue (`skb_get_rx_queue`, `None` when not recorded).
pub type NetdevRxHandler =
    fn(&NetIfaceSnapshot, &mut [u8], &crate::RxMeta, Option<u16>) -> RxHandlerResult;

static RX_HANDLERS: IrqSafeSpinLock<TcbVec<(TcbString, NetdevRxHandler)>> =
    IrqSafeSpinLock::new(TcbVec::new());
static ANY_RX_HANDLER: AtomicBool = AtomicBool::new(false);

/// Linux `netdev_rx_handler_register(dev, handler, data)`: -EBUSY when
/// the device already has another handler; registering the same handler
/// again is a no-op (the caller keeps its own per-device data). An ipvlan device
/// can have none (-EINVAL).
pub fn netdev_rx_handler_register(name: &str, handler: NetdevRxHandler) -> Result<(), i32> {
    // `IFF_NO_RX_HANDLER`.
    if crate::ipvlan::is_ipvlan(name) {
        return Err(22);
    }
    let mut handlers = lock_with_spare(|| RX_HANDLERS.lock(), 1);
    if let Some((_, h)) = handlers.iter().find(|(n, _)| n == name) {
        return if *h as usize == handler as usize {
            Ok(())
        } else {
            Err(16)
        };
    }
    handlers.push((TcbString::copy_from_str(name), handler));
    ANY_RX_HANDLER.store(true, Ordering::Release);
    Ok(())
}

/// Linux `netdev_rx_handler_unregister`.
pub fn netdev_rx_handler_unregister(name: &str) {
    let mut handlers = RX_HANDLERS.lock();
    handlers.retain(|(n, _)| n != name);
    ANY_RX_HANDLER.store(!handlers.is_empty(), Ordering::Release);
}

/// `rcu_dereference(dev->rx_handler)`.
pub fn netdev_rx_handler(name: &str) -> Option<NetdevRxHandler> {
    if !ANY_RX_HANDLER.load(Ordering::Acquire) {
        return None;
    }
    RX_HANDLERS
        .lock()
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, h)| *h)
}

/// Run `dev`'s rx_handler, if it has one (`__netif_receive_skb_core`).
pub(crate) fn run_rx_handler(
    dev: &NetIfaceSnapshot,
    frame: &mut [u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
) -> RxHandlerResult {
    match netdev_rx_handler(&dev.name) {
        Some(handler) => handler(dev, frame, meta, queue),
        None => RxHandlerResult::Pass(None),
    }
}

// ── RX dispatch hook ────────────────────────────────────────────
//
// Drivers call `on_rx_frame(bytes)` from their RX-pump task; we
// route by ethertype to the registered handler. Initial handlers
// (ARP, IPv4) are wired by `tcp_stack::init`; the registry uses
// fn-pointer slots so the dep direction stays one-way (drivers →
// net → stack).

// The RX handler carries the INGRESS iface name so the dispatch can
// answer ARP / route replies out the NIC a frame actually arrived on —
// essential with multiple NICs on overlapping subnets (e.g. two QEMU
// user-mode NICs both at 10.0.2.0/24), where a global address lookup
// would otherwise reply out the wrong NIC. `""` means "ingress unknown".
//
// The frame is `&mut`: an attached XDP program may rewrite header bytes in
// place before the stack parses or the driver reflects the frame. The buffer
// is the driver's own DMA/scratch buffer, mutated before anything downstream
// copies it out, so an in-place write is sound (see `on_rx_frame_from`).
type RxHandler = fn(&str, &mut [u8]);

static RX_HANDLER: AtomicUsize = AtomicUsize::new(0);

pub fn install_rx_handler(h: RxHandler) {
    RX_HANDLER.store(h as usize, Ordering::Release);
}

/// Dispatch a frame received on a known ingress interface.
///
/// `frame` is the driver's own RX buffer, passed `&mut` so an attached XDP
/// program can rewrite it in place. The driver retains ownership and recycles
/// the buffer afterwards; mutating it before the stack copies the payload out
/// (or the driver reflects it for `XDP_TX`) is the whole point of a writable
/// XDP surface.
static NATIVE_RX_HANDLER: AtomicUsize = AtomicUsize::new(0);
pub fn install_native_rx_handler(h: fn(&str, &mut [u8], Option<u64>)) {
    NATIVE_RX_HANDLER.store(h as usize, Ordering::Release);
}

/// The native handler for a frame whose ingress device is already resolved.
static NATIVE_RX_RESOLVED_HANDLER: AtomicUsize = AtomicUsize::new(0);
type ResolvedRxHandler = fn(&NetIfaceSnapshot, &mut [u8], Option<u64>);
pub fn install_native_rx_resolved_handler(h: ResolvedRxHandler) {
    NATIVE_RX_RESOLVED_HANDLER.store(h as usize, Ordering::Release);
}

/// Interface lookups made by [`rx_batch`]; lets a test show that a poll
/// resolves its device once, not once per frame.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) static RX_BATCH_LOOKUPS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// One receive poll's view of its interface. Linux resolves `skb->dev` once,
/// from the NAPI instance, and counts into per-ring statistics that are
/// folded in later; the by-name path instead took the interface registry
/// lock twice per frame and cloned a heap-backed snapshot each time.
///
/// [`rx_batch`] looks the device up once. [`RxBatch::receive`] then delivers
/// each frame without touching the registry, and the packet, byte and
/// multicast counts are added to the interface under one lock acquisition
/// when the batch is dropped.
#[derive(Debug)]
pub struct RxBatch<'a> {
    dev: Option<BatchDev<'a>>,
    /// Set when the name is not registered: frames then take the by-name
    /// path, as before.
    unknown: Option<String>,
    packets: u64,
    bytes: u64,
    multicast: u64,
}

/// A receive path's view of its interface, kept across polls (Linux: the
/// driver holds its `net_device`, and NAPI delivers with `skb->dev` set,
/// without a registry lookup). The snapshot is read again only after the
/// registry changed.
#[derive(Debug)]
pub struct RxHandle {
    name: String,
    generation: u64,
    dev: Option<NetIfaceSnapshot>,
}

impl RxHandle {
    /// The view of the interface registered as `name`.
    pub fn new(name: &str) -> Self {
        Self {
            name: String::from(name),
            generation: u64::MAX,
            dev: None,
        }
    }

    /// The interface name this handle resolves. A driver whose name can
    /// change after its receive path started (published by probe after the
    /// pumps were spawned) compares it with its current name each poll.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Start a receive batch: no registry lock unless the registry changed
    /// since the last one (or the name was not registered then).
    pub fn batch(&mut self) -> RxBatch<'_> {
        let generation = IFACES.generation();
        if generation != self.generation || self.dev.is_none() {
            #[cfg(any(test, feature = "kernel-test"))]
            RX_BATCH_LOOKUPS.fetch_add(1, Ordering::Relaxed);
            self.dev = lookup(&self.name);
            self.generation = generation;
        }
        RxBatch {
            dev: self.dev.as_ref().map(BatchDev::Borrowed),
            unknown: self.dev.is_none().then(|| self.name.clone()),
            packets: 0,
            bytes: 0,
            multicast: 0,
        }
    }
}

/// The device a batch delivers for: its own snapshot ([`rx_batch`]) or a
/// handle's ([`RxHandle::batch`]).
#[derive(Debug)]
enum BatchDev<'a> {
    Owned(alloc::boxed::Box<NetIfaceSnapshot>),
    Borrowed(&'a NetIfaceSnapshot),
}

impl BatchDev<'_> {
    fn get(&self) -> &NetIfaceSnapshot {
        match self {
            BatchDev::Owned(dev) => dev,
            BatchDev::Borrowed(dev) => dev,
        }
    }
}

/// Start a receive batch for `name`: one registry lookup per poll.
pub fn rx_batch(name: &str) -> RxBatch<'static> {
    #[cfg(any(test, feature = "kernel-test"))]
    RX_BATCH_LOOKUPS.fetch_add(1, Ordering::Relaxed);
    let dev = lookup(name);
    RxBatch {
        unknown: dev.is_none().then(|| String::from(name)),
        dev: dev.map(|dev| BatchDev::Owned(alloc::boxed::Box::new(dev))),
        packets: 0,
        bytes: 0,
        multicast: 0,
    }
}

impl RxBatch<'_> {
    /// The batch's device MTU, `None` when the name is not registered.
    pub fn mtu(&self) -> Option<u32> {
        self.dev.as_ref().map(|dev| dev.get().mtu)
    }

    /// Deliver one frame whose native XDP action was PASS.
    pub fn receive(&mut self, frame: &mut [u8], timestamp: Option<u64>) {
        let _stack = crate::crossing::into_stack();
        let handler = NATIVE_RX_RESOLVED_HANDLER.load(Ordering::Acquire);
        let Some(dev) = self.dev.as_ref().filter(|_| handler != 0) else {
            let name = match (&self.dev, &self.unknown) {
                (Some(dev), _) => dev.get().name.as_str(),
                (None, Some(name)) if !name.is_empty() => name.as_str(),
                // The unpublished (empty) name: the driver has no netdev
                // yet, and a frame never reaches the stack without its
                // device (Linux enables NAPI only on a registered netdev;
                // `publish::deliver_rx` drops it the same way).
                (None, _) => return,
            };
            return on_native_rx_timestamped(name, frame, timestamp);
        };
        let dev = dev.get();
        self.packets += 1;
        self.bytes += frame.len() as u64;
        // Linux's multicast counter excludes the all-ones broadcast address.
        if frame.len() >= 6 && frame[0] & 1 != 0 && frame[..6] != [0xff; 6] {
            self.multicast += 1;
        }
        // SAFETY: the pointer was installed with the ResolvedRxHandler signature.
        let handler: ResolvedRxHandler = unsafe { core::mem::transmute(handler) };
        handler(dev, frame, timestamp);
    }

    /// [`Self::receive`] with the driver's receive metadata and recorded
    /// RX queue (see [`on_native_rx_meta`]).
    pub fn receive_meta(&mut self, frame: &mut [u8], meta: &crate::RxMeta, queue: Option<u16>) {
        let _stack = crate::crossing::into_stack();
        let handler = RX_META_HANDLER.load(Ordering::Acquire);
        if handler == 0 {
            return with_tag_reinserted(frame, meta, |bytes| {
                self.receive(bytes, meta.timestamp_ns)
            });
        }
        let Some(dev) = self.dev.as_ref() else {
            let Some(name) = self.unknown.as_deref().filter(|n| !n.is_empty()) else {
                return;
            };
            return on_native_rx_meta(name, frame, meta, queue);
        };
        let dev = dev.get();
        self.packets += 1;
        self.bytes += frame.len() as u64;
        if frame.len() >= 6 && frame[0] & 1 != 0 && frame[..6] != [0xff; 6] {
            self.multicast += 1;
        }
        // SAFETY: the pointer was installed with the RxMetaHandler signature.
        let handler: RxMetaHandler = unsafe { core::mem::transmute(handler) };
        handler(Some(dev), dev.name.as_str(), frame, meta, queue, true);
    }
}

/// The stack's receive entry with the driver's metadata (Linux: the
/// `sk_buff` fields a driver sets before `napi_gro_receive`): the ingress
/// device when the caller resolved it, its name, the frame, the
/// [`crate::RxMeta`] (stripped VLAN tag = `__vlan_hwaccel_put_tag`,
/// checksum verdict = `skb->ip_summed` / `csum_level`, hash =
/// `skb_set_hash`, hardware timestamp), the recorded RX queue
/// (`skb_record_rx_queue`; `None` = not recorded) and whether the driver
/// already ran XDP (native).
type RxMetaHandler =
    fn(Option<&NetIfaceSnapshot>, &str, &mut [u8], &crate::RxMeta, Option<u16>, bool);

static RX_META_HANDLER: AtomicUsize = AtomicUsize::new(0);

/// Install the stack's metadata receive handler (`tcp_stack::init`).
/// [`install_rx_handler`] replaces only the bytes-only entry's handler.
pub fn install_rx_meta_handler(h: RxMetaHandler) {
    RX_META_HANDLER.store(h as usize, Ordering::Release);
}

/// With no metadata handler installed, a frame whose tag the hardware
/// stripped reaches the bytes-only entry with the tag back in place.
fn with_tag_reinserted<R>(
    frame: &mut [u8],
    meta: &crate::RxMeta,
    body: impl FnOnce(&mut [u8]) -> R,
) -> R {
    match meta.vlan_tag {
        Some(tci) => {
            let mut tagged = crate::vlan_reinsert(frame, tci);
            body(&mut tagged)
        }
        None => body(frame),
    }
}

/// `napi_gro_receive` with the skb metadata, for a driver that runs no XDP
/// itself: the stack runs the interface's XDP program (generic XDP) and
/// the software claims, then the protocol handlers. The frame is the
/// wire bytes without a tag the hardware stripped (`meta.vlan_tag`). An
/// unpublished (empty) name delivers nothing, as `publish::deliver_rx`.
pub fn on_rx_frame_meta(name: &str, frame: &mut [u8], meta: &crate::RxMeta, queue: Option<u16>) {
    rx_meta_by_name(name, frame, meta, queue, false)
}

/// [`on_rx_frame_meta`] for a frame whose native XDP action was PASS (the
/// driver ran the program; the stack runs only the software claims).
pub fn on_native_rx_meta(name: &str, frame: &mut [u8], meta: &crate::RxMeta, queue: Option<u16>) {
    rx_meta_by_name(name, frame, meta, queue, true)
}

fn rx_meta_by_name(
    name: &str,
    frame: &mut [u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
    native: bool,
) {
    let _stack = crate::crossing::into_stack();
    if name.is_empty() {
        return;
    }
    let handler = RX_META_HANDLER.load(Ordering::Acquire);
    if handler == 0 {
        return with_tag_reinserted(frame, meta, |bytes| {
            if native {
                on_native_rx_timestamped(name, bytes, meta.timestamp_ns)
            } else {
                on_rx_frame_from(name, bytes)
            }
        });
    }
    if monitor::HAS_MONITOR.load(Ordering::Acquire)
        && lookup(name).is_some_and(|entry| entry.link_layer != LinkLayer::Ethernet)
    {
        return;
    }
    record_rx_frame(name, frame);
    // SAFETY: the pointer was installed with the RxMetaHandler signature.
    let handler: RxMetaHandler = unsafe { core::mem::transmute(handler) };
    handler(None, name, frame, meta, queue, native);
}

impl Drop for RxBatch<'_> {
    fn drop(&mut self) {
        let Some(dev) = self.dev.as_ref() else {
            return;
        };
        if self.packets == 0 {
            return;
        }
        // This CPU's counters only: no lock, no shared cache line.
        let counters = &dev.get().rx_counters;
        counters.add(RX_PACKETS, self.packets);
        counters.add(RX_BYTES, self.bytes);
        counters.add(RX_MULTICAST, self.multicast);
    }
}
/// Deliver a packet whose native XDP action was PASS. The native handler
/// performs software claims and protocol dispatch without executing XDP twice.
pub fn on_native_rx_frame(name: &str, frame: &mut [u8]) {
    on_native_rx_timestamped(name, frame, None)
}
pub fn on_native_rx_timestamped(name: &str, frame: &mut [u8], timestamp: Option<u64>) {
    let _stack = crate::crossing::into_stack();
    let ptr = NATIVE_RX_HANDLER.load(Ordering::Acquire);
    if ptr == 0 {
        on_rx_frame_from(name, frame);
        return;
    }
    record_rx_frame(name, frame);
    // SAFETY: the pointer was installed with the exact RxHandler signature.
    let handler: fn(&str, &mut [u8], Option<u64>) = unsafe { core::mem::transmute(ptr) };
    handler(name, frame, timestamp);
}
pub fn on_rx_frame_from(iface_name: &str, frame: &mut [u8]) {
    let _stack = crate::crossing::into_stack();
    if monitor::HAS_MONITOR.load(Ordering::Acquire)
        && lookup(iface_name).is_some_and(|entry| entry.link_layer != LinkLayer::Ethernet)
    {
        return;
    }
    if !iface_name.is_empty() {
        record_rx_frame(iface_name, frame);
    }
    let v = RX_HANDLER.load(Ordering::Acquire);
    if v == 0 {
        if !iface_name.is_empty() {
            record_rx_nohandler(iface_name);
        }
        return;
    }
    // SAFETY: `v` is non-zero (checked above) and was produced by
    // `install_rx_handler`, which stores exactly `h as usize` for a live
    // `RxHandler` fn pointer (pointer-sized), so reconstituting it from that
    // same `usize` yields the original valid, callable function pointer. The
    // `Acquire`/`Release` pairing guarantees we observe the written pointer.
    // SAFETY: Valid memory or trusted environment
    let h: RxHandler = unsafe { core::mem::transmute::<usize, RxHandler>(v) };
    h(iface_name, frame);
}

/// Dispatch a frame whose ingress iface is unknown (legacy callers).
pub fn on_rx_frame(frame: &mut [u8]) {
    on_rx_frame_from("", frame);
}

// ── RX drain hook ───────────────────────────────────────────────
//
// Kernel busy-wait paths (`tcp::core::connect_wait`, for in-kernel
// callers that cannot park) run inside a handler (inside a task's poll).
// While they're spinning, the executor cannot poll any other
// task, so the spawned RX-pump task is frozen. This hook lets the
// busy-waiter pull frames out of the NIC ring directly each
// iteration so inbound replies actually reach the dispatch.
//
// Why a Vec instead of a single AtomicUsize slot: with both
// virtio-net and e1000 attached (the standard test profile), each
// driver registers its own drain at probe. A single-slot store
// silently overwrites the earlier registration, so the busy-wait
// drains only one NIC and replies arriving on the other ring
// stall until the async forwarder gets CPU again — which never
// happens while the syscall is parked. Fan-out per tick keeps
// every NIC's ring serviced regardless of probe order.

type DrainFn = fn() -> bool;

static DRAIN_FNS: IrqSafeSpinLock<TcbVec<DrainFn>> = IrqSafeSpinLock::new(TcbVec::new());

pub fn install_rx_drain(f: DrainFn) {
    let mut g = DRAIN_FNS.lock();
    // De-dup: a driver re-probing shouldn't double-register and
    // double-poll the same ring.
    if !g.iter().any(|&existing| existing as usize == f as usize) {
        g.push(f);
    }
}

/// Drain-one-frame step across every registered NIC. Returns true
/// iff any drain produced a frame. We snapshot the fn list under
/// the lock and release before invoking so a drain callback can
/// safely re-enter the registry (e.g. to register another iface).
///
/// The callers wait for a frame, some of them deep in a system call, and the
/// receive path is as deep again: it runs on the CPU's stack for received
/// frames ([`crate::softnet::poll_devices`]).
pub fn drain_pump() -> bool {
    crate::softnet::poll_devices(drain_devices)
}

fn drain_devices() -> bool {
    let fns: Vec<DrainFn> = DRAIN_FNS.lock().iter().copied().collect();
    let mut any = false;
    for f in fns {
        if f() {
            any = true;
        }
    }
    // A round that drained nothing is the end of a receive burst (the
    // NAPI-complete point): flush any TCP segments GRO is still holding so
    // coalesced data is never stranded waiting for a next segment that may not
    // come. A no-op when this CPU holds no GRO flows.
    if !any {
        crate::tcp_stack::gro_flush();
    }
    any
}

#[cfg(any(test, feature = "kernel-test"))]
mod zc_tx_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn dummy_send(_f: &[u8], _m: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }
    fn dummy_send_frame(_f: crate::Frame, _m: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }

    fn iface_link_metadata_snapshot_fences_down_namespace_and_rebind_aba() -> TestResult {
        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if lookup(&self.0).is_none() {
                    if let Some(name) = rebind_name(&self.0) {
                        register(name, [2, 0, 0, 0, 0x76, 0x44], dummy_send);
                    }
                }
                unregister(&self.0);
            }
        }
        let name = register("ap-link-fence%d", [2, 0, 0, 0, 0x76, 0x44], dummy_send);
        let _cleanup = Cleanup(name.clone());
        set_link_state(&name, true);
        let original = lookup(&name).unwrap();
        if !set_link_metadata_for(&original, true, None, None) {
            return TestResult::Fail("current metadata snapshot refused physical carrier");
        }
        set_link_state(&name, false);
        set_link_state(&name, true);
        if set_link_metadata_for(&original, false, None, None)
            || lookup(&name).is_none_or(|e| !e.carrier)
        {
            return TestResult::Fail("stale DOWN/UP snapshot changed current carrier");
        }
        let current = lookup(&name).unwrap();
        set_net_ns(&name, 0x76ff);
        set_net_ns(&name, 0);
        if set_link_metadata_for(&current, false, None, None)
            || lookup(&name).is_none_or(|e| !e.carrier)
        {
            return TestResult::Fail("namespace away/back revived old metadata publication");
        }
        if !withdraw_link_metadata_for(&original) || lookup(&name).is_none_or(|e| e.carrier) {
            return TestResult::Fail(
                "original registration could not withdraw after DOWN/namespace",
            );
        }
        let before_rebind = lookup(&name).unwrap();
        let index = before_rebind.ifindex;
        // Ethernet rebind intentionally preserves carrier metadata. Give
        // the successor a down sample before testing the old up publisher.
        if !set_link_metadata_for(&before_rebind, false, None, None) {
            return TestResult::Fail("current pre-rebind carrier withdrawal");
        }
        if !retire_for_rebind(&name) {
            return TestResult::Fail("metadata rebind fixture retirement");
        }
        let Some(claim) = rebind_name(&name) else {
            return TestResult::Fail("metadata rebind fixture claim");
        };
        let again = register(claim, [2, 0, 0, 0, 0x76, 0x44], dummy_send);
        let Some(fresh) = lookup(&again) else {
            return TestResult::Fail("metadata rebind fixture publication");
        };
        if again != name
            || fresh.ifindex != index
            || fresh.ownership_epoch == before_rebind.ownership_epoch
            || set_link_metadata_for(&before_rebind, true, None, None)
            || lookup(&again).is_none_or(|e| e.carrier)
        {
            return TestResult::Fail("same name/index/MAC rebind accepted an old carrier owner");
        }
        if !set_link_metadata_for(&fresh, true, None, None)
            || set_link_metadata_for(&before_rebind, false, None, None)
            || withdraw_link_metadata_for(&before_rebind)
            || withdraw_link_metadata_for(&original)
            || lookup(&again).is_none_or(|e| !e.carrier)
        {
            return TestResult::Fail("old metadata owner cleared successor carrier");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/iface",
        iface_link_metadata_snapshot_fences_down_namespace_and_rebind_aba
    );

    // Exercises the zero-copy TX acquire/release/size-guard path end to end on
    // a throwaway interface. `register` replaces a same-named entry in place,
    // so re-running within a boot refreshes rather than duplicates.
    fn smoke_iface_zero_copy_tx_acquire() -> TestResult {
        let name = register("zc-selftest", [2, 0, 0, 0, 0, 1], dummy_send);
        // Before opt-in: not zero-copy, so acquire returns None and the stack
        // uses the classic copy path.
        if tx_acquire(&name, 128).is_some() {
            return TestResult::Fail("acquire succeeded before zero-copy opt-in");
        }
        enable_zero_copy_tx(&name, dummy_send_frame, 2048, 8);
        // In-size acquire yields a Frame of exactly the requested length.
        let f = match tx_acquire(&name, 128) {
            Some(f) => f,
            None => return TestResult::Fail("acquire failed after opt-in"),
        };
        if f.len() != 128 {
            return TestResult::Fail("acquired frame has the wrong length");
        }
        // Oversized (> pool buffer) falls back to None — e.g. a TSO super-frame
        // too large for the pool buffer uses the Vec path instead.
        if tx_acquire(&name, 4096).is_some() {
            return TestResult::Fail("oversized acquire should fall back to None");
        }
        // Recycle the buffer; the pool must then hold it for reuse.
        let (buf, _len) = f.into_parts();
        tx_release(&name, buf);
        if tx_acquire(&name, 256).is_none() {
            return TestResult::Fail("acquire failed after a buffer was recycled");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/iface", smoke_iface_zero_copy_tx_acquire);

    fn smoke_iface_zero_copy_tx_pools_preserve_queue_affinity() -> TestResult {
        use narf_lib::id::DomainId;

        let name = register("zc-queues-selftest", [2, 0, 0, 0, 0, 2], dummy_send);
        let q0 = TcbArc::new(DmaPool::new(2048, DomainId::DRIVER_0, 2));
        let q1 = TcbArc::new(DmaPool::new(2048, DomainId::DRIVER_0, 2));
        if q0.prefill(2) != 2 || q1.prefill(2) != 2 {
            return TestResult::Fail("could not prefill queue-local TX pools");
        }
        enable_zero_copy_tx_pools(
            &name,
            dummy_send_frame,
            alloc::vec![TcbArc::clone(&q0), TcbArc::clone(&q1)],
            16,
        );

        // Selection is round-robin, but the queue is carried by the Frame;
        // completion must return to the same pool rather than a global one.
        let f0 = match tx_acquire(&name, 64) {
            Some(f) => f,
            None => return TestResult::Fail("queue 0 acquire failed"),
        };
        let f1 = match tx_acquire(&name, 64) {
            Some(f) => f,
            None => return TestResult::Fail("queue 1 acquire failed"),
        };
        let (b0, _o0, _l0, q0_id) = f0.into_parts_with_offset_and_queue();
        let (b1, _o1, _l1, q1_id) = f1.into_parts_with_offset_and_queue();
        if q0_id != 0 || q1_id != 1 {
            return TestResult::Fail("TX pool selection did not tag the chosen queue");
        }
        tx_release_on(&name, q0_id, b0);
        tx_release_on(&name, q1_id, b1);
        if q0.available() != 2 || q1.available() != 2 {
            return TestResult::Fail("completion did not recycle to its source queue");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/iface",
        smoke_iface_zero_copy_tx_pools_preserve_queue_affinity
    );

    fn smoke_iface_zero_copy_tx_ipv4_flow_affinity() -> TestResult {
        use narf_lib::id::DomainId;

        let name = register("zc-flow-selftest", [2, 0, 0, 0, 0, 3], dummy_send);
        let q0 = TcbArc::new(DmaPool::new(2048, DomainId::DRIVER_0, 2));
        let q1 = TcbArc::new(DmaPool::new(2048, DomainId::DRIVER_0, 2));
        if q0.prefill(2) != 2 || q1.prefill(2) != 2 {
            return TestResult::Fail("could not prefill flow-affine TX pools");
        }
        enable_zero_copy_tx_pools_with_affinity(
            &name,
            dummy_send_frame,
            alloc::vec![TcbArc::clone(&q0), TcbArc::clone(&q1)],
            16,
            true,
        );
        let src = [192, 0, 2, 11];
        let dst = [198, 51, 100, 7];
        let (sport, dport) = (41_001, 443);
        let expected = crate::ipv4_flow_queue(src, dst, sport, dport, 2) as u16;
        let snapshot = match lookup(&name) {
            Some(snapshot) => snapshot,
            None => return TestResult::Fail("flow-affine interface lookup failed"),
        };
        let first =
            match snapshot.tx_acquire_ipv4_flow(64, src, dst, sport, dport, TxSkbInfo::default()) {
                Some(frame) => frame,
                None => return TestResult::Fail("first flow-affine acquire failed"),
            };
        let (buf, _off, _len, queue) = first.into_parts_with_offset_and_queue();
        if queue != expected {
            return TestResult::Fail("flow-affine acquire chose a different TX queue");
        }
        tx_release_on(&name, queue, buf);
        let second =
            match snapshot.tx_acquire_ipv4_flow(64, src, dst, sport, dport, TxSkbInfo::default()) {
                Some(frame) => frame,
                None => return TestResult::Fail("second flow-affine acquire failed"),
            };
        if second.queue() != expected {
            return TestResult::Fail("same TCP flow did not stay on one TX queue");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/iface", smoke_iface_zero_copy_tx_ipv4_flow_affinity);

    /// A connection bound to transmit queue N must build in queue N's pool
    /// even when its flow hash names another queue, and an empty bound pool
    /// is backpressure, never a buffer borrowed from another queue's ring.
    fn smoke_iface_zero_copy_tx_bound_queue_pool() -> TestResult {
        use narf_lib::id::DomainId;

        let name = register("zc-bound-selftest", [2, 0, 0, 0, 0, 4], dummy_send);
        let q0 = TcbArc::new(DmaPool::new(2048, DomainId::DRIVER_0, 1));
        let q1 = TcbArc::new(DmaPool::new(2048, DomainId::DRIVER_0, 1));
        if q0.prefill(1) != 1 || q1.prefill(1) != 1 {
            return TestResult::Fail("could not prefill bound-queue TX pools");
        }
        enable_zero_copy_tx_pools_with_affinity(
            &name,
            dummy_send_frame,
            alloc::vec![TcbArc::clone(&q0), TcbArc::clone(&q1)],
            16,
            true,
        );
        let snapshot = match lookup(&name) {
            Some(snapshot) => snapshot,
            None => return TestResult::Fail("bound-queue interface lookup failed"),
        };
        if snapshot.tx_pool_queues() != 2 {
            return TestResult::Fail("snapshot did not report one pool per queue");
        }
        let frame = match snapshot.tx_acquire_on_queue(64, 1) {
            Some(frame) => frame,
            None => return TestResult::Fail("bound-queue acquire failed"),
        };
        if frame.queue() != 1 || q1.available() != 0 || q0.available() != 1 {
            return TestResult::Fail("bound acquire did not draw from its own queue's pool");
        }
        if snapshot.tx_acquire_on_queue(64, 1).is_some() || q0.available() != 1 {
            return TestResult::Fail("empty bound pool borrowed another queue's buffer");
        }
        if snapshot.tx_acquire_on_queue(64, 2).is_some() {
            return TestResult::Fail("acquire succeeded on a queue with no pool");
        }
        let (buf, _off, _len, queue) = frame.into_parts_with_offset_and_queue();
        tx_release_on(&name, queue, buf);
        if q1.available() != 1 {
            return TestResult::Fail("bound frame did not recycle to its queue");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/iface", smoke_iface_zero_copy_tx_bound_queue_pool);

    fn smoke_iface_software_gro_is_per_device() -> TestResult {
        let enabled = register("gro-enabled-selftest", [2, 0, 0, 0, 0, 2], dummy_send);
        let disabled = register("gro-disabled-selftest", [2, 0, 0, 0, 0, 3], dummy_send);
        if !set_software_gro(&enabled, true) {
            return TestResult::Fail("software GRO opt-in rejected a registered interface");
        }
        if lookup(&enabled).is_none_or(|iface| !iface.software_gro) {
            return TestResult::Fail("software GRO opt-in was not recorded");
        }
        if lookup(&disabled).is_none_or(|iface| iface.software_gro) {
            return TestResult::Fail("software GRO leaked to another interface");
        }
        if set_software_gro("missing-gro-selftest", true) {
            return TestResult::Fail("software GRO accepted an unknown interface");
        }
        TestResult::Pass
    }
    kernel_test_in!("net/iface", smoke_iface_software_gro_is_per_device);

    fn smoke_iface_retire_for_rebind_keeps_name_and_ifindex() -> TestResult {
        fn send(_frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
            Ok(())
        }
        let name = register("rbnd%d", [2, 0, 0, 0, 0x7b, 1], send);
        let ifindex = ifindex_of(&name).unwrap_or(0);
        set_mtu(&name, 1400);
        if !retire_for_rebind(&name) || lookup(&name).is_some() {
            return TestResult::Fail("retired interface still registered");
        }
        // The retired name is reserved: an enumerated allocation skips it.
        let other = reserve_name("rbnd%d");
        if other == name {
            return TestResult::Fail("retired name reallocated");
        }
        let Some(claimed) = rebind_name(&name) else {
            return TestResult::Fail("retired name could not be claimed");
        };
        let again = register(claimed, [2, 0, 0, 0, 0x7b, 2], send);
        let entry = lookup(&again);
        if again != name
            || ifindex_of(&again) != Some(ifindex)
            || entry.map(|e| e.mtu) != Some(1400)
            || rebind_name(&name).is_some()
            || rebind_name("rbnd-none").is_some()
            || retire_for_rebind("rbnd-none")
        {
            return TestResult::Fail("rebind did not restore the name, ifindex and MTU");
        }
        unregister(&again);
        let _ = register(other, [2, 0, 0, 0, 0x7b, 3], send);
        unregister(other);
        TestResult::Pass
    }
    kernel_test_in!(
        "net/iface",
        smoke_iface_retire_for_rebind_keeps_name_and_ifindex
    );

    fn smoke_iface_sysfs_hook_fires_on_register_driver_update_and_unregister() -> TestResult {
        #[derive(Clone, Debug, PartialEq, Eq)]
        enum Ev {
            Added(String, Option<String>),
            Updated(String, Option<String>),
            Removed(String),
        }
        static EVENTS: IrqSafeSpinLock<Vec<Ev>> = IrqSafeSpinLock::new(Vec::new());
        fn record(event: NetSysfsEvent<'_>) {
            let ev = match event {
                NetSysfsEvent::Added(name) => {
                    let bus = driver_info(name).map(|(_, _, b)| b);
                    Ev::Added(String::from(name), bus)
                }
                NetSysfsEvent::Updated(name) => {
                    let bus = driver_info(name).map(|(_, _, b)| b);
                    Ev::Updated(String::from(name), bus)
                }
                NetSysfsEvent::Removed(name) => Ev::Removed(String::from(name)),
            };
            EVENTS.lock().push(ev);
        }
        fn send(_frame: &[u8], _meta: crate::TxMeta) -> Result<(), ()> {
            Ok(())
        }

        EVENTS.lock().clear();
        let prev = swap_net_sysfs_hook(record as NetSysfsFn as usize);
        let name = register_with_driver(
            "wlhook%d",
            [2, 0, 0, 0, 0x7c, 1],
            send,
            "mt7921e",
            Some("0.1.0"),
            String::from("0000:02:00.0"),
        );
        // Unchanged driver info should not emit a redundant Updated event.
        set_driver_info(
            &name,
            "mt7921e",
            Some("0.1.0"),
            String::from("0000:02:00.0"),
        );
        set_driver_info(
            &name,
            "mt7921e",
            Some("0.1.0"),
            String::from("0000:03:00.0"),
        );
        unregister(&name);
        let _ = swap_net_sysfs_hook(prev);

        let recorded = core::mem::take(&mut *EVENTS.lock());
        let expected = [
            Ev::Added(name.clone(), Some(String::from("0000:02:00.0"))),
            Ev::Updated(name.clone(), Some(String::from("0000:03:00.0"))),
            Ev::Removed(name),
        ];
        if recorded.as_slice() != expected.as_slice() {
            return TestResult::Fail("unexpected sysfs hook sequence");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/iface",
        smoke_iface_sysfs_hook_fires_on_register_driver_update_and_unregister
    );
}

#[cfg(any(test, feature = "kernel-test"))]
mod device_control_tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    #[derive(Debug)]
    struct ControlModel {
        name: String,
        observed: IrqSafeSpinLock<Option<DeviceConfig>>,
        reentrant_rejected: core::sync::atomic::AtomicBool,
    }
    impl DeviceControl for ControlModel {
        fn configure(&self, config: &DeviceConfig) -> Result<(), i32> {
            // A registry lookup and reentrant mutation inside the callback
            // exercise lock release and the per-device transaction gate.
            if lookup(&self.name).is_none() {
                return Err(19);
            }
            self.reentrant_rejected
                .store(!set_mtu(&self.name, 1400), Ordering::Release);
            if config.mtu > 9000 {
                return Err(22);
            }
            *self.observed.lock() = Some(config.clone());
            Ok(())
        }
    }
    fn send(_: &[u8], _: crate::TxMeta) -> Result<(), ()> {
        Ok(())
    }

    /// A driver that notes whether it was asked to be promiscuous.
    #[derive(Debug)]
    struct FilterModel {
        unicast_filter: bool,
        promiscuous: AtomicBool,
    }
    impl DeviceControl for FilterModel {
        fn configure(&self, config: &DeviceConfig) -> Result<(), i32> {
            self.promiscuous
                .store(config.promiscuous, Ordering::Release);
            Ok(())
        }
        fn unicast_filter(&self) -> bool {
            self.unicast_filter
        }
    }

    /// `__dev_set_rx_mode`: a device without `IFF_UNICAST_FLT` is promiscuous
    /// while it has another unicast address, one with it is not, and a
    /// multicast address changes nothing.
    fn smoke_iface_unicast_addresses_without_a_filter_are_promiscuous() -> TestResult {
        let other = [2, 0, 0, 0, 0, 9];
        let group = [0x33, 0x33, 0, 0, 0, 9];
        for unicast_filter in [false, true] {
            let name = register("ctl-flt%d", [2, 0, 0, 0, 0, 8], send);
            let model = narf_lib::tcb_arena::TcbArc::new(FilterModel {
                unicast_filter,
                promiscuous: AtomicBool::new(false),
            });
            let index = lookup(&name).map_or(0, |dev| dev.ifindex);
            let promiscuous = || model.promiscuous.load(Ordering::Acquire);
            let run = (|| -> Result<(), &'static str> {
                if !set_device_control(&name, model.clone()) {
                    return Err("no device control");
                }
                dev_hw_addr_add(0, index, group, false).map_err(|_| "group")?;
                if promiscuous() {
                    return Err("a multicast address made the device promiscuous");
                }
                dev_hw_addr_add(0, index, other, true).map_err(|_| "address")?;
                if promiscuous() == unicast_filter {
                    return Err("promiscuous mode does not follow the unicast filter");
                }
                if dev_promisc_counts(0, index) != Some((0, 0)) {
                    return Err("the fallback counted as a reference");
                }
                dev_hw_addr_del(0, index, other, true).map_err(|_| "address off")?;
                if promiscuous() {
                    return Err("the device stayed promiscuous");
                }
                Ok(())
            })();
            unregister(&name);
            if let Err(e) = run {
                return TestResult::Fail(e);
            }
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/iface",
        smoke_iface_unicast_addresses_without_a_filter_are_promiscuous
    );

    fn smoke_iface_device_control_commit_reject_and_reentrancy() -> TestResult {
        let name = register("ctl-test%d", [2, 0, 0, 0, 0, 1], send);
        let model = narf_lib::tcb_arena::TcbArc::new(ControlModel {
            name: name.clone(),
            observed: IrqSafeSpinLock::new(None),
            reentrant_rejected: core::sync::atomic::AtomicBool::new(false),
        });
        if !set_device_control(&name, model.clone()) || !set_mtu(&name, 9000) {
            return TestResult::Fail("accepted hardware MTU was not committed");
        }
        if set_mtu(&name, 9001) || lookup(&name).unwrap().mtu != 9000 {
            return TestResult::Fail("rejected hardware MTU changed metadata");
        }
        if !model.reentrant_rejected.load(Ordering::Acquire) {
            return TestResult::Fail("reentrant control transaction was not rejected");
        }
        let mac = [2, 0, 0, 0, 0, 2];
        let epoch = || lookup(&name).unwrap().ownership_epoch;
        let before = epoch();
        if !set_mac(&name, mac) || model.observed.lock().as_ref().unwrap().mac != mac {
            return TestResult::Fail("MAC change bypassed driver");
        }
        let after = epoch();
        if after == before || !set_mtu(&name, 1500) || epoch() != after {
            return TestResult::Fail("the ownership epoch does not follow the address");
        }
        let index = lookup(&name).unwrap().ifindex;
        if dev_set_promiscuity(0, index, 1).is_err()
            || !model.observed.lock().as_ref().unwrap().promiscuous
        {
            return TestResult::Fail("promiscuity change bypassed driver");
        }
        let address = [0x33, 0x33, 0, 0, 0, 1];
        if dev_hw_addr_add(0, index, address, false).is_err()
            || model
                .observed
                .lock()
                .as_ref()
                .unwrap()
                .addresses
                .first()
                .map(|a| a.addr)
                != Some(address)
        {
            return TestResult::Fail("multicast add bypassed driver");
        }
        if dev_hw_addr_del(0, index, address, false).is_err()
            || !model.observed.lock().as_ref().unwrap().addresses.is_empty()
        {
            return TestResult::Fail("multicast delete bypassed driver");
        }
        unregister(&name);
        TestResult::Pass
    }
    kernel_test_in!(
        "net/iface",
        smoke_iface_device_control_commit_reject_and_reentrancy
    );

    /// A device whose address changes while it is being configured.
    #[derive(Debug)]
    struct MovingAddress(String);
    impl DeviceControl for MovingAddress {
        fn configure(&self, _: &DeviceConfig) -> Result<(), i32> {
            with_features(&self.0, |e| e.mac = [2, 0, 0, 0, 0, 0x33])
        }
    }

    /// A transaction commits what it changed: an address that something else
    /// set meanwhile stays, and so does a queue length it set itself.
    fn smoke_iface_device_control_commits_its_own_change() -> TestResult {
        let name = register("ctl-test%d", [2, 0, 0, 0, 0, 1], send);
        set_device_control(&name, TcbArc::new(MovingAddress(name.clone())));
        let index = ifindex_of(&name).unwrap_or(0);
        let set = dev_set_promiscuity(0, index, 1);
        let len = change_tx_queue_len(&name, 77);
        let dev = lookup(&name);
        unregister(&name);
        if set.is_err() || len.is_err() {
            return TestResult::Fail("the device refused a change");
        }
        let Some(dev) = dev else {
            return TestResult::Fail("the device is gone");
        };
        if !dev.promisc || dev.tx_queue_len != 77 {
            return TestResult::Fail("a change was not committed");
        }
        if dev.mac != [2, 0, 0, 0, 0, 0x33] {
            return TestResult::Fail("a transaction put an old address back");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "net/iface",
        smoke_iface_device_control_commits_its_own_change
    );

    const FIRST: [u8; 6] = [0x33, 0x33, 0, 0, 0, 0x51];
    const SECOND: [u8; 6] = [0x33, 0x33, 0, 0, 0, 0x52];

    /// A device configured under rtnl whose receive mode changes while it is
    /// being configured: the first call adds [`SECOND`].
    #[derive(Debug)]
    struct JoinsMeanwhile {
        ifindex: u32,
        joined: IrqSafeSpinLock<Option<Result<(), i32>>>,
        /// The addresses of the last call.
        seen: IrqSafeSpinLock<Vec<[u8; 6]>>,
    }
    impl DeviceControl for JoinsMeanwhile {
        fn configures_under_rtnl(&self) -> bool {
            true
        }
        fn configure(&self, config: &DeviceConfig) -> Result<(), i32> {
            *self.seen.lock() = config.addresses.iter().map(|a| a.addr).collect();
            let first = self.joined.lock().is_none();
            if first {
                let joined = dev_hw_addr_add(0, self.ifindex, SECOND, false);
                *self.joined.lock() = Some(joined);
            }
            Ok(())
        }
    }

    /// A receive mode that changes while the device is being configured is
    /// not refused and not lost, neither to a change of the mode that commits
    /// after it nor to one of the MTU, and the device is told.
    fn smoke_iface_rx_mode_changes_while_configured() -> TestResult {
        let run = |mtu: bool| {
            let name = register("ctl-test%d", [2, 0, 0, 0, 0, 1], send);
            let ifindex = ifindex_of(&name).unwrap_or(0);
            let model = narf_lib::tcb_arena::TcbArc::new(JoinsMeanwhile {
                ifindex,
                joined: IrqSafeSpinLock::new(None),
                seen: IrqSafeSpinLock::new(Vec::new()),
            });
            set_device_control(&name, model.clone());
            let set = if mtu {
                try_set_mtu(&name, 1400)
            } else {
                dev_hw_addr_add(0, ifindex, FIRST, false)
            };
            let told = crate::rx_mode::__run_for_test();
            let list = dev_hw_addrs(0, ifindex);
            let now_mtu = lookup(&name).map(|d| d.mtu);
            unregister(&name);
            if set.is_err() || *model.joined.lock() != Some(Ok(())) {
                return Err("a change was refused");
            }
            if mtu && now_mtu != Some(1400) {
                return Err("the MTU was not committed");
            }
            let has = |addr: [u8; 6]| list.iter().any(|a| a.addr == addr && a.refcount == 1);
            if !has(SECOND) || has(FIRST) == mtu {
                return Err("an address was lost");
            }
            let seen = model.seen.lock();
            if !told || !seen.contains(&SECOND) || seen.contains(&FIRST) == mtu {
                return Err("the device was not told of an address");
            }
            Ok(())
        };
        match run(false).and_then(|()| run(true)) {
            Ok(()) => TestResult::Pass,
            Err(what) => TestResult::Fail(what),
        }
    }
    kernel_test_in!("net/iface", smoke_iface_rx_mode_changes_while_configured);
}
