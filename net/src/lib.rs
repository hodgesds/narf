// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-net — frame-ring contract, interface registry, loopback.
//!
//! Spec: `net/specification/spec.md` §3 (frame-ring contract, interface
//! trait, registry) and §4 (invariants). Stage-3 subset: enough of the
//! contract to register a `Loopback` interface, push a `Frame` through
//! the cap-gated registry, and round-trip it via the real `narf_ipc`
//! Narf-Ring SPSC. The kernel never parses L3+ — frames are opaque
//! `DmaBuffer`s whose ownership transfers through the rings.
//!
//! What lands in Stage 3:
//! - `Frame`: owned `DmaBuffer` + used-byte length, move-only across
//!   rings — the spec's "zero-copy" invariant.
//! - `Direction`: `Rx` / `Tx` enum (used by drivers/test harnesses to
//!   describe frame intent at trace points).
//! - `Interface` trait: `name`/`mac`/`mtu`/`link_up` plus a pair of
//!   `IrqSafeSpinLock<Option<…>>`-wrapped ring halves. The lock holds
//!   `Option<_>` so the consumer/producer can be `take()`n by exactly
//!   one owner (mirrors `narf_ipc` SPSC's single-owner invariant).
//! - `NetIface` cap-type marker (→ `CapKind::NetIface`).
//! - `Registry`: global, cap-gated `register(authority, iface)`. On a
//!   revoked authority returns `RegisterError::AuthorityRevoked` —
//!   mirrors the drivers/ framework pattern.
//! - `Loopback`: in-kernel reference implementation. Backed by two
//!   real `narf_ipc::channel`s; the forwarder task is spawned at
//!   registration time and pumps tx → rx with no copy.
//! - `virtio_net::VirtioNet`: skeleton implementing `Interface` with
//!   `unimplemented!()` ring slots — a placeholder so Stage 4 can wire
//!   `drivers/virtio/` without churning the crate's public surface.
//!
//! Non-goals for Stage 3:
//! - `IfaceFeatures` / multi-queue / hash steering. The spec's §3.2
//!   `queue: u16` field is collapsed to a single queue per direction.
//! - Admin-rights flow (`set_link` / `set_mtu` / `set_mac`) — the trait
//!   exposes read-only `link_up` / `mtu`; control-plane is Stage 4.
//! - Stack-daemon attach protocol (Stage 4).
//! - aarch64 MTE retag on Frame publish — `narf_ipc::retag::retag_on_publish`
//!   is the existing stub; nothing extra is needed at this layer.
//! - `IfaceStats` / per-ring `rx_dropped` counters (drop-newest is
//!   internal to drivers; the contract here is the rings themselves).

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]
#![feature(arbitrary_self_types)]

extern crate alloc;

/// `setup_net` for a new, non-initial network namespace: run the per-netns
/// device init. `loopback_net_init` registers the namespace's own `lo`
/// (ifindex 1, down, no address); every other device is moved in explicitly.
pub fn create_network_namespace(net_ns_id: u64) {
    create_network_namespace_from(net_ns_id, 0);
}

/// [`create_network_namespace`] by a task of namespace `creator`, whose settings the
/// new one may start with (`net.core.devconf_inherit_init_net`,
/// `net.ipv4.tcp_child_ehash_entries`).
pub fn create_network_namespace_from(net_ns_id: u64, creator: u64) {
    if net_ns_id != 0 {
        narf_lib::sysctl::ipv4_conf::init_namespace(net_ns_id, creator);
        narf_lib::sysctl::ipv6::init_namespace(net_ns_id, creator);
        narf_lib::sysctl::tcp::init_namespace(net_ns_id, creator);
    }
    iface::create_namespace_loopback(net_ns_id);
}

/// The bytes that [`create_network_namespace`] takes, for its caller to charge
/// (`net_cachep` is SLAB_ACCOUNT, and `lo` is a device like any other).
pub const NETWORK_NAMESPACE_MEMORY: usize = iface::NAMESPACE_MEMORY
    + size_of::<netfilter::namespace::NetfilterNamespace>()
    + narf_lib::sysctl::tcp::NAMESPACE_MEMORY;

/// Reclaim kernel networking state after the final reference to a non-initial
/// network namespace disappears.
pub fn release_network_namespace(net_ns_id: u64) {
    if net_ns_id == 0 {
        return;
    }
    release_before_devices(net_ns_id);
    // `default_device_ops` exits before the protocols: once its devices are
    // gone, no frame can make state for this namespace again.
    netlink_route::link_ops::remove_namespace(net_ns_id);
    release_protocols(net_ns_id);
}

/// What ends before the devices. Out of line, so that its locals are not on the stack under
/// the end of a device, which goes deep.
#[inline(never)]
fn release_before_devices(net_ns_id: u64) {
    netlink_route::nsid::remove_namespace(net_ns_id);
    // `wg_netns_pre_exit`: devices whose socket lived here.
    wireguard::device::netns_pre_exit(net_ns_id);
    tun_pi::remove_namespace(net_ns_id);
}

/// What the protocols have of the namespace. Out of line as [`release_before_devices`] is.
#[inline(never)]
fn release_protocols(net_ns_id: u64) {
    tcp::core::remove_namespace(net_ns_id);
    udp_sock::remove_namespace(net_ns_id);
    local_ports::remove_namespace(net_ns_id);
    arp_cache::remove_namespace_pending(net_ns_id);
    arp_pneigh::remove_namespace(net_ns_id);
    raw_sock::remove_namespace(net_ns_id);
    icmp_sock::remove_namespace(net_ns_id);
    icmp_limit::remove_namespace(net_ns_id);
    icmp_mib::remove_namespace(net_ns_id);
    ip_unknown::remove_namespace(net_ns_id);
    ip_mib::remove_namespace(net_ns_id);
    udp_rx::remove_namespace(net_ns_id);
    ip_fragment::remove_namespace(net_ns_id);
    sk_mem::remove_namespace(net_ns_id);
    ip_output::remove_namespace(net_ns_id);
    ip_sysctl::remove_namespace(net_ns_id);
    ip_pmtu::remove_namespace(net_ns_id);
    dhcp::remove_namespace(net_ns_id);
    alt_proto::remove_namespace(net_ns_id);
    route::remove_namespace(net_ns_id);
    narf_lib::sysctl::ipv4_conf::remove_namespace(net_ns_id);
    ipv6::addrs::remove_namespace(net_ns_id);
    ipv6::route::remove_namespace(net_ns_id);
    nexthop::remove_namespace(net_ns_id);
    narf_lib::sysctl::multipath::remove_namespace(net_ns_id);
    ipv6::ndp::remove_namespace(net_ns_id);
    ipv6_stack::remove_namespace(net_ns_id);
    ipv6_stack::remove_namespace_reassemblies(net_ns_id);
    xfrm::remove_namespace(net_ns_id);
    netfilter::namespace::remove(net_ns_id);
    iface::release_namespace(net_ns_id);
    igmp::remove_namespace(net_ns_id);
    ipv6::conf::remove_namespace(net_ns_id);
    narf_lib::sysctl::ipv6::remove_namespace(net_ns_id);
    netlink_route::addrlabel::remove_namespace(net_ns_id);
    tcp::metrics::flush(net_ns_id);
    narf_lib::sysctl::tcp::remove_namespace(net_ns_id);
    // Last, so that nothing above gives it an id again.
    netlink_route::nsid::removed_namespace(net_ns_id);
}

pub mod alt_proto;
pub mod arp;
pub mod arp_cache;
#[cfg(any(test, feature = "kernel-test"))]
mod arp_neigh_tests;
mod arp_pneigh;
mod arp_proxy;
mod arp_rules;
#[cfg(any(test, feature = "kernel-test"))]
mod arp_rules_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod bench;
pub mod bonding;
#[cfg(any(test, feature = "kernel-test"))]
mod bonding_tests;
pub mod bridge;
pub mod bypass;
pub mod can;
pub mod cbpf;
mod creator;
mod crossing;
#[cfg(feature = "kernel-test")]
mod crossing_tests;
pub mod dhcp;
pub mod dns;
pub mod dummy;
#[cfg(any(test, feature = "kernel-test"))]
mod dummy_tests;
pub mod ethtool;
pub mod fib_rules;
pub mod fq;
pub mod fq_codel;
pub mod gro;
pub mod gso;
#[cfg(any(test, feature = "kernel-test"))]
mod headerless_tests;
pub mod http;
pub mod http2;
#[cfg(any(test, feature = "kernel-test"))]
mod icmp_answers_tests;
pub mod icmp_err;
mod icmp_ext4;
pub mod icmp_limit;
pub mod icmp_mib;
pub mod icmp_probe;
mod icmp_reply;
pub mod icmp_sock;
pub mod iface;
pub mod ifaddr;
pub mod igmp;
#[cfg(any(test, feature = "kernel-test"))]
mod igmp_tests;
pub mod ip_forward;
pub mod ip_fragment;
mod ip_input_rules;
pub mod ip_local;
pub mod ip_mib;
#[cfg(any(test, feature = "kernel-test"))]
mod ip_mib_tests;
pub mod ip_options;
pub mod ip_output;
pub mod ip_pmtu;
mod ip_srr;
pub mod ip_sysctl;
pub mod ip_unknown;
#[cfg(any(test, feature = "kernel-test"))]
mod ip_ways_tests;
pub mod ipv4;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv4_conf_tests;
pub mod ipv6;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv6_addr_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv6_anycast_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv6_conf_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv6_devconf_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv6_exthdrs_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv6_flowlabel_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv6_ioam6_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv6_limits_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv6_mcast_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv6_neigh_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv6_net_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv6_pneigh_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv6_route_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv6_rpl_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv6_seg6_tests;
pub mod ipv6_stack;
pub mod ipvlan;
#[cfg(any(test, feature = "kernel-test"))]
mod ipvlan_tests;
pub mod key;
pub mod ktls;
pub(crate) mod l2_fdb;
pub mod local_ports;
#[cfg(any(test, feature = "kernel-test"))]
mod local_ports_tests;
pub mod macsec;
pub mod macvlan;
#[cfg(any(test, feature = "kernel-test"))]
mod macvlan_tests;
pub mod mqtt;
mod multipath;
pub mod napi;
pub mod native_emission;
pub mod netdev_adj;
pub mod netdev_genl;
pub mod netdev_notifier;
pub mod netdev_printk;
/// The console crate, for the dynamic debug callsites
/// [`netdev_dbg!`] expands to in other crates.
#[doc(hidden)]
pub use narf_console as __console;
pub mod netfilter;
pub mod netlink_audit;
pub mod netlink_crypto;
pub mod netlink_diag;
pub mod netlink_dump;
pub mod netlink_generic;
pub mod netlink_netfilter;
pub mod netlink_nft;
#[cfg(any(test, feature = "kernel-test"))]
mod netlink_nft_tests;
pub mod netlink_route;
mod nexthop;
pub mod nft_expr;
pub mod nic;
pub mod nic_protocol;
pub mod nic_wire;
mod obj_memory;
mod packet_memory;
mod per_net;
pub mod ping_table;
pub mod pkt;
pub mod pkt_coap;
pub mod pkt_dhcp;
pub mod pkt_dhcpv6;
pub mod pkt_dns;
pub mod pkt_gre;
pub mod pkt_icmp_extra;
pub mod pkt_ipv6;
pub mod pkt_l2;
pub mod pkt_mdns;
pub mod pkt_ntp;
pub mod pkt_sctp;
pub mod pkt_tcp;
pub mod pkt_tftp;
pub mod pkt_udp;
mod prefix_trie;
pub mod quic;
pub mod raw_sock;
pub mod readiness;
pub mod resolv_conf;
pub mod reuseport;
pub mod route;
#[cfg(any(test, feature = "kernel-test"))]
mod route_tests;
pub mod rps;
pub mod rss;
pub mod rtnl;
pub mod rx_core;
pub mod rx_headers;
pub mod rx_mode;
pub mod sock_tstamp;
// The scaling harness reads the slab counters, so it follows the feature
// that pulls `narf-memory` in rather than `cfg(test)`.
pub mod dql;
#[cfg(feature = "kernel-test")]
mod scale_bench;
pub mod sk_mem;
pub mod skmsg;
pub mod sntp;
pub(crate) mod softnet;
pub mod stack;
pub mod strparser;
pub mod stun;
pub mod tbf;
pub(crate) mod tcb_map;
pub mod tcp;
pub mod tcp_bpf;
pub mod tcp_stack;
pub mod tls;
pub mod tls_client;
pub mod tls_crypto;
pub mod tls_x25519;
pub mod tls_x509;
#[cfg(feature = "kernel-test")]
mod tun_dev_tests;
pub mod tun_pi;
#[cfg(feature = "kernel-test")]
mod tun_vnet_tests;
pub mod txq;
pub mod udp_cork;
pub mod udp_gso;
pub mod udp_rx;
#[cfg(any(test, feature = "kernel-test"))]
mod udp_rx_tests;
pub mod udp_sock;
pub mod unix_park;
pub mod urgent_state;
pub mod user_timeout;
pub mod veth;
#[cfg(any(test, feature = "kernel-test"))]
mod veth_tests;
pub mod vlan;
pub(crate) mod vnet_hdr;
pub mod vxlan;
pub mod watchdog;
pub mod wireguard;
pub mod ws;
pub mod xfrm;
pub mod xps;
pub use stack::{
    initial_loopback_admin, kernel_admin, AdminCap, AdminEmissionAuthority, AdminError,
    AdminHandle, AdminIpv4Route, AdminIpv4RouteKey, AdminIpv6Route, AdminIpv6RouteKey, AttachError,
    ControlRetirement, StackAttach, StackAttachReply, StackDaemon,
};

// In-kernel test suites: compiled only under the `kernel-test` feature (or
// host `cfg(test)`), so production kernels carry no test code.
#[cfg(any(test, feature = "kernel-test"))]
mod dhcp_dns_e2e_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod e2e_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod errno_linux_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod fanout_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod gro_rx_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ip_fragment_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ip_output_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod ipv6_e2e_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod protocol_coverage_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod rps_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod rx_meta_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod sockmap_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod tcp_e2e_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod tcp_robust_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod tcp_timer_e2e_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod tests;
#[cfg(any(test, feature = "kernel-test"))]
mod tls_client_suite_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod tls_client_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod tls_mldsa_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod tls_pq_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod tls_sig_api_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod txpool_queue_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod udp_gso_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod vlan_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod watchdog_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod xdp_tests;
#[cfg(any(test, feature = "kernel-test"))]
mod xps_tests;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use narf_capabilities::{Cap, CapError, CapKind, CapType, Grant, Rights, Write};
use narf_io::DmaBuffer;
use narf_ipc::{channel, Consumer, Producer};
use narf_lib::sync::IrqSafeSpinLock;

// ── Ring depths ─────────────────────────────────────────────────────
//
// Both rings are 64 deep. The spec doesn't fix a depth; 64 is a
// power-of-two (required by `narf_ipc::Ring`'s mask) and matches
// virtio-net's typical default split. `pub const` so tests and the
// Stage-4 virtio binding can refer to the same number.

/// RX ring depth (inbound frames from interface to consumer). Deep enough to
/// absorb a 10G+ burst between NAPI poll rounds without the driver→stack
/// handoff becoming the drop point (a 64-deep ring overflowed under any
/// sustained RX). The ring is heap-constructed (see `narf_ipc::channel`), so a
/// deep ring costs only ~48 KB of heap per interface, not stack. Must stay a
/// power of two.
pub const RX_RING_N: usize = 1024;
/// TX ring depth (outbound frames from consumer to interface). Matched to
/// [`RX_RING_N`] so a bursty sender isn't throttled by a shallow TX ring.
pub const TX_RING_N: usize = 1024;

// ── Frame ───────────────────────────────────────────────────────────

/// Owned network frame handle. `len` is the *used* bytes — always
/// `<= buf.len() - offset` (the underlying `DmaBuffer` is page-
/// rounded by `narf_io::alloc_coherent`). `offset` lets drivers
/// hand back a device-filled buffer that has device-protocol bytes
/// (e.g. the 12-byte virtio-net header) sitting at the front of
/// the page — the consumer slices from `offset..offset+len` and
/// never has to memmove the payload to the page start.
///
/// Move-semantics through rings preserves the spec's single-owner
/// invariant: a frame buffer is owned by exactly one holder at a
/// time.
pub struct Frame {
    timing: TxTiming,
    buf: DmaBuffer,
    offset: u32,
    len: u32,
    /// Hardware queue that owns the frame's DMA-buffer recycler. RX producers
    /// set this to their source queue; zero-copy TX allocators set it to the
    /// chosen destination queue so completion can recycle locally instead of
    /// contending on an interface-wide pool.
    queue: u16,
    tx_meta: TxMeta,
    rx_meta: RxMeta,
    /// The sending connection's share of its device-queue bytes
    /// (`skb->destructor = tcp_wfree`): returned when the frame is destroyed.
    tx_charge: Option<txq::TxCharge>,
    /// The sender's transmit-timestamp request (`SKBTX_HW_TSTAMP` /
    /// `SKBTX_SW_TSTAMP`), which lives as long as this frame or a driver's
    /// reference to it ([`raw_sock::TxTstamp`]).
    tx_tstamp: Option<alloc::sync::Arc<raw_sock::TxTstamp>>,
}

// `Frame` carries a `DmaBuffer` whose backing storage is referenced
// via a phys-address handle, not a raw pointer in the struct itself.
// MTE retag is therefore the trait's identity default.
impl narf_ipc::Retag for Frame {}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame")
            .field("len", &self.len)
            .field("cap", &self.buf.len())
            .finish_non_exhaustive()
    }
}

impl Frame {
    /// Wrap a `DmaBuffer` into a `Frame` whose payload starts at
    /// offset 0. `len` is clamped to the buffer's allocated
    /// capacity so a misuse can't create a frame claiming bytes
    /// the allocator never gave us.
    #[inline]
    pub fn new(buf: DmaBuffer, len: u32) -> Self {
        let cap = buf.len() as u32;
        Self {
            buf,
            offset: 0,
            len: if len > cap { cap } else { len },
            queue: 0,
            timing: TxTiming::default(),
            tx_meta: TxMeta::plain(),
            rx_meta: RxMeta::default(),
            tx_charge: None,
            tx_tstamp: None,
        }
    }

    /// Wrap a `DmaBuffer` with the payload starting at `offset`
    /// bytes into the buffer. The driver uses this on the RX side
    /// when the device wrote a fixed-size protocol header at the
    /// front of the page (e.g. virtio-net's 12-byte hdr) — we'd
    /// rather not memmove the payload to offset 0 just to satisfy
    /// a no-offset Frame. `offset + len` is clamped to the
    /// buffer's allocated capacity.
    #[inline]
    pub fn with_offset(buf: DmaBuffer, offset: u32, len: u32) -> Self {
        Self::with_offset_on_queue(buf, offset, len, 0)
    }

    /// Like [`Self::with_offset`], but records the queue that owns the DMA
    /// buffer. A driver uses this for explicit multi-queue RX/TX ownership;
    /// it lets a completion recycle a buffer to that queue's local pool.
    #[inline]
    pub fn with_offset_on_queue(buf: DmaBuffer, offset: u32, len: u32, queue: u16) -> Self {
        let cap = buf.len() as u32;
        let off = offset.min(cap);
        let max_len = cap.saturating_sub(off);
        Self {
            buf,
            offset: off,
            len: if len > max_len { max_len } else { len },
            queue,
            timing: TxTiming::default(),
            tx_meta: TxMeta::plain(),
            rx_meta: RxMeta::default(),
            tx_charge: None,
            tx_tstamp: None,
        }
    }

    /// Attach the charge released when this frame is destroyed.
    #[inline]
    pub fn set_tx_charge(&mut self, charge: txq::TxCharge) {
        self.tx_charge = Some(charge);
    }

    /// Attach the sender's transmit-timestamp request (the packet socket
    /// layer does, `sock_tx_timestamp`).
    #[inline]
    pub fn set_tx_tstamp(&mut self, tstamp: alloc::sync::Arc<raw_sock::TxTstamp>) {
        self.tx_tstamp = Some(tstamp);
    }

    /// The frame's transmit-timestamp request, if its sender made one. A
    /// driver that delivers the hardware timestamp after it has freed the
    /// frame keeps a clone (Linux `skb_get` for the timestamp) or calls
    /// [`raw_sock::TxTstamp::keep`].
    #[inline]
    pub fn tx_tstamp(&self) -> Option<&alloc::sync::Arc<raw_sock::TxTstamp>> {
        self.tx_tstamp.as_ref()
    }

    /// `skb_tx_timestamp`: call where the Linux driver does, just before
    /// the frame goes to the hardware ([`raw_sock::skb_tx_timestamp`]).
    #[inline]
    pub fn skb_tx_timestamp(&self) {
        raw_sock::skb_tx_timestamp(self);
    }

    /// Copy-mode drivers retain the connection charge until DMA completion,
    /// even when the original frame storage can be returned immediately.
    pub fn take_tx_charge(&mut self) -> Option<txq::TxCharge> {
        self.tx_charge.take()
    }

    #[inline]
    pub fn truncate(&mut self, len: u32) {
        self.len = self.len.min(len);
    }
    pub fn len(&self) -> u32 {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn buf(&self) -> &DmaBuffer {
        &self.buf
    }

    /// Keep a same-domain frame in place; copy a CPU-only or foreign-domain
    /// frame into this device's coherent allocation before publishing its
    /// address. The original mapping belongs to its source and is not
    /// retargeted. Only initialized payload bytes are copied.
    pub fn prepare_dma(&mut self, device: &narf_io::DmaDevice) -> Result<(), narf_io::IoError> {
        self.prepare_dma_at(device, self.offset)
    }

    /// Prepare the payload at the destination's required headroom. The
    /// payload and packet metadata survive a copy; new headroom is zeroed.
    /// Failure leaves this frame unchanged.
    pub fn prepare_dma_at(
        &mut self,
        device: &narf_io::DmaDevice,
        offset: u32,
    ) -> Result<(), narf_io::IoError> {
        self.prepare_dma_in_at(device, self.buf.domain(), offset)
    }

    /// Prepare storage with the receiving CPU allocation label as well as
    /// its DMA requester. The caller owns the frame and must have authority
    /// to transfer its initialized bytes to the recipient.
    pub fn prepare_dma_in(
        &mut self,
        device: &narf_io::DmaDevice,
        domain: narf_lib::id::DomainId,
    ) -> Result<(), narf_io::IoError> {
        self.prepare_dma_in_at(device, domain, self.offset)
    }

    fn prepare_dma_in_at(
        &mut self,
        device: &narf_io::DmaDevice,
        domain: narf_lib::id::DomainId,
        offset: u32,
    ) -> Result<(), narf_io::IoError> {
        if offset == self.offset
            && self.buf.domain() == domain
            && device.can_access_buffer(&self.buf)
        {
            return Ok(());
        }
        let end = (offset as usize)
            .checked_add(self.len as usize)
            .ok_or(narf_io::IoError::NoMemory)?;
        let mut replacement = device.alloc_coherent(self.buf.len().max(end), domain)?;
        replacement.as_mut_slice()[offset as usize..end].copy_from_slice(self.payload());
        self.buf = replacement;
        self.offset = offset;
        Ok(())
    }

    /// Offset of the first payload byte within `buf`. Always 0 for
    /// frames built via [`Frame::new`]; can be non-zero for frames
    /// produced by a driver via [`Frame::with_offset`].
    #[inline]
    pub fn offset(&self) -> u32 {
        self.offset
    }

    /// Hardware RX/TX queue associated with this frame's DMA-buffer owner.
    /// A plain [`Frame::new`] or [`Frame::with_offset`] starts on queue zero.
    #[inline]
    pub fn queue(&self) -> u16 {
        self.queue
    }

    /// Borrow the payload bytes. Honors `offset` so the slice
    /// starts at the first payload byte rather than at the buffer
    /// origin.
    #[inline]
    pub fn payload(&self) -> &[u8] {
        let off = self.offset as usize;
        let end = off + self.len as usize;
        &self.buf.as_slice()[off..end]
    }

    /// Mutably borrow the payload bytes. Same slice as [`Self::payload`]
    /// but grants write access. Drivers use this on the RX path to
    /// copy received bytes into the frame before handing it to the
    /// IPC ring.
    #[inline]
    pub fn payload_mut(&mut self) -> &mut [u8] {
        self.rx_meta = RxMeta::default();
        let off = self.offset as usize;
        let end = off + self.len as usize;
        &mut self.buf.as_mut_slice()[off..end]
    }

    pub fn tx_timing(&self) -> TxTiming {
        self.timing
    }
    pub fn set_tx_timing(&mut self, timing: TxTiming) {
        self.timing = timing;
    }

    /// Offloads requested by the producer. Consult `Interface::offloads` first.
    pub fn tx_meta(&self) -> TxMeta {
        self.tx_meta
    }

    /// The packet contains ordinary wire headers; the driver prepares checksum
    /// seeds. Unsupported or malformed requests must not reach hardware.
    pub fn set_tx_meta(&mut self, meta: TxMeta) {
        self.tx_meta = meta;
    }

    /// Hardware checksum verification, invalidated by `payload_mut`.
    pub fn rx_meta(&self) -> RxMeta {
        self.rx_meta
    }

    /// Driver completion metadata. Set after the final payload copy.
    pub fn set_rx_meta(&mut self, meta: RxMeta) {
        self.rx_meta = meta;
    }

    /// Decompose into the underlying `DmaBuffer` + used length.
    /// The caller takes ownership of the buffer and `offset` is
    /// dropped — only use this when the consumer knows the
    /// payload starts at offset 0 in the returned buffer (true
    /// for frames built via [`Frame::new`]).
    #[inline]
    pub fn into_parts(self) -> (DmaBuffer, u32) {
        (self.buf, self.len)
    }

    /// Decompose into the underlying `DmaBuffer` + (offset, len).
    /// Use this when the consumer needs to honor `offset` —
    /// typically drivers handing the buffer back to the device
    /// for the next RX.
    #[inline]
    pub fn into_parts_with_offset(self) -> (DmaBuffer, u32, u32) {
        (self.buf, self.offset, self.len)
    }

    /// Decompose into the underlying buffer, payload view, and the queue that
    /// owns its recycler. Multi-queue zero-copy TX uses this to submit and
    /// recycle on the same queue without an interface-wide pool lock.
    #[inline]
    pub fn into_parts_with_offset_and_queue(self) -> (DmaBuffer, u32, u32, u16) {
        (self.buf, self.offset, self.len, self.queue)
    }
}

/// Map an IPv4 transport flow to one of `queues` hardware queues using the
/// symmetric 4-tuple hash used by multi-queue NIC drivers. The endpoints are
/// network-order octets and ports. Reversing source/destination yields the
/// same queue, which keeps the two directions of a flow core-affine.
#[inline]
pub fn ipv4_flow_queue(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    queues: usize,
) -> usize {
    if queues <= 1 {
        return 0;
    }
    // virtio-net's fast parser (`flow_tx_pair`) calls this, so its posting
    // queue and the stack's build pool agree. `src ^ dst` and
    // `src_port ^ dst_port` are the same for both directions of the flow.
    // The ports are multiplied across the whole word before they meet the
    // addresses: folded into both halves (`rotate_left(16) ^ ports`) they
    // cancelled in the finaliser's `h ^ h >> 16`, and one port bit chose
    // between two queues for every flow of a host pair.
    let addrs = u32::from_ne_bytes(src) ^ u32::from_ne_bytes(dst);
    let ports = u32::from(src_port ^ dst_port);
    let mut hash = addrs ^ ports.wrapping_mul(0x9e37_79b1);
    // murmur3 `fmix32`: every input bit reaches every output bit.
    hash ^= hash >> 16;
    hash = hash.wrapping_mul(0x85eb_ca6b);
    hash ^= hash >> 13;
    hash = hash.wrapping_mul(0xc2b2_ae35);
    hash ^= hash >> 16;
    // Linux `reciprocal_scale` (`skb_tx_hash`): the high bits choose.
    ((u64::from(hash) * queues as u64) >> 32) as usize
}

// ── Direction ───────────────────────────────────────────────────────

/// RX vs TX intent. Trace-only at this layer; rings carry directional
/// information by virtue of which half (`rx_ring` / `tx_ring`) they
/// were taken from.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Direction {
    Rx,
    Tx,
}

// ── Cap marker ──────────────────────────────────────────────────────

/// Cap-type marker for network interfaces.
///
/// - `Cap<NetIface, Grant>`: registry authority — who may register
///   interfaces. Bootstrapped once at boot by the TCB.
/// - `Cap<NetIface, Write>`: handle to a specific registered interface,
///   returned from `Registry::register`.
#[derive(Debug)]
pub struct NetIface;
impl CapType for NetIface {
    const KIND: CapKind = CapKind::NetIface;
}

// ── Interface trait ─────────────────────────────────────────────────

/// The frame-ring contract. An implementation owns its rings and
/// surfaces them as `IrqSafeSpinLock<Option<…>>` so exactly one caller
/// can `take()` each end (matching `narf_ipc`'s single-owner SPSC
/// invariant).
///
/// `Send + Sync` because the registry stores boxed implementations
/// behind a global lock and tasks running in different domains may
/// query them concurrently.
pub trait Interface: Send + Sync {
    /// Stable, human-readable name (e.g. "lo0", "eth0"). Used for
    /// diagnostics and (Stage 4) for cap-naming.
    fn name(&self) -> &str;
    /// 48-bit hardware address. Loopback returns a deterministic value;
    /// real NICs read it from device config space.
    fn mac(&self) -> [u8; 6];
    /// Maximum transmission unit in bytes. 1500 by convention.
    fn mtu(&self) -> u32;
    /// Link state. Loopback is always up; physical NICs sample PHY.
    fn link_up(&self) -> bool;
    /// This is a loopback device. The Linux-visible loopback is the single
    /// `lo` at ifindex 1, so the control plane does not list it a second
    /// time under its frame-ring name.
    fn is_loopback(&self) -> bool {
        false
    }
    /// A registered control-only object has no Ethernet/netdev boundary.
    /// Its immutable namespace is explicit, and its frame rings stay absent.
    /// Wireless P2P-device owners use this alongside their actual typed
    /// interface capability, without inventing an ifindex or IFF_UP.
    fn control_namespace(&self) -> Option<u64> {
        None
    }
    /// Offloads supported through the frame rings. Producers must negotiate
    /// before setting TX metadata; the default accepts plain frames only.
    fn offloads(&self) -> OffloadCapabilities {
        OffloadCapabilities::default()
    }
    /// RX consumer half. Caller `lock().take()`s the consumer to drain
    /// inbound frames. `None` after take, until the implementation
    /// hands ownership back (Stage-3 implementations don't).
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>;
    /// TX producer half. Caller `lock().take()`s the producer to push
    /// outbound frames.
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>;

    // ── Multi-queue + RSS (first-class; single-queue by default) ─────
    //
    // Every accessor defaults to the single-queue case, so a driver that does
    // not do multi-queue is unchanged. A device that spreads flows across RX
    // queues overrides `num_rx_queues` + `rss` (so the stack steers TX to the
    // same queue a flow's RX hashes to) and `queue_affinity` (so one NAPI
    // poller per queue pins to the queue's core — the flow stays L1/L2-local,
    // no cross-core bouncing or reordering).

    /// Number of RX queues the device exposes. 1 ⇒ no multi-queue.
    fn num_rx_queues(&self) -> u16 {
        1
    }
    /// Number of TX queues. 1 ⇒ no multi-queue.
    fn num_tx_queues(&self) -> u16 {
        1
    }
    /// RSS configuration (Toeplitz key + indirection table) when the device
    /// steers flows across RX queues; `None` for a single-queue device.
    fn rss(&self) -> Option<crate::rss::RssConfig> {
        None
    }
    /// Preferred CPU / IRQ binding for queue `q`. Default binds every queue to
    /// the boot CPU with no dedicated vector (the single-queue case).
    fn queue_affinity(&self, _q: u16) -> crate::rss::QueueAffinity {
        crate::rss::QueueAffinity::default()
    }
    /// RX queue `q`'s own consumer half (Linux: one NAPI context per
    /// vector, each skb tagged by `skb_record_rx_queue`). A consumer that
    /// takes it receives queue `q`'s frames, each with [`Frame::queue`] =
    /// `q`, and those frames no longer go to [`Interface::rx_ring`]; every
    /// queue whose ring was not taken keeps publishing on `rx_ring`, so its
    /// consumers are unchanged. `None` — the default — when the device has
    /// no per-queue publication or `q` is not one of its RX queues.
    fn rx_queue_ring(
        &self,
        _q: u16,
    ) -> Option<&IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>> {
        None
    }
}

// ── Registry ────────────────────────────────────────────────────────

/// Registry-side error codes. `From<CapError>` collapses every cap
/// failure into `AuthorityRevoked` because Stage-3 only checks one
/// thing on the authority cap (its epoch); a richer mapping lands when
/// the registry grows additional cap-gated ops.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RegisterError {
    /// The registration authority cap has been revoked.
    AuthorityRevoked,
    /// An interface with this `name` is already registered.
    DuplicateName,
}

impl From<CapError> for RegisterError {
    fn from(_: CapError) -> Self {
        RegisterError::AuthorityRevoked
    }
}

struct Entry {
    iface: Box<dyn Interface>,
    // Immutable registration identity, captured before taking the registry
    // lock. Control retirement compares these without driver callbacks.
    name: String,
    control_namespace: Option<u64>,
    handle: Cap<NetIface, Write>,
    /// Actual typed parent registration for a freshly created control child.
    control_parent: Option<Cap<NetIface, Write>>,
    native_lifetime: native_emission::ProviderLifetime,
}

/// Owned control-plane view of a driver-backed interface.
///
/// Frame-ring endpoints remain in the registry; inventory consumers receive
/// only immutable identity and link metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceSnapshot {
    pub name: String,
    pub mac: [u8; 6],
    pub mtu: u32,
    pub link_up: bool,
    pub is_loopback: bool,
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Global interface registry. Stage-3 holds everything under one
/// `IrqSafeSpinLock` — registration is rare and the contention
/// argument from `drivers/` applies identically here.
#[derive(Debug)]
pub struct Registry {
    inner: IrqSafeSpinLock<narf_lib::tcb_arena::TcbVec<Entry>>,
}
/// Control-only interface registration has no Ethernet metadata/frame ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlRegisterError {
    AuthorityRevoked,
    NotControl,
    DuplicateName,
}
struct RegisterControl<'a, I> {
    registry: &'a Registry,
    iface: I,
    parent: Option<Cap<NetIface, Write>>,
}
impl<I: Interface + 'static> narf_capabilities::CapOp<NetIface, Grant> for RegisterControl<'_, I> {
    type Output = Result<Cap<NetIface, Write>, ControlRegisterError>;
    fn execute(
        self,
        _: &Cap<NetIface, Grant>,
    ) -> Result<Self::Output, narf_capabilities::CapError> {
        if let Some(parent) = self.parent {
            return parent.invoke(RegisterControlChild(self));
        }
        self.register()
    }
}
struct RegisterControlChild<'a, I>(RegisterControl<'a, I>);
impl<I: Interface + 'static> narf_capabilities::CapOp<NetIface, Write>
    for RegisterControlChild<'_, I>
{
    type Output = Result<Cap<NetIface, Write>, ControlRegisterError>;
    fn execute(
        self,
        _: &Cap<NetIface, Write>,
    ) -> Result<Self::Output, narf_capabilities::CapError> {
        self.0.register()
    }
}
impl<I: Interface + 'static> RegisterControl<'_, I> {
    fn register(
        self,
    ) -> Result<Result<Cap<NetIface, Write>, ControlRegisterError>, narf_capabilities::CapError>
    {
        let _stack = crate::crossing::into_stack();
        let name = String::from(self.iface.name());
        let namespace = self.iface.control_namespace();
        if namespace.is_none()
            || name == "lo"
            || crate::iface::lookup(&name).is_some()
            || self.iface.link_up()
            || self.iface.rx_ring().lock().is_some()
            || self.iface.tx_ring().lock().is_some()
        {
            return Ok(Err(ControlRegisterError::NotControl));
        }
        let mut entries = narf_lib::sync::lock_with_spare(|| self.registry.inner.lock(), 1);
        if let Some(parent) = self.parent {
            let valid = entries
                .iter()
                .find(|entry| entry.handle.slot() == parent.slot())
                .is_some_and(|entry| {
                    entry.control_namespace.is_none()
                        && crate::iface::lookup(&entry.name).is_some_and(|metadata| {
                            metadata.ownership_epoch != 0 && Some(metadata.net_ns_id) == namespace
                        })
                });
            if !valid {
                return Ok(Err(ControlRegisterError::NotControl));
            }
        }
        if entries.iter().any(|entry| entry.name == name) {
            return Ok(Err(ControlRegisterError::DuplicateName));
        }
        let handle = Cap::<NetIface, Write>::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
        entries.push(Entry {
            iface: Box::new(self.iface),
            name,
            control_namespace: namespace,
            handle,
            control_parent: self.parent,
            native_lifetime: native_emission::ProviderLifetime::new(),
        });
        Ok(Ok(handle))
    }
}

static REGISTRY: Registry = Registry {
    inner: IrqSafeSpinLock::new(narf_lib::tcb_arena::TcbVec::new()),
};

/// Reference the global registry.
#[inline]
pub fn registry() -> &'static Registry {
    &REGISTRY
}

impl Registry {
    /// Register a real control-only object under the current registration
    /// grant invocation. The immutable namespace/absent frame rings never
    /// create an Ethernet entry or a capability from discovery metadata.
    pub fn register_control<I: Interface + 'static>(
        &self,
        authority: &Cap<NetIface, Grant>,
        iface: I,
    ) -> Result<Cap<NetIface, Write>, ControlRegisterError> {
        authority
            .invoke(RegisterControl {
                registry: self,
                iface,
                parent: None,
            })
            .map_err(|_| ControlRegisterError::AuthorityRevoked)?
    }
    /// Register a freshly created control child under both the actual
    /// registration grant and current typed physical-parent invocation.
    /// The stored exact parent handle is consumed by scoped delegation;
    /// a name, MAC or metadata-only WDEV never establishes this relation.
    pub fn register_control_child<I: Interface + 'static>(
        &self,
        authority: &Cap<NetIface, Grant>,
        parent: &Cap<NetIface, Write>,
        iface: I,
    ) -> Result<Cap<NetIface, Write>, ControlRegisterError> {
        authority
            .invoke(RegisterControl {
                registry: self,
                iface,
                parent: Some(*parent),
            })
            .map_err(|_| ControlRegisterError::AuthorityRevoked)?
    }
    /// Register an interface. Cap-gated on a `Cap<NetIface, Grant>`
    /// authority (mirrors the drivers/ framework). On success returns
    /// a `Cap<NetIface, Write>` handle the caller can later use to
    /// reference its interface in (Stage-4) cap-gated operations.
    pub fn register<I: Interface + 'static>(
        &self,
        authority: &Cap<NetIface, Grant>,
        iface: I,
    ) -> Result<Cap<NetIface, Write>, RegisterError> {
        authority.check_live()?;
        let _stack = crate::crossing::into_stack();
        let name = String::from(iface.name());
        let control_namespace = iface.control_namespace();
        let mut q = narf_lib::sync::lock_with_spare(|| self.inner.lock(), 1);
        if q.iter().any(|e| e.name == name) {
            return Err(RegisterError::DuplicateName);
        }
        let handle: Cap<NetIface, Write> =
            Cap::<NetIface, Write>::bootstrap_with(&crate::creator::creator())
                .expect("creator-gated mint (#1538)");
        q.push(Entry {
            iface: Box::new(iface),
            name,
            control_namespace,
            handle,
            control_parent: None,
            native_lifetime: native_emission::ProviderLifetime::new(),
        });
        Ok(handle)
    }

    /// Remove a driver-owned interface after its netdev and firmware vdev
    /// have been detached.  Registration is capability-gated; removal is
    /// intentionally owned by the in-kernel driver teardown path, where the
    /// interface has already been selected by its authoritative netdev name.
    pub fn unregister(&self, name: &str) -> bool {
        self.remove_native_registrations(|entry| entry.name == name)
    }
    /// Trusted driver teardown of exactly its retained typed registration.
    /// A stale original handle cannot remove a same-name successor. This
    /// identifies cleanup only; it grants no hardware/device operation.
    pub fn unregister_for_handle(&self, handle: &Cap<NetIface, Write>) -> bool {
        self.remove_native_registrations(|entry| entry.handle.slot() == handle.slot())
    }
    fn remove_native_registrations(&self, matches: impl Fn(&Entry) -> bool) -> bool {
        let mut entries = self.inner.lock();
        let mut removed = Vec::new();
        let mut notifications = Vec::new();
        let mut index = 0;
        while index < entries.len() {
            if matches(&entries[index]) {
                notifications.push(entries[index].native_lifetime.retire());
                removed.push(entries.remove(index));
            } else {
                index += 1;
            }
        }
        drop(entries);
        for retirement in notifications {
            retirement.notify();
        }
        let changed = !removed.is_empty();
        drop(removed);
        changed
    }

    /// Number of registered interfaces.
    pub fn len(&self) -> usize {
        self.inner.lock().len()
    }

    /// `true` iff the registry holds zero interfaces.
    pub fn is_empty(&self) -> bool {
        self.inner.lock().is_empty()
    }

    /// Run `f` against the named interface's `&dyn Interface`. Returns
    /// `None` if no interface matches. The lock is held across `f`, so
    /// `f` should be short — read fields, not block.
    pub fn with_interface<R, F>(&self, name: &str, f: F) -> Option<R>
    where
        F: FnOnce(&dyn Interface) -> R,
    {
        let q = self.inner.lock();
        q.iter()
            .find(|e| e.iface.name() == name)
            .map(|e| f(&*e.iface))
    }

    /// Run `f` against the named entry's `Cap<NetIface, Write>` handle.
    /// Useful for tests and Stage-4 control-plane lookups.
    pub fn with_handle<R, F>(&self, name: &str, f: F) -> Option<R>
    where
        F: FnOnce(&Cap<NetIface, Write>) -> R,
    {
        let q = self.inner.lock();
        q.iter()
            .find(|e| e.iface.name() == name)
            .map(|e| f(&e.handle))
    }

    /// Run `f` against the exact interface named by a presented registry
    /// handle. A live handle minted for another entry does not match.
    pub fn with_interface_for_handle<R, F>(&self, handle: &Cap<NetIface, Write>, f: F) -> Option<R>
    where
        F: FnOnce(&dyn Interface) -> R,
    {
        let q = self.inner.lock();
        q.iter()
            .find(|entry| entry.handle.slot() == handle.slot())
            .map(|entry| f(&*entry.iface))
    }

    /// Snapshot every driver-backed interface without exposing its frame rings.
    pub fn snapshots(&self) -> Vec<InterfaceSnapshot> {
        let found: narf_lib::tcb_map::TcbChunks<InterfaceSnapshot> = self
            .inner
            .lock()
            .iter()
            .filter(|entry| entry.iface.control_namespace().is_none())
            .map(|entry| InterfaceSnapshot {
                name: String::from(entry.iface.name()),
                mac: entry.iface.mac(),
                mtu: entry.iface.mtu(),
                link_up: entry.iface.link_up(),
                is_loopback: entry.iface.is_loopback(),
            })
            .collect();
        found.into_iter().collect()
    }
}

/// Bootstrap the registry authority cap. TCB-only path — the kernel
/// calls this at boot and hands the result to whatever subsystem
/// actually registers interfaces.
pub fn bootstrap_authority() -> Cap<NetIface, Grant> {
    Cap::<NetIface, Grant>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)")
}

/// Trusted network authority — a Grant cap minted once at boot and
/// stored here for the driver-registration path.
static TRUSTED_NET_AUTHORITY: IrqSafeSpinLock<Option<Cap<NetIface, Grant>>> =
    IrqSafeSpinLock::new(None);

/// Install the trusted network authority. TCB-only.
pub fn install_trusted_net_authority(cap: Cap<NetIface, Grant>) {
    let mut g = TRUSTED_NET_AUTHORITY.lock();
    if g.is_none() {
        *g = Some(cap);
    }
}

/// Retrieve the trusted network authority.
pub fn trusted_net_authority() -> Option<Cap<NetIface, Grant>> {
    TRUSTED_NET_AUTHORITY.lock().as_ref().cloned()
}

// ── Loopback ────────────────────────────────────────────────────────

/// In-kernel loopback interface. Backed by two real `narf_ipc`
/// channels: one for tx (caller → loopback) and one for rx (loopback
/// → caller). A dedicated forwarder task pumps tx-Consumer drain into
/// rx-Producer publish, exercising the full ownership-transfer path
/// of the IPC layer.
///
/// Construction order matters: `register_loopback` builds the
/// Loopback, registers it (cap-gated), then spawns the forwarder. The
/// forwarder owns the two "internal" halves (tx-Consumer + rx-Producer)
/// and is `'static` — it doesn't borrow the registry.
pub struct Loopback {
    name: &'static str,
    mac: [u8; 6],
    mtu: u32,
    /// Producer the *caller* uses to submit tx frames.
    tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    /// Consumer the *caller* uses to read rx frames.
    rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
}

impl fmt::Debug for Loopback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Loopback")
            .field("name", &self.name)
            .field("mtu", &self.mtu)
            .finish_non_exhaustive()
    }
}

impl Loopback {
    /// Default loopback name. Registered interfaces must be uniquely
    /// named; tests that need parallel loopbacks should use
    /// `Loopback::with_name`.
    pub const DEFAULT_NAME: &'static str = "lo0";
    /// Loopback MAC. Locally-administered, individual address — the
    /// lowest-octet `0x02` bit is set so it can't collide with a real
    /// vendor-assigned address.
    pub const DEFAULT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    /// Default MTU. 1500 is the Ethernet convention; loopback could go
    /// higher but matching real NICs makes test code portable.
    pub const DEFAULT_MTU: u32 = 1500;
}

/// Build a loopback + its forwarder halves. The forwarder isn't
/// spawned here — `register_loopback` does that *after* the cap-gated
/// register call so a revoked authority doesn't leak a background
/// task.
fn build_loopback(
    name: &'static str,
    mac: [u8; 6],
    mtu: u32,
) -> (
    Loopback,
    Consumer<Frame, TX_RING_N>,
    Producer<Frame, RX_RING_N>,
) {
    let (tx_prod, tx_cons) = channel::<Frame, TX_RING_N>();
    let (rx_prod, rx_cons) = channel::<Frame, RX_RING_N>();
    let lo = Loopback {
        name,
        mac,
        mtu,
        tx: IrqSafeSpinLock::new(Some(tx_prod)),
        rx: IrqSafeSpinLock::new(Some(rx_cons)),
    };
    (lo, tx_cons, rx_prod)
}

impl Interface for Loopback {
    fn name(&self) -> &str {
        self.name
    }
    fn mac(&self) -> [u8; 6] {
        self.mac
    }
    fn mtu(&self) -> u32 {
        self.mtu
    }
    fn link_up(&self) -> bool {
        true
    }
    fn is_loopback(&self) -> bool {
        true
    }
    fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
        &self.rx
    }
    fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
        &self.tx
    }
}

/// Register a loopback interface and spawn its forwarder task. The
/// forwarder reads from the caller-fed `tx_ring`'s peer Consumer and
/// writes to the caller-fed `rx_ring`'s peer Producer — i.e. every
/// frame the caller sends comes back as an rx frame.
///
/// The forwarder is spawned via `narf_scheduler::spawn`, so the
/// scheduler must be initialised before this is called. The forwarder
/// terminates when the caller drops its tx Producer (the peer
/// Consumer observes `RecvError::Closed`).
pub fn register_loopback(
    authority: &Cap<NetIface, Grant>,
) -> Result<Cap<NetIface, Write>, RegisterError> {
    register_loopback_named(authority, Loopback::DEFAULT_NAME)
}

/// Register a loopback under a custom name. Useful for tests that
/// want multiple parallel loopbacks.
pub fn register_loopback_named(
    authority: &Cap<NetIface, Grant>,
    name: &'static str,
) -> Result<Cap<NetIface, Write>, RegisterError> {
    let (lo, mut tx_cons, mut rx_prod) =
        build_loopback(name, Loopback::DEFAULT_MAC, Loopback::DEFAULT_MTU);

    // Register first so a revoked authority short-circuits before we
    // spawn anything.
    let handle = registry().register(authority, lo)?;

    narf_scheduler::spawn(async move {
        // Forwarder loop: drain tx, publish to rx. The send is async —
        // if the rx ring fills, the forwarder parks until the consumer
        // drains. This matches the spec's TX-blocks-via-waker rule
        // (§4); RX drop-newest is a driver-level concern that doesn't
        // apply to loopback (no hardware racing the ring).
        // tx Producer dropped → recv resolves Err(Closed); we stop.
        while let Ok(frame) = tx_cons.recv().await {
            if rx_prod.send(frame).await.is_err() {
                // Consumer dropped the rx end — stop forwarding.
                break;
            }
        }
    });

    Ok(handle)
}

// ── virtio-net Interface impl ───────────────────────────────────────

/// virtio-net interface, bound to a probed `drivers/virtio/net_pci`
/// controller. The PCI driver constructs one of these after reading
/// MAC/MTU from device-cfg, building the SPSC ring halves via
/// `narf_ipc::channel`, registering with `net::registry()`, and
/// spawning RX/TX forwarder tasks.
///
/// Holds the *caller-facing* ring halves: a Producer for tx (the
/// stack pushes frames here, the forwarder drains them and sends
/// them to the device) and a Consumer for rx (the forwarder pushes
/// frames received from the device here, the stack drains them).
/// The peer halves live captured in the spawned forwarders.
pub mod virtio_net {
    use super::*;
    use alloc::string::String;
    use core::sync::atomic::{AtomicBool, Ordering};

    /// virtio-net `Interface` implementation. Construct via
    /// `VirtioNet::new`; the PCI driver then calls
    /// `narf_net::registry().register()` to bind the interface and
    /// receives a `Cap<NetIface, Write>` handle for later admin
    /// operations.
    pub struct VirtioNet {
        name: String,
        mac: [u8; 6],
        mtu: u32,
        link_up: AtomicBool,
        rx: IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>>,
        tx: IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>>,
    }

    impl fmt::Debug for VirtioNet {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("VirtioNet")
                .field("name", &self.name.as_str())
                .field("mac", &self.mac)
                .field("mtu", &self.mtu)
                .field("link_up", &self.link_up.load(Ordering::Acquire))
                .finish()
        }
    }

    impl VirtioNet {
        /// Build a `VirtioNet` from already-paired ring halves. The
        /// caller (the PCI driver) keeps the *peer* halves (rx
        /// Producer + tx Consumer) and spawns forwarder tasks that
        /// pump device → rx Producer and tx Consumer → device.
        pub fn new(
            name: String,
            mac: [u8; 6],
            mtu: u32,
            link_up: bool,
            tx: Producer<Frame, TX_RING_N>,
            rx: Consumer<Frame, RX_RING_N>,
        ) -> Self {
            Self {
                name,
                mac,
                mtu,
                link_up: AtomicBool::new(link_up),
                rx: IrqSafeSpinLock::new(Some(rx)),
                tx: IrqSafeSpinLock::new(Some(tx)),
            }
        }

        /// Update the link state. Drivers call this when a PHY-state
        /// IRQ or a periodic poll observes a transition; the
        /// stack's `link_up()` reflects the new value immediately.
        pub fn set_link_up(&self, up: bool) {
            self.link_up.store(up, Ordering::Release);
        }
    }

    impl Interface for VirtioNet {
        fn name(&self) -> &str {
            self.name.as_str()
        }
        fn mac(&self) -> [u8; 6] {
            self.mac
        }
        fn mtu(&self) -> u32 {
            self.mtu
        }
        fn link_up(&self) -> bool {
            self.link_up.load(Ordering::Acquire)
        }
        fn rx_ring(&self) -> &IrqSafeSpinLock<Option<Consumer<Frame, RX_RING_N>>> {
            &self.rx
        }
        fn tx_ring(&self) -> &IrqSafeSpinLock<Option<Producer<Frame, TX_RING_N>>> {
            &self.tx
        }
    }
}

// ── Cap-rights helper ───────────────────────────────────────────────

/// Re-export so callers can satisfy the `R: Rights` bound on
/// `Cap<NetIface, R>` without separately importing
/// `narf_capabilities`. Stage 4 widens this to `Rx`/`Tx`/`Admin`
/// per spec §3.1.
pub fn rights_bits<R: Rights>() -> u32 {
    R::BITS
}

// ── TX/RX metadata ──────────────────────────────────────────────────

/// L4 checksum offload kind. Passed in `TxMeta::csum_l4` to tell the
/// driver which L4 checksum to compute in hardware.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum L4CsumKind {
    /// Compute a TCP checksum.
    Tcp,
    /// Compute a UDP checksum.
    Udp,
    /// Compute an SCTP CRC32c. Drivers without SCTP support reject it.
    Sctp,
}

/// Optional hardware transmit timing, retained with the owned DMA frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxTiming {
    pub timestamp_cookie: Option<u64>,
    pub launch_time_ns: Option<u64>,
    pub queue: Option<u16>,
}

/// Per-frame transmit metadata. Drivers read this alongside the
/// `Frame` to know which hardware offloads to request.
///
/// All fields are `Option`; `None` means "no offload requested". The
/// producer must first consult `Interface::offloads`. Drivers implementing
/// offloads reject unsupported requests; they never silently send partial checksums.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct TxMeta {
    /// L4 checksum offload. `None` = no offload.
    pub csum_l4: Option<L4CsumKind>,
    /// Segmentation offload: the payload of each segment but the last, in
    /// bytes. It is TCP's, or with [`L4CsumKind::Udp`] that of UDP datagrams
    /// (`SKB_GSO_UDP_L4`). When `Some`, implies L3 + L4 checksum offload as
    /// well. `None` = no segmentation.
    pub tso_mss: Option<u16>,
    /// 802.1Q VLAN tag to insert (12-bit VID + 3-bit PCP + CFI).
    /// `None` = no VLAN insertion.
    pub vlan_tag: Option<u16>,
    /// The producer will immediately submit another frame from the same
    /// ordered burst. Drivers may defer a queue doorbell while this is true,
    /// but must force one before their ring becomes full. `false` is a flush
    /// boundary and preserves the ordinary single-frame latency path.
    pub more: bool,
    /// IPsec offload (`xfrm_offload`): the frame is an ESP packet whose
    /// payload is still in the clear, for the device bound to the SA to
    /// encrypt, or a packet for a packet-offload SA. Only the interface
    /// that [`crate::xfrm::device::XfrmTxOffload::dev`] names gets it
    /// as is; any other encrypts in software or drops it (see
    /// [`crate::xfrm::device`]).
    pub xfrm: Option<crate::xfrm::device::XfrmTxOffload>,
    /// The packet to segment is inside a UDP tunnel (`SKB_GSO_UDP_TUNNEL`).
    /// Only with `tso_mss`, and for a device with
    /// [`OffloadCapabilities::tunnel_gso`].
    pub tunnel: Option<TxTunnel>,
    /// The frame was received here and its checksum was right
    /// (`CHECKSUM_UNNECESSARY`). A device has nothing to do for it.
    pub csum_valid: bool,
}

/// Where the headers are in a frame of [`TxMeta::tunnel`], from its IP header.
/// A VLAN tag that is put before that changes nothing.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TxTunnel {
    /// The tunnel's UDP header.
    pub outer_l4: u16,
    /// The IP header of the packet inside.
    pub inner_l3: u16,
    /// `SKB_GSO_UDP_TUNNEL_CSUM`: the tunnel's UDP header has a checksum.
    pub csum: bool,
}

impl TxMeta {
    /// Convenience: a plain data frame with no offloads.
    pub const fn plain() -> Self {
        Self {
            csum_l4: None,
            tso_mss: None,
            vlan_tag: None,
            more: false,
            xfrm: None,
            tunnel: None,
            csum_valid: false,
        }
    }

    /// Convenience: request L4 checksum offload only.
    pub const fn with_csum(kind: L4CsumKind) -> Self {
        Self {
            csum_l4: Some(kind),
            tso_mss: None,
            vlan_tag: None,
            more: false,
            xfrm: None,
            tunnel: None,
            csum_valid: false,
        }
    }

    /// Convenience: request TSO (implies TCP checksum offload).
    pub const fn with_tso(mss: u16) -> Self {
        Self {
            csum_l4: Some(L4CsumKind::Tcp),
            tso_mss: Some(mss),
            vlan_tag: None,
            more: false,
            xfrm: None,
            tunnel: None,
            csum_valid: false,
        }
    }

    /// Mark whether another ordered frame follows immediately. This mirrors
    /// Linux's `netdev_xmit_more()` batching hint without changing offloads.
    pub const fn with_more(mut self, more: bool) -> Self {
        self.more = more;
        self
    }
}

/// Per-frame receive metadata. Drivers populate this from the
/// completion descriptor so consumers know which offloads the
/// hardware already verified.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RxMeta {
    pub timestamp_ns: Option<u64>,
    /// `true` if the hardware verified the IP (L3) header checksum
    /// and found it valid.
    pub csum_l3: bool,
    /// `true` if the hardware verified the L4 (TCP/UDP) checksum
    /// and found it valid.
    pub csum_l4: bool,
    /// Stripped 802.1Q tag (TCI: PCP + CFI + VID, same meaning as
    /// `TxMeta::vlan_tag`) when hardware stripped the tag and
    /// reported it in the RX descriptor. `None` means no stripped
    /// tag was reported — the frame is either untagged, the tag is
    /// still inline in the payload, or the driver did not surface
    /// it. Drivers that do not report tags leave this `None`.
    pub vlan_tag: Option<u16>,
    /// Number of wire segments coalesced into this frame by GRO (software) or
    /// LRO (hardware). 0 or 1 means the frame was not coalesced.
    pub gro_segs: u16,
    /// The payload of each of them but the last (`skb_shinfo(skb)->gso_size`),
    /// 0 if it is not known.
    pub gro_size: u16,
    /// Flow hash the device (RSS) or software computed over the 4-tuple, for
    /// queue steering. 0 = none provided.
    pub rx_hash: u32,
    /// What `rx_hash` covers: the type Linux drivers pass to
    /// `skb_set_hash(skb, hash, type)`. Only [`RxHashType::L4`] sets
    /// `skb->l4_hash`.
    pub rx_hash_type: RxHashType,
    /// The driver's own `CHECKSUM_UNNECESSARY` verdict: `Some(level)` is
    /// `skb->ip_summed = CHECKSUM_UNNECESSARY` with `skb->csum_level =
    /// level`, as `__skb_incr_checksum_unnecessary` leaves them (level 0:
    /// one checksum verified; each further level one more). `None`: the
    /// driver set no level, and [`RxMeta::csum_unnecessary`] follows
    /// `csum_l4` (the usual Linux mapping: `CHECKSUM_UNNECESSARY` when the
    /// TCP/UDP checksum verified).
    pub csum_level: Option<u8>,
}

/// Linux `enum pkt_hash_types`: the coverage of a receive hash
/// (`skb_set_hash`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum RxHashType {
    /// `PKT_HASH_TYPE_NONE`: a hash of unknown coverage.
    #[default]
    None,
    /// `PKT_HASH_TYPE_L2`.
    L2,
    /// `PKT_HASH_TYPE_L3`.
    L3,
    /// `PKT_HASH_TYPE_L4`: over the 4-tuple (`skb->l4_hash = 1`).
    L4,
}

/// `SKB_MAX_CSUM_LEVEL`.
pub const SKB_MAX_CSUM_LEVEL: u8 = 3;

/// `VLAN_VID_MASK`.
pub const VLAN_VID_MASK: u16 = 0x0fff;

impl RxMeta {
    /// `skb_csum_unnecessary`: `ip_summed == CHECKSUM_UNNECESSARY`, so the
    /// stack skips the transport checksum. The IPv4 header checksum is
    /// verified in software regardless (`ip_rcv_core`).
    pub fn csum_unnecessary(&self) -> bool {
        self.csum_level.is_some() || self.csum_l4
    }

    /// `__skb_incr_checksum_unnecessary`: `CHECKSUM_NONE` becomes
    /// `CHECKSUM_UNNECESSARY` level 0; an existing level goes up by one,
    /// to at most `SKB_MAX_CSUM_LEVEL`.
    pub fn incr_checksum_unnecessary(&mut self) {
        self.csum_level = Some(match self.csum_level {
            None => 0,
            Some(l) if l < SKB_MAX_CSUM_LEVEL => l + 1,
            Some(l) => l,
        });
    }

    /// `skb->l4_hash`.
    pub fn l4_hash(&self) -> bool {
        self.rx_hash_type == RxHashType::L4
    }
}

/// Insert a stripped 802.1Q tag back after the MAC addresses
/// (`vlan_insert_tag` with `ETH_P_8021Q`): what a receive entry that
/// takes bytes only needs for a frame whose tag the hardware stripped.
pub fn vlan_reinsert(bytes: &[u8], tci: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(bytes.len() + 4);
    let split = bytes.len().min(12);
    v.extend_from_slice(&bytes[..split]);
    v.extend_from_slice(&0x8100u16.to_be_bytes());
    v.extend_from_slice(&tci.to_be_bytes());
    v.extend_from_slice(&bytes[split..]);
    v
}

/// Capabilities of the frame-ring offload path, not just the underlying silicon.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct OffloadCapabilities {
    /// TCP/UDP checksum generation for unfragmented IPv4/IPv6 packets.
    pub tx_checksum: bool,
    /// With `tx_checksum`: the stack leaves the checksum of its UDP datagrams
    /// to the device too, and not only that of its TCP segments.
    pub tx_udp_checksum: bool,
    /// RX checksum verification metadata may be supplied.
    pub rx_checksum: bool,
    /// Largest complete Ethernet TSO packet, or zero when unsupported. For TCP
    /// over IPv4.
    pub max_tso_bytes: u32,
    /// The same for TCP over IPv6 (`NETIF_F_TSO6`).
    pub max_tso6_bytes: u32,
    /// The driver switches TSO for IPv4 and for IPv6 apart. For any other
    /// ethtool has one switch for the two, which is `max_tso_bytes`.
    pub tso6_apart: bool,
    /// The same for UDP over either (`NETIF_F_GSO_UDP_L4`).
    pub max_uso_bytes: u32,
    /// The three also hold for a packet inside a UDP tunnel
    /// (`NETIF_F_GSO_UDP_TUNNEL`), ...
    pub tunnel_gso: bool,
    /// ... and for a tunnel whose UDP header has a checksum
    /// (`NETIF_F_GSO_UDP_TUNNEL_CSUM`).
    pub tunnel_gso_csum: bool,
    /// Hardware insertion of `TxMeta::vlan_tag`.
    pub vlan_insert: bool,
}

impl OffloadCapabilities {
    /// A device that does nothing itself.
    pub const NONE: Self = Self {
        tx_checksum: false,
        tx_udp_checksum: false,
        rx_checksum: false,
        max_tso_bytes: 0,
        max_tso6_bytes: 0,
        tso6_apart: false,
        max_uso_bytes: 0,
        tunnel_gso: false,
        tunnel_gso_csum: false,
        vlan_insert: false,
    };

    /// `netdev_increment_features`: what a device can take that sends through
    /// this one and `other`, of which each does what it can and has the rest
    /// done for it. A tag is not left to either.
    pub(crate) fn either(self, other: Self) -> Self {
        Self {
            tx_checksum: self.tx_checksum | other.tx_checksum,
            tx_udp_checksum: self.tx_udp_checksum | other.tx_udp_checksum,
            rx_checksum: false,
            max_tso_bytes: self.max_tso_bytes.max(other.max_tso_bytes),
            max_tso6_bytes: self.max_tso6_bytes.max(other.max_tso6_bytes),
            tso6_apart: self.tso6_apart | other.tso6_apart,
            max_uso_bytes: self.max_uso_bytes.max(other.max_uso_bytes),
            tunnel_gso: self.tunnel_gso | other.tunnel_gso,
            tunnel_gso_csum: self.tunnel_gso_csum | other.tunnel_gso_csum,
            vlan_insert: false,
        }
    }

    /// `skb_gso_ok`: whether the device cuts a frame of `len` bytes as `gso`
    /// says.
    pub(crate) fn cuts(&self, gso: &gso::Gso, len: usize) -> bool {
        let longest = match gso.kind {
            gso::GsoKind::Tcp4 => self.max_tso_bytes,
            gso::GsoKind::Tcp6 => self.max_tso6_bytes,
            gso::GsoKind::UdpL4 => self.max_uso_bytes,
            gso::GsoKind::UdpFragments => 0,
        };
        let tunnel = match gso.tunnel {
            None => true,
            Some(tunnel) => self.tunnel_gso && (self.tunnel_gso_csum || !tunnel.csum),
        };
        tunnel && len <= longest as usize
    }
}
