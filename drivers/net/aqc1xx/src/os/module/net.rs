//! `narf_net`, `narf_ipc` and `narf_drivers_net_core` for the module build:
//! the netdev as a module-owned Ethernet interface
//! (`narf_netif_register_with_context`).
//!
//! What reaches the kernel: the registration under the kernel's name
//! (`narf_netif_name`), frames to transmit with their offload requests
//! (`narf_netif_set_tx_meta_callback`: checksum, TSO, VLAN insertion, as
//! the built-in copy send hook gets them), the frame-contract offloads and
//! the driver's feature bits (`narf_netif_set_offloads` /
//! `_set_hw_features`), carrier with speed and duplex
//! (`narf_netif_set_link_info`), RX frames with their skb fields
//! (`narf_netif_rx_meta`: stripped VLAN tag, checksum verdict and level,
//! hash and type, timestamp, `skb_record_rx_queue`), the administrative UP
//! / DOWN the stack commits (sampled by every poller pass,
//! [`iface::poll_admin`], and handed to the driver's `OpenStopTarget` as
//! built in), the driver's own `IFF_UP` changes (`narf_netif_set_admin`)
//! and the stack's MAC / MTU / rx-mode changes to the driver's
//! `DeviceControl` (`narf_netif_set_config_callback`). What does not, with
//! no KABI behind it yet: the stack-facing `Interface` / `HwNic` registry
//! adapter and its frame rings (owned-frame send, per-queue RX rings),
//! ethtool (`NicControl`), the TX-queue backpressure contract and the
//! bypass classifier (XDP).

#![allow(clippy::result_unit_err)]

pub mod narf_net {
    use alloc::vec::Vec;

    pub use super::super::bus::narf_io::DmaBuffer;

    /// Slots of the registry's frame rings.
    pub const RX_RING_N: usize = 256;
    pub const TX_RING_N: usize = 256;

    /// `L4CsumKind`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum L4CsumKind {
        Tcp,
        Udp,
        Sctp,
    }

    /// `TxMeta`: the offloads a sender asks for. Module TX frames arrive
    /// as plain bytes (`TxMeta::plain`).
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct TxMeta {
        pub csum_l4: Option<L4CsumKind>,
        pub tso_mss: Option<u16>,
        pub vlan_tag: Option<u16>,
        pub more: bool,
    }

    impl TxMeta {
        pub const fn plain() -> Self {
            Self {
                csum_l4: None,
                tso_mss: None,
                vlan_tag: None,
                more: false,
            }
        }
    }

    /// `TxTiming`.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct TxTiming {
        pub timestamp_cookie: Option<u64>,
        pub launch_time_ns: Option<u64>,
        pub queue: Option<u16>,
    }

    /// `RxHashType`.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub enum RxHashType {
        #[default]
        None,
        L2,
        L3,
        L4,
    }

    /// `SKB_MAX_CSUM_LEVEL`.
    pub const SKB_MAX_CSUM_LEVEL: u8 = 3;

    /// `RxMeta`: the skb fields the RX clean sets.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct RxMeta {
        pub timestamp_ns: Option<u64>,
        pub csum_l3: bool,
        pub csum_l4: bool,
        pub vlan_tag: Option<u16>,
        pub gro_segs: u16,
        pub rx_hash: u32,
        pub rx_hash_type: RxHashType,
        pub csum_level: Option<u8>,
    }

    impl RxMeta {
        /// `__skb_incr_checksum_unnecessary`.
        pub fn incr_checksum_unnecessary(&mut self) {
            self.csum_level = Some(match self.csum_level {
                None => 0,
                Some(l) if l < SKB_MAX_CSUM_LEVEL => l + 1,
                Some(l) => l,
            });
        }
    }

    /// `vlan_insert_tag(ETH_P_8021Q)` after the MAC addresses.
    pub fn vlan_reinsert(bytes: &[u8], tci: u16) -> Vec<u8> {
        let mut v = Vec::with_capacity(bytes.len() + 4);
        let split = bytes.len().min(12);
        v.extend_from_slice(&bytes[..split]);
        v.extend_from_slice(&0x8100u16.to_be_bytes());
        v.extend_from_slice(&tci.to_be_bytes());
        v.extend_from_slice(&bytes[split..]);
        v
    }

    /// `OffloadCapabilities`.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct OffloadCapabilities {
        pub tx_checksum: bool,
        pub rx_checksum: bool,
        pub max_tso_bytes: u32,
        pub vlan_insert: bool,
    }

    /// `Frame`: an owned frame in a coherent DMA buffer.
    #[derive(Debug)]
    pub struct Frame {
        buf: DmaBuffer,
        offset: u32,
        len: u32,
        queue: u16,
        rx_meta: RxMeta,
        tx_meta: TxMeta,
        tx_timing: TxTiming,
    }

    impl Frame {
        pub fn new(buf: DmaBuffer, len: u32) -> Self {
            Self::with_offset_on_queue(buf, 0, len, 0)
        }
        pub fn with_offset_on_queue(buf: DmaBuffer, offset: u32, len: u32, queue: u16) -> Self {
            Self {
                buf,
                offset,
                len,
                queue,
                rx_meta: RxMeta::default(),
                tx_meta: TxMeta::plain(),
                tx_timing: TxTiming::default(),
            }
        }
        pub fn set_tx_charge(&mut self, charge: txq::TxCharge) {
            match charge {}
        }
        pub fn buf(&self) -> &DmaBuffer {
            &self.buf
        }
        pub fn offset(&self) -> u32 {
            self.offset
        }
        pub fn len(&self) -> u32 {
            self.len
        }
        pub fn is_empty(&self) -> bool {
            self.len == 0
        }
        pub fn queue(&self) -> u16 {
            self.queue
        }
        pub fn payload(&self) -> &[u8] {
            let s = self.buf.as_slice();
            let start = (self.offset as usize).min(s.len());
            let end = (start + self.len as usize).min(s.len());
            &s[start..end]
        }
        pub fn payload_mut(&mut self) -> &mut [u8] {
            let (off, len) = (self.offset as usize, self.len as usize);
            let s = self.buf.as_mut_slice();
            let start = off.min(s.len());
            let end = (start + len).min(s.len());
            &mut s[start..end]
        }
        pub fn tx_timing(&self) -> TxTiming {
            self.tx_timing
        }
        pub fn tx_meta(&self) -> TxMeta {
            self.tx_meta
        }
        pub fn set_rx_meta(&mut self, meta: RxMeta) {
            self.rx_meta = meta;
        }
        /// The sender's timestamp request (none reaches a module frame).
        pub fn tx_tstamp(&self) -> Option<&alloc::sync::Arc<raw_sock::TxTstamp>> {
            None
        }
        /// The buffer and the frame length.
        pub fn into_parts(self) -> (DmaBuffer, u32) {
            (self.buf, self.len)
        }
    }

    /// `narf_net::raw_sock`: socket TX timestamps (no socket of the stack
    /// sends owned frames to a module).
    pub mod raw_sock {
        /// A sender's timestamp request (uninhabited here).
        #[derive(Debug)]
        pub enum TxTstamp {}

        impl TxTstamp {
            /// `skb_tx_timestamp`.
            pub fn skb_tx_timestamp(&self) {
                match *self {}
            }
        }
    }

    use super::narf_ipc::{Consumer, Producer};
    use narf_module_rt::sync::SpinLock;

    /// `Interface`: the stack-facing adapter (not registered by a module:
    /// [`trusted_net_authority`] is `None`).
    pub trait Interface: Send + Sync {
        fn name(&self) -> &str;
        fn mac(&self) -> [u8; 6];
        fn mtu(&self) -> u32;
        fn link_up(&self) -> bool;
        fn offloads(&self) -> OffloadCapabilities {
            OffloadCapabilities::default()
        }
        fn num_rx_queues(&self) -> u16 {
            1
        }
        fn num_tx_queues(&self) -> u16 {
            1
        }
        fn rss(&self) -> Option<rss::RssConfig> {
            None
        }
        fn queue_affinity(&self, _q: u16) -> rss::QueueAffinity {
            rss::QueueAffinity::default()
        }
        fn rx_ring(&self) -> &SpinLock<Option<Consumer<Frame, RX_RING_N>>>;
        fn tx_ring(&self) -> &SpinLock<Option<Producer<Frame, TX_RING_N>>>;
        fn rx_queue_ring(&self, _q: u16) -> Option<&SpinLock<Option<Consumer<Frame, RX_RING_N>>>> {
            None
        }
    }

    /// The net authority (uninhabited: a module holds none).
    #[derive(Debug)]
    pub enum NetAuthority {}

    impl NetAuthority {
        pub fn derive(&self) -> Result<NetAuthority, ()> {
            match *self {}
        }
    }

    /// `trusted_net_authority`: none in a module.
    pub fn trusted_net_authority() -> Option<NetAuthority> {
        None
    }

    /// The interface registry (unreachable without an authority).
    #[derive(Debug)]
    pub struct Registry;

    impl Registry {
        pub fn register<I: Interface + 'static>(
            &self,
            auth: &NetAuthority,
            _i: I,
        ) -> Result<(), ()> {
            match *auth {}
        }
        pub fn unregister(&self, _name: &str) -> Result<(), ()> {
            Ok(())
        }
    }

    static REGISTRY: Registry = Registry;

    pub fn registry() -> &'static Registry {
        &REGISTRY
    }

    /// `narf_net::rss`: the stack's Toeplitz flow hash, the same source as
    /// built in (`net/src/rss.rs` is kernel-free).
    pub(crate) use super::super::net_rss as rss;

    /// `narf_net::txq`: the per-queue XOFF state.
    pub mod txq {
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        use super::{Frame, TxMeta};

        /// `TxQueueGeometry`.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct TxQueueGeometry {
            pub ring_len: u32,
            pub max_frame_descs: u32,
        }

        /// `TxRefusal`.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum TxRefusal {
            Busy,
            Dropped,
        }

        /// A sender's byte charge (no sender charges module TX).
        #[derive(Debug)]
        pub enum TxCharge {}

        /// `TxBackpressure` (not reachable from a module).
        pub trait TxBackpressure: core::fmt::Debug + Send + Sync {
            fn tx_queue_count(&self) -> u16;
            fn tx_queue(&self, q: u16) -> Option<Arc<TxQueue>>;
            fn tx_select_queue(&self, frame: &[u8]) -> u16;
            fn tx_link_speed_mbps(&self) -> u32;
            fn try_xmit(&self, q: u16, frame: Frame, meta: TxMeta) -> Result<(), TxRefusal>;
            fn try_xmit_copy(
                &self,
                q: u16,
                frame: &[u8],
                meta: TxMeta,
                charge: Option<TxCharge>,
            ) -> Result<(), TxRefusal>;
            fn tx_select_queue_skb(&self, frame: &[u8], skb: TxSkbInfo) -> u16 {
                let _ = skb;
                self.tx_select_queue(frame)
            }
            fn try_xmit_requeue(
                &self,
                q: u16,
                frame: Frame,
                meta: TxMeta,
            ) -> Result<(), (TxRefusal, Option<Frame>)> {
                self.try_xmit(q, frame, meta).map_err(|r| (r, None))
            }
            fn tx_uses_picked_queue(&self) -> bool {
                false
            }
        }

        /// The skb fields queue selection reads besides the frame.
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct TxSkbInfo {
            pub priority: u32,
            pub rx_queue: Option<u16>,
        }

        /// `netdev_queue`'s `__QUEUE_STATE_DRV_XOFF` and counters.
        #[derive(Debug)]
        pub struct TxQueue {
            geometry: TxQueueGeometry,
            /// Bound to a live TX ring (`netdev_queue` of a real queue).
            active: AtomicBool,
            stopped: AtomicBool,
            restarts: AtomicU64,
            busy: AtomicU64,
        }

        impl TxQueue {
            pub fn new(geometry: TxQueueGeometry) -> Arc<Self> {
                Arc::new(Self {
                    geometry,
                    active: AtomicBool::new(true),
                    stopped: AtomicBool::new(false),
                    restarts: AtomicU64::new(0),
                    busy: AtomicU64::new(0),
                })
            }
            pub fn geometry(&self) -> TxQueueGeometry {
                self.geometry
            }
            pub fn is_stopped(&self) -> bool {
                self.stopped.load(Ordering::Acquire)
            }
            /// Unbind from the ring (nothing is queued in a module's qdisc).
            pub fn deactivate(&self) {
                self.active.store(false, Ordering::SeqCst);
            }
            pub fn activate(&self) {
                self.active.store(true, Ordering::SeqCst);
            }
            pub fn is_active(&self) -> bool {
                self.active.load(Ordering::SeqCst)
            }
            pub fn restarts(&self) -> u64 {
                self.restarts.load(Ordering::Acquire)
            }
            pub fn busy(&self) -> u64 {
                self.busy.load(Ordering::Acquire)
            }
            pub fn refused(&self) {
                self.busy.fetch_add(1, Ordering::AcqRel);
                self.stopped.store(true, Ordering::Release);
            }
            pub fn stop(&self) {
                self.stopped.store(true, Ordering::Release);
            }
            /// Clear XOFF; whether it was set.
            pub fn wake(&self) -> bool {
                let was = self.stopped.swap(false, Ordering::AcqRel);
                if was {
                    self.restarts.fetch_add(1, Ordering::AcqRel);
                }
                was
            }
            pub fn reset(&self) {
                self.stopped.store(false, Ordering::Release);
            }
            pub fn sent(&self, _bytes: u32, _free: impl Fn() -> u32) {}
            pub fn completed(&self, _pkts: u32, _bytes: u64, _free: u32) {}
            /// No stack sender waits on a module queue.
            pub fn run_wakeups(&self) -> usize {
                0
            }
        }
    }

    /// `narf_net::nic`: the ethtool types `aq_filters.c` works on. The
    /// module build has no ethtool (`NicControl` is not reachable through
    /// the KABI), so `NicControl` is a marker here.
    pub mod nic {
        /// `ethtool_ops` (a marker: no ethtool request reaches a module).
        pub trait NicControl {}
        impl<T: ?Sized> NicControl for T {}

        pub type Result<T> = core::result::Result<T, i32>;

        pub const TCP_V4_FLOW: u32 = 0x01;
        pub const UDP_V4_FLOW: u32 = 0x02;
        pub const SCTP_V4_FLOW: u32 = 0x03;
        pub const TCP_V6_FLOW: u32 = 0x05;
        pub const UDP_V6_FLOW: u32 = 0x06;
        pub const SCTP_V6_FLOW: u32 = 0x07;
        pub const IPV4_USER_FLOW: u32 = 0x0d;
        pub const IPV6_USER_FLOW: u32 = 0x0e;
        pub const IPV4_FLOW: u32 = 0x10;
        pub const IPV6_FLOW: u32 = 0x11;
        pub const ETHER_FLOW: u32 = 0x12;
        pub const FLOW_EXT: u32 = 0x8000_0000;
        pub const FLOW_MAC_EXT: u32 = 0x4000_0000;
        pub const FLOW_RSS: u32 = 0x2000_0000;
        pub const RX_CLS_FLOW_DISC: u64 = u64::MAX;
        pub const ETH_RX_NFC_IP4: u8 = 1;
        pub const VLAN_VID_MASK: u16 = 0x0fff;
        pub const VLAN_PRIO_MASK: u16 = 0xe000;

        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct Ip4Header {
            pub src: [u8; 4],
            pub dst: [u8; 4],
            pub src_port: u16,
            pub dst_port: u16,
            pub l4_4_bytes: [u8; 4],
            pub tos: u8,
            pub ip_ver: u8,
            pub proto: u8,
        }

        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct Ip6Header {
            pub src: [u8; 16],
            pub dst: [u8; 16],
            pub src_port: u16,
            pub dst_port: u16,
            pub l4_4_bytes: [u8; 4],
            pub tclass: u8,
            pub l4_proto: u8,
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum FlowHeader {
            Ether {
                dst: [u8; 6],
                src: [u8; 6],
                proto: u16,
            },
            Ip4(Ip4Header),
            Ip6(Ip6Header),
        }

        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct FlowExtFields {
            pub h_dest: [u8; 6],
            pub vlan_etype: u16,
            pub vlan_tci: u16,
            pub data: [u8; 8],
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct FlowSpec {
            pub flow_type: u32,
            pub value: FlowHeader,
            pub mask: FlowHeader,
            pub ext: FlowExtFields,
            pub ext_mask: FlowExtFields,
        }

        impl FlowSpec {
            pub const fn base_type(&self) -> u32 {
                self.flow_type & !(FLOW_EXT | FLOW_MAC_EXT | FLOW_RSS)
            }
            pub const fn is_ipv6(&self) -> bool {
                matches!(self.value, FlowHeader::Ip6(_))
            }
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct RxnfcCaps {
            pub max_rules: u16,
            pub extended: bool,
            pub table_size_in_data: bool,
        }

        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct FlowRule {
            pub location: u16,
            pub queue: u16,
            pub ethertype: Option<u16>,
            pub destination_mac: Option<[u8; 6]>,
            pub source_mac: Option<[u8; 6]>,
            pub vlan_priority: Option<u8>,
            pub vlan_etype: Option<u16>,
            pub vlan_tci: Option<u16>,
            pub user_data: Option<[u8; 8]>,
            pub user_mask: Option<[u8; 8]>,
            pub default_queue: bool,
            pub spec: Option<FlowSpec>,
            pub drop: bool,
        }
    }

    /// `narf_net::bypass`: XDP. No program can be attached to a module
    /// interface (the classifier's attach path, `register_xdp_device`, is
    /// not reachable through the KABI), so the RX clean always builds the
    /// skb; the types keep the shared code compiling. `xdp_buff` is the
    /// kernel's own (kernel-free) source.
    pub mod bypass {
        pub(crate) use super::super::super::net_xdp_buff as xdp_buff;

        pub mod classifier {
            use alloc::sync::Arc;
            use alloc::vec::Vec;

            pub(crate) use super::xdp_buff::{XdpBuff, XdpFrame};

            /// `struct net_device_xdp_features` bits (`NETDEV_XDP_ACT_*`).
            pub const NETDEV_XDP_ACT_BASIC: u64 = 1;
            pub const NETDEV_XDP_ACT_REDIRECT: u64 = 2;
            pub const NETDEV_XDP_ACT_NDO_XMIT: u64 = 4;
            pub const NETDEV_XDP_ACT_XSK_ZEROCOPY: u64 = 8;
            pub const NETDEV_XDP_ACT_HW_OFFLOAD: u64 = 16;
            pub const NETDEV_XDP_ACT_RX_SG: u64 = 32;
            pub const NETDEV_XDP_ACT_NDO_XMIT_SG: u64 = 64;
            /// `XDP_XMIT_FLUSH`.
            pub const XDP_XMIT_FLUSH: u32 = 1;
            pub const MAX_XDP_BROADCAST_PORTS: usize = 16;

            /// `XdpAction`.
            #[derive(Copy, Clone, Debug, PartialEq, Eq)]
            pub enum XdpAction {
                Pass,
                Drop,
                Aborted,
                Tx,
                Redirect { ifindex: u32 },
                RedirectCpu { cpu: u32 },
                Broadcast,
            }

            /// `struct bpf_prog` (nothing implements it in a module).
            pub trait XdpProgram: Send + Sync + 'static {
                fn name(&self) -> &str;
                fn run(&self, iface: &str, frame: &mut [u8]) -> (XdpAction, usize);
                fn xdp_has_frags(&self) -> bool {
                    false
                }
                fn id(&self) -> u32 {
                    0
                }
                fn run_buff(&self, iface: &str, xdp: &mut XdpBuff<'_>) -> XdpAction {
                    let (act, len) = self.run(iface, xdp.linear_mut());
                    xdp.data_end = xdp.data + len.min(xdp.linear_len());
                    act
                }
            }

            /// `XdpProgInfo`.
            pub struct XdpProgInfo {
                pub prog: Arc<dyn XdpProgram>,
                pub has_frags: bool,
                pub flags: u32,
            }

            /// `ndo_bpf` / `ndo_xdp_xmit`.
            pub trait XdpDevice: Send + Sync {
                fn xdp_setup(&self, prog: Option<XdpProgInfo>) -> Result<(), i32>;
                fn xdp_setup_hw(&self, prog: Option<XdpProgInfo>) -> Result<(), i32> {
                    let _ = prog;
                    Err(22)
                }
                fn xdp_xmit(&self, frames: &[XdpFrame<'_>], flags: u32) -> Result<u32, i32> {
                    let _ = (frames, flags);
                    Err(95)
                }
                fn xdp_features(&self) -> u64 {
                    0
                }
            }

            /// A redirect's resolved target device.
            pub struct XdpRedirectTarget {
                pub dev: Arc<dyn XdpDevice>,
                pub ifindex: u32,
            }

            impl core::fmt::Debug for XdpRedirectTarget {
                fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    f.debug_struct("XdpRedirectTarget")
                        .field("ifindex", &self.ifindex)
                        .finish_non_exhaustive()
                }
            }

            pub fn register_xdp_device(_iface: &str, _dev: Arc<dyn XdpDevice>) -> Result<(), i32> {
                Err(95)
            }
            pub fn unregister_xdp_device(_iface: &str) {}
            /// `bpf_prog_run_xdp`.
            pub fn bpf_prog_run_xdp(
                prog: &Arc<dyn XdpProgram>,
                iface: &str,
                xdp: &mut XdpBuff<'_>,
            ) -> XdpAction {
                prog.run_buff(iface, xdp)
            }
            pub fn count_xdp_tx_drop() {}
            /// `xdp_do_redirect`: no device map reaches a module (`-EINVAL`,
            /// as for an ifindex without a device).
            pub fn xdp_do_redirect(
                _ifindex: u32,
                _len: usize,
                _has_frags: bool,
            ) -> Result<XdpRedirectTarget, i32> {
                Err(-22)
            }
            pub fn xdp_do_redirect_multi(
                _ports: &[u32],
                _exclude: Option<u32>,
                _len: usize,
                _has_frags: bool,
            ) -> Vec<XdpRedirectTarget> {
                Vec::new()
            }
            /// `xdp_do_flush`: the target's `ndo_xdp_xmit`.
            pub fn xdp_do_flush(target: &XdpRedirectTarget, frames: &[XdpFrame<'_>]) {
                let _ = target.dev.xdp_xmit(frames, XDP_XMIT_FLUSH);
            }
            pub fn take_xdp_broadcast(_ports: &mut [u32]) -> (usize, bool) {
                (0, false)
            }
        }
    }

    /// `narf_net::napi`: the softirq bound of a NAPI poll pass
    /// (`net_rx_action` → `__do_softirq` → `ksoftirqd`), as the kernel's
    /// `net/src/napi.rs` implements it, on the module executor (the
    /// deferred half carries on in the same task after a yield).
    pub mod napi {
        use core::sync::atomic::{AtomicBool, Ordering};

        /// `MAX_SOFTIRQ_RESTART`, `MAX_SOFTIRQ_TIME`, `netdev_budget`,
        /// `netdev_budget_usecs` (2 ms).
        pub const MAX_SOFTIRQ_RESTART: u32 = 10;
        pub const MAX_SOFTIRQ_TIME_NS: u64 = 2_000_000;
        pub const NETDEV_BUDGET: u32 = 300;
        pub const NETDEV_BUDGET_NS: u64 = 2_000_000;

        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        enum Next {
            Repoll,
            Defer,
        }

        /// One softirq's accounting (`net_rx_action` rounds inside
        /// `__do_softirq`'s restart bound).
        #[derive(Copy, Clone, Debug)]
        struct Budget {
            start_ns: u64,
            round_start_ns: u64,
            round_packets: u32,
            rounds: u32,
        }

        impl Budget {
            fn start(now_ns: u64) -> Self {
                Self {
                    start_ns: now_ns,
                    round_start_ns: now_ns,
                    round_packets: 0,
                    rounds: 0,
                }
            }
            fn account(&mut self, processed: u32, now_ns: u64) -> Next {
                self.round_packets = self.round_packets.saturating_add(processed);
                if self.round_packets >= NETDEV_BUDGET
                    || now_ns.saturating_sub(self.round_start_ns) >= NETDEV_BUDGET_NS
                {
                    self.rounds += 1;
                    self.round_packets = 0;
                    self.round_start_ns = now_ns;
                }
                if self.rounds >= MAX_SOFTIRQ_RESTART
                    || now_ns.saturating_sub(self.start_ns) >= MAX_SOFTIRQ_TIME_NS
                {
                    Next::Defer
                } else {
                    Next::Repoll
                }
            }
        }

        /// The pump / `ksoftirqd` handoff of one NAPI instance.
        #[derive(Debug, Default)]
        pub struct SoftirqHandoff {
            deferred: AtomicBool,
        }

        impl SoftirqHandoff {
            pub const fn new() -> Self {
                Self {
                    deferred: AtomicBool::new(false),
                }
            }
            pub fn is_deferred(&self) -> bool {
                self.deferred.load(Ordering::Acquire)
            }
        }

        /// How a softirq pass ended.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum SoftirqEnd {
            Completed,
            Deferred,
        }

        /// `net_rx_action`: poll until nothing is pending, yielding between
        /// rounds, and defer to `ksoftirqd` past the softirq bound.
        pub async fn softirq_run(
            mut poll: impl FnMut() -> (u32, bool),
            mut complete: impl FnMut() -> bool,
            handoff: &SoftirqHandoff,
            now_ns: impl Fn() -> u64,
        ) -> SoftirqEnd {
            let mut budget = Budget::start(now_ns());
            loop {
                let (processed, pending) = poll();
                if !pending {
                    if complete() {
                        continue;
                    }
                    return SoftirqEnd::Completed;
                }
                if budget.account(processed, now_ns()) == Next::Defer {
                    handoff.deferred.store(true, Ordering::Release);
                    return SoftirqEnd::Deferred;
                }
                narf_module_rt::time::yield_now().await;
            }
        }

        /// `ksoftirqd`'s bounded runs until the instance completes.
        pub async fn deferral_run(
            mut poll: impl FnMut() -> (u32, bool),
            handoff: &SoftirqHandoff,
            now_ns: impl Fn() -> u64,
        ) {
            loop {
                let mut budget = Budget::start(now_ns());
                loop {
                    let (processed, pending) = poll();
                    if !pending {
                        handoff.deferred.store(false, Ordering::Release);
                        return;
                    }
                    if budget.account(processed, now_ns()) == Next::Defer {
                        break;
                    }
                }
                narf_module_rt::time::yield_now().await;
            }
        }
    }

    /// `narf_net::iface`: the module interface table.
    pub mod iface {
        use alloc::string::String;
        use alloc::sync::Arc;
        use alloc::vec::Vec;

        use narf_module_rt::sync::SpinLock;

        use super::super::super::ffi;
        use super::{Frame, OffloadCapabilities, RxMeta, TxMeta};

        /// `SendCtxFn` / `SendFrameCtxFn`.
        pub type SendCtxFn = fn(u64, &[u8], TxMeta) -> Result<(), ()>;
        pub type SendFrameCtxFn = fn(u64, Frame, TxMeta) -> Result<(), ()>;

        /// `LinkDuplex`.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum LinkDuplex {
            Half,
            Full,
        }

        /// `HwAddr`.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct HwAddr {
            pub addr: [u8; 6],
            pub unicast: bool,
            pub refcount: u32,
        }

        /// `DeviceConfig`.
        #[derive(Clone, Debug)]
        pub struct DeviceConfig {
            pub mac: [u8; 6],
            pub mtu: u32,
            pub promiscuous: bool,
            pub all_multicast: bool,
            pub addresses: Vec<HwAddr>,
        }

        /// `DeviceControl` (kept, not reachable through the KABI).
        pub trait DeviceControl: core::fmt::Debug + Send + Sync {
            fn configure(&self, config: &DeviceConfig) -> Result<(), i32>;
            fn nic(&self) -> Option<&dyn super::nic::NicControl> {
                None
            }
        }

        /// An administrative transition.
        #[derive(Clone, Debug)]
        pub struct OpenStopEvent {
            name: String,
            up: bool,
        }

        impl OpenStopEvent {
            pub fn name(&self) -> &str {
                &self.name
            }
            pub fn up(&self) -> bool {
                self.up
            }
            /// Whether the registration the event names is still this one
            /// (module interfaces are never re-registered under a name).
            pub fn current(&self) -> bool {
                true
            }
            /// The state a registration already has (an UP kept across a
            /// rebind).
            pub fn observe(snapshot: &NetIfaceSnapshot) -> Option<Self> {
                Some(Self {
                    name: snapshot.name.clone(),
                    up: snapshot.link_up,
                })
            }
        }

        /// `OpenStopTarget`: `dev_open` / `dev_close`.
        pub trait OpenStopTarget: Send + Sync {
            fn transition(&self, event: OpenStopEvent);
        }

        /// What `lookup` reports.
        #[derive(Clone, Debug)]
        pub struct NetIfaceSnapshot {
            pub name: String,
            pub ifindex: u32,
            /// Administrative UP (`IFF_UP`).
            pub link_up: bool,
        }

        struct Netif {
            dev: u64,
            ifindex: u32,
            name: &'static str,
            cookie: u64,
            send: SendCtxFn,
            /// `IFF_UP` as the last admin sample saw it.
            admin_up: bool,
            target: Option<Arc<dyn OpenStopTarget>>,
            /// The driver's `ndo_set_mac_address` / `ndo_change_mtu` /
            /// `ndo_set_rx_mode`.
            control: Option<Arc<dyn DeviceControl>>,
        }

        static NETIFS: SpinLock<Vec<Netif>> = SpinLock::new(Vec::new());

        const ADMIN_UP: u32 = 1 << 0;

        fn admin_sample(dev: u64, ifindex: u32) -> bool {
            let mut state = 0u32;
            // SAFETY: a live output; the KABI validates device + ifindex.
            let r = unsafe { ffi::narf_netif_link_state(dev, ifindex, &mut state) };
            r == 0 && state & ADMIN_UP != 0
        }

        fn send_hook(dev: u64) -> Option<(SendCtxFn, u64)> {
            NETIFS
                .lock()
                .iter()
                .find(|n| n.dev == dev)
                .map(|n| (n.send, n.cookie))
        }

        /// The module's first TX callback (plain frames, before the
        /// meta-aware one replaces it at registration).
        extern "C" fn tx_upcall(dev: u64, frame: *const u8, len: usize) -> i32 {
            tx_meta_upcall(dev, frame, len, 0)
        }

        /// The `TxMeta` a `narf_netif_set_tx_meta_callback` callback gets
        /// (`narf_bus::pack_module_tx_meta`).
        fn unpack_tx_meta(meta: u64) -> TxMeta {
            TxMeta {
                csum_l4: match meta & 3 {
                    1 => Some(super::L4CsumKind::Tcp),
                    2 => Some(super::L4CsumKind::Udp),
                    3 => Some(super::L4CsumKind::Sctp),
                    _ => None,
                },
                more: meta & (1 << 2) != 0,
                tso_mss: match (meta >> 16) as u16 {
                    0 => None,
                    mss => Some(mss),
                },
                vlan_tag: (meta & (1 << 32) != 0).then_some((meta >> 48) as u16),
            }
        }

        /// The module's TX callback: the frame the stack lends, with its
        /// offload requests, to the driver's copy send hook
        /// (`ndo_start_xmit`).
        extern "C" fn tx_meta_upcall(dev: u64, frame: *const u8, len: usize, meta: u64) -> i32 {
            if frame.is_null() || len == 0 {
                return -22;
            }
            let Some((send, cookie)) = send_hook(dev) else {
                return -19;
            };
            // SAFETY: the kernel lends `len` readable bytes for the call.
            let bytes = unsafe { core::slice::from_raw_parts(frame, len) };
            match send(cookie, bytes, unpack_tx_meta(meta)) {
                Ok(()) => 0,
                Err(()) => -105,
            }
        }

        /// The kernel's name of the interface (`eth%d`).
        fn kernel_name(dev: u64, ifindex: u32) -> Option<String> {
            let mut buf = [0u8; 32];
            let mut len = 0usize;
            // SAFETY: a live buffer and output.
            let r = unsafe {
                ffi::narf_netif_name(dev, ifindex, buf.as_mut_ptr(), buf.len(), &mut len)
            };
            if r != 0 || len > buf.len() {
                return None;
            }
            core::str::from_utf8(&buf[..len]).ok().map(String::from)
        }

        /// Register the module interface of the probing device.
        pub(crate) fn register(
            dev: u64,
            mac: [u8; 6],
            cookie: u64,
            send: SendCtxFn,
        ) -> Option<&'static str> {
            let mut ifindex = 0u32;
            // SAFETY: six readable MAC bytes, a live output, and a TX
            // callback in module text (removed with the device context).
            let r = unsafe {
                ffi::narf_netif_register_with_context(
                    dev,
                    mac.as_ptr(),
                    tx_upcall as usize,
                    &mut ifindex,
                )
            };
            if r != 0 {
                return None;
            }
            // Frames reach the driver with their offload requests from here
            // on (`register_netdev` then advertises the offloads).
            // SAFETY: a TX callback in module text, removed with the context.
            let _ = unsafe {
                ffi::narf_netif_set_tx_meta_callback(dev, ifindex, tx_meta_upcall as usize)
            };
            let name = kernel_name(dev, ifindex).unwrap_or_else(|| alloc::format!("aq{ifindex}"));
            let name: &'static str = alloc::boxed::Box::leak(name.into_boxed_str());
            NETIFS.lock().push(Netif {
                dev,
                ifindex,
                name,
                cookie,
                send,
                admin_up: false,
                target: None,
                control: None,
            });
            Some(name)
        }

        fn with_netif<R>(name: &str, f: impl FnOnce(&mut Netif) -> R) -> Option<R> {
            NETIFS.lock().iter_mut().find(|n| n.name == name).map(f)
        }

        /// Publish carrier with speed and duplex (`netif_carrier_on` and
        /// the `ethtool` link facts, `narf_netif_set_link_info`).
        pub(crate) fn set_carrier(
            name: &str,
            carrier: bool,
            speed_mbps: Option<u32>,
            duplex: Option<LinkDuplex>,
        ) -> bool {
            let Some((dev, ifindex)) = with_netif(name, |n| (n.dev, n.ifindex)) else {
                return false;
            };
            let duplex = match duplex {
                None => 0,
                Some(LinkDuplex::Half) => 1,
                Some(LinkDuplex::Full) => 2,
            };
            // SAFETY: plain values; the KABI validates the owner.
            unsafe {
                ffi::narf_netif_set_link_info(
                    dev,
                    ifindex,
                    u32::from(carrier),
                    speed_mbps.unwrap_or(0),
                    duplex,
                ) == 0
            }
        }

        /// Every poller pass: hand an administrative UP / DOWN the stack
        /// committed since the last pass to the driver's target.
        pub(crate) fn poll_admin(dev: u64) {
            let mut events = Vec::new();
            for n in NETIFS.lock().iter_mut().filter(|n| n.dev == dev) {
                let Some(target) = n.target.clone() else {
                    continue;
                };
                let up = admin_sample(n.dev, n.ifindex);
                if up != n.admin_up {
                    n.admin_up = up;
                    events.push((
                        target,
                        OpenStopEvent {
                            name: String::from(n.name),
                            up,
                        },
                    ));
                }
            }
            for (target, event) in events {
                target.transition(event);
            }
        }

        pub fn lookup(name: &str) -> Option<NetIfaceSnapshot> {
            NETIFS
                .lock()
                .iter()
                .find(|n| n.name == name)
                .map(|n| NetIfaceSnapshot {
                    name: String::from(n.name),
                    ifindex: n.ifindex,
                    link_up: admin_sample(n.dev, n.ifindex),
                })
        }

        pub fn set_open_stop_target(
            snapshot: &NetIfaceSnapshot,
            target: Arc<dyn OpenStopTarget>,
        ) -> bool {
            with_netif(&snapshot.name, |n| {
                n.admin_up = snapshot.link_up;
                n.target = Some(target);
            })
            .is_some()
        }

        /// `ifindex` of a module interface.
        pub fn ifindex_of(name: &str) -> Option<u32> {
            NETIFS
                .lock()
                .iter()
                .find(|n| n.name == name)
                .map(|n| n.ifindex)
        }

        /// A frame to the stack (`napi_gro_receive`) with the skb fields the
        /// RX clean set (`narf_netif_rx_meta`).
        pub fn on_rx_frame_meta(name: &str, frame: &mut [u8], meta: &RxMeta, queue: Option<u16>) {
            let Some((dev, ifindex)) = with_netif(name, |n| (n.dev, n.ifindex)) else {
                return;
            };
            let vlan = meta.vlan_tag.map_or(0, |t| (1 << 16) | u32::from(t));
            let csum = u32::from(meta.csum_l3)
                | (u32::from(meta.csum_l4) << 1)
                | (meta.csum_level.map_or(0, |l| u32::from(l) + 1) << 4)
                | (u32::from(meta.gro_segs) << 16);
            let hash_type = match meta.rx_hash_type {
                super::RxHashType::None => 0,
                super::RxHashType::L2 => 1,
                super::RxHashType::L3 => 2,
                super::RxHashType::L4 => 3,
            };
            // SAFETY: a live buffer for the call.
            let _ = unsafe {
                ffi::narf_netif_rx_meta(
                    dev,
                    ifindex,
                    frame.as_mut_ptr(),
                    frame.len(),
                    queue.map_or(u32::MAX, u32::from),
                    vlan,
                    csum,
                    meta.rx_hash,
                    hash_type,
                    meta.timestamp_ns.unwrap_or(u64::MAX),
                )
            };
        }

        /// As [`on_rx_frame_meta`] (no program runs on a module interface).
        pub fn on_native_rx_meta(name: &str, frame: &mut [u8], meta: &RxMeta, queue: Option<u16>) {
            on_rx_frame_meta(name, frame, meta, queue)
        }

        /// The frame-contract offloads (`narf_netif_set_offloads`).
        pub fn set_offloads(name: &str, offloads: OffloadCapabilities) {
            let Some((dev, ifindex)) = with_netif(name, |n| (n.dev, n.ifindex)) else {
                return;
            };
            let flags = u32::from(offloads.tx_checksum)
                | (u32::from(offloads.rx_checksum) << 1)
                | (u32::from(offloads.vlan_insert) << 2);
            // SAFETY: plain values; the KABI validates the owner.
            let _ = unsafe {
                ffi::narf_netif_set_offloads(dev, ifindex, flags, offloads.max_tso_bytes)
            };
        }

        /// The driver's own feature bits (`narf_netif_set_hw_features`).
        pub fn set_hw_features(name: &str, hw_features: u64, features: u64) -> bool {
            let Some((dev, ifindex)) = with_netif(name, |n| (n.dev, n.ifindex)) else {
                return false;
            };
            // SAFETY: plain values; the KABI validates the owner.
            unsafe { ffi::narf_netif_set_hw_features(dev, ifindex, hw_features, features) == 0 }
        }

        /// The stack's configuration of interface `cookie`'s device
        /// (`narf_netif_set_config_callback`): MAC, MTU and the rx-mode with
        /// its unicast / multicast lists, to the driver's `DeviceControl`.
        extern "C" fn config_upcall(
            cookie: u64,
            mac: *const u8,
            mtu: u32,
            flags: u32,
            addrs: *const u8,
            n: usize,
        ) -> i32 {
            if mac.is_null() || (addrs.is_null() && n != 0) {
                return -22;
            }
            let Some(ops) = NETIFS
                .lock()
                .iter()
                .find(|x| x.dev == cookie)
                .and_then(|x| x.control.clone())
            else {
                return -19;
            };
            // SAFETY: the kernel lends six MAC bytes and `n` 8-byte records.
            let (mac, records) = unsafe {
                (
                    *(mac as *const [u8; 6]),
                    core::slice::from_raw_parts(addrs, n * 8),
                )
            };
            let addresses = records
                .chunks_exact(8)
                .map(|r| HwAddr {
                    addr: [r[0], r[1], r[2], r[3], r[4], r[5]],
                    unicast: r[6] != 0,
                    refcount: 1,
                })
                .collect();
            let config = DeviceConfig {
                mac,
                mtu,
                promiscuous: flags & 1 != 0,
                all_multicast: flags & 2 != 0,
                addresses,
            };
            match ops.configure(&config) {
                Ok(()) => 0,
                Err(e) => -e.abs(),
            }
        }

        /// The driver's device control, reached by the stack through
        /// `narf_netif_set_config_callback` (ethtool, `nic()`, is not).
        pub fn set_device_control(name: &str, ops: Arc<dyn DeviceControl>) -> bool {
            let Some((dev, ifindex)) = with_netif(name, |n| {
                n.control = Some(ops);
                (n.dev, n.ifindex)
            }) else {
                return false;
            };
            // SAFETY: `config_upcall` is module text; the hook goes with the
            // interface at device teardown.
            unsafe {
                ffi::narf_netif_set_config_callback(dev, ifindex, config_upcall as usize, dev) == 0
            }
        }
        pub fn set_tx_backpressure(
            _name: &str,
            _driver: Arc<dyn super::txq::TxBackpressure>,
        ) -> bool {
            false
        }
        pub fn enable_zero_copy_tx_context(
            _name: &str,
            _cookie: u64,
            _send: SendFrameCtxFn,
            _pools: Vec<Arc<super::super::super::bus::narf_io::pool::DmaPool>>,
            _headroom: usize,
            _flow_affine: bool,
        ) {
        }

        /// `IFF_UP` from the driver (`dev_open` / `dev_close` from inside
        /// it, a failed open going back down): `narf_netif_set_admin`.
        pub fn set_link_state(name: &str, up: bool) -> bool {
            let Some((dev, ifindex)) = with_netif(name, |n| (n.dev, n.ifindex)) else {
                return false;
            };
            // SAFETY: plain values; the KABI validates the owner.
            unsafe { ffi::narf_netif_set_admin(dev, ifindex, u32::from(up)) == 0 }
        }

        /// Interfaces are withdrawn with the device context at unload.
        pub fn unregister(name: &str) -> bool {
            let mut g = NETIFS.lock();
            let before = g.len();
            g.retain(|n| n.name != name);
            g.len() != before
        }
    }
}

/// `narf_ipc`: the SPSC frame rings (local to the module: nothing in the
/// kernel consumes them).
pub mod narf_ipc {
    use alloc::collections::VecDeque;
    use alloc::sync::Arc;
    use core::future::Future;
    use core::pin::Pin;
    use core::task::{Context, Poll};

    use narf_module_rt::sync::SpinLock;

    struct Ring<T> {
        q: SpinLock<VecDeque<T>>,
        cap: usize,
    }

    /// The sending half.
    pub struct Producer<T, const N: usize>(Arc<Ring<T>>);
    /// The receiving half.
    pub struct Consumer<T, const N: usize>(Arc<Ring<T>>);

    impl<T, const N: usize> core::fmt::Debug for Producer<T, N> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("Producer").finish_non_exhaustive()
        }
    }
    impl<T, const N: usize> core::fmt::Debug for Consumer<T, N> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("Consumer").finish_non_exhaustive()
        }
    }

    /// Why `recv` ended.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct RecvError;

    /// `channel::<T, N>()`.
    pub fn channel<T, const N: usize>() -> (Producer<T, N>, Consumer<T, N>) {
        let r = Arc::new(Ring {
            q: SpinLock::new(VecDeque::new()),
            cap: N,
        });
        (Producer(r.clone()), Consumer(r))
    }

    impl<T, const N: usize> Producer<T, N> {
        pub fn try_send(&mut self, v: T) -> Result<(), T> {
            let mut q = self.0.q.lock();
            if q.len() >= self.0.cap {
                return Err(v);
            }
            q.push_back(v);
            Ok(())
        }
    }

    impl<T, const N: usize> Consumer<T, N> {
        pub fn try_recv(&mut self) -> Option<T> {
            self.0.q.lock().pop_front()
        }

        /// The next item; `Err` once the producer is gone and the ring
        /// drained.
        pub fn recv(&mut self) -> Recv<'_, T, N> {
            Recv(self)
        }
    }

    /// `Consumer::recv`'s future (re-polled by the executor heartbeat).
    pub struct Recv<'a, T, const N: usize>(&'a mut Consumer<T, N>);

    impl<T, const N: usize> Future for Recv<'_, T, N> {
        type Output = Result<T, RecvError>;
        fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
            let ring = &(self.0).0;
            if let Some(v) = ring.q.lock().pop_front() {
                return Poll::Ready(Ok(v));
            }
            if Arc::strong_count(ring) == 1 {
                return Poll::Ready(Err(RecvError));
            }
            let _ = &mut self;
            Poll::Pending
        }
    }
}

/// `narf_drivers_net_core`: the `HwNic` surface and netdev publication.
pub mod narf_drivers_net_core {
    use narf_module_rt::sync::SpinLock;

    use super::narf_ipc::{Consumer, Producer};
    use super::narf_net::{rss, Frame, RX_RING_N, TX_RING_N};

    /// `NicModel`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum NicModel {
        MarvellAqc113,
        MarvellAqc100,
    }

    /// `NicCaps`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct NicCaps(pub u32);

    impl NicCaps {
        pub const NONE: NicCaps = NicCaps(0);
        pub const TX_CSUM: NicCaps = NicCaps(1 << 0);
        pub const RX_CSUM: NicCaps = NicCaps(1 << 1);
        pub const TSO: NicCaps = NicCaps(1 << 2);
        pub const LRO: NicCaps = NicCaps(1 << 3);
        pub const RSS: NicCaps = NicCaps(1 << 4);
        pub const MULTICAST_HASH: NicCaps = NicCaps(1 << 5);
        pub const VLAN_TAGGING: NicCaps = NicCaps(1 << 6);
        pub const PROMISC: NicCaps = NicCaps(1 << 7);

        pub const fn contains(self, o: NicCaps) -> bool {
            self.0 & o.0 == o.0
        }
    }

    impl core::ops::BitOr for NicCaps {
        type Output = NicCaps;
        fn bitor(self, o: NicCaps) -> NicCaps {
            NicCaps(self.0 | o.0)
        }
    }

    /// `HwNic` (the registry's NIC view; not registered by a module).
    pub trait HwNic: Send + Sync {
        fn name(&self) -> &'static str;
        fn mac(&self) -> [u8; 6];
        fn mtu(&self) -> u32;
        fn link_up(&self) -> bool;
        fn model(&self) -> NicModel;
        fn caps(&self) -> NicCaps;
        fn ring_capacity(&self) -> usize;
        fn rx_ring(&self) -> &SpinLock<Option<Consumer<Frame, RX_RING_N>>>;
        fn tx_ring(&self) -> &SpinLock<Option<Producer<Frame, TX_RING_N>>>;
        fn num_rx_queues(&self) -> u16 {
            1
        }
        fn num_tx_queues(&self) -> u16 {
            1
        }
        fn rss(&self) -> Option<rss::RssConfig> {
            None
        }
        fn queue_affinity(&self, _q: u16) -> rss::QueueAffinity {
            rss::QueueAffinity::default()
        }
    }

    /// `narf_drivers_net_core::publish`.
    pub mod publish {
        use alloc::string::String;

        use narf_module_rt::sync::SpinLock;

        use super::super::super::rt;
        use super::super::narf_net::iface::{self, LinkDuplex, SendCtxFn};

        /// `LinkSample`.
        #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
        pub struct LinkSample {
            pub carrier: bool,
            pub speed_mbps: Option<u32>,
            pub duplex: Option<LinkDuplex>,
            pub media_available: Option<bool>,
            pub phy_type: Option<u8>,
            pub phy_type_name: Option<&'static str>,
        }

        impl LinkSample {
            pub const DOWN: Self = Self {
                carrier: false,
                speed_mbps: None,
                duplex: None,
                media_available: None,
                phy_type: None,
                phy_type_name: None,
            };

            pub const fn up(speed_mbps: Option<u32>, duplex: Option<LinkDuplex>) -> Self {
                Self {
                    carrier: true,
                    speed_mbps,
                    duplex,
                    media_available: None,
                    phy_type: None,
                    phy_type_name: None,
                }
            }

            pub const fn carrier_only(carrier: bool) -> Self {
                Self {
                    carrier,
                    ..Self::DOWN
                }
            }
        }

        /// The published interface name.
        #[derive(Debug, Default)]
        pub struct IfName(SpinLock<Option<&'static str>>);

        impl IfName {
            pub const fn new() -> Self {
                Self(SpinLock::new(None))
            }
            pub fn set(&self, name: String) {
                *self.0.lock() = Some(alloc::boxed::Box::leak(name.into_boxed_str()));
            }
            pub fn get(&self) -> &'static str {
                self.0.lock().unwrap_or("")
            }
        }

        /// `register_netdev` for the probing device: a module interface
        /// (`narf_netif_register_with_context`) whose TX callback reaches
        /// `send(cookie, ..)`. An empty name when the kernel refused it.
        pub fn publish_netdev_with_context(
            mac: [u8; 6],
            cookie: u64,
            send: SendCtxFn,
            initial: LinkSample,
        ) -> String {
            let Some(name) = iface::register(rt::probing_token(), mac, cookie, send) else {
                return String::new();
            };
            publish_link(name, initial);
            String::from(name)
        }

        /// Carrier to the kernel.
        pub fn publish_link(name: &str, sample: LinkSample) -> bool {
            iface::set_carrier(name, sample.carrier, sample.speed_mbps, sample.duplex)
        }

        /// No ring consumer exists for a module interface.
        pub fn note_rx_mirror_attached(_name: &'static str) {}
        pub fn clear_rx_mirror_attached(_name: &str) {}
        pub fn rx_mirror_attached(_name: &str) -> bool {
            false
        }
    }
}
