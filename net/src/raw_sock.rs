// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! AF_PACKET sockets: the protocol hooks, receive queues, transmit path and
//! device-event handling behind `socket(AF_PACKET, …)`.
//!
//! Linux `net/packet/af_packet.c` is the authority for every rule here
//! (GPL-2.0; NARF is GPL-2.0-or-later). The pieces map one-to-one:
//!
//! | Linux                              | here                                  |
//! |------------------------------------|---------------------------------------|
//! | `packet_create`                    | [`PacketSock::create`]                |
//! | `packet_do_bind` / `packet_bind*`  | [`PacketSock::bind`]                  |
//! | `register_prot_hook` + `ptype_*`   | `Inner::running` + [`netif_receive`]  |
//! | `packet_rcv` / `packet_rcv_spkt`   | `PacketSock::rcv`                     |
//! | `dev_queue_xmit_nit`               | [`dev_queue_xmit_nit`]                |
//! | `packet_snd` / `packet_sendmsg_spkt`| [`PacketSock::sendmsg`]              |
//! | `packet_recvmsg` (queue half)      | [`PacketSock::recv`]                  |
//! | `packet_notifier`                  | [`netdev_event`]                      |
//! | `packet_mc_add` / `packet_mc_drop` | [`PacketSock::mc_add`] / `mc_drop`    |
//! | `packet_release`                   | [`PacketSock::release`]               |
//!
//! Received frames reach [`netif_receive`] from `tcp_stack::rx_handler`
//! (after any XDP program, before L3) — the `__netif_receive_skb_core`
//! position. Every frame the kernel transmits passes
//! [`crate::iface::NetIfaceSnapshot::xmit`], which runs
//! [`dev_queue_xmit_nit`] first, so `ETH_P_ALL` sockets see outgoing
//! traffic as `PACKET_OUTGOING` exactly as Linux taps do.
//!
//! The socket-facing half (sockaddr encoding, options, cmsgs) lives in
//! `userspace/src/socket/packet.rs`; this module owns state and delivery.

extern crate alloc;

use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbVec;
use narf_lib::tcb_map::{TcbChunks, TcbQueue};

use narf_lib::readiness::Readiness;
use narf_lib::sync::{lock_with_room, lock_with_spare, IrqSafeSpinLock};

use crate::cbpf;
use crate::iface::NetIfaceSnapshot;
use crate::pkt::ETH_HDR_LEN;

/// `ETH_P_ALL`: every protocol (the `ptype_all` hook list).
pub const ETH_P_ALL: u16 = 0x0003;
/// `ETH_P_802_3`: a raw 802.3 frame (Novell's `0xFFFF` SAP hack).
pub const ETH_P_802_3: u16 = 0x0001;
/// `ETH_P_802_2`: an 802.3 frame carrying an 802.2 LLC header.
pub const ETH_P_802_2: u16 = 0x0004;
/// `ETH_P_802_3_MIN`: values below this in the type field are lengths.
pub const ETH_P_802_3_MIN: u16 = 0x0600;
/// `ETH_P_8021Q`.
pub const ETH_P_8021Q: u16 = 0x8100;
/// `ETH_P_8021AD`.
pub const ETH_P_8021AD: u16 = 0x88a8;

/// `sll_pkttype` values (`include/uapi/linux/if_packet.h`).
pub const PACKET_HOST: u8 = 0;
pub const PACKET_BROADCAST: u8 = 1;
pub const PACKET_MULTICAST: u8 = 2;
pub const PACKET_OTHERHOST: u8 = 3;
pub const PACKET_OUTGOING: u8 = 4;

/// `PACKET_MR_*` membership types.
pub const PACKET_MR_MULTICAST: u16 = 0;
pub const PACKET_MR_PROMISC: u16 = 1;
pub const PACKET_MR_ALLMULTI: u16 = 2;
pub const PACKET_MR_UNICAST: u16 = 3;

/// `ARPHRD_NONE`: the device has neither a link-layer header nor an address.
pub const ARPHRD_NONE: u16 = 0xfffe;
/// `ARPHRD_ETHER` / `ARPHRD_LOOPBACK`.
pub const ARPHRD_ETHER: u16 = 1;
pub const ARPHRD_LOOPBACK: u16 = 772;
pub const ARPHRD_IEEE80211_RADIOTAP: u16 = 803;
pub const ARPHRD_CAN: u16 = 280;

/// Socket types `packet_create` accepts.
pub const SOCK_DGRAM: u32 = 2;
pub const SOCK_RAW: u32 = 3;
pub const SOCK_PACKET: u32 = 10;

/// `VLAN_HLEN`.
const VLAN_HLEN: usize = 4;
/// `MAX_ADDR_LEN`.
pub const MAX_ADDR_LEN: usize = 32;
/// `offsetof(struct sockaddr_ll, sll_addr)`.
pub const SLL_ADDR_OFFSET: usize = 12;
/// `sizeof(struct sockaddr_ll)`.
pub const SOCKADDR_LL_LEN: usize = 20;
/// `sizeof(struct sockaddr_pkt)`.
pub const SOCKADDR_PKT_LEN: usize = 18;
/// `sizeof(struct sockaddr)`.
pub const SOCKADDR_LEN: usize = 16;

/// Bytes charged against `SO_RCVBUF` beyond the payload for each queued
/// frame — the `sk_buff` + `skb_shared_info` share of `skb->truesize`. The
/// same constant the AF_INET datagram queues use.
pub const SKB_TRUESIZE_OVERHEAD: usize = 576;

/// Linux errno values this layer returns (positive).
pub mod errno {
    pub const ENOENT: i32 = 2;
    pub const ENXIO: i32 = 6;
    pub const EAGAIN: i32 = 11;
    pub const ENOBUFS: i32 = 105;
    pub const EINVAL: i32 = 22;
    pub const ENODEV: i32 = 19;
    pub const EMSGSIZE: i32 = 90;
    pub const ENETDOWN: i32 = 100;
    pub const ENOTCONN: i32 = 107;
    pub const EOVERFLOW: i32 = 75;
}

/// What a `BPF_PROG_TYPE_SOCKET_FILTER` program runs on: `skb->data ..
/// skb->len` as the hook sees it (from the MAC header for a `SOCK_RAW`
/// packet socket, from the network header for `SOCK_DGRAM` and for a
/// fanout group's demux), `skb->protocol` (host order), `skb->pkt_type`
/// and `skb->dev->ifindex`.
#[derive(Clone, Copy, Debug)]
pub struct SkFilterSkb<'a> {
    pub data: &'a [u8],
    pub protocol: u16,
    pub pkt_type: u8,
    pub ifindex: u32,
}

/// An eBPF socket filter program (`BPF_PROG_TYPE_SOCKET_FILTER`), as
/// `SO_ATTACH_BPF` and `PACKET_FANOUT_DATA` take it. `narf-bpf` implements
/// it for its programs; this crate cannot depend on that one.
pub trait SkFilterProg: Send + Sync + core::fmt::Debug {
    /// `bpf_prog_run_clear_cb(prog, skb)`: the program's 32-bit return (a
    /// program that could not run answers 0).
    fn run(&self, skb: &SkFilterSkb<'_>) -> u32;
}

/// `sk->sk_filter`: a classic program (`SO_ATTACH_FILTER`) or an eBPF one
/// (`SO_ATTACH_BPF`).
#[derive(Clone, Debug)]
pub enum SkFilter {
    Classic(Arc<cbpf::Program>),
    Ebpf(Arc<dyn SkFilterProg>),
}

/// Readiness bits (`POLLIN` / `POLLOUT` / `POLLERR`).
pub const POLL_IN: u32 = 0x0001;
pub const POLL_OUT: u32 = 0x0004;
pub const POLL_ERR: u32 = 0x0008;

/// The `struct net_device` fields packet sockets read.
#[derive(Clone, Debug)]
pub struct NetDev {
    pub ifindex: u32,
    /// The kernel's own number of the device.
    pub uid: crate::iface::DevUid,
    /// The kernel's own name of the device.
    pub name: String,
    /// `dev->name`: the one that programs see.
    pub ifname: Arc<str>,
    /// The address in the Ethernet headers that the stack has for the device;
    /// `dev->dev_addr` has [`Self::addr_len`] bytes of it.
    pub dev_addr: [u8; 6],
    /// `dev->type`.
    pub hatype: u16,
    pub packet_generation: u64,
    /// `dev->flags & IFF_UP`.
    pub up: bool,
    pub mtu: u32,
    pub net_ns_id: u64,
}

impl NetDev {
    #[must_use]
    pub fn from_snapshot(snap: &NetIfaceSnapshot) -> Self {
        Self {
            ifindex: snap.ifindex,
            uid: snap.uid,
            name: snap.name.clone(),
            ifname: snap.ifname.clone(),
            dev_addr: snap.mac,
            hatype: snap.hatype(),
            packet_generation: snap.packet_generation,
            up: snap.link_up,
            mtu: snap.mtu,
            net_ns_id: snap.net_ns_id,
        }
    }

    /// `dev->addr_len`: `ETH_ALEN` for both Ethernet and loopback, and 0 for
    /// `ARPHRD_NONE`.
    #[must_use]
    pub fn addr_len(&self) -> usize {
        if self.is_headerless() {
            0
        } else {
            6
        }
    }

    /// `!dev_has_header(dev)`: the frames that the stack has for it begin with an
    /// Ethernet header that is not of the packet.
    fn is_headerless(&self) -> bool {
        self.hatype == ARPHRD_NONE
    }

    /// `dev->hard_header_len`.
    fn hard_header_len(&self) -> usize {
        if self.is_headerless() {
            0
        } else {
            ETH_HDR_LEN
        }
    }

    /// What a socket sends on a device without a link-layer header, as the frame that
    /// the stack has for it. A protocol of 0 or `ETH_P_ALL` is that of the packet if
    /// `parse` (`packet_parse_headers`, `ip_tunnel_parse_protocol`).
    fn frame_of_packet(&self, packet: &[u8], proto: u16, parse: bool) -> (Vec<u8>, u16) {
        let proto = match packet.first().map(|byte| byte >> 4) {
            _ if !parse || !matches!(proto, 0 | ETH_P_ALL) => proto,
            Some(4) if packet.len() >= 20 => crate::pkt::ETHERTYPE_IPV4,
            Some(6) if packet.len() >= 40 => crate::pkt::ETHERTYPE_IPV6,
            _ => 0,
        };
        let mut frame = Vec::with_capacity(ETH_HDR_LEN + packet.len());
        frame.extend_from_slice(&self.dev_addr);
        frame.extend_from_slice(&self.dev_addr);
        frame.extend_from_slice(&proto.to_be_bytes());
        frame.extend_from_slice(packet);
        (frame, proto)
    }

    /// `skb->pkt_type` for a frame received on this device (`eth_type_trans`),
    /// classified from the frame's destination against `dev_addr`/`hatype`.
    #[must_use]
    pub fn pkt_type(&self, frame: &[u8]) -> u8 {
        eth_skb_pkt_type(frame, self.dev_addr, self.hatype)
    }
}

fn dev_by_index(net_ns_id: u64, ifindex: u32) -> Option<NetDev> {
    crate::iface::by_index_in(net_ns_id, ifindex).map(|s| NetDev::from_snapshot(&s))
}

fn dev_by_name(net_ns_id: u64, name: &str) -> Option<NetDev> {
    crate::iface::dev_get_by_name(net_ns_id, name).map(|s| NetDev::from_snapshot(&s))
}

/// One queued frame, carrying what `packet_rcv` / `packet_rcv_spkt` store in
/// `PACKET_SKB_CB` plus the `sk_buff` fields `packet_recvmsg` reports.
#[derive(Clone, Debug)]
pub struct PacketRecord {
    /// The bytes `recvmsg` copies out (`skb->data .. +skb->len` after the
    /// snaplen trim).
    pub data: Vec<u8>,
    /// `PACKET_SKB_CB(skb)->sa.origlen`: the length before trimming (0 for
    /// `SOCK_PACKET`, which never stores it).
    pub origlen: u32,
    pub ifindex: u32,
    pub hatype: u16,
    pub pkttype: u8,
    pub halen: u8,
    pub addr: [u8; 8],
    /// `sll_protocol` (host order) as `packet_recvmsg` computes it, or
    /// `spkt_protocol` for `SOCK_PACKET`.
    pub protocol: u16,
    /// `skb_network_offset(skb)` relative to the delivered data (`tp_net`).
    pub net_off: u16,
    /// `tp_vlan_tci` / `tp_vlan_tpid` when `TP_STATUS_VLAN_VALID` applies.
    pub vlan: Option<(u16, u16)>,
    /// `TP_STATUS_CSUM_VALID`: a received frame (not `PACKET_OUTGOING`)
    /// whose driver set `CHECKSUM_UNNECESSARY` (`skb_csum_unnecessary`).
    pub csum_valid: bool,
    /// A segment software GRO merged: `skb_is_gso_tcp` and
    /// `CHECKSUM_PARTIAL` (`tcp_gro_complete`), so `packet_recvmsg` reports
    /// `TP_STATUS_GSO_TCP | TP_STATUS_CSUMNOTREADY` instead of
    /// `TP_STATUS_CSUM_VALID`.
    pub gso_tcp: bool,
    /// `skb->tstamp` (CLOCK_REALTIME) taken at enqueue.
    pub tstamp_secs: i64,
    pub tstamp_nanos: u32,
    pub hardware_ns: Option<u64>,
    /// `ee_errno` of an error-queue report (`ENOMSG`), `None` for a
    /// received frame.
    pub timestamp_error: Option<i32>,
    /// An error-queue report's `ee_info` (`SCM_TSTAMP_*`) and `ee_data`
    /// (the `SOF_TIMESTAMPING_OPT_ID` key).
    pub tstamp_info: u32,
    pub tstamp_key: u32,
    /// `serr->opt_stats`.
    pub opt_stats: bool,
    /// `spkt_device` for `SOCK_PACKET` receivers.
    pub dev_name: [u8; 14],
    charge: usize,
}

/// The most memberships of one socket: what 56 bytes each (`struct packet_mclist`)
/// take of the default `net.core.optmem_max`, which bounds a socket's IPv6
/// memberships. Linux does not bound these.
pub(crate) const MAX_MEMBERSHIPS: usize = 128 * 1024 / 56;

/// One `packet_mclist` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
struct McEntry {
    ifindex: i32,
    mr_type: u16,
    alen: u16,
    addr: [u8; MAX_ADDR_LEN],
    count: u32,
}

impl McEntry {
    /// Whether this is the membership `mreq` names.
    fn is(&self, mreq: &PacketMreq) -> bool {
        let alen = usize::from(mreq.alen).min(MAX_ADDR_LEN);
        self.ifindex == mreq.ifindex
            && self.mr_type == mreq.mr_type
            && self.alen == mreq.alen
            && self.addr[..alen] == mreq.addr[..alen]
    }
}

/// `packet_mreq_max`.
#[derive(Clone, Copy, Debug)]
pub struct PacketMreq {
    pub ifindex: i32,
    pub mr_type: u16,
    pub alen: u16,
    pub addr: [u8; MAX_ADDR_LEN],
}

/// The `SOL_PACKET` flags and values `packet_setsockopt` stores.
#[derive(Clone, Debug, Default)]
pub struct PacketOpts {
    pub auxdata: bool,
    pub origdev: bool,
    pub ignore_outgoing: bool,
    pub qdisc_bypass: bool,
    pub tp_loss: bool,
    pub tx_has_off: bool,
    pub tp_version: i32,
    pub tp_reserve: u32,
    pub tp_tstamp: i32,
    pub copy_thresh: i32,
}

#[derive(Debug)]
struct Inner {
    /// `po->num`, host byte order.
    num: u16,
    /// `po->ifindex`: 0 unbound, the bound device, or -1 once that device
    /// left the namespace.
    ifindex: i32,
    /// `po->prot_hook.dev`: the device the hook is bound to.
    bound_dev: Option<u32>,
    bound_generation: Option<u64>,
    /// `PACKET_SOCK_RUNNING`: the hook is registered.
    running: bool,
    /// When the hook was last registered ([`next_hook_seq`]): `dev_add_pack`
    /// puts it at the head of its list, so later hooks run first.
    hook_seq: u64,
    filter: Option<SkFilter>,
    queue: TcbQueue<PacketRecord>,
    timestamp_queue: TcbQueue<PacketRecord>,
    /// `sk_rmem_alloc`.
    rmem: usize,
    /// `sk_rcvbuf`.
    rcvbuf: usize,
    /// `sk_err`.
    sk_err: i32,
    /// `po->stats.stats1.tp_packets`.
    tp_packets: u32,
    mclist: Vec<McEntry>,
    opts: PacketOpts,
    /// `po->fanout`: the group this socket joined (`fanout_add`).
    fanout: Option<Arc<Fanout>>,
    /// `po->rollover`.
    rollover: Option<Rollover>,
    /// `PACKET_SOCK_PRESSURE`.
    pressure: bool,
    /// This socket, for a fanout group's member array.
    me: Weak<PacketSock>,
}

/// An AF_PACKET socket's kernel half.
#[derive(Debug)]
pub struct PacketSock {
    pub net_ns_id: u64,
    /// `sock->type`: `SOCK_RAW`, `SOCK_DGRAM` or `SOCK_PACKET`.
    pub sock_type: u32,
    inner: IrqSafeSpinLock<Inner>,
    /// `po->tp_drops`.
    tp_drops: AtomicU32,
    /// POLL_IN while the queue is non-empty, POLL_OUT always (a packet
    /// socket's send completes synchronously, so `sock_writeable` holds),
    /// POLL_ERR while `sk_err` is set.
    readiness: Readiness,
    /// `sk_tsflags`, `sk_tskey` and the error queue reports go to.
    tstamp: Arc<crate::sock_tstamp::SockTstamp>,
}

/// `net->packet.sklist`: every live packet socket.
static SKLIST: IrqSafeSpinLock<TcbVec<Arc<PacketSock>>> = IrqSafeSpinLock::new(TcbVec::new());
/// Number of sockets with a registered hook; lets the per-frame paths skip
/// all work when nobody is listening.
static RUNNING: AtomicUsize = AtomicUsize::new(0);
/// The registration clock of the hook lists ([`next_hook_seq`]).
static HOOK_SEQ: AtomicU64 = AtomicU64::new(0);

/// `dev_add_pack`'s `list_add_rcu(&pt->list, head)`: a hook registered now
/// goes in front of every hook already on its list. The lists are walked in
/// descending order of this stamp.
fn next_hook_seq() -> u64 {
    HOOK_SEQ.fetch_add(1, Ordering::Relaxed) + 1
}

impl PacketSock {
    /// `packet_create` after its checks: `po->num = protocol` and, for a
    /// non-zero protocol, `__register_prot_hook` on every device.
    /// `protocol_be` is the `socket(2)` argument as given (network order).
    #[must_use]
    pub fn create(net_ns_id: u64, sock_type: u32, protocol_be: u16, rcvbuf: usize) -> Arc<Self> {
        Self::create_with_tstamp(net_ns_id, sock_type, protocol_be, rcvbuf, None)
    }

    /// [`Self::create`] for a socket whose `SO_TIMESTAMPING` state (and the
    /// error queue it reports to) the socket layer owns; `None` gives the
    /// socket its own, reporting to this socket's error queue.
    #[must_use]
    pub fn create_with_tstamp(
        net_ns_id: u64,
        sock_type: u32,
        protocol_be: u16,
        rcvbuf: usize,
        tstamp: Option<Arc<crate::sock_tstamp::SockTstamp>>,
    ) -> Arc<Self> {
        let num = u16::from_be(protocol_be);
        let sock = Arc::new_cyclic(|me| Self {
            net_ns_id,
            sock_type,
            inner: IrqSafeSpinLock::new(Inner {
                num,
                ifindex: 0,
                bound_dev: None,
                bound_generation: None,
                running: false,
                hook_seq: 0,
                filter: None,
                queue: TcbQueue::new(),
                timestamp_queue: TcbQueue::new(),
                rmem: 0,
                rcvbuf,
                sk_err: 0,
                tp_packets: 0,
                mclist: Vec::new(),
                opts: PacketOpts {
                    tp_version: 0, // TPACKET_V1
                    ..PacketOpts::default()
                },
                fanout: None,
                rollover: None,
                pressure: false,
                me: me.clone(),
            }),
            tp_drops: AtomicU32::new(0),
            readiness: Readiness::new(POLL_OUT),
            // `packet_create` requires `CAP_NET_RAW` of its opener.
            tstamp: tstamp.clone().unwrap_or_else(|| {
                Arc::new(crate::sock_tstamp::SockTstamp::new(
                    false,
                    true,
                    me.clone() as Weak<dyn crate::sock_tstamp::ErrQueue>,
                ))
            }),
        });
        if num != 0 {
            let mut g = sock.inner.lock();
            register_prot_hook(&mut g);
        }
        lock_with_spare(|| SKLIST.lock(), 1).push(sock.clone());
        sock
    }

    /// The socket's durable readiness cell.
    #[must_use]
    pub fn readiness(&self) -> &Readiness {
        &self.readiness
    }

    /// The socket's `SO_TIMESTAMPING` state (`sk_tsflags`, `sk_tskey`).
    #[must_use]
    pub fn tstamp(&self) -> &Arc<crate::sock_tstamp::SockTstamp> {
        &self.tstamp
    }

    /// The live POLL_IN / POLL_OUT / POLL_ERR level (`packet_poll` →
    /// `datagram_poll`).
    #[must_use]
    pub fn poll_mask(&self) -> u32 {
        let g = self.inner.lock();
        let mut mask = POLL_OUT;
        if !g.queue.is_empty() {
            mask |= POLL_IN;
        }
        if g.sk_err != 0 || !g.timestamp_queue.is_empty() {
            mask |= POLL_ERR;
        }
        mask
    }

    /// Re-synchronise the readiness cell with the queue/error state.
    fn sync_readiness(&self, g: &Inner) {
        let mut add = POLL_OUT;
        let mut clear = 0;
        if g.queue.is_empty() {
            clear |= POLL_IN;
        } else {
            add |= POLL_IN;
        }
        if g.sk_err != 0 || !g.timestamp_queue.is_empty() {
            add |= POLL_ERR;
        } else {
            clear |= POLL_ERR;
        }
        self.readiness.set(add, clear);
    }

    /// `packet_release`: unhook, drop every multicast membership and purge
    /// the queue.
    pub fn release(self: &Arc<Self>) {
        SKLIST.lock().retain(|s| !Arc::ptr_eq(s, self));
        crate::sock_tstamp::forget_socket(&self.tstamp);
        let mclist = {
            let mut g = self.inner.lock();
            unregister_prot_hook(&mut g);
            g.queue.clear();
            g.timestamp_queue.clear();
            g.rmem = 0;
            core::mem::take(&mut g.mclist)
        };
        self.fanout_release();
        // `packet_flush_mclist`: one device reference per entry, whatever its
        // socket-level count.
        for ml in mclist {
            if let Some(dev) = dev_by_index(self.net_ns_id, ml.ifindex as u32) {
                let _ = packet_dev_mc(&dev, &ml, false);
            }
        }
    }

    /// `packet_do_bind(sk, name, ifindex, proto)`. `proto_be == 0` keeps the
    /// current protocol. Exactly one of `name` / `ifindex` selects the device;
    /// neither (ifindex 0, no name) binds to every device.
    pub fn bind(&self, name: Option<&str>, ifindex: i32, proto_be: u16) -> Result<(), i32> {
        let dev = if let Some(name) = name {
            match dev_by_name(self.net_ns_id, name) {
                Some(dev) => Some(dev),
                None => return Err(errno::ENODEV),
            }
        } else if ifindex != 0 {
            if ifindex < 0 {
                return Err(errno::ENODEV);
            }
            match dev_by_index(self.net_ns_id, ifindex as u32) {
                Some(dev) => Some(dev),
                None => return Err(errno::ENODEV),
            }
        } else {
            None
        };
        let mut g = self.inner.lock();
        // "fanout groups can't change their dev/proto" (`packet_do_bind`).
        if g.fanout.is_some() {
            return Err(errno::EINVAL);
        }
        let proto = if proto_be == 0 {
            g.num
        } else {
            u16::from_be(proto_be)
        };
        let dev_index = dev.as_ref().map(|d| d.ifindex);
        // `po->prot_hook.type` always equals `po->num` outside this function.
        let generation = dev.as_ref().map(|dev| dev.packet_generation);
        let need_rehook =
            g.num != proto || g.bound_dev != dev_index || g.bound_generation != generation;
        if need_rehook {
            if g.running {
                g.num = 0;
                unregister_prot_hook(&mut g);
            }
            g.num = proto;
            g.bound_dev = dev_index;
            g.bound_generation = generation;
            g.ifindex = dev_index.map_or(0, |i| i as i32);
        }
        if proto == 0 || !need_rehook {
            return Ok(());
        }
        if dev.as_ref().is_none_or(|d| d.up) {
            register_prot_hook(&mut g);
        } else {
            // `sk->sk_err = ENETDOWN; sk_error_report(sk)`.
            g.sk_err = errno::ENETDOWN;
            self.sync_readiness(&g);
            self.readiness.notify(POLL_ERR);
        }
        Ok(())
    }

    /// `packet_getname`: `(ifindex, protocol_be, hatype, halen, dev_addr)`.
    /// `packet_getname_spkt` reads only the device name from this.
    #[must_use]
    pub fn getname(&self) -> (i32, u16, u16, u8, [u8; 6], Option<String>) {
        let (ifindex, num) = {
            let g = self.inner.lock();
            (g.ifindex, g.num)
        };
        let dev = if ifindex > 0 {
            dev_by_index(self.net_ns_id, ifindex as u32)
        } else {
            None
        };
        match dev {
            Some(dev) => (
                ifindex,
                num.to_be(),
                dev.hatype,
                dev.addr_len() as u8,
                if dev.is_headerless() {
                    [0; 6]
                } else {
                    dev.dev_addr
                },
                Some(String::from(&*dev.ifname)),
            ),
            None => (ifindex, num.to_be(), 0, 0, [0; 6], None),
        }
    }

    /// Install (or with `None`, remove) the classic socket filter
    /// `run_filter` uses.
    pub fn set_filter(&self, filter: Option<Arc<cbpf::Program>>) {
        self.set_sk_filter(filter.map(SkFilter::Classic));
    }

    /// Install (or with `None`, remove) `sk->sk_filter`, classic or eBPF.
    pub fn set_sk_filter(&self, filter: Option<SkFilter>) {
        self.inner.lock().filter = filter;
    }

    /// `sk->sk_rcvbuf`.
    pub fn set_rcvbuf(&self, rcvbuf: usize) {
        self.inner.lock().rcvbuf = rcvbuf;
    }

    /// Read or update the `SOL_PACKET` option block.
    pub fn with_opts<R>(&self, f: impl FnOnce(&mut PacketOpts) -> R) -> R {
        f(&mut self.inner.lock().opts)
    }

    /// `sock_error(sk)`: take and clear `sk_err` (0 when none).
    pub fn take_error(&self) -> i32 {
        let mut g = self.inner.lock();
        let err = core::mem::take(&mut g.sk_err);
        if err != 0 {
            self.sync_readiness(&g);
        }
        err
    }

    /// `SIOCINQ`: the length of the head frame.
    #[must_use]
    pub fn inq(&self) -> usize {
        self.inner.lock().queue.front().map_or(0, |r| r.data.len())
    }

    /// Number of queued frames (diagnostics and tests).
    #[must_use]
    pub fn queued(&self) -> usize {
        self.inner.lock().queue.len()
    }

    /// The `skb_recv_datagram` half of `packet_recvmsg`: a pending socket
    /// error is reported (and cleared) first, then the head frame is taken
    /// (or, with `peek`, copied). `Err(EAGAIN)` on an empty queue.
    pub fn recv(&self, peek: bool) -> Result<PacketRecord, i32> {
        let mut g = self.inner.lock();
        if g.sk_err != 0 {
            let err = core::mem::take(&mut g.sk_err);
            self.sync_readiness(&g);
            return Err(err);
        }
        let record = if peek {
            g.queue.front().cloned()
        } else {
            let record = g.queue.pop_front();
            if let Some(r) = &record {
                g.rmem = g.rmem.saturating_sub(r.charge);
            }
            record
        };
        // `packet_rcv_try_clear_pressure`.
        if g.pressure && rcv_room(&g, 0) == Room::Normal {
            g.pressure = false;
        }
        match record {
            Some(r) => {
                if g.queue.is_empty() {
                    self.sync_readiness(&g);
                }
                Ok(r)
            }
            None => Err(errno::EAGAIN),
        }
    }

    /// `PACKET_STATISTICS`: `(tp_packets, tp_drops)`, both reset. Linux
    /// reports `tp_packets` including the drops.
    pub fn take_statistics(&self) -> (u32, u32) {
        let mut g = self.inner.lock();
        let packets = core::mem::take(&mut g.tp_packets);
        drop(g);
        let drops = self.tp_drops.swap(0, Ordering::AcqRel);
        (packets.wrapping_add(drops), drops)
    }

    /// `packet_mc_add`, under `rtnl_lock` like Linux's. The socket's own lock
    /// is not held while the device is told: its operations may take locks
    /// whose holder is on its way to this socket ([`netdev_event`]).
    /// `ENOBUFS` with [`MAX_MEMBERSHIPS`] different ones.
    pub fn mc_add(&self, mreq: &PacketMreq) -> Result<(), i32> {
        let _rtnl = crate::rtnl::rtnl_lock();
        let Some(dev) = (mreq.ifindex > 0)
            .then(|| dev_by_index(self.net_ns_id, mreq.ifindex as u32))
            .flatten()
        else {
            return Err(errno::ENODEV);
        };
        self.mc_add_on(&dev, mreq)
    }

    /// [`Self::mc_add`] on the device that `mreq` was found to name.
    ///
    /// `iface::unregister` does not take rtnl. A device that leaves the
    /// registry before the membership is on the list finds none to flush
    /// ([`netdev_event`]), so it is looked up again after that. By then another
    /// one may have its number.
    pub(crate) fn mc_add_on(&self, dev: &NetDev, mreq: &PacketMreq) -> Result<(), i32> {
        if usize::from(mreq.alen) > dev.addr_len() {
            return Err(errno::EINVAL);
        }
        let alen = usize::from(mreq.alen);
        let mut g = self.inner.lock();
        if let Some(ml) = g.mclist.iter_mut().find(|ml| ml.is(mreq)) {
            ml.count = ml.count.saturating_add(1);
            return Ok(());
        }
        if g.mclist.len() >= MAX_MEMBERSHIPS {
            return Err(errno::ENOBUFS);
        }
        drop(g);
        let mut addr = [0u8; MAX_ADDR_LEN];
        addr[..alen].copy_from_slice(&mreq.addr[..alen]);
        let entry = McEntry {
            ifindex: mreq.ifindex,
            mr_type: mreq.mr_type,
            alen: mreq.alen,
            addr,
            count: 1,
        };
        packet_dev_mc(dev, &entry, true)?;
        self.inner.lock().mclist.push(entry);
        let there = dev_by_index(self.net_ns_id, dev.ifindex);
        if there.is_some_and(|now| now.uid == dev.uid) {
            return Ok(());
        }
        let left = {
            let mut g = self.inner.lock();
            let at = g.mclist.iter().position(|ml| ml.is(mreq));
            at.map(|at| g.mclist.remove(at))
        };
        // One that only went to another namespace gives the reference back.
        if let (Some(ml), Some(moved)) = (left, crate::iface::lookup_uid(dev.uid)) {
            let _ = packet_dev_mc(&NetDev::from_snapshot(&moved), &ml, false);
        }
        Err(errno::ENODEV)
    }

    /// The number of memberships (tests).
    #[cfg(any(test, feature = "kernel-test"))]
    #[doc(hidden)]
    pub fn __memberships_for_test(&self) -> usize {
        self.inner.lock().mclist.len()
    }

    /// `packet_mc_drop`: always succeeds; an unknown membership is ignored.
    pub fn mc_drop(&self, mreq: &PacketMreq) {
        let _rtnl = crate::rtnl::rtnl_lock();
        let mut g = self.inner.lock();
        let Some(pos) = g.mclist.iter().position(|ml| ml.is(mreq)) else {
            return;
        };
        g.mclist[pos].count -= 1;
        if g.mclist[pos].count == 0 {
            let ml = g.mclist.remove(pos);
            drop(g);
            if let Some(dev) = dev_by_index(self.net_ns_id, ml.ifindex as u32) {
                let _ = packet_dev_mc(&dev, &ml, false);
            }
        }
    }

    /// `packet_rcv` (and, for `SOCK_PACKET`, `packet_rcv_spkt` +
    /// `sock_queue_rcv_skb`) for one hook match.
    /// `packet_rcv` / `packet_rcv_spkt` for a frame on `dev` (`skb->dev`)
    /// that arrived on `orig_ifindex` (`orig_dev`), found through the hook
    /// list of device `hook_dev` (the hook's own binding, or `dev` for an
    /// unbound hook).
    fn rcv(&self, dev: &NetDev, orig_ifindex: u32, hook_dev: u32, skb: &Skb<'_>) {
        // `skb->pkt_type == PACKET_LOOPBACK` never occurs: NARF has no
        // multicast loopback path that would mark it.
        let spkt = self.sock_type == SOCK_PACKET;
        // `dev_has_header(dev)` holds for Ethernet and loopback: a SOCK_DGRAM
        // receiver starts at the network header, everyone else at the MAC
        // header. A device without a header has both in the same place.
        let without_header;
        let skb = if dev.is_headerless() {
            without_header = Skb {
                frame: &skb.frame[skb.net_off..],
                net_off: 0,
                ..*skb
            };
            &without_header
        } else {
            skb
        };
        let data_off = if self.sock_type == SOCK_DGRAM {
            skb.net_off
        } else {
            0
        };
        let len = skb.frame.len().saturating_sub(data_off);
        let mut g = self.inner.lock();
        if !g.running
            || g.bound_dev.is_some_and(|index| index != hook_dev)
            || (hook_dev == dev.ifindex
                && g.bound_generation
                    .is_some_and(|generation| generation != dev.packet_generation))
        {
            return;
        }
        let view = cbpf::SkbView {
            frame: skb.frame,
            data_off,
            len,
            mac_off: 0,
            net_off: skb.net_off,
            protocol: skb.protocol,
            pkt_type: skb.pkt_type,
            ifindex: dev.ifindex,
            hatype: dev.hatype,
            vlan: skb.vlan,
            queue_mapping: skb.queue_mapping,
            hash: skb.hash,
        };
        let mut snaplen = len;
        if let Some(filter) = &g.filter {
            // `run_filter` → `bpf_prog_run_clear_cb(filter->prog, skb)`.
            let res = match filter {
                SkFilter::Classic(prog) => cbpf::run(prog, &view),
                SkFilter::Ebpf(prog) => prog.run(&SkFilterSkb {
                    data: &skb.frame[data_off..],
                    protocol: skb.protocol,
                    pkt_type: skb.pkt_type,
                    ifindex: dev.ifindex,
                }),
            } as usize;
            if res == 0 {
                return;
            }
            if spkt {
                // `sk_filter_trim_cap(sk, skb, 1)`: `pskb_trim(skb,
                // max(cap, pkt_len))`.
                snaplen = snaplen.min(res.max(1));
            } else if snaplen > res {
                snaplen = res;
            }
        }
        if g.rmem >= g.rcvbuf {
            if !spkt {
                self.tp_drops.fetch_add(1, Ordering::AcqRel);
            }
            return;
        }
        // `skb_clone` with GFP_ATOMIC: without memory the packet is lost.
        let mut data = Vec::new();
        if data.try_reserve_exact(snaplen).is_err() {
            if !spkt {
                self.tp_drops.fetch_add(1, Ordering::AcqRel);
            }
            return;
        }
        data.extend_from_slice(&skb.frame[data_off..data_off + snaplen]);
        let mut addr = [0u8; 8];
        // `dev_parse_header` → `eth_header_parse`: the source MAC.
        let has_source = !dev.is_headerless() && dev.hatype != ARPHRD_IEEE80211_RADIOTAP;
        if has_source {
            addr[..6].copy_from_slice(&skb.frame[6..12]);
        }
        let mut dev_name = [0u8; 14];
        // `strscpy(spkt_device, dev->name, sizeof(spkt_device))`.
        let n = dev.ifname.len().min(13);
        dev_name[..n].copy_from_slice(&dev.ifname.as_bytes()[..n]);
        let protocol = if !spkt && self.sock_type == SOCK_DGRAM {
            skb.dgram_protocol()
        } else {
            skb.protocol
        };
        // `aux.tp_vlan_*`: a hardware-style tag (split off on receive), or
        // for SOCK_DGRAM an in-frame tag read back from the MAC header.
        let vlan = match skb.vlan {
            Some(v) => Some(v),
            None if self.sock_type == SOCK_DGRAM && eth_type_vlan(skb.protocol) => {
                // Linux `vlan_get_tci` uses `skb_header_pointer` for the
                // complete four-byte VLAN header. A truncated header returns
                // TCI 0 (while PACKET_AUXDATA still marks the VLAN protocol
                // valid), never an unchecked dereference.
                let tag = dev.hard_header_len();
                let tci = skb
                    .frame
                    .get(tag..tag + VLAN_HLEN)
                    .map_or(0, |tag| u16::from_be_bytes([tag[0], tag[1]]));
                Some((tci, skb.protocol))
            }
            None => None,
        };
        let wall = narf_scheduler::narf_time::now_wall();
        let charge = snaplen + SKB_TRUESIZE_OVERHEAD;
        // `sll->sll_ifindex`: `orig_dev` under PACKET_ORIGDEV, else
        // `skb->dev` (`packet_rcv`).
        let ifindex = if g.opts.origdev && !spkt {
            orig_ifindex
        } else {
            dev.ifindex
        };
        let record = PacketRecord {
            data,
            origlen: if spkt { 0 } else { len as u32 },
            ifindex,
            hatype: dev.hatype,
            pkttype: skb.pkt_type,
            halen: if has_source { 6 } else { 0 },
            addr,
            protocol,
            net_off: (skb.net_off - data_off) as u16,
            vlan,
            // `packet_recvmsg`: `CHECKSUM_PARTIAL` first, else
            // `skb->pkt_type != PACKET_OUTGOING && skb_csum_unnecessary(skb)`.
            csum_valid: !skb.gso_tcp && skb.pkt_type != PACKET_OUTGOING && skb.csum_unnecessary,
            gso_tcp: skb.gso_tcp,
            tstamp_secs: wall.secs,
            tstamp_nanos: wall.nanos,
            hardware_ns: skb.hardware_ns,
            timestamp_error: None,
            tstamp_info: 0,
            tstamp_key: 0,
            opt_stats: false,
            dev_name,
            charge,
        };
        g.rmem += charge;
        if !spkt {
            g.tp_packets = g.tp_packets.wrapping_add(1);
        }
        g.queue.push_back(record);
        drop(g);
        // `sk->sk_data_ready(sk)`: a rising POLL_IN edge, plus an
        // unconditional event so an already-readable socket's epoll
        // ready-list still sees the new frame.
        self.readiness.set(POLL_IN, 0);
        self.readiness.notify(POLL_IN);
        crate::readiness::notify(0);
    }

    /// `packet_sendmsg` / `packet_sendmsg_spkt`. `name` is the raw sockaddr
    /// the caller passed (family included) — `None` for `send(2)`/`write(2)`.
    /// Returns the byte count Linux reports (`len`).
    pub fn sendmsg(self: &Arc<Self>, data: &[u8], name: Option<&[u8]>) -> Result<usize, i32> {
        self.sendmsg_timestamped(data, name, false)
    }
    pub fn sendmsg_timestamped(
        self: &Arc<Self>,
        data: &[u8],
        name: Option<&[u8]>,
        timestamp: bool,
    ) -> Result<usize, i32> {
        self.sendmsg_timed(data, name, timestamp, None, 0)
    }

    /// `packet_sendmsg` with the hardware timestamp request
    /// (`SOF_TIMESTAMPING_TX_HARDWARE`), launch time and `skb->priority`.
    pub fn sendmsg_timed(
        self: &Arc<Self>,
        data: &[u8],
        name: Option<&[u8]>,
        timestamp: bool,
        launch_time_ns: Option<u64>,
        priority: u32,
    ) -> Result<usize, i32> {
        let tsflags = if timestamp {
            SOF_TIMESTAMPING_TX_HARDWARE
        } else {
            0
        };
        self.sendmsg_tsflags(data, name, tsflags, launch_time_ns, priority)
    }

    /// `packet_sendmsg` from an in-kernel caller that sets the socket's
    /// `SO_TIMESTAMPING` flags to `tsflags` first (stored as given, without
    /// `sock_set_timestamping`'s checks) and sends with `sockcm_init`'s
    /// cookie.
    pub fn sendmsg_tsflags(
        self: &Arc<Self>,
        data: &[u8],
        name: Option<&[u8]>,
        tsflags: u32,
        launch_time_ns: Option<u64>,
        priority: u32,
    ) -> Result<usize, i32> {
        self.tstamp.store_tsflags(tsflags);
        let sockc = crate::sock_tstamp::Sockcm::init(&self.tstamp);
        self.sendmsg_sockc(data, name, sockc, launch_time_ns, priority)
    }

    /// The link-layer header that a frame to send on `dev` brings itself, on top of
    /// the device's MTU.
    fn snd_reserve(&self, dev: &NetDev) -> usize {
        if self.sock_type == SOCK_RAW {
            dev.hard_header_len()
        } else {
            0
        }
    }

    /// What `packet_snd` settles before it copies a frame of `len` bytes: the
    /// device, the protocol and the link-layer destination, and that the
    /// device is up and may take that much.
    fn snd_target(
        &self,
        len: usize,
        name: Option<&[u8]>,
    ) -> Result<(NetDev, u16, Option<[u8; 6]>), i32> {
        let (dev, proto, daddr): (Option<NetDev>, u16, Option<[u8; 6]>) = match name {
            None => {
                let (dev_index, num) = {
                    let g = self.inner.lock();
                    (g.bound_dev, g.num)
                };
                // `packet_cached_dev_get`.
                (
                    dev_index.and_then(|i| dev_by_index(self.net_ns_id, i)),
                    num,
                    None,
                )
            }
            Some(sa) => {
                if sa.len() < SOCKADDR_LL_LEN {
                    return Err(errno::EINVAL);
                }
                let halen = usize::from(sa[11]);
                if sa.len() < halen + SLL_ADDR_OFFSET {
                    return Err(errno::EINVAL);
                }
                let proto = u16::from_be_bytes([sa[2], sa[3]]);
                let ifindex = i32::from_ne_bytes([sa[4], sa[5], sa[6], sa[7]]);
                let dev = (ifindex > 0)
                    .then(|| dev_by_index(self.net_ns_id, ifindex as u32))
                    .flatten();
                let mut daddr = None;
                if self.sock_type == SOCK_DGRAM {
                    if let Some(dev) = &dev {
                        if sa.len() < dev.addr_len() + SLL_ADDR_OFFSET {
                            return Err(errno::EINVAL);
                        }
                    }
                    let mut a = [0u8; 6];
                    a.copy_from_slice(&sa[SLL_ADDR_OFFSET..SLL_ADDR_OFFSET + 6]);
                    daddr = Some(a);
                }
                (dev, proto, daddr)
            }
        };
        let Some(dev) = dev else {
            return Err(errno::ENXIO);
        };
        if !dev.up {
            return Err(errno::ENETDOWN);
        }
        if len > dev.mtu as usize + self.snd_reserve(&dev) + VLAN_HLEN {
            return Err(errno::EMSGSIZE);
        }
        // `dev_hard_header` → `eth_header`, which only loopback lets go
        // without a destination. A device without a header has nothing to make,
        // but takes no empty packet.
        let refused = if dev.is_headerless() {
            len == 0
        } else {
            self.sock_type == SOCK_DGRAM && daddr.is_none() && dev.hatype != ARPHRD_LOOPBACK
        };
        if refused {
            return Err(errno::EINVAL);
        }
        Ok((dev, proto, daddr))
    }

    /// The errno with which a send of `len` bytes fails before its data is
    /// copied, if it does.
    pub fn check_send(&self, len: usize, name: Option<&[u8]>) -> Result<(), i32> {
        if self.sock_type == SOCK_PACKET {
            self.spkt_target(len, name).map(|_| ())
        } else {
            self.snd_target(len, name).map(|_| ())
        }
    }

    /// `packet_sendmsg` → `packet_snd` with the send's `sockcm_cookie`:
    /// its `tsflags` (`skb_setup_tx_timestamp`: `SKBTX_HW_TSTAMP`,
    /// `SKBTX_SW_TSTAMP`, `SKBTX_SCHED_TSTAMP` and the `OPT_ID` key), the
    /// launch time (`SCM_TXTIME`) and `skb->priority` (`sockc.priority`,
    /// the socket's `SO_PRIORITY`: `packet_snd` sets it on every frame).
    pub fn sendmsg_sockc(
        self: &Arc<Self>,
        data: &[u8],
        name: Option<&[u8]>,
        sockc: crate::sock_tstamp::Sockcm,
        launch_time_ns: Option<u64>,
        priority: u32,
    ) -> Result<usize, i32> {
        if self.sock_type == SOCK_PACKET {
            return self.sendmsg_spkt(data, name);
        }
        let len = data.len();
        let (dev, mut proto, daddr) = self.snd_target(len, name)?;
        let reserve = self.snd_reserve(&dev);
        let mtu = dev.mtu as usize;
        let frame = if dev.is_headerless() {
            let (frame, parsed) = dev.frame_of_packet(data, proto, self.sock_type == SOCK_RAW);
            proto = parsed;
            frame
        } else if self.sock_type == SOCK_DGRAM {
            // `dev_hard_header` → `eth_header`.
            let mut frame = Vec::with_capacity(ETH_HDR_LEN + len);
            frame.extend_from_slice(&daddr.unwrap_or_default());
            frame.extend_from_slice(&dev.dev_addr);
            let h_proto = if proto != ETH_P_802_3 && proto != ETH_P_802_2 {
                proto
            } else {
                len as u16
            };
            frame.extend_from_slice(&h_proto.to_be_bytes());
            frame.extend_from_slice(data);
            // `header_ops->create` of a VLAN device (`vlan_dev_hard_header`).
            match crate::iface::by_index_in(self.net_ns_id, dev.ifindex)
                .and_then(|d| crate::vlan::dev_hard_header(&d, &frame, priority))
            {
                Some(tagged) => tagged,
                None => frame,
            }
        } else {
            // `dev_validate_header`: an Ethernet frame needs its whole
            // 14-byte header (`min_header_len == hard_header_len`).
            if len < ETH_HDR_LEN {
                return Err(errno::EINVAL);
            }
            data.to_vec()
        };
        if len > mtu + reserve && !extra_vlan_len_allowed(&dev, &frame) {
            return Err(errno::EMSGSIZE);
        }
        // `packet_parse_headers`: a SOCK_RAW frame sent with protocol 0 or
        // ETH_P_ALL takes its protocol from the header.
        let protocol = if (proto == 0 || proto == ETH_P_ALL) && self.sock_type == SOCK_RAW {
            u16::from_be_bytes([frame[12], frame[13]])
        } else {
            proto
        };
        let bypass = self.inner.lock().opts.qdisc_bypass;
        let info = crate::iface::TxSkbInfo {
            priority,
            rx_queue: None,
            edt_ns: 0,
            ..Default::default()
        };
        // A timed frame also carries the priority for drivers that map it
        // to a queue themselves.
        let queue = u16::try_from(priority).ok().filter(|&p| p != 0);
        let Some(snap) = crate::iface::by_index_in(self.net_ns_id, dev.ifindex) else {
            return Err(errno::ENXIO);
        };
        // `skb_setup_tx_timestamp(skb, &sockc)`.
        let req = crate::sock_tstamp::TxReq::sock_tx_timestamp(&self.tstamp, &sockc);
        if req.is_some() || launch_time_ns.is_some() {
            // The request lives as long as the frame (or a driver's
            // reference to it); `SKBTX_HW_TSTAMP` is the cookie the driver's
            // timestamp names, on a device whose hook takes timing.
            let (tstamp, cookie) = match &req {
                Some(req) => {
                    let (t, c) = req.frame_tstamp(&frame, &snap, protocol, Some(ETH_HDR_LEN));
                    (Some(t), c)
                }
                None => (None, None),
            };
            let mut buffer =
                match narf_io::alloc_staging(frame.len(), narf_lib::id::DomainId::DRIVER_0) {
                    Ok(b) => b,
                    Err(_) => return Err(errno::ENOBUFS),
                };
            buffer.as_mut_slice()[..frame.len()].copy_from_slice(&frame);
            let mut owned = crate::Frame::new(buffer, frame.len() as u32);
            if cookie.is_some() || launch_time_ns.is_some() {
                owned.set_tx_timing(crate::TxTiming {
                    timestamp_cookie: cookie,
                    launch_time_ns,
                    queue,
                });
            }
            if let Some(tstamp) = tstamp {
                owned.set_tx_tstamp(tstamp);
            }
            if snap.xmit_frame_sock(owned, info, self, bypass).is_err() {
                return Err(errno::ENOBUFS);
            }
            return Ok(len);
        }
        if bypass {
            // `packet_direct_xmit`: no taps, and a driver refusal is
            // `NET_XMIT_DROP` → -ENOBUFS.
            snap.xmit_direct_info(&frame, info)
                .map_err(|()| errno::ENOBUFS)?;
        } else {
            snap.xmit_from_sock(&frame, protocol, info, self)
                .map_err(|()| errno::ENOBUFS)?;
        }
        Ok(len)
    }

    /// `sock_recv_errqueue` → `sock_dequeue_err_skb`: the oldest report,
    /// uncharged from `sk_rmem_alloc`.
    pub fn recv_timestamp(&self) -> Result<PacketRecord, i32> {
        let mut g = self.inner.lock();
        let record = g.timestamp_queue.pop_front().ok_or(errno::EAGAIN)?;
        g.rmem = g.rmem.saturating_sub(record.charge);
        self.sync_readiness(&g);
        Ok(record)
    }
    /// What `packet_sendmsg_spkt` settles before it copies a frame of `len`
    /// bytes: the device and the protocol.
    fn spkt_target(&self, len: usize, name: Option<&[u8]>) -> Result<(NetDev, u16), i32> {
        let Some(sa) = name else {
            return Err(errno::ENOTCONN);
        };
        if sa.len() < SOCKADDR_LEN {
            return Err(errno::EINVAL);
        }
        let proto = if sa.len() == SOCKADDR_PKT_LEN {
            u16::from_be_bytes([sa[16], sa[17]])
        } else {
            0
        };
        // `spkt_device[sizeof(spkt_device) - 1] = 0`.
        let device = &sa[2..15];
        let device = &device[..device.iter().position(|&b| b == 0).unwrap_or(device.len())];
        let dev = core::str::from_utf8(device)
            .ok()
            .and_then(|name| dev_by_name(self.net_ns_id, name));
        let Some(dev) = dev else {
            return Err(errno::ENODEV);
        };
        if !dev.up {
            return Err(errno::ENETDOWN);
        }
        if len > dev.mtu as usize + dev.hard_header_len() + VLAN_HLEN {
            return Err(errno::EMSGSIZE);
        }
        Ok((dev, proto))
    }

    /// `packet_sendmsg_spkt`.
    fn sendmsg_spkt(self: &Arc<Self>, data: &[u8], name: Option<&[u8]>) -> Result<usize, i32> {
        let len = data.len();
        let (dev, proto) = self.spkt_target(len, name)?;
        if len < dev.hard_header_len().max(1) {
            return Err(errno::EINVAL);
        }
        if len > dev.mtu as usize + dev.hard_header_len() && !extra_vlan_len_allowed(&dev, data) {
            return Err(errno::EMSGSIZE);
        }
        let Some(snap) = crate::iface::by_index_in(self.net_ns_id, dev.ifindex) else {
            return Err(errno::ENODEV);
        };
        // Legacy packet_sendmsg_spkt deliberately ignores dev_queue_xmit's
        // return value; only modern packet_snd maps NET_XMIT_DROP to ENOBUFS.
        let framed;
        let data = if dev.is_headerless() {
            framed = dev.frame_of_packet(data, proto, false).0;
            framed.as_slice()
        } else {
            data
        };
        let _ = snap.xmit_from_sock(data, proto, crate::iface::TxSkbInfo::default(), self);
        Ok(len)
    }
}

/// `packet_extra_vlan_len_allowed`.
fn extra_vlan_len_allowed(dev: &NetDev, frame: &[u8]) -> bool {
    dev.hatype == ARPHRD_ETHER
        && frame.len() >= ETH_HDR_LEN
        && u16::from_be_bytes([frame[12], frame[13]]) == ETH_P_8021Q
}

/// `packet_dev_mc`: apply (`add`) or revert one membership on `dev`.
fn packet_dev_mc(dev: &NetDev, ml: &McEntry, add: bool) -> Result<(), i32> {
    let alen = usize::from(ml.alen);
    match ml.mr_type {
        PACKET_MR_MULTICAST | PACKET_MR_UNICAST => {
            if alen != dev.addr_len() {
                return Err(errno::EINVAL);
            }
            let mut addr = [0u8; 6];
            addr.copy_from_slice(&ml.addr[..6]);
            let unicast = ml.mr_type == PACKET_MR_UNICAST;
            if add {
                crate::iface::dev_hw_addr_add(dev.net_ns_id, dev.ifindex, addr, unicast)
            } else {
                crate::iface::dev_hw_addr_del(dev.net_ns_id, dev.ifindex, addr, unicast)
            }
        }
        PACKET_MR_PROMISC => {
            crate::iface::dev_set_promiscuity(dev.net_ns_id, dev.ifindex, if add { 1 } else { -1 })
        }
        PACKET_MR_ALLMULTI => {
            crate::iface::dev_set_allmulti(dev.net_ns_id, dev.ifindex, if add { 1 } else { -1 })
        }
        _ => Ok(()),
    }
}

/// `__register_prot_hook`: a fanout member links into its group instead
/// (`__fanout_link`).
fn register_prot_hook(g: &mut Inner) {
    if !g.running {
        g.running = true;
        RUNNING.fetch_add(1, Ordering::AcqRel);
        match &g.fanout {
            Some(f) => f.link(g.me.clone()),
            // `dev_add_pack(&po->prot_hook)`.
            None => g.hook_seq = next_hook_seq(),
        }
    }
}

/// `__unregister_prot_hook` (`__fanout_unlink` for a fanout member).
fn unregister_prot_hook(g: &mut Inner) {
    if g.running {
        g.running = false;
        RUNNING.fetch_sub(1, Ordering::AcqRel);
        if let Some(f) = &g.fanout {
            f.unlink(&g.me);
        }
    }
}

/// `eth_type_vlan`.
#[must_use]
pub fn eth_type_vlan(proto: u16) -> bool {
    proto == ETH_P_8021Q || proto == ETH_P_8021AD
}

/// The `sk_buff` a hook sees: the linear frame from its MAC header plus
/// the metadata `__netif_receive_skb_core` / `dev_queue_xmit_nit` set.
#[derive(Debug)]
struct Skb<'a> {
    hardware_ns: Option<u64>,
    frame: &'a [u8],
    /// `skb_network_offset` from the MAC header.
    net_off: usize,
    /// `skb->protocol`, host order.
    protocol: u16,
    pkt_type: u8,
    /// A tag split off the frame (`skb_vlan_tag_present`).
    vlan: Option<(u16, u16)>,
    /// `skb->queue_mapping`: the recorded RX queue + 1
    /// (`skb_record_rx_queue`), 0 when none was recorded.
    queue_mapping: u16,
    /// `skb->hash` as the driver set it (`skb_set_hash`).
    hash: u32,
    /// `skb->l4_hash`.
    l4_hash: bool,
    /// `skb_csum_unnecessary`.
    csum_unnecessary: bool,
    /// Merged by software GRO (`RxMeta::gro_segs` above 1): `skb_is_gso_tcp`
    /// with `CHECKSUM_PARTIAL`.
    gso_tcp: bool,
}

impl Skb<'_> {
    /// `vlan_get_protocol_dgram`: for an in-frame VLAN tag the protocol
    /// behind the tags.
    fn dgram_protocol(&self) -> u16 {
        if !eth_type_vlan(self.protocol) {
            return self.protocol;
        }
        let mut off = 12;
        let mut proto = self.protocol;
        while eth_type_vlan(proto) && self.frame.len() >= off + 2 + VLAN_HLEN {
            off += VLAN_HLEN;
            proto = u16::from_be_bytes([self.frame[off], self.frame[off + 1]]);
        }
        proto
    }
}

/// [`eth_skb_pkt_type`] for callers outside the crate (`BPF_PROG_TEST_RUN`'s
/// `eth_type_trans` on the loopback device).
#[must_use]
pub fn eth_skb_pkt_type_for(frame: &[u8], dev_addr: [u8; 6], hatype: u16) -> u8 {
    if frame.len() < 6 {
        return PACKET_HOST;
    }
    eth_skb_pkt_type(frame, dev_addr, hatype)
}

/// `eth_skb_pkt_type` for a device with address `dev_addr` and type
/// `hatype`.
pub(crate) fn eth_skb_pkt_type(frame: &[u8], dev_addr: [u8; 6], hatype: u16) -> u8 {
    let dest = &frame[0..6];
    if hatype == ARPHRD_NONE || dest == dev_addr {
        PACKET_HOST
    } else if dest[0] & 1 != 0 {
        let broadcast = if hatype == ARPHRD_LOOPBACK {
            [0; 6]
        } else {
            [0xff; 6]
        };
        if dest == broadcast {
            PACKET_BROADCAST
        } else {
            PACKET_MULTICAST
        }
    } else {
        PACKET_OTHERHOST
    }
}

/// One entry of a hook list: a packet socket's own `prot_hook`, or a
/// fanout group's (`match->prot_hook`, `packet_rcv_fanout`).
enum Hook {
    Sock(Arc<PacketSock>),
    Group(Arc<Fanout>),
}

/// The packet hooks of one list for a matching protocol, in Linux's walk
/// order (newest first, `dev_add_pack`): `dev` `None` is the namespace's
/// list of unbound hooks (`net->ptype_all` / `net->ptype_specific`, by
/// `ptype_head` for an `af_packet_net` hook), `Some(ifindex)` that device's
/// own (`dev->ptype_all` / `dev->ptype_specific`). Sockets and fanout
/// groups share the lists.
fn ptype_list(net_ns_id: u64, dev: Option<u32>, matches: impl Fn(u16) -> bool) -> Vec<Hook> {
    let hook_seq = |s: &PacketSock| {
        if s.net_ns_id != net_ns_id {
            return None;
        }
        let g = s.inner.lock();
        // A fanout member's own hook is off the lists; its group's is on.
        (g.running && g.fanout.is_none() && g.bound_dev == dev && matches(g.num))
            .then_some(g.hook_seq)
    };
    let mut list: Vec<(u64, Hook)> = narf_lib::sync::snapshot_pre_reserved(
        || SKLIST.lock(),
        |socks| socks.iter().filter(|s| hook_seq(s).is_some()).count(),
        |socks, list| {
            let hooks = socks.iter().filter_map(|s| Some((hook_seq(s)?, s)));
            list.extend(hooks.map(|(seq, s)| (seq, Hook::Sock(s.clone()))));
        },
    );
    {
        let all = lock_with_room(|| FANOUTS.lock(), &mut list, |all| all.len());
        for f in all.iter() {
            if f.net_ns_id != net_ns_id || f.dev != dev || !matches(f.num) {
                continue;
            }
            let st = f.state.lock();
            if !st.arr.is_empty() {
                list.push((st.hook_seq, Hook::Group(f.clone())));
            }
        }
    }
    list.sort_by(|a, b| b.0.cmp(&a.0));
    list.into_iter().map(|(_, h)| h).collect()
}

/// Tests: the `ptype_all` walk for `ifindex` as `(group?, id)` — a fanout
/// group's id, or a socket's address.
#[doc(hidden)]
pub fn __ptype_all_order_for_test(net_ns_id: u64, ifindex: u32) -> Vec<(bool, usize)> {
    ptype_all(net_ns_id, ifindex)
        .into_iter()
        .map(|h| match h {
            Hook::Sock(s) => (false, Arc::as_ptr(&s) as usize),
            Hook::Group(f) => (true, usize::from(f.id)),
        })
        .collect()
}

/// `ptype_all` hooks for a frame on `ifindex`: the namespace's list, then the
/// device's (`__netif_receive_skb_core`, `dev_queue_xmit_nit`).
fn ptype_all(net_ns_id: u64, ifindex: u32) -> Vec<Hook> {
    let mut hooks = ptype_list(net_ns_id, None, |num| num == ETH_P_ALL);
    hooks.extend(ptype_list(net_ns_id, Some(ifindex), |num| num == ETH_P_ALL));
    hooks
}

/// mac80211 monitor ingress: no Ethernet header or protocol-stack delivery.
/// Only the generation-checked iface monitor publisher calls this function.
pub(crate) fn monitor_receive(dev: &NetIfaceSnapshot, frame: &[u8]) {
    if !dev.link_up
        || dev.hatype() != ARPHRD_IEEE80211_RADIOTAP
        || RUNNING.load(Ordering::Acquire) == 0
    {
        return;
    }
    let dev = NetDev::from_snapshot(dev);
    let skb = Skb {
        frame,
        net_off: 0,
        protocol: ETH_P_802_2,
        pkt_type: PACKET_OTHERHOST,
        vlan: None,
        hardware_ns: None,
        queue_mapping: 0,
        hash: 0,
        l4_hash: false,
        csum_unnecessary: false,
        gso_tcp: false,
    };
    // `__netif_receive_skb_core`: the `ptype_all` lists, then the
    // `ETH_P_802_2` ones (`ptype_specific` of the namespace and the device).
    let mut hooks = ptype_all(dev.net_ns_id, dev.ifindex);
    let llc = |num| num == ETH_P_802_2;
    hooks.extend(ptype_list(dev.net_ns_id, None, llc));
    hooks.extend(ptype_list(dev.net_ns_id, Some(dev.ifindex), llc));
    for hook in hooks {
        match hook {
            Hook::Sock(sock) => sock.rcv(&dev, dev.ifindex, dev.ifindex, &skb),
            Hook::Group(f) => {
                let hook_dev = f.dev.unwrap_or(dev.ifindex);
                packet_rcv_fanout(&f, &dev, dev.ifindex, hook_dev, &skb);
            }
        }
    }
}

/// Receive-side tap: `__netif_receive_skb_core` from the packet-socket
/// point of view. `dev` is the ingress device; `frame` starts at the MAC
/// header.
pub fn netif_receive(dev: &NetIfaceSnapshot, frame: &[u8]) {
    netif_receive_timestamped(dev, frame, None)
}
pub fn netif_receive_timestamped(dev: &NetIfaceSnapshot, frame: &[u8], timestamp: Option<u64>) {
    let meta = crate::RxMeta {
        timestamp_ns: timestamp,
        ..crate::RxMeta::default()
    };
    netif_receive_meta(dev, frame, &meta, None)
}

/// [`netif_receive_timestamped`] with the driver's receive metadata: a
/// hardware-stripped tag is already `skb->vlan_tci` (`skb_vlan_untag`
/// leaves it alone), the hash, checksum verdict and recorded RX queue
/// (`queue`, `skb_record_rx_queue`) ride on the skb the hooks see. The
/// receive core ([`crate::rx_core`]) runs without the stack's protocol
/// handlers.
pub fn netif_receive_meta(
    dev: &NetIfaceSnapshot,
    frame: &[u8],
    meta: &crate::RxMeta,
    queue: Option<u16>,
) {
    crate::rx_core::netif_receive_hooks(dev, frame, meta, queue);
}

/// The packet-hook view of the receive core's skb.
fn hook_skb<'a>(skb: &'a crate::rx_core::RxSkb<'_>) -> Skb<'a> {
    Skb {
        hardware_ns: skb.meta.timestamp_ns,
        frame: &skb.frame,
        net_off: skb.net_off,
        protocol: skb.protocol,
        pkt_type: skb.pkt_type,
        vlan: skb.vlan,
        queue_mapping: skb.queue.map_or(0, |q| q.wrapping_add(1)),
        hash: skb.meta.rx_hash,
        l4_hash: skb.meta.l4_hash(),
        csum_unnecessary: skb.meta.csum_unnecessary(),
        gso_tcp: skb.meta.gro_segs > 1,
    }
}

/// Whether `dev` takes part in packet-socket delivery at all: an Ethernet
/// device that is running (`enqueue_to_backlog`: a device that is not
/// running delivers nothing), with some hook registered.
fn hooks_live(dev: &NetIfaceSnapshot) -> bool {
    dev.link_layer == crate::iface::LinkLayer::Ethernet
        && RUNNING.load(Ordering::Acquire) != 0
        && dev.link_up
}

/// `__netif_receive_skb_core`'s `ptype_all` walk for one round: the
/// namespace's unbound `ETH_P_ALL` hooks, then `dev`'s own, each list newest
/// first, sockets and fanout groups interleaved as registered.
pub(crate) fn deliver_ptype_all(dev: &NetIfaceSnapshot, skb: &crate::rx_core::RxSkb<'_>) {
    if !hooks_live(dev) || skb.frame.len() < ETH_HDR_LEN {
        return;
    }
    let net_dev = NetDev::from_snapshot(dev);
    let view = hook_skb(skb);
    for hook in ptype_all(net_dev.net_ns_id, dev.ifindex) {
        match hook {
            Hook::Sock(sock) => sock.rcv(&net_dev, dev.ifindex, dev.ifindex, &view),
            Hook::Group(f) => {
                let hook_dev = f.dev.unwrap_or(dev.ifindex);
                packet_rcv_fanout(&f, &net_dev, dev.ifindex, hook_dev, &view);
            }
        }
    }
}

/// `deliver_ptype_list_skb` over the namespace's specific list (unbound
/// hooks; `ptype_base[protocol]` holds only the stack's own handlers),
/// `orig_dev->ptype_specific` and, for a frame another device took over (a
/// VLAN device), `skb->dev->ptype_specific`, each newest first. `dev` is
/// `skb->dev`, `orig` the device the frame arrived on.
///
/// `exact` (`RX_HANDLER_EXACT`'s `deliver_exact`) leaves out `ptype_base`.
/// Returns whether a hook got the frame.
pub(crate) fn deliver_ptype_base(
    dev: &NetIfaceSnapshot,
    orig: &NetIfaceSnapshot,
    skb: &crate::rx_core::RxSkb<'_>,
    exact: bool,
) -> bool {
    if !hooks_live(dev) || skb.frame.len() < ETH_HDR_LEN {
        return false;
    }
    let net_dev = NetDev::from_snapshot(dev);
    let view = hook_skb(skb);
    let protocol = skb.protocol;
    let matches = |num: u16| num == protocol && num != ETH_P_ALL;
    let ns = net_dev.net_ns_id;
    let mut hooks = if exact {
        Vec::new()
    } else {
        ptype_list(ns, None, matches)
    };
    hooks.extend(ptype_list(ns, Some(orig.ifindex), matches));
    if dev.ifindex != orig.ifindex {
        hooks.extend(ptype_list(ns, Some(dev.ifindex), matches));
    }
    let taken = !hooks.is_empty();
    for hook in hooks {
        match hook {
            Hook::Sock(sock) => {
                let hook_dev = sock.inner.lock().bound_dev.unwrap_or(dev.ifindex);
                sock.rcv(&net_dev, orig.ifindex, hook_dev, &view);
            }
            Hook::Group(f) => {
                let hook_dev = f.dev.unwrap_or(dev.ifindex);
                packet_rcv_fanout(&f, &net_dev, orig.ifindex, hook_dev, &view);
            }
        }
    }
    taken
}

/// `dev_queue_xmit_nit`: show a transmitted frame to every `ETH_P_ALL`
/// hook on `dev` as `PACKET_OUTGOING`, skipping hooks that set
/// `PACKET_IGNORE_OUTGOING` and the sending socket itself (`skb_loop_sk`).
/// `protocol` is `skb->protocol` (host order).
pub fn dev_queue_xmit_nit(
    dev: &NetIfaceSnapshot,
    frame: &[u8],
    protocol: u16,
    origin: Option<&PacketSock>,
) {
    if RUNNING.load(Ordering::Acquire) == 0 {
        return;
    }
    // Read the device's live state: callers may hold a snapshot taken long
    // before (TCP caches its egress), and a device that is down transmits
    // nothing for a tap to see.
    let Some(dev) = dev_by_index(dev.net_ns_id, dev.ifindex) else {
        return;
    };
    // A monitor's injected radiotap frame has no Ethernet header; its
    // outgoing tap sees the whole frame, as its capture does.
    let radiotap = dev.hatype == ARPHRD_IEEE80211_RADIOTAP;
    if !dev.up || !radiotap && frame.len() < ETH_HDR_LEN {
        return;
    }
    // `packet_parse_headers` / the IP stack leave the network header past
    // any in-frame VLAN tags of a VLAN-typed frame.
    let mut net_off = if radiotap { 0 } else { ETH_HDR_LEN };
    if !radiotap && eth_type_vlan(protocol) {
        let mut proto = protocol;
        while eth_type_vlan(proto) && frame.len() >= net_off + VLAN_HLEN {
            proto = u16::from_be_bytes([frame[net_off + 2], frame[net_off + 3]]);
            net_off += VLAN_HLEN;
        }
    }
    let skb = Skb {
        hardware_ns: None,
        frame,
        net_off,
        protocol,
        pkt_type: PACKET_OUTGOING,
        vlan: None,
        queue_mapping: 0,
        hash: 0,
        l4_hash: false,
        csum_unnecessary: false,
        gso_tcp: false,
    };
    // Fanout groups on `ptype_all`: `PACKET_FANOUT_FLAG_IGNORE_OUTGOING`
    // skips, and so does the sender's own group (`skb_loop_sk` →
    // `match_fanout_group`).
    let origin_group = origin.and_then(|o| o.inner.lock().fanout.clone());
    for hook in ptype_all(dev.net_ns_id, dev.ifindex) {
        match hook {
            Hook::Sock(sock) => {
                if origin.is_some_and(|o| core::ptr::eq(o, Arc::as_ptr(&sock))) {
                    continue;
                }
                if sock.inner.lock().opts.ignore_outgoing {
                    continue;
                }
                sock.rcv(&dev, dev.ifindex, dev.ifindex, &skb);
            }
            Hook::Group(f) => {
                if f.ignore_outgoing || origin_group.as_ref().is_some_and(|o| Arc::ptr_eq(o, &f)) {
                    continue;
                }
                let hook_dev = f.dev.unwrap_or(dev.ifindex);
                packet_rcv_fanout(&f, &dev, dev.ifindex, hook_dev, &skb);
            }
        }
    }
}

/// The protocol the IP stack stamps on a frame it transmits
/// (`skb->protocol`): the frame's own type field.
#[must_use]
pub fn tx_protocol(frame: &[u8]) -> u16 {
    if frame.len() < ETH_HDR_LEN {
        return 0;
    }
    u16::from_be_bytes([frame[12], frame[13]])
}

/// Device notifier events `packet_notifier` handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetdevEvent {
    Up,
    Down,
    /// The device left `net_ns_id` (`NETDEV_UNREGISTER` in that namespace).
    Unregister,
}

/// `packet_notifier` for an ordinary event whose device is still found in
/// `net_ns_id` (UP/DOWN, or unregister-before-removal).
pub fn netdev_event(net_ns_id: u64, ifindex: u32, event: NetdevEvent) {
    netdev_event_inner(net_ns_id, ifindex, event, None);
}

/// `dev_change_net_namespace` has already published the device in its new
/// namespace when it reports NETDEV_UNREGISTER to the old namespace, which knew it
/// as `old_ifindex`.  Keep a snapshot of that same device so packet_flush_mclist
/// can undo its hardware address/promiscuity references after removing
/// old-namespace memberships.
pub(crate) fn netdev_unregister_moved(
    old_net_ns_id: u64,
    old_ifindex: u32,
    moved: &NetIfaceSnapshot,
) {
    let dev = NetDev::from_snapshot(moved);
    netdev_event_inner(
        old_net_ns_id,
        old_ifindex,
        NetdevEvent::Unregister,
        Some(&dev),
    );
}

fn netdev_event_inner(
    net_ns_id: u64,
    ifindex: u32,
    event: NetdevEvent,
    cleanup_dev: Option<&NetDev>,
) {
    let live_dev = cleanup_dev
        .cloned()
        .or_else(|| dev_by_index(net_ns_id, ifindex));
    let socks: Vec<Arc<PacketSock>> = narf_lib::sync::snapshot_pre_reserved(
        || SKLIST.lock(),
        |socks| socks.len(),
        |socks, here| here.extend(socks.iter().filter(|s| s.net_ns_id == net_ns_id).cloned()),
    );
    for sock in socks {
        let mut g = sock.inner.lock();
        let removed = if event == NetdevEvent::Unregister {
            // `packet_dev_mclist_delete`: memberships on a vanished device
            // leave the socket list, then packet_dev_mc(-1) runs outside the
            // socket lock just as Linux drops its RCU read-side section first.
            let (removed, kept): (Vec<_>, Vec<_>) = g
                .mclist
                .drain(..)
                .partition(|ml| ml.ifindex == ifindex as i32);
            g.mclist = kept;
            removed
        } else {
            Vec::new()
        };
        if g.ifindex != ifindex as i32 {
            drop(g);
            if let Some(dev) = &live_dev {
                for ml in removed {
                    let _ = packet_dev_mc(dev, &ml, false);
                }
            }
            continue;
        }
        match event {
            NetdevEvent::Down | NetdevEvent::Unregister => {
                if g.running {
                    unregister_prot_hook(&mut g);
                    g.sk_err = errno::ENETDOWN;
                    sock.sync_readiness(&g);
                    sock.readiness.notify(POLL_ERR);
                }
                if event == NetdevEvent::Unregister {
                    g.ifindex = -1;
                    g.bound_dev = None;
                    g.bound_generation = None;
                }
            }
            NetdevEvent::Up => {
                if g.num != 0 {
                    register_prot_hook(&mut g);
                }
            }
        }
        drop(g);
        if let Some(dev) = &live_dev {
            for ml in removed {
                let _ = packet_dev_mc(dev, &ml, false);
            }
        }
    }
}

/// Snapshot of one packet socket for `/proc/net/raw`. The raw row format is
/// the same as TCP/UDP — local/remote address, queues — even though most
/// fields are unused for a packet socket.
#[derive(Clone, Debug)]
pub struct RawSocketSnapshot {
    pub local_addr: [u8; 4],
    pub local_port: u16,
    pub remote_addr: [u8; 4],
    pub remote_port: u16,
    /// Convention: 7=CLOSE for raw (no L4 state).
    pub state_code: u8,
    pub protocol: u8,
}

/// Snapshot every packet socket in the initial namespace.
#[must_use]
pub fn snapshot() -> Vec<RawSocketSnapshot> {
    snapshot_in(0)
}

#[must_use]
pub fn snapshot_in(net_ns_id: u64) -> Vec<RawSocketSnapshot> {
    let snapshot_of = |s: &Arc<PacketSock>| {
        let num = s.inner.lock().num;
        RawSocketSnapshot {
            local_addr: [0u8; 4],
            local_port: 0,
            remote_addr: [0u8; 4],
            remote_port: 0,
            state_code: 0x07,
            // ETH_P_ALL → 0xFF sentinel: there is no L4 protocol number.
            protocol: if num == ETH_P_ALL {
                0xFF
            } else {
                (num & 0xFF) as u8
            },
        }
    };
    narf_lib::sync::snapshot_pre_reserved(
        || SKLIST.lock(),
        |socks| socks.len(),
        |socks, listed| {
            let here = socks.iter().filter(|s| s.net_ns_id == net_ns_id);
            listed.extend(here.map(snapshot_of));
        },
    )
}

pub(crate) fn remove_namespace(net_ns_id: u64) {
    let mut removed: Vec<Arc<PacketSock>> = Vec::new();
    {
        let of_it = |sock: &&Arc<PacketSock>| sock.net_ns_id == net_ns_id;
        let mut list = lock_with_room(
            || SKLIST.lock(),
            &mut removed,
            |list| list.iter().filter(of_it).count(),
        );
        removed.extend(list.iter().filter(of_it).cloned());
        list.retain(|sock| sock.net_ns_id != net_ns_id);
    }
    for sock in removed {
        unregister_prot_hook(&mut sock.inner.lock());
    }
}

// ── transmit timestamps (`SO_TIMESTAMPING`) ─────────────────────────────

#[cfg(any(test, feature = "kernel-test"))]
pub(crate) use crate::sock_tstamp::pending_tx_timestamps;
pub use crate::sock_tstamp::{
    complete_tx_timestamp, skb_tx_timestamp, TxTstamp, SOF_TIMESTAMPING_OPT_TX_SWHW,
    SOF_TIMESTAMPING_TX_HARDWARE, SOF_TIMESTAMPING_TX_SOFTWARE,
};

/// `sock_queue_err_skb(sk, skb)` for a packet socket: the report is
/// charged to `sk_rmem_alloc` (-ENOMEM when it would reach `sk_rcvbuf`),
/// marked `PACKET_OUTGOING` (`skb_set_err_queue`) and queued on
/// `sk_error_queue`; `sk_error_report` raises POLL_ERR.
impl crate::sock_tstamp::ErrQueue for PacketSock {
    fn queue_err_skb(&self, skb: crate::sock_tstamp::TstampSkb) -> bool {
        let truesize = skb.truesize();
        {
            let mut g = self.inner.lock();
            if g.rmem + truesize >= g.rcvbuf {
                return false;
            }
            let secs = skb.tstamp_ns.div_euclid(1_000_000_000);
            let nanos = skb.tstamp_ns.rem_euclid(1_000_000_000) as u32;
            let record = PacketRecord {
                origlen: skb.data.len() as u32,
                ifindex: skb.iif,
                hatype: skb.hatype,
                pkttype: PACKET_OUTGOING,
                halen: 6,
                addr: [0; 8],
                protocol: skb.protocol,
                net_off: skb.network_offset.unwrap_or(0) as u16,
                vlan: None,
                csum_valid: false,
                gso_tcp: false,
                tstamp_secs: secs,
                tstamp_nanos: nanos,
                hardware_ns: skb.hwtstamp_ns,
                timestamp_error: Some(crate::sock_tstamp::ENOMSG as i32),
                tstamp_info: skb.tstype,
                tstamp_key: skb.ee_data,
                opt_stats: skb.opt_stats,
                dev_name: [0; 14],
                charge: truesize,
                data: skb.data,
            };
            g.rmem += truesize;
            g.timestamp_queue.push_back(record);
            self.sync_readiness(&g);
        }
        self.readiness.notify(POLL_ERR);
        crate::readiness::notify(0);
        true
    }
}

// ── PACKET_FANOUT (`fanout_add`, `packet_rcv_fanout`) ──────────────────────

/// Fanout modes (`PACKET_FANOUT_*`, include/uapi/linux/if_packet.h).
pub const PACKET_FANOUT_HASH: u8 = 0;
pub const PACKET_FANOUT_LB: u8 = 1;
pub const PACKET_FANOUT_CPU: u8 = 2;
pub const PACKET_FANOUT_ROLLOVER: u8 = 3;
pub const PACKET_FANOUT_RND: u8 = 4;
pub const PACKET_FANOUT_QM: u8 = 5;
pub const PACKET_FANOUT_CBPF: u8 = 6;
pub const PACKET_FANOUT_EBPF: u8 = 7;
/// Fanout flags (the high byte of `type_flags`).
pub const PACKET_FANOUT_FLAG_ROLLOVER: u16 = 0x1000;
pub const PACKET_FANOUT_FLAG_UNIQUEID: u16 = 0x2000;
pub const PACKET_FANOUT_FLAG_IGNORE_OUTGOING: u16 = 0x4000;
pub const PACKET_FANOUT_FLAG_DEFRAG: u16 = 0x8000;
/// `PACKET_FANOUT_MAX`.
pub const PACKET_FANOUT_MAX: u32 = 1 << 16;
/// `ROLLOVER_HLEN`: `L1_CACHE_BYTES / sizeof(u32)`.
const ROLLOVER_HLEN: usize = 16;
/// `ROOM_POW_OFF`.
const ROOM_POW_OFF: usize = 2;
const EALREADY: i32 = 114;
const ENOSPC: i32 = 28;
const ENOMEM: i32 = 12;
const EPERM: i32 = 1;

/// `struct packet_rollover`.
#[derive(Debug, Default)]
struct Rollover {
    sock: usize,
    history: [u32; ROLLOVER_HLEN],
    num: u64,
    num_huge: u64,
    num_failed: u64,
}

/// `struct packet_fanout`.
#[derive(Debug)]
pub struct Fanout {
    net_ns_id: u64,
    id: u16,
    kind: u8,
    /// `type_flags >> 8`, `UNIQUEID` dropped.
    flags: u8,
    max_num_members: u32,
    /// `prot_hook.type` (host order) and `prot_hook.dev`.
    num: u16,
    dev: Option<u32>,
    /// `prot_hook.ignore_outgoing`.
    ignore_outgoing: bool,
    rr_cur: AtomicU32,
    state: IrqSafeSpinLock<FanoutState>,
}

#[derive(Debug, Default)]
struct FanoutState {
    /// `f->arr[0 .. num_members]`: the members whose hook is registered.
    arr: TcbChunks<Weak<PacketSock>>,
    /// When `match->prot_hook` was last added to its list (the first member
    /// linking, [`next_hook_seq`]).
    hook_seq: u64,
    /// `sk_ref`: every member, linked or not.
    sk_ref: u32,
    /// `f->bpf_prog` (CBPF mode).
    prog: Option<Arc<cbpf::Program>>,
    /// `f->bpf_prog` (EBPF mode).
    ebpf: Option<Arc<dyn SkFilterProg>>,
}

impl Fanout {
    fn has_flag(&self, flag: u16) -> bool {
        self.flags & (flag >> 8) as u8 != 0
    }

    /// `__fanout_link`: the first member registers the group's hook
    /// (`dev_add_pack(&f->prot_hook)`).
    fn link(&self, me: Weak<PacketSock>) {
        let mut st = self.state.lock();
        st.arr.push(me);
        if st.arr.len() == 1 {
            st.hook_seq = next_hook_seq();
        }
    }

    /// `__fanout_unlink`: the last member moves into the hole.
    fn unlink(&self, me: &Weak<PacketSock>) {
        let mut st = self.state.lock();
        if let Some(i) = st.arr.iter().position(|w| w.ptr_eq(me)) {
            st.arr.swap_remove(i);
        }
    }
}

/// `fanout_list`.
static FANOUTS: IrqSafeSpinLock<TcbChunks<Arc<Fanout>>> = IrqSafeSpinLock::new(TcbChunks::new());
/// `fanout_next_id`.
static FANOUT_NEXT_ID: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(0);

/// `__packet_rcv_has_room` for a socket without a ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Room {
    None,
    Low,
    Normal,
}

fn rcv_room(g: &Inner, truesize: usize) -> Room {
    let rcvbuf = g.rcvbuf as isize;
    let avail = rcvbuf - g.rmem as isize - truesize as isize;
    if avail > rcvbuf >> ROOM_POW_OFF {
        Room::Normal
    } else if avail > 0 {
        Room::Low
    } else {
        Room::None
    }
}

/// `packet_rcv_has_room`: also sets or clears `PACKET_SOCK_PRESSURE`.
fn packet_rcv_has_room(po: &PacketSock, truesize: usize) -> Room {
    let mut g = po.inner.lock();
    let room = rcv_room(&g, truesize);
    g.pressure = room != Room::Normal;
    room
}

/// `get_random_u32_below`.
fn random_below(ceil: u32) -> u32 {
    if ceil <= 1 {
        return 0;
    }
    let mut b = [0u8; 4];
    crate::ip_output::get_random_bytes(&mut b);
    crate::rps::reciprocal_scale(u32::from_ne_bytes(b), ceil)
}

impl Skb<'_> {
    /// `skb_get_hash` on the hook's view (no RPS recompute stored back).
    fn get_hash(&self) -> u32 {
        if self.l4_hash && self.hash != 0 {
            return self.hash;
        }
        let rx = crate::rx_core::RxSkb {
            frame: alloc::borrow::Cow::Borrowed(self.frame),
            net_off: self.net_off,
            protocol: self.protocol,
            pkt_type: self.pkt_type,
            vlan: self.vlan,
            meta: crate::RxMeta::default(),
            queue: None,
            vlan_otherhost: false,
            priority: 0,
        };
        crate::rps::skb_get_hash(&rx).0
    }
}

/// `fanout_flow_is_huge`.
fn fanout_flow_is_huge(po: &PacketSock, skb: &Skb<'_>) -> bool {
    let rxhash = skb.get_hash();
    let victim = random_below(ROLLOVER_HLEN as u32) as usize;
    let mut g = po.inner.lock();
    let Some(r) = g.rollover.as_mut() else {
        return false;
    };
    let count = r.history.iter().filter(|h| **h == rxhash).count();
    if r.history[victim] != rxhash {
        r.history[victim] = rxhash;
    }
    count > ROLLOVER_HLEN >> 1
}

/// `fanout_demux_rollover`.
fn fanout_demux_rollover(
    arr: &[Arc<PacketSock>],
    skb: &Skb<'_>,
    idx: usize,
    try_self: bool,
    truesize: usize,
) -> usize {
    let num = arr.len();
    let po = &arr[idx];
    let mut room = Room::None;
    let mut po_skip: Option<&Arc<PacketSock>> = None;
    if try_self {
        room = packet_rcv_has_room(po, truesize);
        if room == Room::Normal || (room == Room::Low && !fanout_flow_is_huge(po, skb)) {
            return idx;
        }
        po_skip = Some(po);
    }
    let start = po.inner.lock().rollover.as_ref().map_or(0, |r| r.sock);
    let j = start.min(num - 1);
    let mut i = j;
    loop {
        let po_next = &arr[i];
        let skip = po_skip.is_some_and(|p| Arc::ptr_eq(p, po_next));
        if !skip
            && !po_next.inner.lock().pressure
            && packet_rcv_has_room(po_next, truesize) == Room::Normal
        {
            let mut g = po.inner.lock();
            if let Some(r) = g.rollover.as_mut() {
                if i != j {
                    r.sock = i;
                }
                r.num += 1;
                if room == Room::Low {
                    r.num_huge += 1;
                }
            }
            return i;
        }
        i += 1;
        if i == num {
            i = 0;
        }
        if i == j {
            break;
        }
    }
    if let Some(r) = po.inner.lock().rollover.as_mut() {
        r.num_failed += 1;
    }
    idx
}

/// `packet_rcv_fanout`: pick one member of `f` for the frame and run its
/// `packet_rcv`.
fn packet_rcv_fanout(
    f: &Arc<Fanout>,
    dev: &NetDev,
    orig_ifindex: u32,
    hook_dev: u32,
    skb: &Skb<'_>,
) {
    // Up to PACKET_FANOUT_MAX of them.
    let arr: Vec<Arc<PacketSock>> = narf_lib::sync::snapshot_pre_reserved(
        || f.state.lock(),
        |st| st.arr.len(),
        |st, arr| arr.extend(st.arr.iter().filter_map(Weak::upgrade)),
    );
    let (prog, ebpf) = {
        let st = f.state.lock();
        (st.prog.clone(), st.ebpf.clone())
    };
    let num = arr.len();
    if dev.net_ns_id != f.net_ns_id || num == 0 {
        return;
    }
    // `ip_check_defrag(net, skb, IP_DEFRAG_AF_PACKET)`.
    let whole;
    let defragged;
    let skb = if f.has_flag(PACKET_FANOUT_FLAG_DEFRAG) {
        match crate::ip_fragment::ip_check_defrag(
            dev.net_ns_id,
            &dev.name,
            skb.frame,
            skb.net_off,
            skb.protocol,
            crate::ip_fragment::DefragUser::AfPacket,
        ) {
            crate::ip_fragment::CheckDefrag::Pass => skb,
            crate::ip_fragment::CheckDefrag::Stolen => return,
            crate::ip_fragment::CheckDefrag::Whole(frame) => {
                whole = frame;
                // `skb_clear_hash`.
                defragged = Skb {
                    frame: &whole,
                    hash: 0,
                    l4_hash: false,
                    ..*skb
                };
                &defragged
            }
        }
    } else {
        skb
    };
    let truesize = skb.frame.len() + SKB_TRUESIZE_OVERHEAD;
    let n = num as u32;
    let mut idx = match f.kind {
        PACKET_FANOUT_LB => (f.rr_cur.fetch_add(1, Ordering::AcqRel).wrapping_add(1) % n) as usize,
        PACKET_FANOUT_CPU => narf_lib::percpu::current_cpu() % num,
        PACKET_FANOUT_RND => random_below(n) as usize,
        // `skb_get_queue_mapping`: the recorded RX queue + 1.
        PACKET_FANOUT_QM => usize::from(skb.queue_mapping) % num,
        PACKET_FANOUT_ROLLOVER => fanout_demux_rollover(&arr, skb, 0, false, truesize),
        // `fanout_demux_bpf`: the program sees the skb from its network
        // header, as the hook got it.
        PACKET_FANOUT_EBPF => match &ebpf {
            Some(prog) => {
                let view = SkFilterSkb {
                    data: &skb.frame[skb.net_off..],
                    protocol: skb.protocol,
                    pkt_type: skb.pkt_type,
                    ifindex: dev.ifindex,
                };
                (prog.run(&view) % n) as usize
            }
            None => 0,
        },
        PACKET_FANOUT_CBPF => match &prog {
            Some(prog) => {
                let view = cbpf::SkbView {
                    frame: skb.frame,
                    data_off: skb.net_off,
                    len: skb.frame.len() - skb.net_off,
                    mac_off: 0,
                    net_off: skb.net_off,
                    protocol: skb.protocol,
                    pkt_type: skb.pkt_type,
                    ifindex: dev.ifindex,
                    hatype: dev.hatype,
                    vlan: skb.vlan,
                    queue_mapping: skb.queue_mapping,
                    hash: skb.hash,
                };
                (cbpf::run(prog, &view) % n) as usize
            }
            None => 0,
        },
        // PACKET_FANOUT_HASH and the default: `__skb_get_hash_symmetric`.
        _ => crate::rps::reciprocal_scale(
            crate::rps::skb_get_hash_symmetric(skb.frame, skb.net_off, skb.protocol),
            n,
        ) as usize,
    };
    if f.has_flag(PACKET_FANOUT_FLAG_ROLLOVER) {
        idx = fanout_demux_rollover(&arr, skb, idx, true, truesize);
    }
    arr[idx].rcv(dev, orig_ifindex, hook_dev, skb);
}

impl PacketSock {
    /// `fanout_add` (setsockopt `PACKET_FANOUT`): join group `id` of mode
    /// and flags `type_flags`, at most `max_num_members` (0: 256) members.
    pub fn fanout_add(&self, type_flags: u16, id: u16, max_num_members: u32) -> Result<(), i32> {
        let kind = (type_flags & 0xff) as u8;
        let mut flags = (type_flags >> 8) as u8;
        let mut id = id;
        match kind {
            PACKET_FANOUT_ROLLOVER => {
                if type_flags & PACKET_FANOUT_FLAG_ROLLOVER != 0 {
                    return Err(errno::EINVAL);
                }
            }
            PACKET_FANOUT_HASH | PACKET_FANOUT_LB | PACKET_FANOUT_CPU | PACKET_FANOUT_RND
            | PACKET_FANOUT_QM | PACKET_FANOUT_CBPF | PACKET_FANOUT_EBPF => {}
            _ => return Err(errno::EINVAL),
        }
        // `fanout_mutex`.
        let mut all = FANOUTS.lock();
        if self.inner.lock().fanout.is_some() {
            return Err(EALREADY);
        }
        let rollover = (kind == PACKET_FANOUT_ROLLOVER
            || type_flags & PACKET_FANOUT_FLAG_ROLLOVER != 0)
            .then(Rollover::default);
        if type_flags & PACKET_FANOUT_FLAG_UNIQUEID != 0 {
            if id != 0 {
                return Err(errno::EINVAL);
            }
            // `fanout_find_new_id`.
            let start = FANOUT_NEXT_ID.load(Ordering::Relaxed);
            let mut candidate = start;
            loop {
                if !all
                    .iter()
                    .any(|f| f.id == candidate && f.net_ns_id == self.net_ns_id)
                {
                    id = candidate;
                    FANOUT_NEXT_ID.store(candidate.wrapping_add(1), Ordering::Relaxed);
                    break;
                }
                candidate = candidate.wrapping_add(1);
                if candidate == start {
                    return Err(ENOMEM);
                }
            }
            // "ephemeral flag for the first socket in the group: drop it".
            flags &= !((PACKET_FANOUT_FLAG_UNIQUEID >> 8) as u8);
        }
        let (num, dev) = {
            let g = self.inner.lock();
            (g.num, g.bound_dev)
        };
        let found = all
            .iter()
            .find(|f| f.id == id && f.net_ns_id == self.net_ns_id)
            .cloned();
        let created = found.is_none();
        let group = match found {
            Some(f) => {
                if f.flags != flags
                    || (max_num_members != 0 && max_num_members != f.max_num_members)
                {
                    return Err(errno::EINVAL);
                }
                f
            }
            None => {
                if max_num_members > PACKET_FANOUT_MAX {
                    return Err(errno::EINVAL);
                }
                let f = Arc::new(Fanout {
                    net_ns_id: self.net_ns_id,
                    id,
                    kind,
                    flags,
                    max_num_members: if max_num_members == 0 {
                        256
                    } else {
                        max_num_members
                    },
                    num,
                    dev,
                    ignore_outgoing: type_flags & PACKET_FANOUT_FLAG_IGNORE_OUTGOING != 0,
                    rr_cur: AtomicU32::new(0),
                    state: IrqSafeSpinLock::new(FanoutState::default()),
                });
                all.push(f.clone());
                f
            }
        };
        let mut err = errno::EINVAL;
        {
            let mut g = self.inner.lock();
            if g.num != 0 && group.kind == kind && group.num == g.num && group.dev == g.bound_dev {
                err = ENOSPC;
                let joined = {
                    let mut st = group.state.lock();
                    if st.sk_ref < group.max_num_members {
                        st.sk_ref += 1;
                        true
                    } else {
                        false
                    }
                };
                if joined {
                    g.fanout = Some(group.clone());
                    g.rollover = rollover;
                    if g.running {
                        group.link(g.me.clone());
                    }
                    err = 0;
                }
            }
        }
        if err != 0 {
            if created && group.state.lock().sk_ref == 0 {
                all.retain(|f| !Arc::ptr_eq(f, &group));
            }
            return Err(err);
        }
        Ok(())
    }

    /// `fanout_release`: leave the group; the last member removes it.
    fn fanout_release(&self) {
        let mut all = FANOUTS.lock();
        let Some(f) = self.inner.lock().fanout.take() else {
            return;
        };
        let last = {
            let mut st = f.state.lock();
            st.sk_ref = st.sk_ref.saturating_sub(1);
            st.sk_ref == 0
        };
        if last {
            all.retain(|x| !Arc::ptr_eq(x, &f));
        }
    }

    /// setsockopt `PACKET_FANOUT_DATA` for a `PACKET_FANOUT_CBPF` group
    /// (`fanout_set_data_cbpf`): the classic BPF program that picks the
    /// member. `-EINVAL` without a group or for another mode
    /// (`fanout_set_data`).
    pub fn fanout_set_data_cbpf(&self, prog: Arc<cbpf::Program>) -> Result<(), i32> {
        let f = self.inner.lock().fanout.clone().ok_or(errno::EINVAL)?;
        match f.kind {
            PACKET_FANOUT_CBPF => {
                f.state.lock().prog = Some(prog);
                Ok(())
            }
            _ => Err(errno::EINVAL),
        }
    }

    /// setsockopt `PACKET_FANOUT_DATA` for a `PACKET_FANOUT_EBPF` group
    /// (`fanout_set_data_ebpf`, after `bpf_prog_get_type(fd,
    /// BPF_PROG_TYPE_SOCKET_FILTER)`): the eBPF program that picks the
    /// member. `-EINVAL` without a group or for another mode.
    pub fn fanout_set_data_ebpf(&self, prog: Arc<dyn SkFilterProg>) -> Result<(), i32> {
        let f = self.inner.lock().fanout.clone().ok_or(errno::EINVAL)?;
        match f.kind {
            PACKET_FANOUT_EBPF => {
                f.state.lock().ebpf = Some(prog);
                Ok(())
            }
            _ => Err(errno::EINVAL),
        }
    }

    /// The group's mode, for `PACKET_FANOUT_DATA` (`None` without one).
    pub fn fanout_kind(&self) -> Option<u8> {
        self.inner.lock().fanout.as_ref().map(|f| f.kind)
    }

    /// getsockopt `PACKET_FANOUT`: `id | type << 16 | flags << 24`, 0
    /// without a group.
    pub fn fanout_info(&self) -> u32 {
        self.inner.lock().fanout.as_ref().map_or(0, |f| {
            u32::from(f.id) | u32::from(f.kind) << 16 | u32::from(f.flags) << 24
        })
    }

    /// getsockopt `PACKET_ROLLOVER_STATS`: `(tp_all, tp_huge, tp_failed)`;
    /// `-EINVAL` without rollover.
    pub fn rollover_stats(&self) -> Result<(u64, u64, u64), i32> {
        let g = self.inner.lock();
        let r = g.rollover.as_ref().ok_or(errno::EINVAL)?;
        Ok((r.num, r.num_huge, r.num_failed))
    }
}

#[allow(dead_code)]
const _: (i32, i32) = (ENOMEM, EPERM);

#[cfg(any(test, feature = "kernel-test"))]
#[path = "raw_tstamp_tests.rs"]
mod tstamp_tests;
