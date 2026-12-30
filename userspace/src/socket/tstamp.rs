// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `SO_TIMESTAMPING` for every socket family: the option itself, a send's
//! `SO_TIMESTAMPING` / `SCM_TS_OPT_ID` control messages, the error queue the
//! reports land on (`sock_queue_err_skb`, shared with the ICMP errors of
//! `ip_icmp_error` / `ip_local_error`), its receive (`ip_recv_error`,
//! `ipv6_recv_error`) and the receive-time control messages
//! (`__sock_recv_timestamp`, `tcp_recv_timestamp`).
//!
//! The protocol-independent rules live in `narf_net::sock_tstamp`; this
//! module is the socket-facing half.

use super::*;

use narf_net::sock_tstamp::{
    self as ts, Cmsg, RcvTsMode, RxSkbTstamp, SoTimestamping, SockTstamp, Sockcm, TcpTskeyBase,
    TstampSkb,
};

/// Arena-backed `ErrQueue` handle for a socket: the timestamping state
/// holds a `TcbWeak` to this, and this holds the socket weakly, so
/// neither side keeps the other alive.
pub(crate) struct SocketErrSink(TcbWeak<SocketFile>);

impl SocketErrSink {
    pub(crate) fn new(socket: TcbWeak<SocketFile>) -> Self {
        Self(socket)
    }
}

impl core::fmt::Debug for SocketErrSink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SocketErrSink").finish_non_exhaustive()
    }
}

impl ts::ErrQueue for SocketErrSink {
    fn queue_err_skb(&self, skb: TstampSkb) -> bool {
        match self.0.upgrade() {
            Some(socket) => ts::ErrQueue::queue_err_skb(socket.as_ref(), skb),
            None => false,
        }
    }
}

/// One `sk_error_queue` skb.
#[derive(Clone, Debug)]
pub(crate) enum ErrQueueEntry {
    /// An ICMP or local error (`ip_icmp_error`, `ip_local_error`).
    Ext(ExtSockError),
    /// An ICMPv6 error (`ipv6_icmp_error`).
    Ext6(super::ExtSockError6),
    /// A timestamp report (`__skb_complete_tx_timestamp`).
    Tstamp(Box<TstampSkb>),
    /// No error, and never in the queue: what a receive got in place of a datagram
    /// (`ipv6_recv_rxpmtu`).
    PathMtu(super::pmtu::Ip6MtuInfo),
}

impl ErrQueueEntry {
    /// `is_icmp_err_skb`: the errno of an entry an ICMP error made.
    fn icmp_errno(&self) -> Option<SockError> {
        match self {
            Self::Ext(e) if e.origin == super::SO_EE_ORIGIN_ICMP => {
                Some(SockError::Stack(e.errno as i32))
            }
            Self::Ext6(e) if e.origin == super::SO_EE_ORIGIN_ICMP6 => {
                Some(SockError::Stack(e.errno as i32))
            }
            _ => None,
        }
    }

    /// What the entry takes of the receive buffer (`skb->truesize`).
    pub(super) fn charge(&self) -> usize {
        match self {
            Self::Ext(e) => e.payload.len(),
            Self::Ext6(e) => e.payload.len(),
            Self::Tstamp(skb) => skb.truesize(),
            Self::PathMtu(_) => 0,
        }
    }

    /// Whether the entry comes from the error queue, which `recvmsg` says with
    /// MSG_ERRQUEUE.
    pub(crate) fn is_queued(&self) -> bool {
        !matches!(self, Self::PathMtu(_))
    }
}

/// A send's timestamping control messages, held between the `sendmsg`
/// parser and the protocol's send path (`__sock_cmsg_send`): the record
/// flags of the last `SO_TIMESTAMPING` record and the `SCM_TS_OPT_ID` key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SendTsCmsg {
    pub tsflags: Option<u32>,
    pub ts_opt_id: Option<u32>,
}

/// `sizeof(struct sockaddr_in6)`.
const SOCKADDR_IN6_LEN: usize = 28;
/// `IPV6_RECVERR` / `SOL_IPV6`.
const IPV6_RECVERR: i32 = 25;
const SOL_IPV6: i32 = 41;
/// The bound the error queue keeps to when the socket's options are locked
/// and its receive buffer size cannot be read (4 MiB).
const MAX_ERR_RMEM: usize = 4 * 1024 * 1024;
/// `IP_RECVERR` / `SOL_IP`.
const IP_RECVERR: i32 = 11;
const SOL_IP: i32 = 0;

impl SocketFile {
    /// This socket's `SO_TIMESTAMPING` state.
    pub(crate) fn sock_tstamp(&self) -> &Arc<SockTstamp> {
        &self.tstamp
    }

    /// `SOCK_RCVTSTAMP`, `SOCK_RCVTSTAMPNS`, `SOCK_TSTAMP_NEW`.
    pub(crate) fn rcv_ts_mode(&self) -> RcvTsMode {
        let o = self.options.lock();
        RcvTsMode {
            rcvtstamp: o.timestamp_enabled,
            rcvtstampns: o.timestamp_ns,
            tstamp_new: self.tstamp.tstamp_new(),
        }
    }

    /// `sk_setsockopt(SO_TIMESTAMPING_OLD | SO_TIMESTAMPING_NEW)` →
    /// `sock_set_timestamping`.
    pub(super) fn set_so_timestamping(&self, name: u32, value: &[u8]) -> SocketOpResult {
        let req = match SoTimestamping::from_optval(value) {
            Ok(r) => r,
            Err(e) => return SocketOpResult::Err(SockError::from_stack(e)),
        };
        let tcp = self.tcp_tskey_base();
        let bound = self.options.lock().bindtodevice_index;
        match self
            .tstamp
            .set_timestamping(name, req, tcp, bound, self.net_ns_id())
        {
            Ok(()) => {
                let rcvtstamp = self.options.lock().timestamp_enabled;
                self.note_rx_tstamp_interest(rcvtstamp);
                self.update_tcb(|id, _| {
                    narf_net::tcp_stack::set_rx_tstamp(
                        id,
                        self.rx_tstamp_wanted.load(Ordering::Acquire),
                    );
                });
                SocketOpResult::Ok(0)
            }
            Err(e) => SocketOpResult::Err(SockError::from_stack(e)),
        }
    }

    /// Whether the socket wants receive timestamps: `SOCK_RCVTSTAMP`
    /// (`rcvtstamp`) or `SO_TIMESTAMPING` reporting / receive flags. A kernel
    /// TCP connection learns it at its next read or option change.
    pub(super) fn note_rx_tstamp_interest(&self, rcvtstamp: bool) {
        const RX_ANY: u32 = ts::SOF_TIMESTAMPING_SOFTWARE
            | ts::SOF_TIMESTAMPING_RAW_HARDWARE
            | ts::SOF_TIMESTAMPING_RX_SOFTWARE
            | ts::SOF_TIMESTAMPING_RX_HARDWARE;
        let wanted = rcvtstamp || self.tstamp.tsflags() & RX_ANY != 0;
        self.rx_tstamp_wanted.store(wanted, Ordering::Release);
    }

    /// `sk_clone_lock` → `sock_copy`: an accepted child starts with its
    /// listener's timestamping state.
    pub(super) fn inherit_tstamp(&self, listener: &SocketFile) {
        self.tstamp.inherit_from(&listener.tstamp);
        self.rx_tstamp_wanted.store(
            listener.rx_tstamp_wanted.load(Ordering::Acquire),
            Ordering::Release,
        );
    }

    /// `sk_getsockopt(SO_TIMESTAMPING_*)`: `struct so_timestamping`.
    pub(super) fn get_so_timestamping(&self, name: u32) -> [u8; 8] {
        self.tstamp.get_timestamping(name).to_bytes()
    }

    /// What `sock_set_timestamping` reads off a TCP socket for
    /// `SOF_TIMESTAMPING_OPT_ID`: `None` for other sockets.
    fn tcp_tskey_base(&self) -> Option<TcpTskeyBase> {
        if !(matches!(self.domain, AF_INET | AF_INET6) && self.kind == SOCK_STREAM) {
            return None;
        }
        let wired = match &*self.state.lock() {
            SocketState::InetWired { tcb_id, .. } | SocketState::Inet6Wired { tcb_id, .. } => {
                Some(*tcb_id)
            }
            // A loopback stream is established; it has no sequence space,
            // so its key counts bytes from 0.
            SocketState::InetConnected { .. } | SocketState::Inet6Connected { .. } => {
                return Some(TcpTskeyBase {
                    closed_or_listen: false,
                    snd_una: self.loopback_tx_seq(),
                    write_seq: self.loopback_tx_seq(),
                });
            }
            _ => None,
        };
        Some(match wired.and_then(narf_net::tcp_stack::tskey_base) {
            Some(base) => base,
            None => TcpTskeyBase {
                closed_or_listen: true,
                ..TcpTskeyBase::default()
            },
        })
    }

    /// Bytes this loopback stream end has written (its `write_seq` with an
    /// initial sequence of 0).
    pub(crate) fn loopback_tx_seq(&self) -> u32 {
        self.loopback_tx_seq.load(Ordering::Acquire)
    }

    /// `tcp_recv_timestamp` for the read in flight: the stamps of the last
    /// segment it copied from (`tcp_update_recv_tstamps`).
    pub(crate) fn stash_tcp_recv_tstamp(&self, sw_ns: i64, hw: Option<u64>) {
        let cmsgs = ts::tcp_recv_timestamp(self.rcv_ts_mode(), self.tstamp.tsflags(), sw_ns, hw);
        let task = crate::handlers::current_task_id();
        let mut map = self.tcp_rx_tstamp.lock();
        if cmsgs.is_empty() {
            map.remove(&task);
        } else {
            map.insert(task, cmsgs);
        }
    }

    /// Take this task's `tcp_recv_timestamp` control messages.
    pub(crate) fn take_tcp_recv_tstamp(&self) -> Option<Vec<Cmsg>> {
        self.tcp_rx_tstamp
            .lock()
            .remove(&crate::handlers::current_task_id())
    }

    /// Stash this task's in-flight `sendmsg` timestamping control messages.
    pub(crate) fn stash_send_tscmsg(&self, c: SendTsCmsg) {
        self.send_tscmsg
            .lock()
            .insert(crate::handlers::current_task_id(), c);
    }

    /// Take this task's stashed timestamping control messages.
    pub(crate) fn take_send_tscmsg(&self) -> Option<SendTsCmsg> {
        self.send_tscmsg
            .lock()
            .remove(&crate::handlers::current_task_id())
    }

    /// `SCM_TS_OPT_ID` (`__sock_cmsg_send`): not on TCP, only with
    /// `SOF_TIMESTAMPING_OPT_ID` set.
    pub(crate) fn check_ts_opt_id(&self, key: u32) -> Result<(), SockError> {
        ts::parse_cmsg_ts_opt_id(&self.tstamp, &key.to_ne_bytes())
            .map(|_| ())
            .map_err(SockError::from_stack)
    }

    /// `sockcm_init(&sockc, sk)` and the send's `SO_TIMESTAMPING` /
    /// `SCM_TS_OPT_ID` control messages (`sock_cmsg_send`).
    pub(crate) fn send_sockc(&self) -> Sockcm {
        let mut sockc = Sockcm::init(&self.tstamp);
        if let Some(c) = self.take_send_tscmsg() {
            if let Some(flags) = c.tsflags {
                sockc.apply_timestamping(flags);
            }
            sockc.ts_opt_id = c.ts_opt_id;
        }
        sockc
    }

    /// Dequeue the oldest error-queue entry (`sock_dequeue_err_skb`).
    pub(crate) fn pop_err_entry(&self) -> Option<ErrQueueEntry> {
        let mut q = self.inet_err_queue.lock();
        let entry = q.pop_front()?;
        let next = q.front().and_then(ErrQueueEntry::icmp_errno);
        drop(q);
        // `sk_err` is the error at the head of the queue, and is over with the
        // last one that is read.
        if next.is_some() || entry.icmp_errno().is_some() {
            match self.kernel_tcb_id() {
                // The connection has the error of its socket.
                Some(id) => {
                    narf_net::tcp::core::set_sk_err(id, next.map_or(0, SockError::errno));
                }
                None => *self.pending_error.lock() = next,
            }
        }
        let charge = entry.charge();
        self.err_rmem.fetch_sub(
            charge.min(self.err_rmem.load(Ordering::Relaxed)),
            Ordering::AcqRel,
        );
        Some(entry)
    }

    /// `inet_recv_error` → `ip_recv_error` / `ipv6_recv_error`, minus what
    /// the recvmsg syscall does with the user buffers: copy the entry's
    /// bytes (MSG_TRUNC past `buf`), report `msg_name` where
    /// `ipv{4,6}_datagram_support_addr` holds, and stash the entry for the
    /// control messages. An empty queue is EAGAIN.
    pub(crate) fn inet_recv_error(&self, buf: &mut [u8]) -> SocketOpResult {
        let Some(entry) = self.pop_err_entry() else {
            return SocketOpResult::Err(SockError::WouldBlock);
        };
        // The bytes are what the error quotes of the datagram's payload, and
        // `msg_name` is its destination (ICMP and LOCAL origins). For a
        // timestamp report `serr->port` is 0 and the origin is TIMESTAMPING:
        // no `msg_name` (`msg_namelen` stays 0).
        let (data, peer) = match &entry {
            ErrQueueEntry::Ext(ext) => (&ext.payload[..], Some(ext.name(self.domain))),
            ErrQueueEntry::Ext6(ext) => {
                let scope = ext.scope_of(&ext.name_ip);
                let peer = make_sockaddr_in6_scoped(ext.name_ip, ext.name_port, scope);
                (&ext.payload[..], Some(peer))
            }
            ErrQueueEntry::Tstamp(skb) => (&skb.data[..], None),
            ErrQueueEntry::PathMtu(info) => (&[][..], Some(info.name())),
        };
        let full_len = data.len();
        let n = full_len.min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        let result = if n < full_len {
            SocketOpResult::ReceivedTruncated {
                copied: n,
                full_len,
                peer,
            }
        } else {
            SocketOpResult::Received { n, peer }
        };
        self.stash_err_entry(entry);
        result
    }

    /// Stash the dequeued entry for this task's `recvmsg` control messages.
    pub(crate) fn stash_err_entry(&self, e: ErrQueueEntry) {
        self.inet_err_ancillary
            .lock()
            .insert(crate::handlers::current_task_id(), e);
    }

    /// The control messages `ip_recv_error` emits for a timestamp report,
    /// in order: `sock_recv_timestamp`, then `ip_cmsg_recv` when
    /// `ipv4_datagram_support_cmsg` holds (`SOF_TIMESTAMPING_OPT_CMSG` and
    /// an `iif`) and the socket asked for IP control messages, then
    /// `IP_RECVERR` (`sock_extended_err` + offender `sockaddr_in`, the
    /// clone's source address under the same condition).
    pub(crate) fn ip_recv_error_tstamp_cmsgs(
        &self,
        skb: &TstampSkb,
        ip_cmsgs: impl FnOnce(&super::Inet4RxInfo, &mut Vec<Cmsg>),
    ) -> Vec<Cmsg> {
        let tsflags = self.tstamp.tsflags();
        let mut out = ts::sock_recv_timestamp(
            self.rcv_ts_mode(),
            tsflags,
            &RxSkbTstamp {
                tstamp_ns: skb.tstamp_ns,
                hwtstamp_ns: skb.hwtstamp_ns,
                err_queue: true,
                opt_stats: skb.opt_stats,
                pktinfo: None,
            },
            &skb.data,
        );
        let mut offender = [0u8; 16];
        if tsflags & ts::SOF_TIMESTAMPING_OPT_CMSG != 0 && skb.iif != 0 {
            if let Some((saddr, rx)) = inet4_rx_of(skb) {
                offender[..2].copy_from_slice(&(AF_INET).to_ne_bytes());
                offender[4..8].copy_from_slice(&saddr);
                // `ipv4_datagram_support_cmsg` fills `ipi_spec_dst` with the
                // clone's source.
                let spec_dst = u32::from_be_bytes(saddr);
                ip_cmsgs(&super::Inet4RxInfo { spec_dst, ..rx }, &mut out);
            }
        }
        let mut errhdr = Vec::with_capacity(32);
        errhdr.extend_from_slice(&skb.sock_extended_err());
        errhdr.extend_from_slice(&offender);
        out.push((SOL_IP, IP_RECVERR, errhdr));
        out
    }

    /// The control messages `ipv6_recv_error` emits for a timestamp report:
    /// `sock_recv_timestamp`, then — when `ip6_datagram_support_cmsg` holds
    /// (the report has an `iif`, whatever `SOF_TIMESTAMPING_OPT_CMSG`
    /// says) — the `IPV6_PKTINFO` / `IPV6_HOPLIMIT` / `IPV6_TCLASS` records
    /// the socket asked for (`ip6_datagram_recv_common_ctl` /
    /// `_specific_ctl`), those of `ip_cmsg_recv` when it went over IPv4, then
    /// `IPV6_RECVERR` with the offender `sockaddr_in6`.
    pub(crate) fn ipv6_recv_error_tstamp_cmsgs(
        &self,
        skb: &TstampSkb,
        ip_cmsgs: impl FnOnce(&super::Inet4RxInfo, &mut Vec<Cmsg>),
    ) -> Vec<Cmsg> {
        let tsflags = self.tstamp.tsflags();
        let mut out = ts::sock_recv_timestamp(
            self.rcv_ts_mode(),
            tsflags,
            &RxSkbTstamp {
                tstamp_ns: skb.tstamp_ns,
                hwtstamp_ns: skb.hwtstamp_ns,
                err_queue: true,
                opt_stats: skb.opt_stats,
                pktinfo: None,
            },
            &skb.data,
        );
        let mut offender = [0u8; SOCKADDR_IN6_LEN];
        if skb.iif != 0 {
            offender[..2].copy_from_slice(&(AF_INET6).to_ne_bytes());
            let asked = self.inet6_cmsg_options();
            if let Some(ip6) = skb.ipv6_header() {
                let mut saddr = [0u8; 16];
                saddr.copy_from_slice(&ip6[8..24]);
                let mut destination = [0u8; 16];
                destination.copy_from_slice(&ip6[24..40]);
                let payload = skb.network_offset.and_then(|at| skb.data.get(at + 40..));
                let port = payload.and_then(|payload| {
                    let l4 = narf_net::ipv6_stack::skip_extension_headers(ip6[6], payload)?;
                    let port = payload.get(l4.offset + 2..l4.offset + 4)?;
                    Some(u16::from_be_bytes([port[0], port[1]]))
                });
                let rx = super::Inet6RecvAncillary {
                    destination,
                    dport: port.unwrap_or(0),
                    ifindex: skb.iif,
                    hop_limit: i32::from(ip6[7]),
                    traffic_class: (ip6[0] & 0x0f) << 4 | ip6[1] >> 4,
                    // What is sent has no `IP6CB` flags, so its extension headers do
                    // not show.
                    headers: narf_net::rx_headers::RxHeaders::of(ip6, ip6.len(), 0),
                    ..Default::default()
                };
                let asked = super::Inet6CmsgOptions {
                    origdstaddr: asked.origdstaddr && port.is_some(),
                    ..asked
                };
                super::push_ip6_cmsgs(&mut out, &rx, asked);
                offender[8..24].copy_from_slice(&saddr);
                // `ipv6_iface_scope_id`: a link-local address names the
                // interface.
                if saddr[0] == 0xfe && saddr[1] & 0xc0 == 0x80 {
                    offender[24..28].copy_from_slice(&skb.iif.to_ne_bytes());
                }
            } else if let Some((saddr, rx)) = inet4_rx_of(skb) {
                // A v4 packet on a dual-stack socket: v4-mapped.
                if asked.pktinfo {
                    let mut info = [0u8; 20];
                    info[..16].copy_from_slice(&inet6_dgram::v4_mapped(rx.dst));
                    info[16..].copy_from_slice(&skb.iif.to_ne_bytes());
                    out.push((SOL_IPV6, 50, info.to_vec()));
                }
                let saddr = inet6_dgram::v4_mapped(u32::from_be_bytes(saddr));
                offender[8..24].copy_from_slice(&saddr);
                ip_cmsgs(&rx, &mut out);
            }
        }
        let mut errhdr = Vec::with_capacity(16 + SOCKADDR_IN6_LEN);
        errhdr.extend_from_slice(&skb.sock_extended_err());
        errhdr.extend_from_slice(&offender);
        out.push((SOL_IPV6, IPV6_RECVERR, errhdr));
        out
    }

    /// `sock_recv_timestamp` for a received datagram with software stamp
    /// `tstamp_ns`, hardware stamp `hw` and `pkt_len` bytes from its MAC
    /// header (`SCM_TIMESTAMPING_PKTINFO`), arrived on `ifindex`.
    pub(crate) fn recv_tstamp_cmsgs(
        &self,
        tstamp_ns: i64,
        hw: Option<u64>,
        ifindex: u32,
        pkt_len: u32,
    ) -> Vec<Cmsg> {
        ts::sock_recv_timestamp(
            self.rcv_ts_mode(),
            self.tstamp.tsflags(),
            &RxSkbTstamp {
                tstamp_ns,
                hwtstamp_ns: hw,
                err_queue: false,
                opt_stats: false,
                pktinfo: Some((ifindex, pkt_len)),
            },
            &[],
        )
    }
}

/// `sock_queue_err_skb(sk, skb)` for every family: a packet socket's queue
/// is the kernel half's; the others share the queue ICMP errors use. The
/// report is charged to the receive buffer (-ENOMEM once it would reach
/// `sk_rcvbuf`), then `sk_error_report` raises POLL_ERR.
impl ts::ErrQueue for SocketFile {
    fn queue_err_skb(&self, skb: TstampSkb) -> bool {
        if self.domain == AF_PACKET {
            return match self.packet_sock() {
                Some(sock) => ts::ErrQueue::queue_err_skb(sock.as_ref(), skb),
                None => false,
            };
        }
        let truesize = skb.truesize();
        // A report can come from a send made with the options locked: do not
        // wait for them. Without the receive buffer size, a fixed bound
        // stands in.
        let rcvbuf = self
            .options
            .try_lock()
            .map_or(MAX_ERR_RMEM, |o| o.rcvbuf as usize);
        {
            let mut q = self.inet_err_queue.lock();
            let rmem = self.err_rmem.load(Ordering::Acquire);
            if rmem + truesize >= rcvbuf {
                return false;
            }
            self.err_rmem.fetch_add(truesize, Ordering::AcqRel);
            q.push_back(ErrQueueEntry::Tstamp(Box::new(skb)));
        }
        // The report can arrive from a driver's completion with no socket
        // lock held, or from the sender's own transmit: take no further
        // socket lock here. The untracked wake reaches TCP and ping
        // pollers too.
        self.dgram_readiness.notify(narf_filesystem::POLL_ERR);
        narf_net::readiness::notify(0);
        true
    }
}

/// The addresses of a loopback flow, for the frame `lo` would carry.
#[derive(Clone, Copy, Debug)]
pub(crate) enum LoopbackFlow {
    /// IPv4 addresses and ports, host order.
    V4 {
        src: u32,
        sport: u16,
        dst: u32,
        dport: u16,
    },
    /// IPv6 addresses and ports.
    V6 {
        src: [u8; 16],
        sport: u16,
        dst: [u8; 16],
        dport: u16,
    },
}

/// `LOOPBACK_IFINDEX`.
const LO_IFINDEX: u32 = 1;

/// The source address of the IPv4 packet that a timestamp report has a copy
/// of, and what `ip_cmsg_recv` says of it. Its `ipi_ifindex` is the `iif` that
/// the report set.
fn inet4_rx_of(skb: &TstampSkb) -> Option<([u8; 4], super::Inet4RxInfo)> {
    let iph = skb.ipv4_header()?;
    let ihl = usize::from(iph[0] & 0xf) * 4;
    let dport = skb
        .network_offset
        .and_then(|o| skb.data.get(o + ihl + 2..o + ihl + 4))
        .map_or(0, |p| u16::from_be_bytes([p[0], p[1]]));
    let rx = super::Inet4RxInfo {
        dst: u32::from_be_bytes([iph[16], iph[17], iph[18], iph[19]]),
        dport,
        ifindex: skb.iif,
        spec_dst: 0,
        ttl: iph[8],
        tos: iph[1],
        options: Default::default(),
        gso_size: 0,
        tstamp_ns: 0,
        hwtstamp_ns: None,
        pkt_len: 0,
        frag_max: 0,
        dropcount: 0,
    };
    Some(([iph[12], iph[13], iph[14], iph[15]], rx))
}

/// The frame `loopback_xmit` sees for `payload` on `flow`: an Ethernet
/// header with `lo`'s zero addresses (`eth_header`), the IP header and the
/// transport header (`proto`: TCP with sequence `seq`, UDP, or ICMP's
/// payload as given).
pub(crate) fn loopback_frame(flow: LoopbackFlow, proto: u8, seq: u32, payload: &[u8]) -> Vec<u8> {
    let l4 = match proto {
        narf_net::pkt::IP_PROTO_TCP => {
            let mut h = alloc::vec![0u8; 20];
            h[4..8].copy_from_slice(&seq.to_be_bytes());
            h[12] = 5 << 4;
            h[13] = 0x18; // PSH | ACK
            h
        }
        narf_net::pkt::IP_PROTO_UDP => {
            let mut h = alloc::vec![0u8; 8];
            h[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
            h
        }
        _ => Vec::new(),
    };
    let (ports, ethertype, ip): ((u16, u16), u16, Vec<u8>) = match flow {
        LoopbackFlow::V4 {
            src,
            sport,
            dst,
            dport,
        } => {
            let mut ip = alloc::vec![0u8; narf_net::pkt::IPV4_HDR_LEN];
            let total = (narf_net::pkt::IPV4_HDR_LEN + l4.len() + payload.len()) as u16;
            let _ = narf_net::pkt::write_ipv4_header(
                &mut ip,
                total,
                proto,
                src.to_be_bytes(),
                dst.to_be_bytes(),
            );
            narf_net::pkt::set_ipv4_checksum(&mut ip);
            ((sport, dport), narf_net::pkt::ETHERTYPE_IPV4, ip)
        }
        LoopbackFlow::V6 {
            src,
            sport,
            dst,
            dport,
        } => {
            let mut ip = alloc::vec![0u8; 40];
            ip[0] = 6 << 4;
            ip[4..6].copy_from_slice(&((l4.len() + payload.len()) as u16).to_be_bytes());
            ip[6] = proto;
            ip[7] = 64;
            ip[8..24].copy_from_slice(&src);
            ip[24..40].copy_from_slice(&dst);
            ((sport, dport), narf_net::pkt::ETHERTYPE_IPV6, ip)
        }
    };
    let mut frame = Vec::with_capacity(14 + ip.len() + l4.len() + payload.len());
    frame.extend_from_slice(&[0u8; 12]);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(&ip);
    let l4_at = frame.len();
    frame.extend_from_slice(&l4);
    if let ((sport, dport), false) = (ports, l4.is_empty()) {
        frame[l4_at..l4_at + 2].copy_from_slice(&sport.to_be_bytes());
        frame[l4_at + 2..l4_at + 4].copy_from_slice(&dport.to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

/// The timestamps `lo` gives a frame at once: `__dev_queue_xmit`'s
/// `SCM_TSTAMP_SCHED`, then `loopback_xmit` → `skb_tx_timestamp`'s
/// `SCM_TSTAMP_SND` (no hardware timestamp).
pub(crate) fn loopback_xmit_tstamps(req: &ts::TxReq, frame: &[u8]) {
    let (protocol, net_off) = ts::frame_protocol(frame);
    let (tstamp, _) = req.frame_tstamp_on(
        frame,
        ts::DevRef {
            name: String::from("lo"),
            ifindex: LO_IFINDEX,
            hatype: narf_net::raw_sock::ARPHRD_LOOPBACK,
        },
        protocol,
        net_off,
        false,
    );
    tstamp.tstamp_sched();
    tstamp.skb_tx_timestamp();
}

/// [`loopback_xmit_tstamps`] of the IPv6 `packet`.
pub(super) fn loopback_xmit_tstamps6(req: &ts::TxReq, packet: &[u8]) {
    let mut frame = alloc::vec![0u8; 12];
    frame.extend_from_slice(&narf_net::pkt::ETHERTYPE_IPV6.to_be_bytes());
    frame.extend_from_slice(packet);
    loopback_xmit_tstamps(req, &frame);
}

impl SocketFile {
    /// A loopback TCP stream queued `payload`: `tcp_tx_timestamp` keys the
    /// send's request on its last byte, `lo` stamps the segment at once
    /// ([`loopback_xmit_tstamps`]) and the peer's stack, which acknowledges
    /// on receipt, ends it with `SCM_TSTAMP_ACK`. `end` has the statistics that go with
    /// them.
    pub(crate) fn loopback_stream_tstamps(
        &self,
        flow: LoopbackFlow,
        payload: &[u8],
        end: Option<End>,
    ) {
        let n = payload.len() as u32;
        let start = self.loopback_tx_seq.fetch_add(n, Ordering::AcqRel);
        let sockc = self.send_sockc();
        if sockc.tsflags == 0 || n == 0 {
            return;
        }
        let last = start.wrapping_add(n - 1);
        let Some(mut req) = ts::TxReq::tcp_tx_timestamp(&self.tstamp, &sockc, last) else {
            return;
        };
        req.leaves_at(narf_scheduler::narf_time::monotonic_ns());
        let ns = self.net_ns_id();
        let ttl = match (&end, flow) {
            (Some(end), _) => end.ttl_of_other(),
            (None, LoopbackFlow::V4 { .. }) => narf_net::ip_sysctl::default_ttl(ns),
            (None, LoopbackFlow::V6 { .. }) => narf_lib::sysctl::ipv6::hop_limit(ns, "lo"),
        };
        if let Some(end) = end {
            let most = self.options.lock().ext.max_pacing_rate;
            req = req.with_stats(ts::StatsFn(Arc::new(move |reported| {
                let now = narf_scheduler::narf_time::monotonic_ns();
                end.opt_stats(now, most, reported).encode()
            })));
        }
        if req.wants_tx() {
            let frame = loopback_frame(flow, narf_net::pkt::IP_PROTO_TCP, start, payload);
            loopback_xmit_tstamps(&req, &frame);
        }
        let mark = ts::TcpTsMark {
            req,
            payload: payload.to_vec(),
        };
        ts::tcp_ack_tstamp(&mark, ttl);
    }
}
