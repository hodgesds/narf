// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `SO_TIMESTAMPING`: the protocol-independent half every socket family
//! shares — the socket's flags, the send-time request a frame carries, the
//! reports that reach the socket's error queue, the receive-time control
//! messages and the PHY timestamping hooks.
//!
//! Linux 7.4 is the authority (GPL-2.0; NARF is GPL-2.0-or-later):
//!
//! | Linux                                         | here                                  |
//! |-----------------------------------------------|---------------------------------------|
//! | `sk->sk_tsflags`, `sk_tskey`, `sk_bind_phc`   | [`SockTstamp`]                        |
//! | `sock_set_timestamping` (net/core/sock.c)     | [`SockTstamp::set_timestamping`]      |
//! | `sk_getsockopt` `SO_TIMESTAMPING_*`           | [`SockTstamp::get_timestamping`]      |
//! | `sockcm_init` / `__sock_cmsg_send`            | [`Sockcm`]                            |
//! | `__sock_tx_timestamp` / `_sock_tx_timestamp`  | [`TxReq`]                             |
//! | `skb_shinfo(skb)->tx_flags` + `skb_get`       | [`TxTstamp`] on the [`crate::Frame`]  |
//! | `__skb_tstamp_tx` / `skb_tstamp_tx`           | `TxSkbClone::tstamp_tx`               |
//! | `__skb_complete_tx_timestamp`                 | `complete_report`                     |
//! | `skb_complete_tx_timestamp`                   | [`skb_complete_tx_timestamp`]         |
//! | `skb_tx_timestamp` (include/linux/skbuff.h)   | [`TxTstamp::skb_tx_timestamp`]        |
//! | `__dev_queue_xmit` `SCM_TSTAMP_SCHED`         | [`TxTstamp::tstamp_sched`]            |
//! | `sock_queue_err_skb`                          | [`ErrQueue::queue_err_skb`]           |
//! | `__sock_recv_timestamp` (net/socket.c)        | [`sock_recv_timestamp`]               |
//! | `tcp_recv_timestamp` (net/ipv4/tcp.c)         | [`tcp_recv_timestamp`]                |
//! | `tcp_get_timestamping_opt_stats`              | [`TcpOptStats::encode`]               |
//! | `skb_clone_tx_timestamp` / `skb_defer_rx_timestamp` (net/core/timestamping.c) | [`MiiTimestamper`] |
//! | `ptp_classify_raw` (net/core/ptp_classifier.c)| [`ptp_classify_raw`]                  |
//!
//! A frame's request lives exactly as long as the frame or a driver's
//! reference to it (the skb and its `skb_get`): when the last holder goes
//! without a hardware timestamp nothing is reported and nothing stays
//! pending. The skb clone a report copies is taken when the stack hands
//! the frame to the device layer — the bytes from the MAC header, as the
//! driver sees them.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering};
use narf_lib::tcb_arena::{TcbVec, TcbWeak};

use narf_lib::sync::{lock_with_spare, IrqSafeSpinLock};

// ── uapi (include/uapi/linux/net_tstamp.h, errqueue.h, asm-generic/socket.h)

/// `SOF_TIMESTAMPING_TX_HARDWARE`.
pub const SOF_TIMESTAMPING_TX_HARDWARE: u32 = 1 << 0;
/// `SOF_TIMESTAMPING_TX_SOFTWARE`.
pub const SOF_TIMESTAMPING_TX_SOFTWARE: u32 = 1 << 1;
/// `SOF_TIMESTAMPING_RX_HARDWARE`.
pub const SOF_TIMESTAMPING_RX_HARDWARE: u32 = 1 << 2;
/// `SOF_TIMESTAMPING_RX_SOFTWARE`.
pub const SOF_TIMESTAMPING_RX_SOFTWARE: u32 = 1 << 3;
/// `SOF_TIMESTAMPING_SOFTWARE`: report software timestamps.
pub const SOF_TIMESTAMPING_SOFTWARE: u32 = 1 << 4;
/// `SOF_TIMESTAMPING_SYS_HARDWARE` (ignored since Linux 3.17).
pub const SOF_TIMESTAMPING_SYS_HARDWARE: u32 = 1 << 5;
/// `SOF_TIMESTAMPING_RAW_HARDWARE`: report hardware timestamps.
pub const SOF_TIMESTAMPING_RAW_HARDWARE: u32 = 1 << 6;
/// `SOF_TIMESTAMPING_OPT_ID`.
pub const SOF_TIMESTAMPING_OPT_ID: u32 = 1 << 7;
/// `SOF_TIMESTAMPING_TX_SCHED`.
pub const SOF_TIMESTAMPING_TX_SCHED: u32 = 1 << 8;
/// `SOF_TIMESTAMPING_TX_ACK`.
pub const SOF_TIMESTAMPING_TX_ACK: u32 = 1 << 9;
/// `SOF_TIMESTAMPING_OPT_CMSG`.
pub const SOF_TIMESTAMPING_OPT_CMSG: u32 = 1 << 10;
/// `SOF_TIMESTAMPING_OPT_TSONLY`.
pub const SOF_TIMESTAMPING_OPT_TSONLY: u32 = 1 << 11;
/// `SOF_TIMESTAMPING_OPT_STATS`.
pub const SOF_TIMESTAMPING_OPT_STATS: u32 = 1 << 12;
/// `SOF_TIMESTAMPING_OPT_PKTINFO`.
pub const SOF_TIMESTAMPING_OPT_PKTINFO: u32 = 1 << 13;
/// `SOF_TIMESTAMPING_OPT_TX_SWHW`: report a software timestamp even while a
/// hardware one is in progress.
pub const SOF_TIMESTAMPING_OPT_TX_SWHW: u32 = 1 << 14;
/// `SOF_TIMESTAMPING_BIND_PHC`.
pub const SOF_TIMESTAMPING_BIND_PHC: u32 = 1 << 15;
/// `SOF_TIMESTAMPING_OPT_ID_TCP`.
pub const SOF_TIMESTAMPING_OPT_ID_TCP: u32 = 1 << 16;
/// `SOF_TIMESTAMPING_OPT_RX_FILTER`.
pub const SOF_TIMESTAMPING_OPT_RX_FILTER: u32 = 1 << 17;
/// `SOF_TIMESTAMPING_TX_COMPLETION`.
pub const SOF_TIMESTAMPING_TX_COMPLETION: u32 = 1 << 18;
/// `SOF_TIMESTAMPING_LAST`.
pub const SOF_TIMESTAMPING_LAST: u32 = SOF_TIMESTAMPING_TX_COMPLETION;
/// `SOF_TIMESTAMPING_MASK`.
pub const SOF_TIMESTAMPING_MASK: u32 = (SOF_TIMESTAMPING_LAST - 1) | SOF_TIMESTAMPING_LAST;
/// `SOF_TIMESTAMPING_TX_RECORD_MASK`: the flags a send's control message
/// may set.
pub const SOF_TIMESTAMPING_TX_RECORD_MASK: u32 = SOF_TIMESTAMPING_TX_HARDWARE
    | SOF_TIMESTAMPING_TX_SOFTWARE
    | SOF_TIMESTAMPING_TX_SCHED
    | SOF_TIMESTAMPING_TX_ACK
    | SOF_TIMESTAMPING_TX_COMPLETION;
/// `TSFLAGS_ANY` (include/net/sock.h).
pub const TSFLAGS_ANY: u32 = SOF_TIMESTAMPING_SOFTWARE | SOF_TIMESTAMPING_RAW_HARDWARE;

/// `SCM_TSTAMP_SND`: the driver passed the skb to the NIC, or the hardware.
pub const SCM_TSTAMP_SND: u32 = 0;
/// `SCM_TSTAMP_SCHED`: the data entered the packet scheduler.
pub const SCM_TSTAMP_SCHED: u32 = 1;
/// `SCM_TSTAMP_ACK`: the peer acknowledged the data.
pub const SCM_TSTAMP_ACK: u32 = 2;
/// `SCM_TSTAMP_COMPLETION`: the packet's transmit completed.
pub const SCM_TSTAMP_COMPLETION: u32 = 3;

/// `SO_EE_ORIGIN_TIMESTAMPING` (`SO_EE_ORIGIN_TXSTATUS`).
pub const SO_EE_ORIGIN_TIMESTAMPING: u8 = 4;
/// `ENOMSG`: `ee_errno` of a timestamping error-queue entry.
pub const ENOMSG: u32 = 42;

/// `SO_TIMESTAMPING_OLD` / `SCM_TIMESTAMPING`.
pub const SO_TIMESTAMPING_OLD: u32 = 37;
/// `SO_TIMESTAMPING_NEW` / `SCM_TIMESTAMPING_NEW`.
pub const SO_TIMESTAMPING_NEW: u32 = 65;
/// `SO_TIMESTAMP_OLD` / `SCM_TIMESTAMP`.
pub const SO_TIMESTAMP_OLD: u32 = 29;
/// `SO_TIMESTAMPNS_OLD` / `SCM_TIMESTAMPNS`.
pub const SO_TIMESTAMPNS_OLD: u32 = 35;
/// `SO_TIMESTAMP_NEW`.
pub const SO_TIMESTAMP_NEW: u32 = 63;
/// `SO_TIMESTAMPNS_NEW`.
pub const SO_TIMESTAMPNS_NEW: u32 = 64;
/// `SCM_TIMESTAMPING_OPT_STATS`.
pub const SCM_TIMESTAMPING_OPT_STATS: u32 = 54;
/// `SCM_TIMESTAMPING_PKTINFO`.
pub const SCM_TIMESTAMPING_PKTINFO: u32 = 58;
/// `SCM_TS_OPT_ID`.
pub const SCM_TS_OPT_ID: u32 = 81;
/// `SOL_SOCKET`.
pub const SOL_SOCKET: i32 = 1;

// `enum` in include/linux/skbuff.h.
/// `SKBTX_HW_TSTAMP_NOBPF`.
pub const SKBTX_HW_TSTAMP: u8 = 1 << 0;
/// `SKBTX_SW_TSTAMP`.
pub const SKBTX_SW_TSTAMP: u8 = 1 << 1;
/// `SKBTX_IN_PROGRESS` (kept on [`TxTstamp`], not in a request).
pub const SKBTX_IN_PROGRESS: u8 = 1 << 2;
/// `SKBTX_COMPLETION_TSTAMP`.
pub const SKBTX_COMPLETION_TSTAMP: u8 = 1 << 3;
/// `SKBTX_SCHED_TSTAMP`.
pub const SKBTX_SCHED_TSTAMP: u8 = 1 << 6;
/// `SKBTX_ANY_TSTAMP` without the BPF bit NARF has no use for.
pub const SKBTX_ANY_TSTAMP: u8 =
    SKBTX_HW_TSTAMP | SKBTX_SW_TSTAMP | SKBTX_SCHED_TSTAMP | SKBTX_COMPLETION_TSTAMP;

const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;

// ── the socket's state ──────────────────────────────────────────────

/// One `sk_error_queue` skb a timestamp produced
/// (`__skb_complete_tx_timestamp`): the clone's bytes from the MAC header
/// (none with `SOF_TIMESTAMPING_OPT_TSONLY`; the
/// `tcp_get_timestamping_opt_stats` blob with `opt_stats`), its timestamps
/// and the `sock_exterr_skb` fields. `ee_errno` is always `ENOMSG` and
/// `ee_origin` `SO_EE_ORIGIN_TIMESTAMPING`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TstampSkb {
    pub data: Vec<u8>,
    /// `skb->tstamp`: the software timestamp, CLOCK_REALTIME nanoseconds;
    /// 0 for a hardware report.
    pub tstamp_ns: i64,
    /// `skb_hwtstamps(skb)->hwtstamp`.
    pub hwtstamp_ns: Option<u64>,
    /// `ee_info`: `SCM_TSTAMP_*`.
    pub tstype: u32,
    /// `ee_data`: the key with `SOF_TIMESTAMPING_OPT_ID`, else 0.
    pub ee_data: u32,
    /// `serr->opt_stats`: `data` is the `SCM_TIMESTAMPING_OPT_STATS` blob.
    pub opt_stats: bool,
    /// `serr->header.h4.iif` (`PKTINFO_SKB_CB(skb)->ipi_ifindex`): the
    /// device the clone left on; 0 for a report without one (`OPT_TSONLY`,
    /// TCP `SCM_TSTAMP_ACK`).
    pub iif: u32,
    /// `skb->protocol` (host order) of the clone.
    pub protocol: u16,
    /// `skb_network_offset` within `data`, when `data` holds the frame.
    pub network_offset: Option<usize>,
    /// `skb->dev->type` of the device (packet sockets).
    pub hatype: u16,
}

impl TstampSkb {
    /// `skb->truesize` the error queue charges (`sock_queue_err_skb`).
    #[must_use]
    pub fn truesize(&self) -> usize {
        self.data.len() + crate::raw_sock::SKB_TRUESIZE_OVERHEAD
    }

    /// The `struct sock_extended_err` (16 bytes) the error-queue receive
    /// reports (`ee_errno` `ENOMSG`, `ee_origin`
    /// `SO_EE_ORIGIN_TIMESTAMPING`, `ee_info`, `ee_data`).
    #[must_use]
    pub fn sock_extended_err(&self) -> [u8; 16] {
        let mut ee = [0u8; 16];
        ee[..4].copy_from_slice(&ENOMSG.to_ne_bytes());
        ee[4] = SO_EE_ORIGIN_TIMESTAMPING;
        ee[8..12].copy_from_slice(&self.tstype.to_ne_bytes());
        ee[12..16].copy_from_slice(&self.ee_data.to_ne_bytes());
        ee
    }

    /// The IPv4 header of the clone (`ip_hdr(skb)`), if it carries one.
    #[must_use]
    pub fn ipv4_header(&self) -> Option<&[u8]> {
        let off = self.network_offset?;
        let h = self.data.get(off..off + crate::pkt::IPV4_HDR_LEN)?;
        (self.protocol == crate::pkt::ETHERTYPE_IPV4 && h[0] >> 4 == 4).then_some(h)
    }

    /// The IPv6 header of the clone (`ipv6_hdr(skb)`), if it carries one.
    #[must_use]
    pub fn ipv6_header(&self) -> Option<&[u8]> {
        let off = self.network_offset?;
        let h = self.data.get(off..off + 40)?;
        (self.protocol == crate::pkt::ETHERTYPE_IPV6 && h[0] >> 4 == 6).then_some(h)
    }
}

/// Where `sock_queue_err_skb` puts a report: the socket's error queue.
pub trait ErrQueue: Send + Sync {
    /// Queue `skb` on `sk_error_queue` and `sk_error_report` (POLLERR).
    /// `false` when the receive buffer cannot take it (`sock_queue_err_skb`
    /// returns -ENOMEM and the report is freed).
    fn queue_err_skb(&self, skb: TstampSkb) -> bool;
}

/// `struct so_timestamping`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SoTimestamping {
    pub flags: u32,
    pub bind_phc: i32,
}

impl SoTimestamping {
    /// `sk_setsockopt(SO_TIMESTAMPING_*)`: an `optlen` of
    /// `sizeof(struct so_timestamping)` is the struct, anything else the
    /// `int` `val` (`optlen < sizeof(int)` is -EINVAL before that).
    pub fn from_optval(value: &[u8]) -> Result<Self, i32> {
        let int = |b: &[u8]| i32::from_ne_bytes([b[0], b[1], b[2], b[3]]);
        if value.len() < 4 {
            return Err(EINVAL);
        }
        if value.len() == 8 {
            return Ok(Self {
                flags: int(&value[..4]) as u32,
                bind_phc: int(&value[4..8]),
            });
        }
        Ok(Self {
            flags: int(&value[..4]) as u32,
            bind_phc: 0,
        })
    }

    /// The 8-byte option value.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 8] {
        let mut v = [0u8; 8];
        v[..4].copy_from_slice(&self.flags.to_ne_bytes());
        v[4..].copy_from_slice(&self.bind_phc.to_ne_bytes());
        v
    }
}

/// What `sock_set_timestamping` reads off a TCP socket when
/// `SOF_TIMESTAMPING_OPT_ID` is newly enabled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpTskeyBase {
    /// `(1 << sk->sk_state) & (TCPF_CLOSE | TCPF_LISTEN)`.
    pub closed_or_listen: bool,
    /// `tcp_sk(sk)->snd_una`.
    pub snd_una: u32,
    /// `tcp_sk(sk)->write_seq`.
    pub write_seq: u32,
}

/// The `struct sock` fields `SO_TIMESTAMPING` uses: `sk_tsflags`,
/// `sk_tskey`, `sk_bind_phc` and `SOCK_TSTAMP_NEW`, with whether the socket
/// is TCP (`sk_is_tcp`), whether its opener had `CAP_NET_RAW`
/// (`skb_may_tx_timestamp`) and where its error queue is.
pub struct SockTstamp {
    tsflags: AtomicU32,
    tskey: AtomicU32,
    bind_phc: AtomicI32,
    tstamp_new: AtomicBool,
    tcp: AtomicBool,
    net_raw: bool,
    /// `sock_net(sk)`.
    net_ns_id: AtomicU64,
    sink: TcbWeak<dyn ErrQueue>,
}

impl core::fmt::Debug for SockTstamp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SockTstamp")
            .field("tsflags", &self.tsflags())
            .field("tskey", &self.tskey())
            .finish_non_exhaustive()
    }
}

impl SockTstamp {
    /// A socket's timestamping state. `tcp` is `sk_is_tcp(sk)`, `net_raw`
    /// whether the socket's opener had `CAP_NET_RAW`, `sink` its error
    /// queue.
    #[must_use]
    pub fn new(tcp: bool, net_raw: bool, sink: TcbWeak<dyn ErrQueue>) -> Self {
        Self {
            tsflags: AtomicU32::new(0),
            tskey: AtomicU32::new(0),
            bind_phc: AtomicI32::new(0),
            tstamp_new: AtomicBool::new(false),
            tcp: AtomicBool::new(tcp),
            net_raw,
            net_ns_id: AtomicU64::new(0),
            sink,
        }
    }

    /// The socket is in network namespace `net_ns_id`, and not in the initial one.
    pub fn set_net_ns(&self, net_ns_id: u64) {
        self.net_ns_id.store(net_ns_id, Ordering::Relaxed);
    }

    /// `READ_ONCE(sk->sk_tsflags)`.
    #[must_use]
    pub fn tsflags(&self) -> u32 {
        self.tsflags.load(Ordering::Acquire)
    }
    /// `atomic_read(&sk->sk_tskey)`.
    #[must_use]
    pub fn tskey(&self) -> u32 {
        self.tskey.load(Ordering::Acquire)
    }
    /// `sk->sk_bind_phc`.
    #[must_use]
    pub fn bind_phc(&self) -> i32 {
        self.bind_phc.load(Ordering::Acquire)
    }
    /// `sock_flag(sk, SOCK_TSTAMP_NEW)`: shared by `SO_TIMESTAMP{,NS}_NEW`
    /// and `SO_TIMESTAMPING_NEW`.
    #[must_use]
    pub fn tstamp_new(&self) -> bool {
        self.tstamp_new.load(Ordering::Acquire)
    }
    /// `sock_valbool_flag(sk, SOCK_TSTAMP_NEW, new)`.
    pub fn set_tstamp_new(&self, new: bool) {
        self.tstamp_new.store(new, Ordering::Release);
    }
    /// `WRITE_ONCE(sk->sk_tsflags, flags)` without `sock_set_timestamping`'s
    /// checks, for an in-kernel sender.
    pub fn store_tsflags(&self, flags: u32) {
        self.tsflags.store(flags, Ordering::Release);
    }
    /// `sk_is_tcp(sk)`.
    #[must_use]
    pub fn is_tcp(&self) -> bool {
        self.tcp.load(Ordering::Acquire)
    }
    /// The socket became (or stopped being) a TCP socket.
    pub fn set_tcp(&self, tcp: bool) {
        self.tcp.store(tcp, Ordering::Release);
    }

    /// `sock_set_timestamping(sk, optname, timestamping)`. `tcp` is what
    /// the TCP socket reports when `SOF_TIMESTAMPING_OPT_ID` is newly set
    /// (`None` for other sockets); `bound_dev` is `sk_bound_dev_if` for
    /// `SOF_TIMESTAMPING_BIND_PHC`.
    pub fn set_timestamping(
        &self,
        optname: u32,
        ts: SoTimestamping,
        tcp: Option<TcpTskeyBase>,
        bound_dev: u32,
        net_ns_id: u64,
    ) -> Result<(), i32> {
        let val = ts.flags;
        if val & !SOF_TIMESTAMPING_MASK != 0 {
            return Err(EINVAL);
        }
        if val & SOF_TIMESTAMPING_OPT_ID_TCP != 0 && val & SOF_TIMESTAMPING_OPT_ID == 0 {
            return Err(EINVAL);
        }
        if val & SOF_TIMESTAMPING_OPT_ID != 0 && self.tsflags() & SOF_TIMESTAMPING_OPT_ID == 0 {
            if self.is_tcp() {
                let tcp = tcp.unwrap_or(TcpTskeyBase {
                    closed_or_listen: true,
                    ..TcpTskeyBase::default()
                });
                if tcp.closed_or_listen {
                    return Err(EINVAL);
                }
                let base = if val & SOF_TIMESTAMPING_OPT_ID_TCP != 0 {
                    tcp.write_seq
                } else {
                    tcp.snd_una
                };
                self.tskey.store(base, Ordering::Release);
            } else {
                self.tskey.store(0, Ordering::Release);
            }
        }
        if val & SOF_TIMESTAMPING_OPT_STATS != 0 && val & SOF_TIMESTAMPING_OPT_TSONLY == 0 {
            return Err(EINVAL);
        }
        if val & SOF_TIMESTAMPING_BIND_PHC != 0 {
            sock_timestamping_bind_phc(bound_dev, net_ns_id, ts.bind_phc)?;
            self.bind_phc.store(ts.bind_phc, Ordering::Release);
        }
        self.tsflags.store(val, Ordering::Release);
        self.set_tstamp_new(optname == SO_TIMESTAMPING_NEW);
        // `sock_enable_timestamp(sk, SOCK_TIMESTAMPING_RX_SOFTWARE)` only
        // turns on the receive-timestamp static key, which NARF never turns
        // off: every received frame is stamped.
        Ok(())
    }

    /// `sk_getsockopt(SO_TIMESTAMPING_*)`: the flags and `bind_phc` when
    /// `optname` is the `_OLD` option or the socket set them through
    /// `_NEW`, zeros otherwise.
    #[must_use]
    pub fn get_timestamping(&self, optname: u32) -> SoTimestamping {
        if optname == SO_TIMESTAMPING_OLD || self.tstamp_new() {
            SoTimestamping {
                flags: self.tsflags(),
                bind_phc: self.bind_phc(),
            }
        } else {
            SoTimestamping::default()
        }
    }

    /// `skb_may_tx_timestamp(sk, tsonly)`.
    fn may_tx_timestamp(&self, tsonly: bool) -> bool {
        tsonly || self.net_raw || {
            let net_ns_id = self.net_ns_id.load(Ordering::Relaxed);
            let sysctls = narf_lib::sysctl::tcp::of(net_ns_id);
            sysctls.tstamp_allow_data.is_on()
        }
    }

    /// `sk_clone_lock` → `sock_copy`: an accepted child starts with its
    /// listener's `sk_tsflags`, `sk_tskey`, `sk_bind_phc` and
    /// `SOCK_TSTAMP_NEW`.
    pub fn inherit_from(&self, parent: &SockTstamp) {
        self.tsflags.store(parent.tsflags(), Ordering::Release);
        self.tskey.store(parent.tskey(), Ordering::Release);
        self.bind_phc.store(parent.bind_phc(), Ordering::Release);
        self.set_tstamp_new(parent.tstamp_new());
    }

    /// `atomic_inc_return(&sk->sk_tskey) - 1`.
    fn next_tskey(&self) -> u32 {
        self.tskey.fetch_add(1, Ordering::AcqRel)
    }

    /// `atomic_dec(&sk->sk_tskey)`: a send that took a key failed
    /// (`__ip_append_data`'s `hold_tskey`).
    pub fn return_tskey(&self) {
        self.tskey.fetch_sub(1, Ordering::AcqRel);
    }

    /// `sock_queue_err_skb(sk, skb)`.
    fn queue_err_skb(&self, skb: TstampSkb) -> bool {
        match self.sink.upgrade() {
            Some(sink) => sink.queue_err_skb(skb),
            None => false,
        }
    }
}

/// `sock_timestamping_bind_phc`: the socket must be bound to a device, and
/// `phc_index` must be one of that device's PTP virtual clocks
/// (`ethtool_get_phc_vclocks`). NARF has no PHC virtual clocks, so a bound
/// socket always gets -EINVAL.
fn sock_timestamping_bind_phc(bound_dev: u32, net_ns_id: u64, _phc_index: i32) -> Result<(), i32> {
    if bound_dev == 0 || crate::iface::by_index_in(net_ns_id, bound_dev).is_none() {
        // pr_err("%s: sock not bind to device\n").
        return Err(EOPNOTSUPP);
    }
    Err(EINVAL)
}

// ── a send's control messages ─────────────────────────────────────────

/// The timestamping half of `struct sockcm_cookie`: `tsflags` and the
/// `SCM_TS_OPT_ID` key (`SOCKCM_FLAG_TS_OPT_ID`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sockcm {
    pub tsflags: u32,
    pub ts_opt_id: Option<u32>,
}

impl Sockcm {
    /// `sockcm_init(sockc, sk)`: `tsflags = READ_ONCE(sk->sk_tsflags)`.
    #[must_use]
    pub fn init(sk: &SockTstamp) -> Self {
        Self {
            tsflags: sk.tsflags(),
            ts_opt_id: None,
        }
    }

    /// `__sock_cmsg_send` for `SO_TIMESTAMPING_OLD` / `_NEW`: `data` is the
    /// control message's payload, which must be one `u32` of
    /// `SOF_TIMESTAMPING_TX_RECORD_MASK` bits. It replaces the socket's
    /// record flags for this send.
    pub fn cmsg_timestamping(&mut self, data: &[u8]) -> Result<(), i32> {
        let flags = parse_cmsg_timestamping(data)?;
        self.apply_timestamping(flags);
        Ok(())
    }

    /// Apply flags [`parse_cmsg_timestamping`] accepted.
    pub fn apply_timestamping(&mut self, flags: u32) {
        self.tsflags &= !SOF_TIMESTAMPING_TX_RECORD_MASK;
        self.tsflags |= flags;
    }

    /// `__sock_cmsg_send` for `SCM_TS_OPT_ID`.
    pub fn cmsg_ts_opt_id(&mut self, sk: &SockTstamp, data: &[u8]) -> Result<(), i32> {
        let key = parse_cmsg_ts_opt_id(sk, data)?;
        self.ts_opt_id = Some(key);
        Ok(())
    }
}

/// `__sock_cmsg_send` `SO_TIMESTAMPING_*`: `cmsg_len == CMSG_LEN(4)` and
/// only record flags.
pub fn parse_cmsg_timestamping(data: &[u8]) -> Result<u32, i32> {
    if data.len() != 4 {
        return Err(EINVAL);
    }
    let flags = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
    if flags & !SOF_TIMESTAMPING_TX_RECORD_MASK != 0 {
        return Err(EINVAL);
    }
    Ok(flags)
}

/// `__sock_cmsg_send` `SCM_TS_OPT_ID`: not on TCP, only with
/// `SOF_TIMESTAMPING_OPT_ID` set on the socket, one `u32`.
pub fn parse_cmsg_ts_opt_id(sk: &SockTstamp, data: &[u8]) -> Result<u32, i32> {
    if sk.is_tcp() {
        return Err(EINVAL);
    }
    if sk.tsflags() & SOF_TIMESTAMPING_OPT_ID == 0 {
        return Err(EINVAL);
    }
    if data.len() != 4 {
        return Err(EINVAL);
    }
    Ok(u32::from_ne_bytes([data[0], data[1], data[2], data[3]]))
}

/// `__sock_tx_timestamp(tsflags, &tx_flags)`.
#[must_use]
pub fn sock_tx_flags(tsflags: u32) -> u8 {
    let mut flags = 0;
    if tsflags & SOF_TIMESTAMPING_TX_HARDWARE != 0 {
        flags |= SKBTX_HW_TSTAMP;
    }
    if tsflags & SOF_TIMESTAMPING_TX_SOFTWARE != 0 {
        flags |= SKBTX_SW_TSTAMP;
    }
    if tsflags & SOF_TIMESTAMPING_TX_SCHED != 0 {
        flags |= SKBTX_SCHED_TSTAMP;
    }
    if tsflags & SOF_TIMESTAMPING_TX_COMPLETION != 0 {
        flags |= SKBTX_COMPLETION_TSTAMP;
    }
    flags
}

// ── a send's request ────────────────────────────────────────────────

/// What the statistics of a report say of its packets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reported {
    /// `orig_skb->skb_mstamp_ns`: when the segment was to leave, by `CLOCK_MONOTONIC`.
    pub edt_ns: u64,
    /// `tcp_skb_ttl_or_hop_limit(ack_skb)`: what the ACK had left, in the report about it.
    pub ack_ttl: Option<u8>,
}

/// `tcp_get_timestamping_opt_stats(sk, orig_skb, ack_skb)`: the blob a TCP socket's
/// `SOF_TIMESTAMPING_OPT_STATS` report carries, read when the report is
/// made.
#[derive(Clone)]
pub struct StatsFn(pub Arc<dyn Fn(Reported) -> Vec<u8> + Send + Sync>);

impl core::fmt::Debug for StatsFn {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("StatsFn")
    }
}

/// One send's timestamp request: `skb->sk` and the `tx_flags` / `tskey`
/// the sender sets in the first skb's `skb_shared_info`
/// (`_sock_tx_timestamp`, `__ip_append_data`, `tcp_tx_timestamp`), plus
/// TCP's `TCP_SKB_CB(skb)->txstamp_ack` and its statistics source.
#[derive(Clone, Debug)]
pub struct TxReq {
    sk: Arc<SockTstamp>,
    tx_flags: u8,
    ack: bool,
    tskey: u32,
    stats: Option<StatsFn>,
    /// `skb->skb_mstamp_ns` of the last transmission.
    edt_ns: u64,
}

impl TxReq {
    /// `skb_setup_tx_timestamp(skb, sockc)` → `_sock_tx_timestamp(sk,
    /// sockc, &tx_flags, &tskey)` (packet sockets, raw `IP_HDRINCL`): the
    /// key is taken with `SOF_TIMESTAMPING_OPT_ID` and any record flag.
    /// `None` when the send asked for nothing.
    #[must_use]
    pub fn sock_tx_timestamp(sk: &Arc<SockTstamp>, sockc: &Sockcm) -> Option<Self> {
        let tsflags = sockc.tsflags;
        if tsflags == 0 {
            return None;
        }
        let tx_flags = sock_tx_flags(tsflags);
        let mut tskey = 0;
        if tsflags & SOF_TIMESTAMPING_OPT_ID != 0 && tsflags & SOF_TIMESTAMPING_TX_RECORD_MASK != 0
        {
            tskey = match sockc.ts_opt_id {
                Some(key) => key,
                None => sk.next_tskey(),
            };
        }
        (tx_flags != 0).then(|| Self {
            sk: sk.clone(),
            tx_flags,
            ack: false,
            tskey,
            stats: None,
            edt_ns: 0,
        })
    }

    /// `ip_setup_cork` → `sock_tx_timestamp(sk, &ipc->sockc,
    /// &cork->tx_flags)`, then `__ip_append_data` / `__ip6_append_data`:
    /// with any timestamp flag and the socket's `SOF_TIMESTAMPING_OPT_ID`,
    /// the key is the `SCM_TS_OPT_ID` one or the next `sk_tskey` (UDP,
    /// ICMP, raw sockets). The caller returns a held key with
    /// [`Self::abort`] if the append then fails.
    #[must_use]
    pub fn ip_append(sk: &Arc<SockTstamp>, sockc: &Sockcm) -> Option<Self> {
        let tx_flags = sock_tx_flags(sockc.tsflags);
        if tx_flags & SKBTX_ANY_TSTAMP == 0 {
            return None;
        }
        let mut tskey = 0;
        if sk.tsflags() & SOF_TIMESTAMPING_OPT_ID != 0 {
            tskey = match sockc.ts_opt_id {
                Some(key) => key,
                None => sk.next_tskey(),
            };
        }
        Some(Self {
            sk: sk.clone(),
            tx_flags,
            ack: false,
            tskey,
            stats: None,
            edt_ns: 0,
        })
    }

    /// `tcp_tx_timestamp(sk, sockc)` for the skb holding sequence `seq` ..
    /// `end_seq` (the last one this `sendmsg` wrote): `tx_flags` from the
    /// cookie, `txstamp_ack` with `SOF_TIMESTAMPING_TX_ACK`, and
    /// `tskey = seq + len - 1` with any record flag.
    #[must_use]
    pub fn tcp_tx_timestamp(
        sk: &Arc<SockTstamp>,
        sockc: &Sockcm,
        last_byte_seq: u32,
    ) -> Option<Self> {
        let tsflags = sockc.tsflags;
        if tsflags == 0 {
            return None;
        }
        let tx_flags = sock_tx_flags(tsflags);
        let ack = tsflags & SOF_TIMESTAMPING_TX_ACK != 0;
        if tx_flags == 0 && !ack {
            return None;
        }
        let tskey = if tsflags & SOF_TIMESTAMPING_TX_RECORD_MASK != 0 {
            last_byte_seq
        } else {
            0
        };
        Some(Self {
            sk: sk.clone(),
            tx_flags,
            ack,
            tskey,
            stats: None,
            edt_ns: 0,
        })
    }

    /// The connection's `tcp_get_timestamping_opt_stats`.
    #[must_use]
    pub fn with_stats(mut self, stats: StatsFn) -> Self {
        self.stats = Some(stats);
        self
    }

    /// `skb_set_delivery_time`: the segment is to leave at `edt_ns`.
    pub fn leaves_at(&mut self, edt_ns: u64) {
        self.edt_ns = edt_ns;
    }

    /// Two requests on one skb (`tcp_tx_timestamp` on a tail skb that
    /// already carries one): the flags add up, the key is the newer one.
    pub fn merge(&mut self, newer: &Self) {
        self.tx_flags |= newer.tx_flags;
        self.ack |= newer.ack;
        self.tskey = newer.tskey;
    }

    /// The `__ip_append_data` failure path: give back a key the request
    /// took from `sk_tskey` (not an `SCM_TS_OPT_ID` one).
    pub fn abort(self, sockc: &Sockcm) {
        if self.sk.tsflags() & SOF_TIMESTAMPING_OPT_ID != 0 && sockc.ts_opt_id.is_none() {
            self.sk.return_tskey();
        }
    }

    /// `skb_shinfo(skb)->tskey`.
    #[must_use]
    pub fn tskey(&self) -> u32 {
        self.tskey
    }
    /// `skb_shinfo(skb)->tx_flags & SKBTX_HW_TSTAMP`.
    #[must_use]
    pub fn wants_hw(&self) -> bool {
        self.tx_flags & SKBTX_HW_TSTAMP != 0
    }
    /// `TCP_SKB_CB(skb)->txstamp_ack & TSTAMP_ACK_SK`.
    #[must_use]
    pub fn wants_ack(&self) -> bool {
        self.ack
    }
    /// Any timestamp a transmission of the skb produces.
    #[must_use]
    pub fn wants_tx(&self) -> bool {
        self.tx_flags & SKBTX_ANY_TSTAMP != 0
    }
    /// The socket.
    #[must_use]
    pub fn sk(&self) -> &Arc<SockTstamp> {
        &self.sk
    }

    /// The request a frame of `frame` bytes leaving on `dev` carries:
    /// the skb clone a report copies and, with `SKBTX_HW_TSTAMP` on a device
    /// whose owned-frame hook takes timing, the cookie the driver's hardware
    /// timestamp names (`hw`). `protocol` is `skb->protocol` (host order),
    /// `network_offset` where its network header starts.
    #[must_use]
    pub fn frame_tstamp(
        &self,
        frame: &[u8],
        dev: &crate::iface::NetIfaceSnapshot,
        protocol: u16,
        network_offset: Option<usize>,
    ) -> (Arc<TxTstamp>, Option<u64>) {
        let hw = self.wants_hw() && dev.takes_tx_timing();
        // A device without a link header has none to show.
        let start = match network_offset {
            Some(at) if !dev.dev_type.has_header && at <= frame.len() => at,
            _ => 0,
        };
        self.frame_tstamp_on(
            &frame[start..],
            DevRef {
                name: dev.name.clone(),
                ifindex: dev.ifindex,
                hatype: dev.hatype(),
            },
            protocol,
            network_offset.map(|at| at - start),
            hw,
        )
    }

    /// [`Self::frame_tstamp`] with the device's identity given directly,
    /// for a frame that leaves without a snapshot (loopback); `hw` decides
    /// whether a cookie is registered.
    #[must_use]
    pub fn frame_tstamp_on(
        &self,
        frame: &[u8],
        dev: DevRef,
        protocol: u16,
        network_offset: Option<usize>,
        hw: bool,
    ) -> (Arc<TxTstamp>, Option<u64>) {
        // A socket that wants timestamps only never reads the bytes: the
        // copy is skipped (Linux decides at report time; changing
        // `OPT_TSONLY` while a frame is in flight is the only difference).
        let data = if self.sk.tsflags() & SOF_TIMESTAMPING_OPT_TSONLY != 0 {
            Vec::new()
        } else {
            frame.to_vec()
        };
        let clone = Arc::new(TxSkbClone {
            sk: self.sk.clone(),
            tx_flags: self.tx_flags,
            tskey: self.tskey,
            stats: self.stats.clone(),
            reported: Reported {
                edt_ns: self.edt_ns,
                ack_ttl: None,
            },
            data,
            ifindex: dev.ifindex,
            hatype: dev.hatype,
            protocol,
            network_offset,
            dev_name: dev.name,
        });
        let cookie = NEXT_TIMESTAMP.fetch_add(1, Ordering::Relaxed);
        let hw = hw && {
            let mut pending = lock_with_spare(|| TX_TIMESTAMPS.lock(), 1);
            if pending.len() < TX_TIMESTAMPS_MAX {
                pending.push((cookie, clone.clone()));
                true
            } else {
                // `adapter->tx_hwtstamp_skipped`: the frame leaves without
                // a hardware timestamp.
                false
            }
        };
        let tstamp = Arc::new(TxTstamp {
            cookie,
            skb: clone,
            hw,
            in_progress: AtomicBool::new(false),
            kept: AtomicBool::new(false),
            sw_done: AtomicBool::new(false),
        });
        (tstamp, hw.then_some(cookie))
    }
}

/// `skb->protocol` and `skb_network_offset` of an Ethernet frame the stack
/// built: the EtherType after the MAC addresses (and one 802.1Q tag).
#[must_use]
pub fn frame_protocol(frame: &[u8]) -> (u16, Option<usize>) {
    let at = |i: usize| {
        frame
            .get(i..i + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
    };
    match at(12) {
        Some(0x8100) => (at(16).unwrap_or(0), Some(crate::pkt::ETH_HDR_LEN + 4)),
        Some(p) => (p, Some(crate::pkt::ETH_HDR_LEN)),
        None => (0, None),
    }
}

/// Put `req` on an owned `frame` leaving on `dev`: the request it carries
/// (`skb_shinfo(skb)->tx_flags`) and, for a hardware timestamp the device
/// can take, the cookie in its [`crate::TxTiming`].
pub fn attach_tstamp(dev: &crate::iface::NetIfaceSnapshot, frame: &mut crate::Frame, req: &TxReq) {
    let (protocol, net_off) = frame_protocol(frame.payload());
    let (tstamp, cookie) = req.frame_tstamp(frame.payload(), dev, protocol, net_off);
    frame.set_tx_tstamp(tstamp);
    if let Some(cookie) = cookie {
        let mut timing = frame.tx_timing();
        timing.timestamp_cookie = Some(cookie);
        frame.set_tx_timing(timing);
    }
}

/// An owned frame holding `bytes` and carrying `req` ([`attach_tstamp`]):
/// a send with a timestamp request leaves as an owned frame, the skb a
/// driver can keep. `None` when no buffer is free.
#[must_use]
pub fn tstamp_frame(
    dev: &crate::iface::NetIfaceSnapshot,
    bytes: &[u8],
    req: &TxReq,
) -> Option<crate::Frame> {
    let mut buffer =
        narf_io::alloc_staging(bytes.len().max(1), narf_lib::id::DomainId::DRIVER_0).ok()?;
    buffer.as_mut_slice()[..bytes.len()].copy_from_slice(bytes);
    let mut frame = crate::Frame::new(buffer, bytes.len() as u32);
    attach_tstamp(dev, &mut frame, req);
    Some(frame)
}

/// `dev_queue_xmit` for a frame the stack built in memory, with the send's
/// timestamp request: the frame leaves owned ([`tstamp_frame`]); without a
/// request, or without a buffer, as the lent bytes it is.
pub fn xmit_tstamped(
    dev: &crate::iface::NetIfaceSnapshot,
    bytes: &[u8],
    meta: crate::TxMeta,
    info: crate::iface::TxSkbInfo,
    req: Option<&TxReq>,
) -> Result<(), ()> {
    if let Some(frame) = req.and_then(|r| tstamp_frame(dev, bytes, r)) {
        return dev.xmit_frame_info(frame, meta, info);
    }
    dev.xmit_meta_info(bytes, meta, info)
}

/// [`xmit_tstamped`] for a frame built in a [`crate::iface::TxBuf`]: a pool
/// frame carries the request where it lies, a memory one leaves owned.
pub(crate) fn xmit_buf_tstamped(
    dev: &crate::iface::NetIfaceSnapshot,
    buf: crate::iface::TxBuf,
    meta: crate::TxMeta,
    info: crate::iface::TxSkbInfo,
    req: Option<&TxReq>,
) -> Result<(), ()> {
    match (buf, req) {
        (crate::iface::TxBuf::Pool(mut f), Some(req)) => {
            attach_tstamp(dev, &mut f, req);
            dev.xmit_frame_info(f, meta, info)
        }
        (crate::iface::TxBuf::Mem(v), Some(req)) => xmit_tstamped(dev, &v, meta, info, Some(req)),
        (buf, None) => buf.xmit(dev, meta, info),
    }
}

/// A device a report names: `skb->dev`'s name, `ifindex` and `type`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DevRef {
    pub name: String,
    pub ifindex: u32,
    pub hatype: u16,
}

/// The skb a report clones (`skb_clone_sk`): the frame from its MAC header,
/// its device, `skb->sk` and the shinfo `tx_flags` / `tskey`.
#[derive(Debug)]
pub struct TxSkbClone {
    sk: Arc<SockTstamp>,
    tx_flags: u8,
    tskey: u32,
    stats: Option<StatsFn>,
    reported: Reported,
    data: Vec<u8>,
    dev_name: String,
    ifindex: u32,
    hatype: u16,
    protocol: u16,
    network_offset: Option<usize>,
}

impl TxSkbClone {
    /// `skb_tstamp_tx_report_so_timestamping(skb, hwtstamps, tstype)`.
    fn report_so_timestamping(&self, hw: bool, ack: bool, tstype: u32) -> bool {
        match tstype {
            SCM_TSTAMP_SCHED => self.tx_flags & SKBTX_SCHED_TSTAMP != 0,
            SCM_TSTAMP_SND => {
                self.tx_flags & if hw { SKBTX_HW_TSTAMP } else { SKBTX_SW_TSTAMP } != 0
            }
            SCM_TSTAMP_ACK => ack,
            SCM_TSTAMP_COMPLETION => self.tx_flags & SKBTX_COMPLETION_TSTAMP != 0,
            _ => false,
        }
    }

    /// `__skb_tstamp_tx(orig_skb, ack_skb, hwtstamps, sk, tstype)`.
    /// `in_progress` is `SKBTX_IN_PROGRESS`, `ack` TCP's `txstamp_ack`;
    /// a TCP socket's `SOF_TIMESTAMPING_OPT_STATS` report carries the
    /// connection's `tcp_get_timestamping_opt_stats` blob.
    fn tstamp_tx(&self, in_progress: bool, ack: bool, hw: Option<u64>, tstype: u32) {
        if !self.report_so_timestamping(hw.is_some(), ack, tstype) {
            return;
        }
        let tsflags = self.sk.tsflags();
        if hw.is_none() && tsflags & SOF_TIMESTAMPING_OPT_TX_SWHW == 0 && in_progress {
            return;
        }
        let tsonly = tsflags & SOF_TIMESTAMPING_OPT_TSONLY != 0;
        if !self.sk.may_tx_timestamp(tsonly) {
            return;
        }
        let mut opt_stats = false;
        let mut skb = if tsonly {
            // `alloc_skb(0)`: no device, no headers.
            let data = match &self.stats {
                Some(stats) if tsflags & SOF_TIMESTAMPING_OPT_STATS != 0 && self.sk.is_tcp() => {
                    opt_stats = true;
                    (stats.0)(self.reported)
                }
                _ => Vec::new(),
            };
            TstampSkb {
                data,
                protocol: 0,
                ..TstampSkb::default()
            }
        } else {
            // `skb_clone(orig_skb)`.
            TstampSkb {
                data: self.data.clone(),
                iif: self.ifindex,
                protocol: self.protocol,
                network_offset: self.network_offset,
                hatype: self.hatype,
                ..TstampSkb::default()
            }
        };
        match hw {
            Some(ns) => skb.hwtstamp_ns = Some(ns),
            None => skb.tstamp_ns = now_real_ns(),
        }
        complete_report(&self.sk, skb, self.tskey, tstype, opt_stats);
    }
}

/// `__skb_complete_tx_timestamp(skb, sk, tstype, opt_stats)`: the
/// extended-error fields, then `sock_queue_err_skb`.
fn complete_report(sk: &SockTstamp, mut skb: TstampSkb, tskey: u32, tstype: u32, opt_stats: bool) {
    skb.tstype = tstype;
    skb.opt_stats = opt_stats;
    if sk.tsflags() & SOF_TIMESTAMPING_OPT_ID != 0 {
        skb.ee_data = tskey;
        if sk.is_tcp() {
            skb.ee_data = skb.ee_data.wrapping_sub(sk.tskey());
        }
    }
    let _ = sk.queue_err_skb(skb);
}

/// `ktime_get_real()` in nanoseconds (`__net_timestamp`).
#[must_use]
pub fn now_real_ns() -> i64 {
    let now = narf_scheduler::narf_time::now_wall();
    now.secs
        .saturating_mul(1_000_000_000)
        .saturating_add(i64::from(now.nanos))
}

static NEXT_TIMESTAMP: AtomicU64 = AtomicU64::new(1 << 63);
/// Requests whose driver may name them by cookie: `(cookie, clone)`.
static TX_TIMESTAMPS: IrqSafeSpinLock<TcbVec<(u64, Arc<TxSkbClone>)>> =
    IrqSafeSpinLock::new(TcbVec::new());
/// Hardware requests in flight at once (frames in rings and qdiscs).
const TX_TIMESTAMPS_MAX: usize = 1024;

fn cancel_tx_timestamp(cookie: u64) {
    TX_TIMESTAMPS.lock().retain(|(c, _)| *c != cookie);
}

/// Requests waiting for a frame to be stamped or freed.
#[cfg(any(test, feature = "kernel-test"))]
pub(crate) fn pending_tx_timestamps() -> usize {
    TX_TIMESTAMPS.lock().len()
}

/// Drop every pending request of `sk` (the socket is gone: Linux's skbs
/// would report to a dead socket nobody reads).
pub fn forget_socket(sk: &Arc<SockTstamp>) {
    TX_TIMESTAMPS
        .lock()
        .retain(|(_, c)| !Arc::ptr_eq(&c.sk, sk));
}

/// A frame's transmit-timestamp request: the `SKBTX_*` flags
/// `sock_tx_timestamp` set on the skb, with the skb's own lifetime. The
/// pending error-queue report lives exactly as long as some holder does —
/// the frame, or a driver that took a reference for the hardware timestamp
/// (Linux `skb_get`). When the last one goes without a hardware timestamp
/// nothing is reported and nothing stays pending, as when Linux frees the
/// skb (a driver that never stamps it, a frame that left on a non-PTP ring,
/// a timeout). A driver that delivers the timestamp by cookie after freeing
/// the frame calls [`Self::keep`].
#[derive(Debug)]
pub struct TxTstamp {
    cookie: u64,
    skb: Arc<TxSkbClone>,
    /// A cookie was registered (`SKBTX_HW_TSTAMP` on a capable device).
    hw: bool,
    /// `SKBTX_IN_PROGRESS`: a driver took the frame for a hardware
    /// timestamp.
    in_progress: AtomicBool,
    /// The driver completes the cookie itself after the frame is gone.
    kept: AtomicBool,
    /// `skb_tx_timestamp` ran for this skb.
    sw_done: AtomicBool,
}

impl TxTstamp {
    /// The cookie [`complete_tx_timestamp`] matches.
    #[must_use]
    pub fn cookie(&self) -> u64 {
        self.cookie
    }
    /// `skb_shinfo(skb)->tx_flags |= SKBTX_IN_PROGRESS`: the driver will
    /// produce the hardware timestamp. A software timestamp taken after
    /// this is suppressed unless the socket set
    /// `SOF_TIMESTAMPING_OPT_TX_SWHW` (`__skb_tstamp_tx`).
    pub fn set_in_progress(&self) {
        self.in_progress.store(true, Ordering::Release);
    }
    /// The driver reports this cookie itself through
    /// [`complete_tx_timestamp`] — a timestamp or an error — after it has
    /// freed the frame: the request then outlives the frame until it does.
    pub fn keep(&self) {
        self.kept.store(true, Ordering::Release);
    }
    /// The frame asks for a hardware timestamp (`SKBTX_HW_TSTAMP`).
    #[must_use]
    pub fn wants_hw(&self) -> bool {
        self.hw
    }

    /// `skb_tx_timestamp(skb)`: `skb_clone_tx_timestamp` (a PHY
    /// timestamper's clone), then, with `SKBTX_SW_TSTAMP`,
    /// `skb_tstamp_tx(skb, NULL)` → `__skb_tstamp_tx` for `SCM_TSTAMP_SND`:
    /// the sender's error queue gets the frame stamped now
    /// (`__net_timestamp`), unless a hardware timestamp is in progress and
    /// the socket did not ask for both.
    pub fn skb_tx_timestamp(&self) {
        let _stack = crate::crossing::into_stack();
        self.sw_done.store(true, Ordering::Release);
        skb_clone_tx_timestamp(&self.skb);
        if self.skb.tx_flags & SKBTX_SW_TSTAMP != 0 {
            self.skb.tstamp_tx(
                self.in_progress.load(Ordering::Acquire),
                false,
                None,
                SCM_TSTAMP_SND,
            );
        }
    }

    /// The device layer handed the frame to a driver whose hook accepted
    /// it: the driver's `skb_tx_timestamp` call, for a driver that does
    /// not make it (its hook only copies or only queues the frame). A
    /// driver that did is not stamped twice.
    pub fn tx_handed_off(&self) {
        if !self.sw_done.load(Ordering::Acquire) {
            self.skb_tx_timestamp();
        }
    }

    /// `__dev_queue_xmit`: with `SKBTX_SCHED_TSTAMP`,
    /// `__skb_tstamp_tx(skb, NULL, NULL, skb->sk, SCM_TSTAMP_SCHED)`
    /// before the qdisc.
    pub fn tstamp_sched(&self) {
        if self.skb.tx_flags & SKBTX_SCHED_TSTAMP != 0 {
            self.skb.tstamp_tx(false, false, None, SCM_TSTAMP_SCHED);
        }
    }
}

impl Drop for TxTstamp {
    fn drop(&mut self) {
        if self.hw && !self.kept.load(Ordering::Acquire) {
            cancel_tx_timestamp(self.cookie);
        }
    }
}

/// `skb_tx_timestamp(skb)` for a driver: the frame's timestamps, if its
/// sender asked for any ([`TxTstamp::skb_tx_timestamp`]).
pub fn skb_tx_timestamp(frame: &crate::Frame) {
    if let Some(tstamp) = frame.tx_tstamp() {
        tstamp.skb_tx_timestamp();
    }
}

/// `__dev_queue_xmit`'s `SCM_TSTAMP_SCHED` for a frame entering the
/// device layer ([`TxTstamp::tstamp_sched`]).
pub fn tstamp_sched(frame: &crate::Frame) {
    if let Some(tstamp) = frame.tx_tstamp() {
        tstamp.tstamp_sched();
    }
}

/// `skb_tstamp_tx(skb, &hwtstamps)` from a driver that names the skb by
/// cookie: `event` (`nanoseconds`, or an `error`) for the request `cookie`
/// on device `name`. A timestamp reaches the socket's error queue
/// (`__skb_tstamp_tx` for `SCM_TSTAMP_SND` with `skb_hwtstamps`); an error
/// frees the request without a report, as a Linux driver frees the skb it
/// could not stamp (`igc_ptp_tx_timeout`, `aq_ptp_skb_ring_clean`).
/// Returns whether the cookie named a request; unmatched cookies remain
/// available to native users of the NIC timestamp API.
pub fn complete_tx_timestamp(name: &str, event: crate::nic::Timestamp) -> bool {
    let _stack = crate::crossing::into_stack();
    let pending = {
        let mut requests = TX_TIMESTAMPS.lock();
        requests
            .iter()
            .position(|(c, skb)| *c == event.cookie && skb.dev_name == name)
            .map(|i| requests.remove(i).1)
    };
    let Some(skb) = pending else {
        return false;
    };
    if event.error.is_none() {
        skb.tstamp_tx(false, false, Some(event.nanoseconds), SCM_TSTAMP_SND);
    }
    true
}

// ── TCP's acknowledgement timestamp ─────────────────────────────────

/// A TCP connection's pending timestamp request: the key byte and the
/// request of the skb holding it (`tcp_tx_timestamp`), with the bytes the
/// last transmission of that skb carried (the retransmit-queue skb
/// `tcp_ack_tstamp` clones holds the payload only).
#[derive(Clone, Debug)]
pub struct TcpTsMark {
    pub req: TxReq,
    pub payload: Vec<u8>,
}

/// `tcp_ack_tstamp(sk, skb, ack_skb, prior_snd_una)` →
/// `__skb_tstamp_tx(skb, ack_skb, NULL, sk, SCM_TSTAMP_ACK)` for a mark
/// whose key the cumulative ACK just covered. Call it without the
/// connection's lock: the report reaches the socket, and the statistics
/// source takes the lock itself. `ttl` is the TTL or hop limit of the ACK.
pub fn tcp_ack_tstamp(mark: &TcpTsMark, ttl: u8) {
    let _stack = crate::crossing::into_stack();
    if !mark.req.ack {
        return;
    }
    let clone = TxSkbClone {
        sk: mark.req.sk.clone(),
        tx_flags: mark.req.tx_flags,
        tskey: mark.req.tskey,
        stats: mark.req.stats.clone(),
        reported: Reported {
            edt_ns: mark.req.edt_ns,
            ack_ttl: Some(ttl),
        },
        data: mark.payload.clone(),
        dev_name: String::new(),
        ifindex: 0,
        hatype: 0,
        protocol: 0,
        network_offset: None,
    };
    clone.tstamp_tx(false, true, None, SCM_TSTAMP_ACK);
}

/// The `struct tcp_sock` fields `tcp_get_timestamping_opt_stats` reports.
/// What NARF does not track reads 0 (`TCP_NLA_PACING_RATE` reads `~0`, an
/// unlimited `sk_pacing_rate`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpOptStats {
    pub busy_us: u64,
    pub rwnd_limited_us: u64,
    pub sndbuf_limited_us: u64,
    pub data_segs_out: u64,
    pub total_retrans: u64,
    pub pacing_rate: u64,
    pub delivery_rate: u64,
    pub snd_cwnd: u32,
    pub reordering: u32,
    pub min_rtt_us: u32,
    pub recur_retrans: u8,
    pub delivery_rate_app_limited: u8,
    pub snd_ssthresh: u32,
    pub delivered: u32,
    pub delivered_ce: u32,
    pub sndq_size: u32,
    pub ca_state: u8,
    pub bytes_sent: u64,
    pub bytes_retrans: u64,
    pub dsack_dups: u32,
    pub reord_seen: u32,
    pub srtt_us: u32,
    pub timeout_rehash: u16,
    pub bytes_notsent: u32,
    pub edt_ns: u64,
    /// `TCP_NLA_TTL`: the TTL / hop limit of the ACK, present only for an
    /// `SCM_TSTAMP_ACK` report.
    pub ack_ttl: Option<u8>,
    pub rehash: u32,
}

/// `enum` `TCP_NLA_*` (include/uapi/linux/tcp.h).
mod tcp_nla {
    pub const BUSY: u16 = 1;
    pub const RWND_LIMITED: u16 = 2;
    pub const SNDBUF_LIMITED: u16 = 3;
    pub const DATA_SEGS_OUT: u16 = 4;
    pub const TOTAL_RETRANS: u16 = 5;
    pub const PACING_RATE: u16 = 6;
    pub const DELIVERY_RATE: u16 = 7;
    pub const SND_CWND: u16 = 8;
    pub const REORDERING: u16 = 9;
    pub const MIN_RTT: u16 = 10;
    pub const RECUR_RETRANS: u16 = 11;
    pub const DELIVERY_RATE_APP_LMT: u16 = 12;
    pub const SNDQ_SIZE: u16 = 13;
    pub const CA_STATE: u16 = 14;
    pub const SND_SSTHRESH: u16 = 15;
    pub const DELIVERED: u16 = 16;
    pub const DELIVERED_CE: u16 = 17;
    pub const BYTES_SENT: u16 = 18;
    pub const BYTES_RETRANS: u16 = 19;
    pub const DSACK_DUPS: u16 = 20;
    pub const REORD_SEEN: u16 = 21;
    pub const SRTT: u16 = 22;
    pub const TIMEOUT_REHASH: u16 = 23;
    pub const BYTES_NOTSENT: u16 = 24;
    pub const EDT: u16 = 25;
    pub const TTL: u16 = 26;
    pub const REHASH: u16 = 27;
}

impl TcpOptStats {
    /// `tcp_get_timestamping_opt_stats`: the netlink attributes in Linux's
    /// order. On x86_64 and aarch64 (`CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS`)
    /// `nla_put_u64_64bit` adds no `TCP_NLA_PAD`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        fn put(out: &mut Vec<u8>, ty: u16, value: &[u8]) {
            let len = 4 + value.len();
            out.extend_from_slice(&(len as u16).to_ne_bytes());
            out.extend_from_slice(&ty.to_ne_bytes());
            out.extend_from_slice(value);
            out.resize(out.len().next_multiple_of(4), 0);
        }
        use tcp_nla::*;
        let mut out = Vec::with_capacity(272);
        put(&mut out, BUSY, &self.busy_us.to_ne_bytes());
        put(&mut out, RWND_LIMITED, &self.rwnd_limited_us.to_ne_bytes());
        put(
            &mut out,
            SNDBUF_LIMITED,
            &self.sndbuf_limited_us.to_ne_bytes(),
        );
        put(&mut out, DATA_SEGS_OUT, &self.data_segs_out.to_ne_bytes());
        put(&mut out, TOTAL_RETRANS, &self.total_retrans.to_ne_bytes());
        put(&mut out, PACING_RATE, &self.pacing_rate.to_ne_bytes());
        put(&mut out, DELIVERY_RATE, &self.delivery_rate.to_ne_bytes());
        put(&mut out, SND_CWND, &self.snd_cwnd.to_ne_bytes());
        put(&mut out, REORDERING, &self.reordering.to_ne_bytes());
        put(&mut out, MIN_RTT, &self.min_rtt_us.to_ne_bytes());
        put(&mut out, RECUR_RETRANS, &[self.recur_retrans]);
        put(
            &mut out,
            DELIVERY_RATE_APP_LMT,
            &[self.delivery_rate_app_limited],
        );
        put(&mut out, SND_SSTHRESH, &self.snd_ssthresh.to_ne_bytes());
        put(&mut out, DELIVERED, &self.delivered.to_ne_bytes());
        put(&mut out, DELIVERED_CE, &self.delivered_ce.to_ne_bytes());
        put(&mut out, SNDQ_SIZE, &self.sndq_size.to_ne_bytes());
        put(&mut out, CA_STATE, &[self.ca_state]);
        put(&mut out, BYTES_SENT, &self.bytes_sent.to_ne_bytes());
        put(&mut out, BYTES_RETRANS, &self.bytes_retrans.to_ne_bytes());
        put(&mut out, DSACK_DUPS, &self.dsack_dups.to_ne_bytes());
        put(&mut out, REORD_SEEN, &self.reord_seen.to_ne_bytes());
        put(&mut out, SRTT, &self.srtt_us.to_ne_bytes());
        put(&mut out, TIMEOUT_REHASH, &self.timeout_rehash.to_ne_bytes());
        put(&mut out, BYTES_NOTSENT, &self.bytes_notsent.to_ne_bytes());
        put(&mut out, EDT, &self.edt_ns.to_ne_bytes());
        if let Some(ttl) = self.ack_ttl {
            put(&mut out, TTL, &[ttl]);
        }
        put(&mut out, REHASH, &self.rehash.to_ne_bytes());
        out
    }
}

// ── receive ─────────────────────────────────────────────────────────

/// A socket's receive-timestamp flags: `SOCK_RCVTSTAMP`,
/// `SOCK_RCVTSTAMPNS` (`SO_TIMESTAMP{,NS}`) and `SOCK_TSTAMP_NEW`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RcvTsMode {
    pub rcvtstamp: bool,
    pub rcvtstampns: bool,
    pub tstamp_new: bool,
}

/// What a received (or error-queue) skb carries for
/// `__sock_recv_timestamp`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxSkbTstamp {
    /// `skb->tstamp`, CLOCK_REALTIME nanoseconds; 0 when none was taken.
    pub tstamp_ns: i64,
    /// `skb_hwtstamps(skb)->hwtstamp`.
    pub hwtstamp_ns: Option<u64>,
    /// `skb_is_err_queue(skb)`.
    pub err_queue: bool,
    /// `serr->opt_stats` (error queue only).
    pub opt_stats: bool,
    /// `skb_mac_header_was_set` + the device for
    /// `SCM_TIMESTAMPING_PKTINFO`: `(if_index, skb->len - skb_mac_offset)`.
    pub pktinfo: Option<(u32, u32)>,
}

/// One control message: `(level, type, data)`.
pub type Cmsg = (i32, i32, Vec<u8>);

fn timespec_pair(ns: i64, nanos: bool) -> Vec<u8> {
    let secs = ns.div_euclid(1_000_000_000);
    let sub = ns.rem_euclid(1_000_000_000);
    let frac = if nanos { sub } else { sub / 1_000 };
    let mut v = Vec::with_capacity(16);
    v.extend_from_slice(&secs.to_ne_bytes());
    v.extend_from_slice(&frac.to_ne_bytes());
    v
}

/// `SO_TIMESTAMP{,NS}_{OLD,NEW}`: a timeval / timespec of `ns`. On a
/// 64-bit kernel all four carry two `long long`s.
fn put_rcvtstamp(out: &mut Vec<Cmsg>, mode: RcvTsMode, ns: i64) {
    let kind = match (mode.rcvtstampns, mode.tstamp_new) {
        (false, false) => SO_TIMESTAMP_OLD,
        (false, true) => SO_TIMESTAMP_NEW,
        (true, false) => SO_TIMESTAMPNS_OLD,
        (true, true) => SO_TIMESTAMPNS_NEW,
    };
    out.push((SOL_SOCKET, kind as i32, timespec_pair(ns, mode.rcvtstampns)));
}

/// `put_cmsg_scm_timestamping{,64}`: three timespecs, `ts[1]` always 0.
fn put_scm_timestamping(out: &mut Vec<Cmsg>, new: bool, sw: i64, hw: i64) {
    let mut v = Vec::with_capacity(48);
    v.extend_from_slice(&timespec_pair(sw, true));
    v.extend_from_slice(&[0u8; 16]);
    v.extend_from_slice(&timespec_pair(hw, true));
    let kind = if new {
        SO_TIMESTAMPING_NEW
    } else {
        SO_TIMESTAMPING_OLD
    };
    out.push((SOL_SOCKET, kind as i32, v));
}

/// `sock_recv_timestamp(msg, sk, skb)` → `__sock_recv_timestamp`: the
/// control messages a receive (or an error-queue read) reports, in
/// Linux's order — `SO_TIMESTAMP*` for `SOCK_RCVTSTAMP`, then
/// `SCM_TIMESTAMPING_PKTINFO`, `SCM_TIMESTAMPING{,_NEW}` and
/// `SCM_TIMESTAMPING_OPT_STATS`. `data` is the skb's bytes (the stats blob
/// of an `opt_stats` report).
#[must_use]
pub fn sock_recv_timestamp(
    mode: RcvTsMode,
    tsflags: u32,
    skb: &RxSkbTstamp,
    data: &[u8],
) -> Vec<Cmsg> {
    let mut out = Vec::new();
    let hw = skb.hwtstamp_ns.filter(|&ns| ns != 0);
    // `sock_recv_timestamp`: generate control messages only if receive
    // timestamping in software was requested, a software timestamp is
    // available and wanted, or a hardware one is.
    if !(mode.rcvtstamp
        || tsflags & SOF_TIMESTAMPING_RX_SOFTWARE != 0
        || (skb.tstamp_ns != 0 && tsflags & SOF_TIMESTAMPING_SOFTWARE != 0)
        || (hw.is_some() && tsflags & SOF_TIMESTAMPING_RAW_HARDWARE != 0))
    {
        return out;
    }
    let mut tstamp = skb.tstamp_ns;
    let mut false_tstamp = false;
    // "Race occurred between timestamp enabling and packet receiving."
    if mode.rcvtstamp && tstamp == 0 {
        tstamp = now_real_ns();
        false_tstamp = true;
    }
    if mode.rcvtstamp {
        put_rcvtstamp(&mut out, mode, tstamp);
    }
    let mut ts0 = 0i64;
    let mut ts2 = 0i64;
    if tsflags & SOF_TIMESTAMPING_SOFTWARE != 0
        && (tsflags & SOF_TIMESTAMPING_RX_SOFTWARE != 0
            || skb.err_queue
            || tsflags & SOF_TIMESTAMPING_OPT_RX_FILTER == 0)
    {
        ts0 = tstamp;
    }
    // `skb_is_swtx_tstamp(skb, false_tstamp)`.
    let swtx = tstamp != 0 && !false_tstamp && skb.err_queue;
    if let Some(hw) = hw {
        if tsflags & SOF_TIMESTAMPING_RAW_HARDWARE != 0
            && (tsflags & SOF_TIMESTAMPING_RX_HARDWARE != 0
                || skb.err_queue
                || tsflags & SOF_TIMESTAMPING_OPT_RX_FILTER == 0)
            && !swtx
        {
            // `SOF_TIMESTAMPING_BIND_PHC` would convert through a PHC
            // virtual clock, which NARF does not have (the flag cannot be
            // set).
            ts2 = hw as i64;
            if tsflags & SOF_TIMESTAMPING_OPT_PKTINFO != 0 && !skb.err_queue {
                if let Some((if_index, pkt_length)) = skb.pktinfo {
                    // `struct scm_ts_pktinfo { u32 if_index; u32 pkt_length;
                    // u32 reserved[2]; }`.
                    let mut v = alloc::vec![0u8; 16];
                    v[..4].copy_from_slice(&if_index.to_ne_bytes());
                    v[4..8].copy_from_slice(&pkt_length.to_ne_bytes());
                    out.push((SOL_SOCKET, SCM_TIMESTAMPING_PKTINFO as i32, v));
                }
            }
        }
    }
    if ts0 != 0 || ts2 != 0 {
        put_scm_timestamping(&mut out, mode.tstamp_new, ts0, ts2);
        if skb.err_queue && !data.is_empty() && skb.opt_stats {
            out.push((SOL_SOCKET, SCM_TIMESTAMPING_OPT_STATS as i32, data.to_vec()));
        }
    }
    out
}

/// `tcp_recv_timestamp(msg, sk, tss)`: a TCP read reports the timestamps of
/// the last skb it copied from (`tcp_update_recv_tstamps`), with no
/// `SCM_TIMESTAMPING_PKTINFO`.
#[must_use]
pub fn tcp_recv_timestamp(
    mode: RcvTsMode,
    tsflags: u32,
    sw_ns: i64,
    hw_ns: Option<u64>,
) -> Vec<Cmsg> {
    let mut out = Vec::new();
    let mut ts0 = sw_ns;
    let mut ts2 = hw_ns.map_or(0, |ns| ns as i64);
    if ts0 != 0 {
        if mode.rcvtstamp {
            put_rcvtstamp(&mut out, mode, ts0);
        }
        if !(tsflags & SOF_TIMESTAMPING_SOFTWARE != 0
            && (tsflags & SOF_TIMESTAMPING_RX_SOFTWARE != 0
                || tsflags & SOF_TIMESTAMPING_OPT_RX_FILTER == 0))
        {
            ts0 = 0;
        }
    }
    if ts2 != 0
        && !(tsflags & SOF_TIMESTAMPING_RAW_HARDWARE != 0
            && (tsflags & SOF_TIMESTAMPING_RX_HARDWARE != 0
                || tsflags & SOF_TIMESTAMPING_OPT_RX_FILTER == 0))
    {
        ts2 = 0;
    }
    if ts0 != 0 || ts2 != 0 {
        put_scm_timestamping(&mut out, mode.tstamp_new, ts0, ts2);
    }
    out
}

/// The hardware receive timestamp of the frame this CPU's receive core is
/// running the protocol handlers for (`skb_hwtstamps(skb)` while
/// `ip_rcv` … `udp_queue_rcv_skb` / `tcp_v4_rcv` run), plus one: 0 is none.
static CURRENT_RX_HW: [AtomicU64; narf_lib::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; narf_lib::percpu::MAX_CPUS];

/// While alive, the receive core is handing a frame with this hardware
/// timestamp to the protocol handlers on this CPU.
#[derive(Debug)]
pub struct RxTstampScope {
    cpu: usize,
    prev: u64,
}

impl RxTstampScope {
    /// The receive core is about to run the protocol handlers for a frame
    /// whose driver reported `hw` (`RxMeta::timestamp_ns`).
    #[must_use]
    pub fn enter(hw: Option<u64>) -> Self {
        let cpu = narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
        let v = hw.map_or(0, |ns| ns.saturating_add(1));
        let prev = CURRENT_RX_HW[cpu].swap(v, Ordering::Relaxed);
        Self { cpu, prev }
    }
}

impl Drop for RxTstampScope {
    fn drop(&mut self) {
        CURRENT_RX_HW[self.cpu].store(self.prev, Ordering::Relaxed);
    }
}

/// `skb_hwtstamps(skb)->hwtstamp` of the frame being delivered on this CPU
/// ([`RxTstampScope`]).
#[must_use]
pub fn current_rx_hwtstamp() -> Option<u64> {
    let cpu = narf_lib::percpu::current_cpu().min(narf_lib::percpu::MAX_CPUS - 1);
    match CURRENT_RX_HW[cpu].load(Ordering::Relaxed) {
        0 => None,
        v => Some(v - 1),
    }
}

// ── PHY timestamping (net/core/timestamping.c) ──────────────────────

/// `PTP_CLASS_*` (include/linux/ptp_classify.h).
pub mod ptp_class {
    pub const NONE: u32 = 0x00;
    pub const V1: u32 = 0x01;
    pub const V2: u32 = 0x02;
    pub const VMASK: u32 = 0x0f;
    pub const IPV4: u32 = 0x10;
    pub const IPV6: u32 = 0x20;
    pub const L2: u32 = 0x40;
    pub const PMASK: u32 = 0x70;
    pub const VLAN: u32 = 0x80;
}

/// `PTP_EV_PORT`.
const PTP_EV_PORT: u16 = 319;

/// `ptp_classify_raw(skb)` over `frame` from its MAC header: the classic
/// BPF program of net/core/ptp_classifier.c — PTP event messages over UDP
/// (port 319) on IPv4 (no fragments) or IPv6, over Ethernet (`ETH_P_1588`,
/// event messages only), each optionally inside one 802.1Q tag.
#[must_use]
pub fn ptp_classify_raw(frame: &[u8]) -> u32 {
    use ptp_class::*;
    let b = |i: usize| frame.get(i).copied();
    let h = |i: usize| Some(u16::from_be_bytes([b(i)?, b(i + 1)?]));
    let version = |i: usize| h(i).map_or(NONE, |v| u32::from(v) & VMASK);
    let udp4 = |off: usize, class: u32| -> u32 {
        // ldb [off+9] proto; ldh [off+6] frag; ldxb 4*([off]&0xf).
        if b(off + 9) != Some(17) {
            return NONE;
        }
        if h(off + 6).is_none_or(|f| f & 0x1fff != 0) {
            return NONE;
        }
        let x = usize::from(b(off).map_or(0, |v| v & 0xf)) * 4;
        if h(off + x + 2) != Some(PTP_EV_PORT) {
            return NONE;
        }
        // The `ldh [x + 22]` of an unreadable payload ends the program.
        match h(off + x + 8) {
            Some(v) => u32::from(v) & VMASK | class,
            None => NONE,
        }
    };
    let udp6 = |off: usize, class: u32| -> u32 {
        if b(off + 6) != Some(17) || h(off + 42) != Some(PTP_EV_PORT) {
            return NONE;
        }
        match h(off + 48) {
            Some(v) => u32::from(v) & VMASK | class,
            None => NONE,
        }
    };
    let l2 = |off: usize, class: u32| -> u32 {
        match b(off) {
            Some(v) if v & 0x8 == 0 => version(off) | class,
            _ => NONE,
        }
    };
    match h(12) {
        Some(0x0800) => udp4(14, IPV4),
        Some(0x86dd) => udp6(14, IPV6),
        Some(0x8100) => match h(16) {
            Some(0x88f7) => l2(18, VLAN | L2),
            Some(0x0800) => udp4(18, VLAN | IPV4),
            Some(0x86dd) => udp6(18, VLAN | IPV6),
            _ => NONE,
        },
        Some(0x88f7) => l2(14, L2),
        _ => NONE,
    }
}

/// A transmitted skb's clone a PHY timestamper holds
/// (`skb_clone_sk(skb)`): give it back with its timestamp through
/// [`skb_complete_tx_timestamp`], or drop it (`kfree_skb`).
#[derive(Debug)]
pub struct PhyTxSkb {
    skb: Arc<TxSkbClone>,
}

impl PhyTxSkb {
    /// The frame from its MAC header (`skb->data`).
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.skb.data
    }
}

/// `struct mii_timestamper`: a PHY (or other MII-side device) that
/// timestamps PTP frames itself. NARF has no PHY drivers; this is the hook
/// a PHY driver registers ([`register_mii_timestamper`]).
pub trait MiiTimestamper: Send + Sync {
    /// `mii_ts->rxtstamp(mii_ts, skb, type)` for `frame` (from its MAC
    /// header): `true` when the timestamper took the frame — it keeps a copy
    /// and hands it back later with [`skb_complete_rx_timestamp`].
    fn rxtstamp(&self, frame: &[u8], meta: &crate::RxMeta, ptp_type: u32) -> bool;
    /// `mii_ts->txtstamp(mii_ts, clone, type)`.
    fn txtstamp(&self, clone: PhyTxSkb, ptp_type: u32);
}

struct MiiEntry {
    /// The MAC device the PHY is attached to (`dev->phydev`).
    dev: String,
    /// `phy_is_default_hwtstamp(phydev)`: `phydev->default_timestamp`.
    default_timestamp: bool,
    ts: Arc<dyn MiiTimestamper>,
}

/// `dev->phydev->mii_ts` by device.
static MII_TIMESTAMPERS: IrqSafeSpinLock<TcbVec<MiiEntry>> = IrqSafeSpinLock::new(TcbVec::new());
/// Registered timestampers: the per-frame hooks cost one load without any.
static MII_COUNT: AtomicU32 = AtomicU32::new(0);

/// `phydev->mii_ts = mii_ts` for the PHY attached to device `dev`.
/// `default_timestamp` is `phydev->default_timestamp`: the PHY is the
/// device's timestamp source (`phy_is_default_hwtstamp`).
pub fn register_mii_timestamper(dev: &str, ts: Arc<dyn MiiTimestamper>, default_timestamp: bool) {
    let _stack = crate::crossing::into_stack();
    narf_memory::debug_assert_shared(&*ts);
    let mut all = MII_TIMESTAMPERS.lock();
    all.retain(|e| e.dev != dev);
    all.push(MiiEntry {
        dev: String::from(dev),
        default_timestamp,
        ts,
    });
    MII_COUNT.store(all.len() as u32, Ordering::Release);
}

/// The PHY left (`phy_detach` / `unregister_mii_timestamper`).
pub fn unregister_mii_timestamper(dev: &str) {
    let mut all = MII_TIMESTAMPERS.lock();
    all.retain(|e| e.dev != dev);
    MII_COUNT.store(all.len() as u32, Ordering::Release);
}

fn default_mii_timestamper(dev: &str) -> Option<Arc<dyn MiiTimestamper>> {
    if MII_COUNT.load(Ordering::Acquire) == 0 {
        return None;
    }
    MII_TIMESTAMPERS
        .lock()
        .iter()
        .find(|e| e.dev == dev && e.default_timestamp)
        .map(|e| e.ts.clone())
}

/// `skb_clone_tx_timestamp(skb)`: a PTP frame leaving a device whose PHY is
/// its timestamp source is cloned to the PHY (`mii_ts->txtstamp`). Only a
/// frame whose sender asked for timestamps carries `skb->sk` in NARF.
fn skb_clone_tx_timestamp(skb: &Arc<TxSkbClone>) {
    if skb.dev_name.is_empty() {
        return;
    }
    let Some(ts) = default_mii_timestamper(&skb.dev_name) else {
        return;
    };
    let ptp_type = ptp_classify_raw(&skb.data);
    if ptp_type == ptp_class::NONE {
        return;
    }
    ts.txtstamp(PhyTxSkb { skb: skb.clone() }, ptp_type);
}

/// `skb_complete_tx_timestamp(skb, hwtstamps)`: a PHY gives back its clone
/// with the hardware timestamp; the socket's error queue gets the whole
/// clone (`__skb_complete_tx_timestamp` for `SCM_TSTAMP_SND`).
pub fn skb_complete_tx_timestamp(clone: PhyTxSkb, hwtstamp_ns: u64) {
    let _stack = crate::crossing::into_stack();
    let skb = &clone.skb;
    if !skb.sk.may_tx_timestamp(false) {
        return;
    }
    let report = TstampSkb {
        data: skb.data.clone(),
        hwtstamp_ns: Some(hwtstamp_ns),
        iif: skb.ifindex,
        protocol: skb.protocol,
        network_offset: skb.network_offset,
        hatype: skb.hatype,
        ..TstampSkb::default()
    };
    complete_report(&skb.sk, report, skb.tskey, SCM_TSTAMP_SND, false);
}

/// `netif_receive_skb_internal` → `skb_defer_rx_timestamp(skb)` for a
/// frame (from its MAC header) received on device `dev`: `true` means the
/// PHY took it and will return it through [`skb_complete_rx_timestamp`],
/// so the receive path stops here.
#[must_use]
pub fn skb_defer_rx_timestamp(dev: &str, frame: &[u8], meta: &crate::RxMeta) -> bool {
    let Some(ts) = default_mii_timestamper(dev) else {
        return false;
    };
    if frame.len() < crate::pkt::ETH_HDR_LEN {
        return false;
    }
    let ptp_type = ptp_classify_raw(frame);
    if ptp_type == ptp_class::NONE {
        return false;
    }
    ts.rxtstamp(frame, meta, ptp_type)
}

/// The receive entry a deferred frame re-enters (`netif_rx`): device name,
/// frame, metadata. Installed by the receive core.
type RxReinject = fn(&str, &mut [u8], &crate::RxMeta);
static RX_REINJECT: IrqSafeSpinLock<Option<RxReinject>> = IrqSafeSpinLock::new(None);

/// Install the `netif_rx` a PHY's returned frame takes.
pub fn install_rx_reinject(f: RxReinject) {
    *RX_REINJECT.lock() = Some(f);
}

/// `skb_complete_rx_timestamp(skb, hwtstamps)`: a PHY hands back a frame it
/// deferred on device `dev`, stamped `hwtstamp_ns`, and it continues up the
/// stack (`netif_rx`).
pub fn skb_complete_rx_timestamp(
    dev: &str,
    mut frame: Vec<u8>,
    mut meta: crate::RxMeta,
    hwtstamp_ns: u64,
) {
    let _stack = crate::crossing::into_stack();
    meta.timestamp_ns = Some(hwtstamp_ns);
    let reinject = *RX_REINJECT.lock();
    if let Some(f) = reinject {
        f(dev, &mut frame, &meta);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "sock_tstamp_tests.rs"]
mod tests;
